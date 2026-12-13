#!/usr/bin/env python3
"""Corpus for cobra's `__complete` protocol (cobra-rs/src/complete.rs).

  record.py record GO_TBLS [--fresh]  run the Go tbls over the generated corpus and write
                                      tests/fixtures/complete_cases.json (layout + cases);
                                      without --fresh, recorded answers of unchanged cases are
                                      kept
  record.py compare RUST_BIN [--fallback-log] [--merged GO_TBLS]
                                      replay the fixture through RUST_BIN (cobra-rs-probe, or the
                                      front door with --fallback-log: a fallback recorded in
                                      RUST_ANYTHING_FALLBACK_LOG counts as a decline) and print
                                      the proof table; --merged also compares stdout+stderr on
                                      one pipe (cobra's write order) against GO_TBLS.

The layout (PATH directories with `tbls-*` executables, some with names that are not UTF-8 or
hold a newline) and every case live in the fixture, so the Rust test
(tests/complete_cases.rs) rebuilds the same layout and needs neither Go nor Python.
"""
import base64, json, os, random, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURE = os.path.join(HERE, "..", "fixtures", "complete_cases.json")

FOO = r"""#!/bin/sh
if [ "$1" = "__complete" ]; then
  shift
  i=0
  for a in "$@"; do i=$((i+1)); printf 'arg%s=%s\tdesc of %s\n' "$i" "$a" "$a"; done
  printf 'sub1\tfirst\nsub2\n  padded\t  desc  \n_activeHelp_ some help\nmulti\tline\r\n\ttabbed\n'
  echo "stderr noise" >&2
  printf ':4\n'
  exit 0
fi
echo "foo ran $*"
"""
FOO2 = "#!/bin/sh\nprintf 'from-plugins2\\n:0\\n'\n"
SIMPLE = "#!/bin/sh\nprintf '%s\\n' \"{name}-a\" \"{name}-b\tdesc\" ':4'\n"
BYTES = "#!/bin/sh\nprintf '\\303\\n\\342\\200\\203x\\342\\200\\203\\n\\302\\240nbsp\\302\\240\\n\\302\\205nel\\n \\341\\232\\200ogham\\n\\303\\251t\\303\\251\\n\\n\\n:0\\n'\n"
NONL = "#!/bin/sh\nprintf 'a\\nb'\n"
EMPTY = "#!/bin/sh\nexit 0\n"
FAIL = "#!/bin/sh\necho failing\nexit 3\n"
KILL = "#!/bin/sh\nkill -9 $$\n"
NOSHEBANG = "echo no shebang\n"
ECHOARGS = "#!/bin/sh\nfor a in \"$@\"; do printf '[%s]\\n' \"$a\"; done\nprintf ':4\\n'\n"


def layout():
    """[kind, path relative to the root (hex if not UTF-8), content, mode]"""
    L = []

    def f(path, content, mode=0o755):
        L.append({"kind": "file", "path": path, "content": content, "mode": mode})

    for d in ["plugins", "plugins2", "work", "work/rel", "work/sub"]:
        L.append({"kind": "dir", "path": d})
    f("plugins/tbls-foo", FOO)
    f("plugins/tbls-foobar", SIMPLE.format(name="foobar"))
    f("plugins/tbls-fail", FAIL)
    f("plugins/tbls-kill", KILL)
    f("plugins/tbls-noshebang", NOSHEBANG)
    f("plugins/tbls-nox", SIMPLE.format(name="nox"), 0o644)
    f("plugins/tbls-gx", SIMPLE.format(name="gx"), 0o610)
    f("plugins/tbls-bytes", BYTES)
    f("plugins/tbls-empty", EMPTY)
    f("plugins/tbls-nonl", NONL)
    f("plugins/tbls-echo", ECHOARGS)
    f("plugins/tbls-driver-x", SIMPLE.format(name="driver"))
    f("plugins/tbls-", SIMPLE.format(name="empty-name"))
    f("plugins/tbls-a b", SIMPLE.format(name="ab"))
    f("plugins/tbls-\u00fc", SIMPLE.format(name="u"))
    f("plugins/tbls-x\ny", SIMPLE.format(name="xy"))
    f("plugins/tbls-tab\there", SIMPLE.format(name="tab"))
    L.append({"kind": "file", "path_hex": b"plugins/tbls-\xff\xfe".hex(),
              "content": SIMPLE.format(name="ff"), "mode": 0o755})
    f("plugins/notbls-foo", SIMPLE.format(name="no"))
    L.append({"kind": "dir", "path": "plugins/tbls-dir"})
    L.append({"kind": "symlink", "path": "plugins/tbls-dirlink", "target": "../plugins2"})
    L.append({"kind": "symlink", "path": "plugins/tbls-dangling", "target": "nowhere"})
    L.append({"kind": "symlink", "path": "plugins/tbls-linkfoo", "target": "tbls-foo"})
    f("plugins2/tbls-foo", FOO2)
    f("plugins2/tbls-only2", SIMPLE.format(name="only2"))
    f("work/tbls-foo", FOO)
    f("work/tbls-dotonly", SIMPLE.format(name="dotonly"))
    f("work/rel/tbls-relonly", SIMPLE.format(name="relonly"))
    return L


PATHS = {
    "ext": "$R/plugins:$R/plugins2:/usr/bin:/bin",
    "plain": "/usr/bin:/bin",
    "dot": ".:/usr/bin:/bin",
    "empty-entry": ":$R/plugins2:/usr/bin:/bin",
    "rel": "rel:$R/plugins:/usr/bin:/bin",
    "dup": "$R/plugins2:$R/plugins:$R/plugins2: :\t:/usr/bin:/bin",
    "unset": None,
    "empty": "",
}

ROOT_FLAGS = [("config", "c", "s"), ("dsn", None, "s"), ("when", None, "s")]
FLAGS = {
    "doc": [("adjust-table", "j", "b"), ("base-url", "b", "s"), ("config", "c", "s"), ("dsn", None, "s"),
            ("er-format", "t", "s"), ("exclude", None, "ss"), ("force", "f", "b"), ("include", None, "ss"),
            ("label", None, "ss"), ("rm-dist", None, "b"), ("sort", None, "b"), ("table", None, "ss"),
            ("when", None, "s"), ("without-er", None, "b"), ("help", "h", "b")],
    "out": [("config", "c", "s"), ("distance", None, "i"), ("dsn", None, "s"), ("exclude", None, "ss"),
            ("format", "t", "s"), ("include", None, "ss"), ("label", None, "ss"), ("out", "o", "s"),
            ("sort", None, "b"), ("table", None, "ss"), ("viewpoint", None, "s"), ("when", None, "s"),
            ("help", "h", "b")],
    "ls": [("config", "c", "s"), ("distance", None, "i"), ("dsn", None, "s"), ("exclude", None, "ss"),
           ("include", None, "ss"), ("label", None, "ss"), ("long", "l", "b"), ("table", None, "ss"),
           ("help", "h", "b")],
    "lint": [("config", "c", "s"), ("dsn", None, "s"), ("when", None, "s"), ("help", "h", "b")],
    "diff": [("adjust-table", "j", "b"), ("config", "c", "s"), ("er-format", "t", "s"), ("sort", None, "b"),
             ("when", None, "s"), ("help", "h", "b")],
    "coverage": [("config", "c", "s"), ("dsn", None, "s"), ("format", "t", "s"), ("when", None, "s"),
                 ("help", "h", "b")],
    "completion": [("out", "o", "s"), ("help", "h", "b")],
    "help": [("help", "h", "b")],
    "version": [("help", "h", "b")],
}
CMDS = list(FLAGS)
EXT = ["foo", "foobar", "fail", "kill", "noshebang", "nox", "gx", "bytes", "empty", "nonl", "echo",
       "driver-x", "a b", "\u00fc", "x\ny", "tab\there", "dir", "dirlink", "dangling", "linkfoo",
       "only2", "dotonly", "relonly", "nope"]
FIRST = [""] + CMDS + EXT + ["__complete", "__completeNoDesc", "d", "co", "c", "he", "v", "DOC", "-c",
                             "--dsn", "--when=x", "--", "-", "-h", "--help", "x"]
PARTIALS = ["", "-", "--", "-t", "--t", "--ta", "--er-format=", "--er-format=s", "-t=", "-t=svg", "-x=",
            "--x=", "-=", "--=", "--help", "-h", "-fj", "-jf=", "-fjt=x", "--force=", "--table=a", "d", "do",
            "doc", "c", "co", "com", "b", "z", "f", "fo", "foo", "foob", "o", "x", "\u00e9", " ", "a b", "--d",
            "--dsn", "--when=", "-c", "-o", "--out", "--distance=", "-l", "--long", "--sort", "_", "__", "__c",
            "\t", "-\u00e9=", "e", "dr", "only", "dot", "rel", "\u00fc", "tab", "x\ny", "-c=", "--config"]
VALUES = ["json", "svg", "a,b", "x", "1", "-1", "abc", "", "--", "-", "\u00e9", "true", "false", "bash",
          "zsh", "\"a,b\"", "c.yml"]
ENVS = [
    {}, {"TBLS_COMPLETION_DESCRIPTIONS": "0"}, {"TBLS_COMPLETION_DESCRIPTIONS": "false"},
    {"TBLS_COMPLETION_DESCRIPTIONS": "TRUE"}, {"TBLS_COMPLETION_DESCRIPTIONS": "nope"},
    {"TBLS_COMPLETION_DESCRIPTIONS": "", "COBRA_COMPLETION_DESCRIPTIONS": "f"},
    {"TBLS_COMPLETION_DESCRIPTIONS": "1", "COBRA_COMPLETION_DESCRIPTIONS": "0"},
    {"COBRA_COMPLETION_DESCRIPTIONS": "F"},
    {"TBLS_ACTIVE_HELP": "0"}, {"COBRA_ACTIVE_HELP": "0"}, {"COBRA_ACTIVE_HELP": "1", "TBLS_ACTIVE_HELP": "0"},
    {"TBLS_ACTIVE_HELP": "1"},
    {"BASH_COMP_DEBUG_FILE": "dbg.log"}, {"BASH_COMP_DEBUG_FILE": "/dev/full"},
    {"BASH_COMP_DEBUG_FILE": "sub"}, {"BASH_COMP_DEBUG_FILE": "missing/dir/x.log"},
    {"BASH_COMP_DEBUG_FILE": ""},
    {"GODEBUG": "execerrdot=0"}, {"DEBUG": "true"},
]


def flag_forms(name, short, kind, rnd):
    forms = [["--" + name]]
    if short:
        forms.append(["-" + short])
    if kind != "b":
        v = rnd.choice(VALUES)
        forms.append(["--" + name, v])
        forms.append(["--" + name + "=" + v])
        if short:
            forms.append(["-" + short, v])
            forms.append(["-" + short + v])
            forms.append(["-" + short + "=" + v])
    else:
        forms.append(["--" + name + "=" + rnd.choice(["true", "false", "x", ""])])
    return forms


def gen():
    rnd = random.Random(20261210)
    cases = []

    def add(words, path="ext", env=None, call="__complete", pre=()):
        cases.append({"argv": list(pre) + [call] + list(words), "path": path, "env": env or {}})

    # 1. a first word and the partial word, under every PATH shape for the root's ones
    for first in FIRST:
        for p in PARTIALS:
            add(([first] if first != "" else []) + [p])
    for mode in PATHS:
        for p in ["", "f", "foo", "d", "o", "-", "--", "x", "t", "e", "\u00fc", "a", "only", "dot", "rel"]:
            add([p], path=mode)
        for first in EXT:
            add([first, ""], path=mode)
            add([first, "--x", "-"], path=mode)
    # 2. every flag form of every command before a partial word
    for cmd in CMDS:
        for (name, short, kind) in FLAGS[cmd]:
            for form in flag_forms(name, short, kind, rnd):
                for p in rnd.sample(PARTIALS, 6) + ["", "-"]:
                    add([cmd] + form + [p])
                add([cmd] + form)
    for (name, short, kind) in ROOT_FLAGS:
        for form in flag_forms(name, short, kind, rnd):
            for p in rnd.sample(PARTIALS, 4) + [""]:
                add(form + [p])
                add(form + ["foo", p])
    # 3. random command lines
    words_pool = CMDS + EXT + VALUES + PARTIALS + ["__complete", "__completeNoDesc", "--", "-h"]
    for _ in range(3500):
        words = []
        if rnd.random() < 0.85:
            words.append(rnd.choice(CMDS + EXT[:6] + ["", "__complete", "help"]))
        cmd = words[0] if words and words[0] in FLAGS else None
        for _ in range(rnd.randint(0, 4)):
            r = rnd.random()
            if cmd and r < 0.5:
                f = rnd.choice(FLAGS[cmd])
                words += rnd.choice(flag_forms(*f, rnd))
            elif r < 0.6:
                words.append("--")
            else:
                words.append(rnd.choice(words_pool))
        words.append(rnd.choice(PARTIALS + VALUES))
        words = [w for w in words if w != "" or rnd.random() < 0.3] or [""]
        env = rnd.choice(ENVS) if rnd.random() < 0.3 else {}
        call = "__completeNoDesc" if rnd.random() < 0.1 else "__complete"
        pre = rnd.choice([(), (), (), ("-c", "x"), ("--dsn", "y"), ("--when=1",), ("--", ), ("-c",)])
        path = rnd.choice(list(PATHS)) if rnd.random() < 0.2 else "ext"
        add(words, path=path, env=env, call=call, pre=pre)
    # 4. environment variables over a fixed set of lines
    for env in ENVS:
        for words in [["d"], ["doc", "-"], ["foo", "x", ""], ["foo", ""], ["doc", "--nope", ""],
                      ["doc", "-x="], ["bytes", ""], [""], ["help", ""], ["completion", ""]]:
            add(words, env=env)
            add(words, env=env, call="__completeNoDesc")
    # 5. how __complete is called
    for pre in [(), ("-c", "x"), ("--dsn", "y"), ("--when=1",), ("-c",), ("x",), ("--", ), ("-h",)]:
        for call in ["__complete", "__completeNoDesc"]:
            for words in [[], [""], ["-"], ["__completeNoDesc", "-"], ["__complete", "-"],
                          ["help", "__completeNoDesc", "-"], ["__completeNoDesc", "help", "-"],
                          ["help", "__complete", ""], ["__complete", "__complete", ""], ["doc", "__complete", ""]]:
                add(words, call=call, pre=pre)
    # 6. GODEBUG's execerrdot (os/exec runs a subcommand found in a relative PATH entry with
    # execerrdot=0), DEBUG
    for gd in ["execerrdot=0", "execerrdot=1", "execerrdot=0,execerrdot=1", "execerrdot=1,execerrdot=0",
               "x=1", "execerrdot=0#bisect", "execerrdot", "=execerrdot=0,"]:
        for mode, words in [("dot", ["foo", ""]), ("dot", ["foo", "a", "-"]), ("dot", ["dotonly", ""]),
                            ("rel", ["relonly", "x", ""]), ("ext", ["foo", ""]), ("empty-entry", ["dotonly", ""]),
                            ("dot", ["d"])]:
            add(words, path=mode, env={"GODEBUG": gd})
    for env in [{"DEBUG": "true"}, {"DEBUG": "1"}, {"DEBUG": "false"}, {"DEBUG": "x"}]:
        add([], env=env)
        add(["doc", "--nope", ""], env=env)
    # D6 (GODEBUG is ignored): every GODEBUG case gets its twin without GODEBUG, whose Go
    # answer is what the port must print for both (`go_unset` in the fixture).
    have = {key(c) for c in cases}
    for c in list(cases):
        if "GODEBUG" in c["env"]:
            t = dict(c, env={k: v for k, v in c["env"].items() if k != "GODEBUG"})
            if key(t) not in have:
                have.add(key(t))
                cases.append(t)
    # `tbls -c __complete ...` takes __complete as the config path: not a completion request
    return [c for c in cases if not (c["argv"][:1] == ["-c"] and c["argv"][1] in ("__complete", "__completeNoDesc"))]


def build(root, lay):
    for e in lay:
        p = os.path.join(root.encode(), bytes.fromhex(e["path_hex"]) if "path_hex" in e else e["path"].encode())
        if e["kind"] == "dir":
            os.makedirs(p, exist_ok=True)
        elif e["kind"] == "symlink":
            os.symlink(e["target"], p)
        else:
            with open(p, "wb") as fh:
                fh.write(e["content"].encode())
            os.chmod(p, e["mode"])


def env_for(root, case):
    env = {"HOME": root, "LANG": "C"}
    path = PATHS[case["path"]]
    if path is not None:
        env["PATH"] = path.replace("$R", root)
    env.update(case["env"])
    return env


def run_one(binary, root, case, merged=False, extra=None):
    work = os.path.join(root, "work")
    log = os.path.join(work, "dbg.log")
    if os.path.exists(log):
        os.remove(log)
    env = env_for(root, case)
    env.update(extra or {})
    p = subprocess.run([binary] + case["argv"], cwd=work, env=env, stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT if merged else subprocess.PIPE, timeout=60)
    dbg = open(log, "rb").read() if os.path.exists(log) else None
    return p.stdout, (p.stderr or b""), p.returncode, dbg


def enc(b):
    if b is None:
        return None
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return {"hex": b.hex()}


def dec(v):
    if v is None:
        return None
    return bytes.fromhex(v["hex"]) if isinstance(v, dict) else v.encode()


def roots(n, lay):
    base = tempfile.mkdtemp(prefix="cobra-complete-")
    rs = []
    for i in range(n):
        r = os.path.join(base, str(i))
        os.makedirs(r)
        build(r, lay)
        rs.append(r)
    return base, rs


def key(c):
    return json.dumps([c["argv"], c["path"], c["env"]], sort_keys=True, ensure_ascii=False)


def record(go, fresh):
    lay, cases = layout(), gen()
    known = {}
    if not fresh and os.path.exists(FIXTURE):
        # reuse what the Go tbls answered for unchanged cases (the layout must be unchanged too)
        old = json.load(open(FIXTURE))
        if old["layout"] == lay and old["paths"] == PATHS:
            known = {key(c): old["results"][c["go"]] for c in old["cases"]}
    base, rs = roots(4, lay)
    def work(i):
        if key(cases[i]) in known:
            return known[key(cases[i])]
        out, err, code, dbg = run_one(go, rs[i % 4], cases[i])
        return {"stdout": enc(out), "stderr": enc(err), "code": code, "debug_file": enc(dbg)}
    # one case per root at a time: they share work/dbg.log
    results = [None] * len(cases)
    with ThreadPoolExecutor(4) as ex:
        for k in range(0, len(cases), 4):
            for j, r in zip(range(k, min(k + 4, len(cases))), ex.map(work, range(k, min(k + 4, len(cases))))):
                results[j] = r
    # each distinct answer once; a case points at its answer
    table, index = [], {}
    for c, r in zip(cases, results):
        k = json.dumps(r, sort_keys=True, ensure_ascii=False)
        if k not in index:
            index[k] = len(table)
            table.append(r)
        c["go"] = index[k]
    shutil.rmtree(base)
    by_key = {key(c): c for c in cases}
    for c in cases:
        if "GODEBUG" in c["env"]:
            t = by_key[key(dict(c, env={k: v for k, v in c["env"].items() if k != "GODEBUG"}))]
            c["go_unset"] = t["go"]
    with open(FIXTURE, "w") as fh:
        json.dump({"paths": PATHS, "layout": lay, "results": table, "cases": cases}, fh, ensure_ascii=False,
                  separators=(",", ":"))
        fh.write("\n")
    print(f"{len(cases)} cases recorded")


def compare(binary, merged):
    fx = json.load(open(FIXTURE))
    lay, cases = fx["layout"], fx["cases"]
    base, rs = roots(4, lay)
    fallback_log = "--fallback-log" in sys.argv
    def work(i):
        c = cases[i]
        extra = {}
        if fallback_log:
            # the front door: a fallback to the Go original is a decline
            fb = os.path.join(rs[i % 4], "fallback.log")
            open(fb, "w").close()
            extra["RUST_ANYTHING_FALLBACK_LOG"] = fb
        out, err, code, dbg = run_one(binary, rs[i % 4], c, extra=extra)
        res = {"declined": (code == 100 and err.startswith(b"INTERNAL"))
                           or (fallback_log and os.path.getsize(extra["RUST_ANYTHING_FALLBACK_LOG"]) > 0)}
        # D6: GODEBUG is ignored, so the answer is Go's with GODEBUG unset.
        g = fx["results"][c.get("go_unset", c["go"])]
        res["ok"] = (out == dec(g["stdout"]) and err == dec(g["stderr"]) and code == g["code"]
                     and dbg == dec(g["debug_file"]))
        res["detail"] = (out, err, code, dbg)
        return res
    stats = {"cases": 0, "identical": 0, "declined": 0, "mismatched": 0}
    bad = []
    for k in range(0, len(cases), 4):
        idx = list(range(k, min(k + 4, len(cases))))
        with ThreadPoolExecutor(4) as ex:
            rr = list(ex.map(work, idx))
        for i, r in zip(idx, rr):
            stats["cases"] += 1
            if r["declined"]:
                stats["declined"] += 1
            elif r["ok"]:
                stats["identical"] += 1
            else:
                stats["mismatched"] += 1
                bad.append((cases[i], r["detail"]))
    print(json.dumps(stats))
    for c, d in bad[:400]:
        print("MISMATCH", json.dumps(c["argv"], ensure_ascii=False), c["path"], c["env"])
        print("  got ", d)
        print("  want", fx["results"][c.get("go_unset", c["go"])])
    if merged:
        # one pipe for stdout and stderr: the write order must be cobra's
        go = sys.argv[sys.argv.index("--merged") + 1] if len(sys.argv) > sys.argv.index("--merged") + 1 else None
        assert go, "--merged needs the Go binary as the next argument"
        ms = {"cases": 0, "identical": 0, "declined": 0, "mismatched": 0}
        sel = [c for c in cases if "Error" in json.dumps(fx["results"][c["go"]]["stderr"])] + cases[::25]
        for c in sel:
            r = rs[0]
            a = run_one(binary, r, c, merged=True)
            if a[2] == 100 and b"INTERNAL" in a[0]:
                ms["declined"] += 1
                continue
            b = run_one(go, r, c, merged=True)
            ms["cases"] += 1
            if a[:3] == b[:3]:
                ms["identical"] += 1
            else:
                ms["mismatched"] += 1
                print("MERGED MISMATCH", c["argv"], a[:3], b[:3])
        print("merged", json.dumps(ms))
    shutil.rmtree(base)


if __name__ == "__main__":
    if sys.argv[1] == "record":
        record(sys.argv[2], "--fresh" in sys.argv)
    else:
        compare(sys.argv[2], "--merged" in sys.argv)
