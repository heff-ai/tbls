#!/usr/bin/env python3
"""Arguments and environment values that are not UTF-8: Go ./tbls vs the Rust front door, byte
for byte (stdout, stderr, exit code, every file left in the working and temp directories, and
what external `tbls-<name>` subcommands receive).

Usage: argv_bytes.py <scratch dir> [case-name-substring]

Go keeps argv and the environment as bytes; the front door's `cobra_rs::answer_os` runs such a
command line as an escaped run (`config_rs::argbytes`) or declines it. Every case runs both
binaries from the same fresh directory (so absolute paths in messages agree), with argv passed
as bytes (subprocess with bytes arguments; NUL cannot be in argv). A Rust run that fell back
to Go (RUST_ANYTHING_FALLBACK_LOG) counts as declined, not as identical.

The invalid sequences: a lone continuation byte, 0xFF/0xFE, an overlong `/`, a surrogate
encoded in UTF-8, a truncated 4-byte sequence, a value past U+10FFFF, and Latin-1 text.
"""
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile

ROOT = "/home/user/tbls"
GO = f"{ROOT}/tbls".encode()
RUST = os.environ.get("RUST_TBLS", f"{ROOT}/rust/app/target/debug/tbls").encode()
DB = f"{ROOT}/rust/app-cases/files/testdata/testdb.sqlite3"

SEQS = {
    "ff": b"\xff",
    "cont": b"\x80",
    "fe": b"a\xfe",
    "overlong": b"\xc0\xaf",
    "surrogate": b"\xed\xa0\x80",
    "trunc": b"\xf0\x9f\x98",
    "big": b"\xf4\x90\x80\x80",
    "latin1": b"caf\xe9",
}

ECHO = r"""#!/usr/bin/env python3
import hashlib, os, sys
out = sys.stdout.buffer
out.write(b"argv0=" + os.fsencode(sys.argv[0]).hex().encode() + b"\n")
for a in sys.argv[1:]:
    out.write(b"arg=" + os.fsencode(a).hex().encode() + b"\n")
for k in (b"TBLS_DSN", b"TBLS_CONFIG_PATH", b"HOME"):
    v = os.environb.get(k)
    out.write(k + b"=" + (b"-" if v is None else v.hex().encode()) + b"\n")
s = os.environb.get(b"TBLS_SCHEMA")
if s is None:
    out.write(b"TBLS_SCHEMA=-\n")
else:
    d, base = os.path.split(s)
    data = open(s, "rb").read()
    out.write(b"TBLS_SCHEMA dir=" + d.hex().encode() + b" prefix=" + base[:11] + b" sha=" +
              hashlib.sha256(data).hexdigest().encode() + b"\n")
sys.stderr.buffer.write(b"echo stderr\n")
sys.exit(int(os.environb.get(b"ECHO_EXIT", b"0")))
"""


def setup(work):
    """The base directory every case starts from."""
    base = os.path.join(work, b"base")
    if os.path.exists(base):
        return base
    os.makedirs(base)
    shutil.copy(DB, os.path.join(base, b"db.sqlite3"))
    out = subprocess.run([GO, b"out", b"sq://" + os.path.join(base, b"db.sqlite3"), b"-t", b"json"],
                         capture_output=True, check=True).stdout
    with open(os.path.join(base, b"schema.json"), "wb") as f:
        f.write(out)
    s = json.loads(out)
    s["tables"].append({"name": "été", "type": "TABLE", "comment": "",
                        "columns": [{"name": "c", "type": "int", "nullable": False}]})
    with open(os.path.join(base, b"uni.json"), "w") as f:
        json.dump(s, f)
    for x in SEQS.values():
        shutil.copy(os.path.join(base, b"schema.json"), os.path.join(base, b"good" + x + b".json"))
        with open(os.path.join(base, b"conf" + x + b".yml"), "wb") as f:
            f.write(b"dsn: json://schema.json\ndocPath: dbdoc\ner:\n  format: mermaid\n")
        os.makedirs(os.path.join(base, b"dir" + x), exist_ok=True)
    with open(os.path.join(base, b"bad.yml"), "wb") as f:
        f.write(b"dsn: [\n")
    with open(os.path.join(base, b".tbls.yml"), "wb") as f:
        # Mermaid ER: the SVG/PNG renderers differ by design (graphviz-pure, ADR-009).
        f.write(b"dsn: json://schema.json\ner:\n  format: mermaid\n")
    return base


def bins(work):
    """External subcommands, on PATH: tbls-echo, tbls-<seq>, and tbls-echo2 in a non-UTF-8 dir."""
    b = os.path.join(work, b"bin")
    if os.path.exists(b):
        return b
    os.makedirs(b)
    odd = os.path.join(work, b"b\xffin")
    os.makedirs(odd)
    names = [os.path.join(b, b"tbls-echo"), os.path.join(odd, b"tbls-echo2")]
    for x in SEQS.values():
        os.makedirs(os.path.join(work, b"bin" + x))
        names.append(os.path.join(work, b"bin" + x, b"tbls-echo"))
    names += [os.path.join(b, b"tbls-" + x) for x in SEQS.values()]
    for n in names:
        with open(n, "w") as f:
            f.write(ECHO)
        os.chmod(n, 0o755)
    return b


def snapshot(d):
    out = {}
    for root, dirs, files in os.walk(d):
        if root == d and b"go-graphviz" in dirs:
            # go-graphviz's wazero compilation cache, written by the Go build's WASM Graphviz
            # at init (ADR-009); the Rust build has no WASM.
            dirs.remove(b"go-graphviz")
        dirs.sort()
        for name in sorted(dirs + files):
            p = os.path.join(root, name)
            rel = os.path.relpath(p, d)
            st = os.lstat(p)
            if os.path.isdir(p):
                out[rel] = ("dir", oct(st.st_mode & 0o777))
            else:
                if root == d and name.startswith(b"tbls.xlsx"):
                    # The workbook copy Go leaks into TMPDIR on every xlsx run: the port
                    # writes it the same way and removes it at once (privacy deviation,
                    # DECISIONS.md ADR-028 addendum "Superseded (wave 11c, P3)").
                    continue
                with open(p, "rb") as f:
                    data = f.read()
                if name.endswith(b".xlsx"):
                    # Same workbook, pure-Rust zip container (ADR-015): compare the members.
                    # Go's relationship ids hold the clock and a random suffix: renumber them.
                    with zipfile.ZipFile(io.BytesIO(data)) as z:
                        members = sorted((i, z.read(i)) for i in z.namelist())
                    ids = {}
                    def rid(m):
                        return ids.setdefault(m.group(0), b"rId#%d" % len(ids))
                    # (The port numbers them rId3, rId4, ... since D15/ADR-028: every id is renumbered.)
                    members = [(i, re.sub(rb"rId[0-9a-z]+", rid, d)) for i, d in members]
                    data = repr(members).encode()
                out[rel] = ("file", oct(st.st_mode & 0o777), hashlib.sha256(data).hexdigest())
    return out


def run(work, binary, argv, env, cwd_name):
    run_dir = os.path.join(work, cwd_name)
    tmp = env.get(b"TMPDIR", os.path.join(work, b"tmp-" + cwd_name))
    for d in (run_dir, tmp):
        if os.path.exists(d):
            shutil.rmtree(d)
    shutil.copytree(setup(work), run_dir)
    os.makedirs(tmp)
    log = os.path.join(work, b"fallback-" + cwd_name + b".log")
    if os.path.exists(log):
        os.remove(log)
    e = {
        b"PATH": os.path.join(work, b"bin") + b":/usr/bin:/bin",
        b"HOME": os.path.join(work, b"home"),
        b"TMPDIR": tmp,
        b"LANG": b"C.UTF-8",
        b"RUST_ANYTHING_FALLBACK_LOG": log,
    }
    for k, v in env.items():
        if v is None:
            e.pop(k, None)
        else:
            e[k] = v
    p = subprocess.run([binary] + argv, cwd=run_dir, env=e, capture_output=True, timeout=120)
    declined = os.path.exists(log) and os.path.getsize(log) > 0
    result = (p.stdout, p.stderr, p.returncode, snapshot(run_dir), snapshot(tmp))
    shutil.rmtree(run_dir)
    shutil.rmtree(tmp)
    return result, declined


def cases():
    out = []

    def add(name, argv, env=None):
        out.append((name, argv, env or {}))

    subs = [b"doc", b"out", b"ls", b"lint", b"diff", b"coverage"]
    for k, x in SEQS.items():
        # root: unknown commands and flags, PickOption, external subcommands
        add(f"root-word-{k}", [x])
        add(f"root-word-args-{k}", [x, b"a", x])
        add(f"root-flag-{k}", [b"-" + x])
        add(f"root-long-flag-{k}", [b"--" + x])
        add(f"root-dsn-only-{k}", [b"--dsn", x])
        add(f"root-config-only-{k}", [b"-c", x])
        add(f"root-when-{k}", [b"--when", x, b"doc"])
        add(f"root-flag-routing-{k}", [b"-" + x, b"v", b"version"])
        add(f"ext-named-{k}", [x, b"--x=" + x])
        add(f"ext-echo-args-{k}", [b"echo", x, b"--flag=" + x, b"-" + x])
        add(f"ext-echo-config-{k}", [b"-c", b"conf" + x + b".yml", b"echo", b"a"])
        add(f"ext-echo-config-missing-{k}", [b"-c", b"nope" + x + b".yml", b"echo"])
        add(f"ext-echo-config-eq-{k}", [b"--config=conf" + x + b".yml", b"echo"])
        add(f"ext-echo-dsn-json-{k}", [b"--dsn", b"json://good" + x + b".json", b"echo"])
        add(f"ext-echo-dsn-json-missing-{k}", [b"--dsn", b"json://missing" + x + b".json", b"echo"])
        add(f"ext-echo-dsn-sq-{k}", [b"--dsn", b"sq://" + x, b"echo"])
        add(f"ext-echo-fail-{k}", [b"echo", x], {b"ECHO_EXIT": b"3"})
        # version, help, completion
        add(f"version-{k}", [b"version", x])
        add(f"version-flag-{k}", [b"version", b"--" + x])
        add(f"help-{k}", [b"help", x])
        add(f"help-doc-{k}", [b"help", b"doc", x])
        add(f"completion-arg-{k}", [b"completion", x])
        add(f"completion-out-{k}", [b"completion", b"bash", b"-o", b"c" + x + b".sh"])
        add(f"completion-out-nodir-{k}", [b"completion", b"zsh", b"-o", b"no" + x + b"/c.sh"])
        add(f"completion-out-dir-{k}", [b"completion", b"fish", b"--out=dir" + x])
        add(f"complete-{k}", [b"__complete", x])
        for s in subs:
            ks = s.decode()
            add(f"{ks}-unknown-long-{k}", [s, b"--bogus" + x])
            add(f"{ks}-unknown-short-{k}", [s, b"-" + x])
            add(f"{ks}-unknown-in-cluster-{k}", [s, b"-c" + x, b"-Z" + x])
            add(f"{ks}-bad-syntax-{k}", [s, b"---" + x])
            add(f"{ks}-help-{k}", [s, b"--help", x])
            add(f"{ks}-needs-arg-{k}", [s, x, b"--config"])
            add(f"{ks}-config-missing-{k}", [s, b"-c", b"c" + x + b".yml"])
            add(f"{ks}-config-ok-{k}", [s, b"-c", b"conf" + x + b".yml"])
            add(f"{ks}-config-short-attached-{k}", [s, b"-cconf" + x + b".yml"])
            add(f"{ks}-config-dir-{k}", [s, b"--config", b"dir" + x])
            add(f"{ks}-dsn-json-ok-{k}", [s, b"--dsn", b"json://good" + x + b".json"])
            add(f"{ks}-dsn-json-missing-{k}", [s, b"--dsn=json://missing" + x])
            add(f"{ks}-dsn-json-dir-{k}", [s, b"--dsn", b"json://dir" + x])
            add(f"{ks}-dsn-sq-{k}", [s, b"--dsn", b"sq://" + x + b".db"])
            add(f"{ks}-dsn-word-{k}", [s, b"--dsn", x])
            add(f"{ks}-pos-json-{k}", [s, b"json://good" + x + b".json"])
            add(f"{ks}-too-many-{k}", [s, x, x, x])
            add(f"{ks}-table-csv-{k}", [s, b"--table", b"a,\"" + x])
            add(f"{ks}-table-bare-quote-{k}", [s, b"--table", x + b"\""])
            add(f"{ks}-table-value-{k}", [s, b"--table", x, b"json://schema.json"])
            add(f"{ks}-when-{k}", [s, b"--when", x])
        add(f"out-format-{k}", [b"out", b"json://schema.json", b"-t", x])
        add(f"out-format-config-{k}", [b"out", b"--dsn", b"json://good" + x + b".json", b"-t", b"config"])
        add(f"out-o-{k}", [b"out", b"json://schema.json", b"-o", b"o" + x])
        add(f"out-o-md-{k}", [b"out", b"json://schema.json", b"-t", b"md", b"-o", b"o" + x + b".md"])
        add(f"out-o-nodir-{k}", [b"out", b"json://schema.json", b"-o", b"no" + x + b"/o.json"])
        add(f"out-o-isdir-{k}", [b"out", b"json://schema.json", b"-o", b"dir" + x])
        add(f"out-o-xlsx-{k}", [b"out", b"json://schema.json", b"-t", b"xlsx", b"-o", b"o" + x + b".xlsx"])
        add(f"out-distance-{k}", [b"out", b"--distance", x])
        add(f"out-distance-eq-{k}", [b"out", b"--distance=1" + x])
        add(f"doc-force-{k}", [b"doc", b"--force=" + x])
        add(f"doc-force-short-{k}", [b"doc", b"-f=" + x])
        add(f"doc-docpath-{k}", [b"doc", b"json://schema.json", b"out" + x])
        add(f"doc-er-format-{k}", [b"doc", b"--er-format", x, b"json://schema.json"])
        add(f"doc-er-format-short-{k}", [b"doc", b"-t" + x])
        add(f"doc-base-url-{k}", [b"doc", b"--base-url", x, b"json://schema.json", b"dbdoc2"])
        add(f"ls-pattern-{k}", [b"ls", b"json://schema.json", x])
        add(f"ls-patterns-{k}", [b"ls", b"json://uni.json", x, b"*" + x + b"*", b"posts"])
        add(f"ls-pattern-long-{k}", [b"ls", b"-l", b"json://uni.json", b"." + x])
        add(f"lint-docpath-{k}", [b"lint", b"json://schema.json", b"doc" + x])
        add(f"diff-docpath-{k}", [b"diff", b"json://schema.json", b"doc" + x])
        add(f"diff-er-format-{k}", [b"diff", b"--er-format", x])
        add(f"coverage-format-{k}", [b"coverage", b"json://schema.json", b"--format", x])
        # environment values
        add(f"env-tbls-dsn-ls-{k}", [b"ls"], {b"TBLS_DSN": b"json://good" + x + b".json"})
        add(f"env-tbls-dsn-out-{k}", [b"out", b"-t", b"yaml"], {b"TBLS_DSN": b"json://good" + x + b".json"})
        add(f"env-tbls-dsn-missing-{k}", [b"lint"], {b"TBLS_DSN": b"json://none" + x})
        add(f"env-tbls-dsn-sq-{k}", [b"doc"], {b"TBLS_DSN": b"sq://" + x})
        add(f"env-tbls-dsn-ext-{k}", [b"echo"], {b"TBLS_DSN": b"json://good" + x + b".json"})
        add(f"env-tbls-dsn-config-{k}", [b"out", b"-t", b"config"], {b"TBLS_DSN": b"json://good" + x + b".json"})
        add(f"env-doc-path-doc-{k}", [b"doc"], {b"TBLS_DOC_PATH": b"d" + x})
        add(f"env-doc-path-ls-{k}", [b"ls"], {b"TBLS_DOC_PATH": b"d" + x})
        add(f"env-doc-path-lint-{k}", [b"lint"], {b"TBLS_DOC_PATH": b"d" + x})
        add(f"env-config-path-ext-{k}", [b"echo"], {b"TBLS_CONFIG_PATH": b"p" + x})
        add(f"env-config-path-ls-{k}", [b"ls"], {b"TBLS_CONFIG_PATH": b"p" + x})
        add(f"env-home-ls-{k}", [b"ls"], {b"HOME": b"/h" + x})
        add(f"env-home-ext-{k}", [b"echo"], {b"HOME": b"/h" + x})
        add(f"env-home-version-{k}", [b"version"], {b"HOME": b"/h" + x})
        add(f"env-tmpdir-ext-{k}", [b"echo"], {b"TMPDIR": b"@W@/t" + x})
        add(f"env-path-{k}", [b"echo", b"a"], {b"PATH": b"@W@/bin" + x + b":@W@/bin:/usr/bin:/bin"})
    # PATH entries and TMPDIR that are not UTF-8 (fixed directories, see bins())
    odd = b"@W@/b\xffin:@W@/bin:/usr/bin:/bin"
    add("env-path-odd-dir", [b"echo2", b"a"], {b"PATH": odd})
    add("env-path-odd-missing", [b"nope", b"a"], {b"PATH": odd})
    add("env-path-odd-ls", [b"ls"], {b"PATH": odd})
    add("env-path-odd-relative", [b"echo", b"a"], {b"PATH": b"b\xffin:.:/usr/bin:/bin"})
    add("utf8-escape-range-arg", ["\U0010ffff".encode(), b"\xff"])
    add("utf8-escape-range-config", [b"ls", b"-c", "c\U0010ff80.yml".encode()])
    return out


# Mismatches that are documented deviations of crates outside this harness's packages (wave 11
# P1 report): the verdict is "known", not "mismatched".
KNOWN = {
    "-dsn-sq-": "datasource-rs prints the dburl dump (%#v) of a DSN that is not UTF-8 with the"
    " escape characters (`\\U0010ffff`) where Go quotes the bytes (`\\xff`): an invalid-DSN error"
    " text in both (exit 1); the fix belongs to datasource-rs (quote gostr::go_bytes)",
}


def one(job):
    """Run one case with Go and Rust from the same directory (one per worker)."""
    work, slot, (name, argv, env) = job
    env = {k: (v.replace(b"@W@", work) if v is not None else None) for k, v in env.items()}
    if b"TMPDIR" in env:
        env[b"TMPDIR"] += slot
    cwd = b"w" + slot
    go, _ = run(work, GO, argv, env, cwd)
    rs, declined = run(work, RUST, argv, env, cwd)
    lines = []
    if go != rs:
        lines.append(f"MISMATCH {name} argv={argv!r} env={env!r}")
        for label, a, b in zip(["stdout", "stderr", "code", "files", "tmp"], go, rs):
            if a == b:
                continue
            if isinstance(a, dict):
                keys = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
                a = {k: a.get(k) for k in keys}
                b = {k: b.get(k) for k in keys}
            lines.append(f"  {label}:\n    go: {a!r}\n    rs: {b!r}")
        verdict = "mismatched"
        if any(k in name for k in KNOWN):
            verdict = "known"
    elif declined:
        verdict = "declined"
    else:
        verdict = "identical"
    return name, verdict, lines


def main():
    import concurrent.futures
    import multiprocessing
    work = os.fsencode(os.path.abspath(sys.argv[1]))
    pick = sys.argv[2] if len(sys.argv) > 2 else ""
    jobs_n = int(os.environ.get("JOBS", "4"))
    os.makedirs(work, exist_ok=True)
    setup(work)
    bins(work)
    stats = {"cases": 0, "identical": 0, "declined": 0, "mismatched": 0, "known": 0}
    by_family = {}
    todo = [c for c in cases() if pick in c[0]]
    # Each worker owns a directory (w<slot>), so both binaries of a case see the same paths.
    manager = multiprocessing.Manager()
    slots = manager.Queue()
    for i in range(jobs_n):
        slots.put(str(i).encode())

    with concurrent.futures.ProcessPoolExecutor(jobs_n) as ex:
        futs = [ex.submit(_with_slot, work, slots, c) for c in todo]
        for f in futs:
            name, verdict, lines = f.result()
            for line in lines:
                print(line)
            stats["cases"] += 1
            stats[verdict] += 1
            family = name.rsplit("-", 1)[0] if any(name.endswith("-" + k) for k in SEQS) else name
            fam = by_family.setdefault(
                family, {"identical": 0, "declined": 0, "mismatched": 0, "known": 0}
            )
            fam[verdict] += 1
    for family, f in sorted(by_family.items()):
        print(f"{family:40} identical {f['identical']:3}  declined {f['declined']:3}  mismatched {f['mismatched']:3}")
    print(json.dumps(stats))
    return 1 if stats["mismatched"] else 0


def _with_slot(work, slots, case):
    slot = slots.get()
    try:
        return one((work, slot, case))
    finally:
        slots.put(slot)


if __name__ == "__main__":
    sys.exit(main())
