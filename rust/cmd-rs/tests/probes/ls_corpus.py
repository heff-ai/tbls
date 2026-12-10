#!/usr/bin/env python3
"""`tbls ls` (tablewriter widths over any Unicode): Go ./tbls vs the Rust front door on a
generated corpus of json:// schemas with random names, types and comments (CJK, Hangul, emoji
and ZWJ sequences, combining marks, variation selectors, regional indicators, East Asian
ambiguous letters, zero-width and control characters, ANSI color sequences, newlines, numbers
that tablewriter right-aligns, lone surrogates), with `ls`, `ls -l` and `ls -l <pattern>`
(columns), under several locales (go-runewidth's East Asian mode).

Usage: ls_corpus.py <scratch dir> <count> [seed]
A Rust run that fell back to Go (RUST_ANYTHING_FALLBACK_LOG) counts as declined.
"""
import json
import os
import random
import subprocess
import sys

ROOT = "/home/user/tbls"
GO = f"{ROOT}/tbls"
RUST = os.environ.get("RUST_TBLS", f"{ROOT}/rust/app/target/debug/tbls")

POOLS = [
    [chr(c) for c in range(0x20, 0x7F)],
    [chr(c) for c in range(0x4E00, 0x4E80)] + list("日本語漢字表"),
    [chr(c) for c in range(0xAC00, 0xAC40)],
    [chr(c) for c in range(0x3040, 0x30A0)] + [chr(c) for c in range(0xFF61, 0xFFA0)],
    [chr(c) for c in range(0xFF01, 0xFF5F)],
    [chr(c) for c in range(0x1F300, 0x1F350)] + [chr(c) for c in range(0x1F600, 0x1F650)]
    + [chr(c) for c in range(0x1F900, 0x1F930)] + ["❤", "☺", "☀", "©"],
    [chr(c) for c in range(0x0300, 0x0370)] + ["⃝", "゙"],
    ["️", "︎", "‍", "​", "‌", "⁠", "﻿", "­"],
    [chr(c) for c in range(0x1F1E6, 0x1F200)],
    [chr(c) for c in range(0x00A1, 0x0180)] + [chr(c) for c in range(0x0391, 0x03C9)]
    + [chr(c) for c in range(0x0410, 0x0450)] + [chr(c) for c in range(0x2500, 0x2580)]
    + ["…", "‐", "·", "※", "①", "Ⅰ"],
    ["\t", "\r", "\x7f", "\x1b", "\x00", "\x08", "\u0085", " ", "　", " "],
    [chr(c) for c in range(0x0E01, 0x0E3A)] + [chr(c) for c in range(0x0915, 0x0940)]
    + [chr(c) for c in range(0x0627, 0x064A)] + [chr(c) for c in range(0x1100, 0x1160)]
    + [chr(c) for c in range(0x1160, 0x11A8)],
    [chr(c) for c in range(0x20000, 0x20040)] + [chr(c) for c in range(0xE000, 0xE010)]
    + [chr(c) for c in range(0xF0000, 0xF0004)],
]

SPECIAL = [
    "\x1b[31m", "\x1b[0m", "\x1b[1;32m", "\x1b[m", "\x1b[K", "\x1b[1234m", "\x1b[|",
    "\U0001F468‍\U0001F469‍\U0001F467", "\U0001F44D\U0001F3FD", "\U0001F1EF\U0001F1F5",
    "é", "क्ष", "❤️", "#️⃣", "\n", "\r\n",
]


def rand_text(r, maxlen=12):
    if r.random() < 0.1:
        return r.choice(["", "1", "12", "-3", "1,234", "1,234.50", "007", " 42 ", "　12",
                         "1.", "12%", "\t7", "3\n4", "9\u0085"])
    out = []
    for _ in range(r.randint(0, maxlen)):
        x = r.random()
        if x < 0.08:
            out.append(r.choice(SPECIAL))
        else:
            out.append(r.choice(r.choice(POOLS)))
    return "".join(out)


def schema(r):
    tables = []
    for i in range(r.randint(0, 12)):
        cols = [
            {"name": rand_text(r, 6), "type": rand_text(r, 5), "nullable": True,
             "comment": rand_text(r, 10)}
            for _ in range(r.randint(0, 4))
        ]
        tables.append({"name": rand_text(r) or f"t{i}", "type": r.choice(["TABLE", "VIEW", rand_text(r, 4)]),
                       "comment": rand_text(r, 20), "columns": cols})
    s = json.dumps({"name": "corpus", "tables": tables}, ensure_ascii=r.random() < 0.5)
    if r.random() < 0.05:
        s = s.replace('"comment": ""', '"comment": "\\ud800x"', 1)
    return s


def run(binary, argv, env):
    p = subprocess.run([binary] + argv, capture_output=True, env=env, timeout=60,
                       stdin=subprocess.DEVNULL)
    return p.returncode, p.stdout, p.stderr


def main():
    scratch, count = sys.argv[1], int(sys.argv[2])
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    r = random.Random(seed)
    path = os.path.join(scratch, "ls-corpus.json")
    flog = os.path.join(scratch, "ls-fallback.log")
    stats = {"cases": 0, "identical": 0, "declined": 0, "mismatched": 0}
    locales = [{"LANG": "C.UTF-8"}, {"LANG": "ja_JP.UTF-8"}, {"RUNEWIDTH_EASTASIAN": "1"},
               {"LC_ALL": "zh_CN.GBK", "LANG": "en_US.UTF-8"}, {}]
    for n in range(count):
        with open(path, "w", encoding="utf-8", errors="surrogatepass") as f:
            f.write(schema(r))
        loc = r.choice(locales)
        env = {"PATH": "/usr/bin:/bin", "HOME": "/root", "RUST_ANYTHING_FALLBACK_LOG": flog}
        env.update(loc)
        for argv in (["ls", "json://" + path], ["ls", "-l", "json://" + path],
                     ["ls", "-l", "json://" + path, "*"], ["ls", "json://" + path, "*"]):
            if os.path.exists(flog):
                os.remove(flog)
            g = run(GO, argv, env)
            rs = run(RUST, argv, env)
            declined = os.path.exists(flog) and os.path.getsize(flog) > 0
            stats["cases"] += 1
            if declined:
                stats["declined"] += 1
            elif g == rs:
                stats["identical"] += 1
            else:
                stats["mismatched"] += 1
                if stats["mismatched"] <= 5:
                    keep = os.path.join(scratch, f"ls-mismatch-{n}.json")
                    os.replace(path, keep)
                    print("MISMATCH", keep, argv[1:], loc)
                    print("  go:", g[1][:600])
                    print("  rs:", rs[1][:600])
    print(json.dumps(stats))


if __name__ == "__main__":
    main()
