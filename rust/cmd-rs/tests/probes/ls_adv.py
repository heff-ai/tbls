#!/usr/bin/env python3
"""Adversarial `tbls ls` corpus (independent verification, 2026-12-10): newer emoji, tag
sequences, Indic conjuncts, prepend/spacing marks, Hangul LVT, noncharacters, invalid UTF-8 bytes
and surrogate escapes in the JSON, ANSI sequences, numbers, wildcard patterns over Unicode names,
25 locale settings (go-runewidth East Asian detection).

Usage: ls_adv.py <scratch dir> <count> <seed>
"""
import json, os, random, subprocess, sys
ROOT = "/home/user/tbls"; GO = f"{ROOT}/tbls"; RUST = f"{ROOT}/rust/app/target/debug/tbls"
S = sys.argv[1]; N = int(sys.argv[2]); seed = int(sys.argv[3])
r = random.Random(seed)
ATOMS = [
 "\U0001FAE8", "\U0001FAF7\U0001F3FD", "\U0001F6DC", "\U0001FA77", "\U0001F426‍⬛", "\U0001F642‍↔️",
 "\U0001F3F4\U000E0067\U000E0062\U000E0073\U000E0063\U000E0074\U000E007F", "\U000E0001", "\U000E0020",
 "क्ष", "क्‍ष", "ক্ষ", "ക്ഷ", "กำ", "ำ",
 "؀١", "؅", "܏ܐ", "\U000110BD\U00011083", "ः", "िक",
 "각", "ᅟ", "ᅠ", "ㅤ", "ﾠ", "ꥠᅡ", "ힰ", "각", "각ᆨ",
 "\U0001F1E6", "\U0001F1E6\U0001F1E7\U0001F1E8", "\U0001F3FB", "a\U0001F3FB", "⃣", "1️⃣", "#⃣",
 "a️", "❤︎", "☺️", "©️", "™", "⸺", "⸻", "〪", "゙", "්",
 "￾", "￿", "\U0010FFFF", "\U0003FFFD", "\U0002FFFF", "͸", "\U0001F000", "\U0001F004", "\U0001F0CF",
 "§", "①", "─", "­", "​", " ", " ", "\u0085", "\u000B", "\u000C", "\t", "\r", "\r\n",
 "ἀ", "฿", "…", "～", "〜", "\U00020000", "\U0002A6D6", "\U00031350", "䷀", "　",
 "\U0001F468‍\U0001F469‍\U0001F467‍\U0001F466", "‍", "‍‍", "\U0001F9D1\U0001F3FF‍\U0001F9B0",
 "é́́", "́", "ͅ", "᪰", "᷀", "︠", "\U0001D167", "\U00016FF0", "༹",
 "\x1b[31m", "\x1b[0m", "\x1b[38;5;196m", "\x1b[999m", "\x1b[K", "\x1b[|", "\x1b[1;2;3;4;5;6;7m", "\x1b]0;t\x07", "\x1b", "\x1b[",
 "1", "22", "-3", "1,000", "12.5", "-0.0", "1e3", "0x10", "١٢٣", "１２", " 7", "8 ", "%", "50%",
 "|", "*", "?", "[", "\\", "\"", "'", "`", "‮", "؜", "‎",
]
def text(maxn):
    if r.random() < 0.08:
        return r.choice(["", "1", "-12", "1,234", "12.50", " 3 ", "　1　", " 42", "4 ", "007.0", "-"])
    return "".join(r.choice(ATOMS) if r.random() < 0.7 else chr(r.randint(0x20, 0x2FFFF)) for _ in range(r.randint(0, maxn)))
def esc(s):
    # JSON with lone surrogates not representable; use json.dumps then optional raw invalid bytes
    return json.dumps(s, ensure_ascii=r.random() < 0.3)
def schema():
    tabs = []
    for i in range(r.randint(0, 10)):
        cols = ",".join('{"name":%s,"type":%s,"nullable":true,"comment":%s}' % (esc(text(5)), esc(text(4)), esc(text(8))) for _ in range(r.randint(0, 4)))
        tabs.append('{"name":%s,"type":%s,"comment":%s,"columns":[%s]}' % (esc(text(8) or "t%d" % i), esc(r.choice(["TABLE", "VIEW", text(3)])), esc(text(14)), cols))
    s = ('{"name":"adv","tables":[' + ",".join(tabs) + "]}").encode("utf-8", "surrogatepass")
    if r.random() < 0.15:
        bad = r.choice([b"\xff", b"\xc0\x80", b"\xe3\x81", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\x80\x80", b"\xf0\x9f\x98"])
        s = s.replace(b'"comment":"', b'"comment":"' + bad, 1)
    if r.random() < 0.1:
        s = s.replace(b'"comment":"', b'"comment":"\\ud83d\\ude00\\ud800\\udc00\\udfff', 1)
    return s
LOCALES = [{}, {"LANG": "ja_JP.UTF-8"}, {"LANG": "ja_JP.eucJP"}, {"LC_CTYPE": "ko_KR.EUC-KR", "LANG": "C"}, {"LANG": "zh_TW.Big5"},
  {"LANG": "ja_JP.UTF-8@cjk_narrow"}, {"LANG": "ja"}, {"LANG": "jpn_JP.SJIS"}, {"LANG": "JA_JP.UTF-8"}, {"LANG": "zh_CN.utf8"},
  {"LANG": "C.UTF-8"}, {"LANG": "POSIX"}, {"LANG": "C-ja"}, {"RUNEWIDTH_EASTASIAN": "0", "LANG": "ja_JP.UTF-8"}, {"RUNEWIDTH_EASTASIAN": "2", "LANG": "ja_JP.UTF-8"},
  {"RUNEWIDTH_EASTASIAN": "1"}, {"LC_ALL": "", "LC_CTYPE": "zh_CN.GB18030"}, {"LANG": "xx.GBK"}, {"LANG": "en_US.ISO-8859-1"}, {"LANG": "ko"},
  {"LANG": "ja_JP.UTF-8@euro"}, {"LANG": "uk_UA.KOI8-U"}, {"LANG": "ja_jp.utf-8"}, {"LANG": "zh_CN.GB_2312"}, {"LANG": "zh_HK.BIG5-HKSCS"}]
stats = {"cases": 0, "identical": 0, "declined": 0, "mismatched": 0}
path = os.path.join(S, "adv.json"); flog = os.path.join(S, "advfl.log")
pats = ["*", "?*", "*ア*", "t?", "日*", "*1*", "?", "[", "**", "*\U0001F600*"]
for n in range(N):
    data = schema()
    open(path, "wb").write(data)
    loc = r.choice(LOCALES)
    env = {"PATH": "/usr/bin:/bin", "HOME": "/root", "RUST_ANYTHING_FALLBACK_LOG": flog}; env.update(loc)
    names = [t["name"] for t in json.loads(data.decode("utf-8", "replace")).get("tables", [])]
    p1 = r.choice(pats + [nm[:2] + "*" for nm in names[:2]] + [nm.replace(nm[:1], "?", 1) for nm in names[:1] if nm])
    argvs = [["ls", "--dsn", "json://" + path], ["ls", "-l", "--dsn", "json://" + path],
             ["ls", "-l", "--dsn", "json://" + path, p1, r.choice(pats)], ["ls", "--dsn", "json://" + path, p1]]
    for argv in argvs:
        if os.path.exists(flog): os.remove(flog)
        try:
            g = subprocess.run([GO] + argv, capture_output=True, env=env, timeout=60, stdin=subprocess.DEVNULL)
            x = subprocess.run([RUST] + argv, capture_output=True, env=env, timeout=60, stdin=subprocess.DEVNULL)
        except ValueError:
            continue  # NUL in argv
        stats["cases"] += 1
        dec = os.path.exists(flog) and os.path.getsize(flog) > 0
        gg = (g.returncode, g.stdout, g.stderr); xx = (x.returncode, x.stdout, x.stderr)
        if dec:
            stats["declined"] += 1
            if stats["declined"] <= 5: print("DECLINED", open(flog, "rb").read()[:200], loc)
        elif gg == xx: stats["identical"] += 1
        else:
            stats["mismatched"] += 1
            if stats["mismatched"] <= 6:
                keep = os.path.join(S, "advmis-%d.json" % n); open(keep, "wb").write(data)
                print("MISMATCH", keep, argv[1:], loc); print(" go:", gg); print(" rs:", xx)
print(json.dumps(stats))
