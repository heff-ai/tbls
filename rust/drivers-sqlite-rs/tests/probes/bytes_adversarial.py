"""D3 (ADR-018) adversarial probe: names that sort differently as Go bytes than as text, every
kind of invalid sequence (truncated, overlong, surrogate, > U+10FFFF, lone lead), escapes
next to real U+10FFxx characters, YAML/Markdown specials, long sheet names, `--sort`,
`--include`/`--exclude` wildcards, `--table` with bytes. Go ./tbls vs the Rust front door.

usage: python3 -I bytes_adversarial.py <go tbls> <rust front door> <scratch dir>
"""
import os, sqlite3, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bytes_probe as bp

GO, RUST, W = sys.argv[1], sys.argv[2], sys.argv[3]
os.makedirs(W, exist_ok=True)
DB = os.path.join(W, "adb"); os.makedirs(DB, exist_ok=True)

def build(name, script, subst):
    p = os.path.join(DB, name)
    if os.path.exists(p): os.remove(p)
    con = sqlite3.connect(p); con.executescript(script); con.commit()
    con.execute("PRAGMA writable_schema = 1")
    for k, v in subst.items():
        for col in ("sql", "name", "tbl_name"):
            con.execute(f"UPDATE sqlite_master SET {col} = CAST(replace(CAST({col} AS BLOB), CAST(? AS BLOB), ?) AS TEXT) WHERE {col} IS NOT NULL", (k, v))
    con.commit(); con.close()
    return p

S = {"QA": b"\xc3", "QB": "é".encode(), "QC": b"\xc3z", "QD": "\U0010ffff".encode(), "QE": b"\xff",
     "QF": b"\xe2\x82A", "QG": b"\xf0\x9f\x98", "QH": b"\xc0\xaf", "QI": b"\xf4\x90\x80\x80", "QJ": b"\xed\xbf\xbf",
     "QK": "�".encode(), "QL": b"\xc2", "QM": "\U0010ff41".encode(), "QN": b"\xf4\x8f\xbd"}
names = ["QA", "QB", "QC", "QD", "QE", "QF", "QG", "QH", "QI", "QJ", "QK", "QL", "QM", "QN"]
script = "\n".join(f'CREATE TABLE "a{n}" (id INTEGER PRIMARY KEY, "c{n}" TEXT DEFAULT \'d{n}\', ref INTEGER REFERENCES "a{names[(i+1)%len(names)]}" (id));' for i, n in enumerate(names))
script += "\nCREATE TABLE cols (" + ", ".join(f'"x{n}" TEXT' for n in names) + ");"
script += "\n" + "\n".join(f'CREATE INDEX "i{n}" ON cols ("x{n}");' for n in names)
script += '\nCREATE VIEW "vQF" AS SELECT "xQA", "xQB" AS "yQG", \'litQI\' FROM cols;'
script += '\nCREATE TABLE chk (v TEXT CHECK (v != \'QE\'), w TEXT CONSTRAINT "kQA" CHECK (w != \'QF\'));'
script += '\nCREATE TRIGGER "gQC" AFTER INSERT ON chk BEGIN SELECT \'QG\'; END;'
build("order.db", script, S)
long = "\n".join([
    'CREATE TABLE "QEQEQEQEQEQEQEQEQEQEQEQEQEQEQEQEQEQEQE_long_name_QA" (id INTEGER PRIMARY KEY, "QFQFQFQF" TEXT DEFAULT \'QEQE\');',
    'CREATE TABLE "éééééééééééééééééééééééééééééééééééQE" (id INTEGER PRIMARY KEY, "colQG" VARCHAR(1) DEFAULT \'QI\');',
    'CREATE TABLE "QDQDQDQDQDQDQDQDQDQDQDQDQDQDQDQDQDQDQDQD" (id INTEGER, "QM" TEXT);',
    'CREATE TABLE "t" (id INTEGER PRIMARY KEY, "x|y|QE" TEXT, "`QA`" TEXT, "<QA>&" TEXT, "a\\QE" TEXT);',
])
build("long.db", long, S)

cfg = os.path.join(W, "er.yml")
CMDS = [
    ["out", "-t", "json", "--sort"], ["out", "-t", "yaml", "--sort"], ["out", "-t", "md", "--sort"],
    ["out", "-t", "json"], ["out", "-t", "md"], ["out", "-t", "dot"], ["out", "-t", "plantuml"], ["out", "-t", "mermaid"],
    ["out", "-t", "config"], ["out", "-t", "xlsx"], ["out", "-t", "yaml"],
    ["out", "-t", "json", "--include", "a?"], ["out", "-t", "json", "--include", "a?z"], ["out", "-t", "json", "--include", "a??"],
    ["out", "-t", "json", "--include", "a???", "--exclude", "a????"], ["out", "-t", "json", "--exclude", "a*"],
    ["out", "-t", "md", "--table", "a\udcc3", "--distance", "1"], ["out", "-t", "json", "--table", "a\udcff"],
    ["out", "-t", "json", "--include", "a\udcc3*"],
    ["out", "-t", "dot", "--table", "a\udcc3z"], ["out", "-t", "mermaid", "--sort"], ["out", "-t", "plantuml", "--sort"],
    ["doc", "--without-er", "-f", "--sort"], ["doc", "--without-er", "-f", "--adjust-table"], ["doc", "--without-er", "-f"],
    ["doc", "-f", "-c", "{cfg}"], ["diff"], ["out", "-t", "xlsx", "--sort"],
]
fb = os.path.join(W, "fallback.log")
stats = {}
class A: pass
a = A(); a.go = GO; a.rust = RUST; a.verbose = True
for db in sorted(os.listdir(DB)):
    if not db.endswith(".db"): continue
    for cmd in CMDS:
        bp.one(a, os.path.join(DB, db), cmd, W, stats, fb)
tot = {"identical": 0, "declined": 0, "mismatched": 0}
for k, v in stats.items():
    print(f"{k:60s} {v}")
    for x in tot: tot[x] += v[x]
print("total", tot)
