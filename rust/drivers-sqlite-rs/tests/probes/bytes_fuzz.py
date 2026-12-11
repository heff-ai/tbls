"""D3 (ADR-018) random probe: schema text of random byte strings (invalid UTF-8, YAML and
Markdown specials), 12 command lines each. Go ./tbls vs the Rust front door.

usage: python3 -I bytes_fuzz.py <go tbls> <rust front door> <scratch dir> <databases> <seed>
"""
import os, random, sqlite3, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bytes_probe as bp
GO, RUST, W, N, SEED = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
rnd = random.Random(SEED)
DB = os.path.join(W, "fdb"); os.makedirs(DB, exist_ok=True)
POOL = [b"\xff", b"\xc3", b"\xc3\xa9", b"\xe2\x82", b"\x80", b"\xed\xa0\x80", b"\xf4\x8f\xbf\xbf", b"\xf4\x90\x80\x80",
        b"\xc0\xaf", b"\xef\xbf\xbd", b"a", b"Z", b"_", b" ", b"|", b"\\", b"'", b"`", b"<", b">", b"&", b"*", b":", b"#",
        b"-", b"?", b"[", b"{", b"%", b"@", b"!", b"\t", b"\xe3\x81\x82", b"\xf0\x9f\x98\x80", b"\xf0\x9f\x98", b"0", b"1", b"."]
def rb():
    return b"".join(rnd.choice(POOL) for _ in range(rnd.randint(1, 6)))
STRUCT = """
CREATE TABLE "P0" (id INTEGER PRIMARY KEY, "P1" TEXTP2 DEFAULT 'P3', "P4" INT NOT NULL);
CREATE TABLE "P5" (id INTEGER PRIMARY KEY, p0_id INTEGER REFERENCES "P0" (id), "P6" VARCHAR(10) CHECK ("P6" != 'P7'));
CREATE TABLE "P8" (id INTEGER PRIMARY KEY, "P9" TEXT, x TEXT DEFAULT 'Q0');
CREATE INDEX "Q1" ON "P0" ("P1");
CREATE UNIQUE INDEX "Q2" ON "P5" (p0_id, "P6");
CREATE VIEW "Q3" AS SELECT "P0".id, "P1" AS "Q4", 'Q5' AS lit FROM "P0";
CREATE TRIGGER "Q6" AFTER INSERT ON "P0" BEGIN SELECT 'Q7'; END;
"""
keys = [f"P{i}" for i in range(10)] + [f"Q{i}" for i in range(8)]
for k in range(N):
    p = os.path.join(DB, f"f{SEED}_{k}.db")
    if os.path.exists(p): os.remove(p)
    con = sqlite3.connect(p); con.executescript(STRUCT); con.commit()
    con.execute("PRAGMA writable_schema = 1")
    # make names distinct: prefix with letter + index; the quoted delimiters must not be broken
    sub = {}
    for key in keys:
        v = rb().replace(b'"', b"").replace(b"'", b"''")
        if key == "P2":
            v = b"".join(rnd.choice([b"\xff", b"\xc3", b"X", b"\xe2\x82", b"\xc3\xa9"]) for _ in range(rnd.randint(1, 3)))
        sub[key] = key[0].lower().encode() + key[1:].encode() + v
    for key in sorted(keys, key=len, reverse=True):
        for col in ("sql", "name", "tbl_name"):
            con.execute(f"UPDATE sqlite_master SET {col} = CAST(replace(CAST({col} AS BLOB), CAST(? AS BLOB), ?) AS TEXT) WHERE {col} IS NOT NULL", (key, sub[key]))
    con.commit(); con.close()
CMDS = [["out", "-t", "json"], ["out", "-t", "json", "--sort"], ["out", "-t", "yaml"], ["out", "-t", "md"], ["out", "-t", "dot"],
        ["out", "-t", "plantuml"], ["out", "-t", "mermaid"], ["out", "-t", "config"], ["out", "-t", "xlsx"],
        ["doc", "--without-er", "-f", "--adjust-table"], ["doc", "-f", "-c", "{cfg}"], ["diff"]]
class A: pass
a = A(); a.go = GO; a.rust = RUST; a.verbose = True
stats = {}; fb = os.path.join(W, "fallback.log")
for db in sorted(os.listdir(DB)):
    if not db.startswith(f"f{SEED}_"): continue
    for cmd in CMDS:
        bp.one(a, os.path.join(DB, db), cmd, W, stats, fb)
    os.remove(os.path.join(DB, db))
tot = {"identical": 0, "declined": 0, "mismatched": 0}
for kk, v in stats.items():
    print(f"{kk:50s} {v}")
    for x in tot: tot[x] += v[x]
print("total", tot)
