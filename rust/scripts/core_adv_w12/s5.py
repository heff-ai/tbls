import sys, os, sqlite3; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from harness import case, summary
DDL = [
"""CREATE TABLE "weird | name*" ("id" INTEGER PRIMARY KEY, "co|l" TEXT DEFAULT 'a|b', "<html>" BLOB, "日本語" TEXT NOT NULL DEFAULT '値')""",
"""CREATE TABLE self_ref (id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES self_ref(id) ON DELETE SET NULL, name TEXT UNIQUE COLLATE NOCASE CHECK (length(name) < 100))""",
"""CREATE TABLE a (id INTEGER PRIMARY KEY, b_id INTEGER REFERENCES b(id))""",
"""CREATE TABLE b (id INTEGER PRIMARY KEY, c_id INTEGER REFERENCES c(id))""",
"""CREATE TABLE c (id INTEGER PRIMARY KEY, a_id INTEGER REFERENCES a(id))""",
"""CREATE TABLE comp (x INTEGER, y INTEGER, z TEXT GENERATED ALWAYS AS (x || '-' || y) VIRTUAL, w INTEGER GENERATED ALWAYS AS (x * 2) STORED, PRIMARY KEY (x, y)) WITHOUT ROWID""",
"""CREATE TABLE child (id INTEGER PRIMARY KEY, cx INTEGER, cy INTEGER, FOREIGN KEY (cx, cy) REFERENCES comp(x, y) DEFERRABLE INITIALLY DEFERRED)""",
"""CREATE TABLE strict_t (id INTEGER PRIMARY KEY, v ANY, r REAL DEFAULT 1.5e10, t TEXT DEFAULT (datetime('now'))) STRICT""",
"""CREATE INDEX idx_partial ON self_ref(name) WHERE parent_id IS NOT NULL""",
"""CREATE INDEX idx_expr ON self_ref(lower(name), parent_id DESC)""",
"""CREATE UNIQUE INDEX "idx with space" ON "weird | name*"("co|l")""",
"""CREATE VIEW v1 AS SELECT s.id, s.name, p.name AS parent FROM self_ref s LEFT JOIN self_ref p ON s.parent_id = p.id""",
"""CREATE VIEW v2 AS SELECT * FROM v1 WHERE parent IS NOT NULL UNION ALL SELECT id, name, NULL FROM self_ref""",
"""CREATE VIEW v3(a1, a2) AS WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM r WHERE n < 3) SELECT n, n*n FROM r""",
"""CREATE TRIGGER trg_self AFTER INSERT ON self_ref BEGIN UPDATE self_ref SET name = upper(NEW.name) WHERE id = NEW.id; END""",
"""CREATE TRIGGER "trg | v" INSTEAD OF INSERT ON v1 BEGIN SELECT RAISE(ABORT, 'no'); END""",
"""CREATE VIRTUAL TABLE ft USING fts5(title, body, tokenize='porter')""",
"""CREATE TABLE empty_cols (x)""",
"""CREATE TABLE "CamelCase" ("Id" INTEGER PRIMARY KEY AUTOINCREMENT, "UserId" INTEGER REFERENCES self_ref(id))""",
]
def mkdb(d):
    con = sqlite3.connect(d + "/w.db")
    for s in DDL:
        con.execute(s)
    con.commit(); con.close()
W = "sq://@D/w.db"
CFG = """dsn: sq://@D/w.db
docPath: d
comments:
  - table: "weird | name*"
    tableComment: "pipes | and *stars* and <b>html</b>\\nsecond line\\n\\npara 2"
    columnComments:
      "co|l": "col | comment"
    labels: ["l|1", "日本"]
  - table: a
    tableComment: |
      # heading
      - list
relations:
  - table: v1
    columns: [id]
    parentTable: self_ref
    parentColumns: [id]
viewpoints:
  - name: "vp | 1"
    desc: "viewpoint | desc"
    tables: [a, b]
"""
for name, args in [
    ("w-doc", ["doc", W, "d"]), ("w-json", ["out", W]), ("w-yaml", ["out", "-t", "yaml", W]),
    ("w-md", ["out", "-t", "md", W]), ("w-dot", ["out", "-t", "dot", W]), ("w-puml", ["out", "-t", "plantuml", W]),
    ("w-mermaid", ["out", "-t", "mermaid", W]), ("w-xlsx", ["out", "-t", "xlsx", "-o", "x.xlsx", W]),
    ("w-svg", ["out", "-t", "svg", "-o", "x.svg", W]), ("w-ls", ["ls", "-l", "--dsn", W]), ("w-lint", ["lint", "--dsn", W]),
    ("w-cov", ["coverage", "--dsn", W]), ("w-dot-a-d2", ["out", "-t", "dot", "--table", "a", "--distance", "2", W]),
    ("w-mermaid-cycle-neg", ["out", "-t", "mermaid", "--table", "a", "--distance", "-1", W]),
    ("w-md-weird", ["out", "-t", "md", "--table", "weird | name*", W]),
    ("w-dot-comp", ["out", "-t", "dot", "--table", "child", W]),
]:
    case(name, args, extra=mkdb)
for name, args in [("wc-doc", ["doc"]), ("wc-md", ["out", "-t", "md"]), ("wc-mermaid", ["out", "-t", "mermaid"]), ("wc-puml", ["out", "-t", "plantuml"]),
                   ("wc-dot", ["out", "-t", "dot"]), ("wc-yaml", ["out", "-t", "yaml"]), ("wc-config", ["out", "-t", "config"]), ("wc-vp", ["out", "-t", "md", "--viewpoint", "vp | 1"]),
                   ("wc-doc-mermaid", ["doc", "-t", "mermaid"]), ("wc-doc-adjust", ["doc", "-j"])]:
    case(name, args, {".tbls.yml": CFG}, extra=mkdb)
case("wc-fmt", ["doc"], {".tbls.yml": CFG + "format:\n  adjust: true\n  number: true\n  showOnlyFirstParagraph: true\n  hideColumnsWithoutValues: [Parents, Children, Comment, Labels]\ner:\n  format: mermaid\n  showColumnTypes: {related: true, primary: true}\n"}, extra=mkdb)
summary()
