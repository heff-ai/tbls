import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from harness import case, summary
SQ = "sq://@D/testdb.sqlite3"
def cfg(body, dsn=SQ, doc="dbdoc"):
    return {".tbls.yml": f"dsn: {dsn}\ndocPath: {doc}\n" + body}

# format options
case("fmt-all", ["doc"], cfg("format:\n  adjust: true\n  sort: true\n  number: true\n  showOnlyFirstParagraph: true\n"))
case("fmt-hidecols", ["doc"], cfg("format:\n  hideColumnsWithoutValues: [Parents, Children, Comment, Labels, Extra Definition, Occurrences, Percents, Default]\n"))
case("fmt-hidecols-out-md", ["out", "-t", "md"], cfg("format:\n  hideColumnsWithoutValues: [Children, Parents]\n  number: true\n"))
case("fmt-sort-json", ["out", "--sort"], cfg(""))
# er
case("er-mermaid-doc", ["doc"], cfg("er:\n  format: mermaid\n  comment: true\n  hideDef: true\n  showColumnTypes:\n    related: true\n    primary: true\n"))
case("er-mermaid-dist0", ["doc"], cfg("er:\n  format: mermaid\n  distance: 0\n"))
case("er-dot-dist3", ["out", "-t", "dot", "--table", "posts"], cfg("er:\n  distance: 3\n  comment: true\n"))
case("er-puml-coltypes", ["out", "-t", "plantuml"], cfg("er:\n  showColumnTypes:\n    related: true\n  hideDef: true\n"))
case("er-mermaid-out-table", ["out", "-t", "mermaid", "--table", "comments", "--distance", "2"], cfg(""))
case("er-skip-doc", ["doc"], cfg("er:\n  skip: true\n"))
case("er-format-svg-doc", ["doc", "--without-er"], cfg(""))
# include/exclude
case("incl-wild", ["ls"], cfg("include:\n  - post*\n  - '*_comments'\nexclude:\n  - posts\n"))
case("incl-wild-json", ["out", "-t", "json"], cfg("include:\n  - 'c*'\nexclude:\n  - comment_stars\n"))
case("excl-flag", ["ls", "-l", "--exclude", "logs,users"], cfg(""))
case("incl-flag-dist", ["ls", "--table", "posts", "--distance", "1"], cfg(""))
case("label-flag", ["ls", "--label", "green"], cfg("comments:\n  - table: posts\n    labels: [green]\n  - table: users\n    labels: [red]\n"))
case("label-flag-doc", ["doc", "--label", "red"], cfg("comments:\n  - table: posts\n    labels: [green]\n  - table: users\n    labels: [red]\n"))
# virtual relations
case("dvr-default", ["out", "-t", "json"], cfg("detectVirtualRelations:\n  enabled: true\n"))
case("dvr-singular", ["out", "-t", "mermaid"], cfg("detectVirtualRelations:\n  enabled: true\n  strategy: singularTableName\n"))
case("dvr-unknown", ["out"], cfg("detectVirtualRelations:\n  enabled: true\n  strategy: nope\n"))
# dict
case("dict-doc", ["doc"], cfg("dict:\n  Tables: テーブル一覧\n  Columns: カラム\n  Name: 名前\n  Type: 型\n  Indexes: インデックス\n  Constraints: 制約\n  Relations: リレーション\n  Default: デフォルト値\n  Comment: コメント\n  Children: 子\n  Parents: 親\n  Definition: 定義\n  Triggers: トリガー\n  Labels: ラベル\n  Viewpoints: ビューポイント\n"))
case("dict-xlsx", ["out", "-t", "xlsx", "-o", "a.xlsx"], cfg("dict:\n  Tables: T\n"))
# viewpoints
VP = """viewpoints:
  - name: Content
    desc: posts and comments
    tables: [posts, comments]
    distance: 1
    groups:
      - name: Posts
        desc: post things
        tables: [posts]
      - name: Others
        labels: [blue]
  - name: Users
    labels: [blue]
  - name: Empty
    tables: [nosuchtable]
comments:
  - table: users
    labels: [blue]
"""
case("vp-doc", ["doc"], cfg(VP))
case("vp-out-md", ["out", "-t", "md", "--viewpoint", "0"], cfg(VP))
case("vp-out-md-name", ["out", "-t", "md", "--viewpoint", "Users"], cfg(VP))
case("vp-out-dot", ["out", "-t", "dot", "--viewpoint", "1"], cfg(VP))
case("vp-out-json", ["out", "-t", "json", "--viewpoint", "0"], cfg(VP))
case("vp-out-bad", ["out", "-t", "md", "--viewpoint", "9"], cfg(VP))
case("vp-mermaid-doc", ["doc"], cfg(VP + "er:\n  format: mermaid\n"))
# lint
LINT = """lint:
  requireTableComment: {enabled: true, allOrNothing: true}
  requireColumnComment: {enabled: true, excludeTables: [logs], exclude: [id]}
  requireIndexComment: {enabled: true}
  requireConstraintComment: {enabled: true}
  requireTriggerComment: {enabled: true}
  requireTableLabels: {enabled: true, exclude: [users]}
  unrelatedTable: {enabled: true, allOrNothing: false}
  columnCount: {enabled: true, max: 3}
  requireColumns: {enabled: true, columns: [{name: created}, {name: updated, exclude: [logs]}]}
  duplicateRelations: {enabled: true}
  requireForeignKeyIndex: {enabled: true}
  labelStyleBigQuery: {enabled: true}
  requireViewpoints: {enabled: true}
"""
case("lint-all", ["lint"], cfg(LINT))
case("lint-excl", ["lint"], cfg(LINT + "lintExclude: [posts, 'c*']\n"))
case("lint-none", ["lint"], cfg(""))
case("lint-unrelated-aon", ["lint"], cfg("lint:\n  unrelatedTable: {enabled: true, allOrNothing: true, exclude: [logs]}\n"))
# version / baseurl / disableOutputSchema
case("reqver-ok", ["out"], cfg("requiredVersion: '>= 0.1'\n"))
case("reqver-ng", ["out"], cfg("requiredVersion: '< 0.1'\n"))
case("reqver-bad", ["out"], cfg("requiredVersion: 'abc'\n"))
case("baseurl-doc", ["doc"], cfg("baseUrl: https://example.com/docs/\n"))
case("baseurl-flag", ["doc", "-b", "https://x.example/y"], cfg(""))
case("noschema-doc", ["doc"], cfg("disableOutputSchema: true\n"))
case("name-desc", ["doc"], cfg("name: 'My *DB* 日本語'\ndesc: |\n  first para with `code`\n\n  second para\nlabels: [a, 'b c', 日本]\n"))
case("out-config", ["out", "-t", "config"], cfg("name: x\nlabels: [a]\nformat:\n  adjust: true\ner:\n  format: mermaid\n  distance: 2\n" + VP))
case("out-yaml", ["out", "-t", "yaml"], cfg(VP))
# relations / comments
REL = """relations:
  - table: posts
    columns: [user_id]
    parentTable: users
    parentColumns: [id]
    cardinality: zero or one
    parentCardinality: one or more
    def: custom
  - table: comments
    columns: [post_id]
    parentTable: posts
    parentColumns: [id]
    cardinality: Zero or more
    override: true
  - table: logs
    columns: [user_id]
    parentTable: users
    parentColumns: [id]
    cardinality: '1+'
    parentCardinality: '0..1'
comments:
  - table: posts
    tableComment: |
      multi
      line comment
    columnComments:
      title: the title
    columnLabels:
      title: [t1, t2]
    indexComments:
      posts_user_id_idx: idx comment
    constraintComments:
      posts_user_id_fk: cons comment
    triggerComments:
      update_posts_updated: trig comment
"""
case("rel-doc", ["doc"], cfg(REL))
case("rel-json", ["out"], cfg(REL))
case("rel-mermaid", ["out", "-t", "mermaid"], cfg(REL))
case("rel-puml", ["out", "-t", "plantuml"], cfg(REL))
case("rel-bad-card", ["out"], cfg("relations:\n  - table: posts\n    columns: [user_id]\n    parentTable: users\n    parentColumns: [id]\n    cardinality: many\n"))
case("rel-bad-table", ["out"], cfg("relations:\n  - table: nope\n    columns: [x]\n    parentTable: users\n    parentColumns: [id]\n"))
case("cmt-bad-table", ["out"], cfg("comments:\n  - table: nope\n    tableComment: x\n"))
# env interpolation
case("env-interp", ["out", "-t", "config"], cfg("name: ${MYNAME:-dflt}\ndesc: \"$HOME and $${NOT}\"\n", dsn="${MYDSN}"), env={"MYDSN": SQ})
case("env-tbls-dsn", ["ls"], {}, env={"TBLS_DSN": SQ})
case("env-tbls-docpath", ["doc"], {}, env={"TBLS_DSN": SQ, "TBLS_DOC_PATH": "x/y"})
case("dsn-map", ["ls"], {".tbls.yml": f"dsn:\n  url: {SQ}\n"})
case("tbls-yml", ["ls"], {"tbls.yml": f"dsn: {SQ}\n"})
case("cfg-flag", ["ls", "-c", "sub/c.yml"], {"sub/c.yml": f"dsn: {SQ}\ndocPath: rel\n"})
case("cfg-flag-doc", ["doc", "-c", "sub/c.yml"], {"sub/c.yml": f"dsn: {SQ}\ndocPath: rel\n"})
# commands
case("doc-twice", ["doc"], cfg("", doc="d"), extra=lambda d: __import__("os").makedirs(d + "/d") or open(d + "/d/README.md", "w").write("x"))
case("doc-rmdist", ["doc", "--rm-dist"], cfg("", doc="d"), extra=lambda d: __import__("os").makedirs(d + "/d/sub") or open(d + "/d/sub/x.txt", "w").write("x"))
case("doc-force-adjust-sort", ["doc", "-f", "-j", "--sort"], cfg("", doc="d"))
case("doc-table", ["doc", "--table", "posts", "--table", "users"], cfg(""))
case("doc-include-excl", ["doc", "--include", "p*", "--exclude", "posts"], cfg(""))
case("doc-er-mermaid-flag", ["doc", "-t", "mermaid"], cfg(""))
case("doc-er-bad", ["doc", "-t", "gif"], cfg(""))
case("diff-clean", ["diff"], cfg(""), extra=lambda d: __import__("subprocess").run([__import__("harness").GO, "doc"], cwd=d, env={"HOME": d + "/home", "PATH": "/usr/bin:/bin"}, capture_output=True))
case("diff-dirty", ["diff"], cfg(""), extra=lambda d: (__import__("subprocess").run([__import__("harness").GO, "doc"], cwd=d, env={"HOME": d + "/home", "PATH": "/usr/bin:/bin"}, capture_output=True), open(d + "/dbdoc/posts.md", "a").write("changed\n")))
case("diff-missing", ["diff"], cfg(""))
case("coverage", ["coverage"], cfg(REL))
case("coverage-json", ["coverage", "-t", "json"], cfg(REL))
case("coverage-bad", ["coverage", "-t", "xml"], cfg(""))
case("out-o-file", ["out", "-t", "md", "-o", "out/x.md"], cfg(""), extra=lambda d: __import__("os").makedirs(d + "/out"))
case("out-o-nodir", ["out", "-t", "md", "-o", "nodir/x.md"], cfg(""))
case("out-dist-neg", ["out", "-t", "dot", "--table", "posts", "--distance", "-1"], cfg(""))
for sh in ["bash", "zsh", "fish", "powershell"]:
    case(f"completion-{sh}", ["completion", sh])
    case(f"completion-{sh}-nodesc", ["completion", sh, "--no-descriptions"])
case("completion-out", ["completion", "bash", "--out", "c.sh"])
case("complete-flag", ["__complete", "out", "-t", ""])
case("complete-cmd", ["__complete", ""])
case("complete-dsn", ["__complete", "doc", "--dsn", ""])
case("help-doc", ["help", "doc"])
case("version", ["version"])
case("version-flag", ["--version"])
case("unknown-cmd", ["nosuch"])
case("unknown-flag", ["ls", "--nosuch"])
case("when-true", ["ls", "--when", "env.X == '1'"], cfg(""), env={"X": "1"})
case("when-false", ["doc", "--when", "env.X == '1'"], cfg(""), env={"X": "2"})
case("when-cfg", ["lint", "--when", "len(tables) > 3"], cfg(""))
summary()
