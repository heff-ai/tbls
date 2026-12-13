import sys, os, sqlite3; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from harness import case, summary
SQ = "sq://@D/testdb.sqlite3"
def cfg(body, dsn=SQ, doc="dbdoc", files=None):
    f = {".tbls.yml": f"dsn: {dsn}\ndocPath: {doc}\n" + body}
    f.update(files or {})
    return f
# --- user templates
IDX = """# {{ .Schema.Name }} {{ len .Schema.Tables }}
{{ range $i, $t := .Schema.Tables }}{{ if lt $i 5 }}- {{ $i }} [{{ $t.Name | escape }}]({{ $t.Name }}.md) {{ $t.Type | printf "%-12s|" }} {{ nl2br $t.Comment }} {{ nl2space $t.Comment }} {{ escape_nl $t.Comment }} {{ escape_double_quote $t.Comment }} {{ show_only_first_paragraph $t.Comment }} {{ label_join $t.Labels }}
{{ end }}{{ end }}
{{ lookup "Tables" }} {{ lookup "Unknown key" }} {{ "a-b c(d)" | escape_mermaid }} {{ html "<x>" }} {{ js "it's" }} {{ urlquery "a b&c" }}
{{ range .Schema.Relations }}{{ .Table.Name }} {{ lcardi .Cardinality }}--{{ rcardi .ParentCardinality }} {{ .ParentTable.Name }} {{ .Def }} {{ .Virtual }}
{{ end }}{{ with .Schema.Driver }}{{ .Name }} {{ .DatabaseVersion }}{{ end }}
{{ printf "%v %q %x %5.2f %t %T" 1 "q" "hex" 3.14159 true .Schema.Name }}
{{ index .Schema.Tables 0 | printf "%T" }} {{ slice "abcdef" 1 3 }} {{ and 1 0 }} {{ or 0 "" "x" }} {{ not true }} {{ eq 1 1 2 }} {{ ne "a" "b" }} {{ le 2 3 }} {{ ge 3.0 2.5 }}
{{ $x := 0 }}{{ range $k, $v := .Schema.Tables }}{{ $x = $k }}{{ end }}last={{ $x }}
{{ block "foot" . }}footer {{ len .Schema.Relations }}{{ end }}
{{ define "unused" }}never{{ end }}{{ template "foot" . }}
"""
TBL = """## {{ .Table.Name }}{{ if .Table.Comment }} — {{ .Table.Comment | nl2mdnl }}{{ end }}
{{ range .Table.Columns }}| {{ .Name }} | {{ .Type }} | {{ .Nullable }} | {{ .Default.String }} {{ .Default.Valid }} | {{ .ExtraDef }} | {{ range .ParentRelations }}{{ .ParentTable.Name }} {{ end }}| {{ range .ChildRelations }}{{ .Table.Name }} {{ end }}|
{{ end }}{{ range .Table.Indexes }}* {{ .Name }} {{ .Def }} {{ .Columns }}
{{ end }}{{ range .Table.Constraints }}* {{ .Name }} {{ .Type }} {{ .Def }} {{ .ReferencedTable }} {{ .Columns }} {{ .ReferencedColumns }}
{{ end }}{{ range .Table.Triggers }}* {{ .Name }} {{ .Def | nl2br_slash }}
{{ end }}{{ .Table.Def | printf "%.40q" }}
{{ range .Table.ReferencedTables }}ref {{ .Name }}{{ end }}
"""
TPL = {"tmpl/index.md.tmpl": IDX, "tmpl/table.md.tmpl": TBL}
case("tmpl-md-doc", ["doc"], cfg("templates:\n  md:\n    index: tmpl/index.md.tmpl\n    table: tmpl/table.md.tmpl\n", files=TPL))
case("tmpl-md-out", ["out", "-t", "md"], cfg("templates:\n  md:\n    index: tmpl/index.md.tmpl\n", files=TPL))
case("tmpl-md-out-table", ["out", "-t", "md", "--table", "posts"], cfg("templates:\n  md:\n    table: tmpl/table.md.tmpl\n", files=TPL))
case("tmpl-missing", ["doc"], cfg("templates:\n  md:\n    index: tmpl/nope.tmpl\n"))
case("tmpl-parse-err", ["doc"], cfg("templates:\n  md:\n    index: t.tmpl\n", files={"t.tmpl": "{{ if }}"}))
case("tmpl-exec-err", ["out", "-t", "md"], cfg("templates:\n  md:\n    index: t.tmpl\n", files={"t.tmpl": "ok {{ .Schema.Nope }}"}))
case("tmpl-exec-err2", ["out", "-t", "md"], cfg("templates:\n  md:\n    index: t.tmpl\n", files={"t.tmpl": "a{{ index .Schema.Tables 999 }}"}))
case("tmpl-call-nil", ["out", "-t", "md"], cfg("templates:\n  md:\n    index: t.tmpl\n", files={"t.tmpl": "{{ range .Schema.Tables }}{{ .Name }}:{{ len .Columns }};{{ end }}\n{{ .Schema.Viewpoints }}{{ .Schema.Desc }}|{{ .Schema.Labels }}"}))
DOT = """digraph x { {{ range .Schema.Tables }}"{{ .Name }}" [label="{{ .Name }} {{ len .Columns }}"];
{{ end }}{{ range .Schema.Relations }}"{{ .Table.Name }}" -> "{{ .ParentTable.Name }}";
{{ end }} }
"""
DOTT = """digraph t { "{{ .Table.Name }}"; {{ range .Tables }}"{{ .Name }}";{{ end }} {{ range .Relations }}{{ .Table.Name }}->{{ .ParentTable.Name }};{{ end }} }
"""
case("tmpl-dot-schema", ["out", "-t", "dot"], cfg("templates:\n  dot:\n    schema: s.tmpl\n    table: t.tmpl\n", files={"s.tmpl": DOT, "t.tmpl": DOTT}))
case("tmpl-dot-table", ["out", "-t", "dot", "--table", "comments"], cfg("templates:\n  dot:\n    schema: s.tmpl\n    table: t.tmpl\n", files={"s.tmpl": DOT, "t.tmpl": DOTT}))
case("tmpl-puml", ["out", "-t", "plantuml"], cfg("templates:\n  puml:\n    schema: s.tmpl\n", files={"s.tmpl": "@startuml\n{{ range .Schema.Tables }}entity {{ .Name }}\n{{ end }}@enduml\n"}))
case("tmpl-mermaid", ["out", "-t", "mermaid", "--table", "users"], cfg("templates:\n  mermaid:\n    table: t.tmpl\n", files={"t.tmpl": "erDiagram\n{{ range .Tables }}\"{{ .Name | escape_mermaid }}\" {\n}\n{{ end }}"}))
case("tmpl-mermaid-doc", ["doc"], cfg("er:\n  format: mermaid\ntemplates:\n  mermaid:\n    schema: s.tmpl\n", files={"s.tmpl": "erDiagram\n%% {{ len .Schema.Tables }}\n"}))
case("tmpl-vp", ["doc"], cfg("viewpoints:\n  - name: v\n    tables: [posts]\ntemplates:\n  md:\n    viewpoint: v.tmpl\n", files={"v.tmpl": "# {{ .Viewpoint.Name }} {{ range .Viewpoint.Schema.Tables }}{{ .Name }} {{ end }}{{ range $i, $g := .Viewpoint.Groups }}{{ $g.Name }}{{ end }}\n"}))
case("tmpl-unicode-trim", ["out", "-t", "md"], cfg("templates:\n  md:\n    index: t.tmpl\n", files={"t.tmpl": "  {{- /* c */ -}}  日本語 {{ \"\\u00e9\" }} {{ 'x' }} {{ 0x1F }} {{ 1e3 }} {{ -0.0 }} {{ printf \"%08.3f|%+d|%x|%X|%o|%b|%e|%g\" 3.14159 5 255 255 8 5 1234.5678 0.000001 }}\n{{ range $i, $c := \"héllo\" }}{{ $i }}{{ end }}"}))
# --- json:// and http:// sources
def mkjson(d):
    import subprocess
    subprocess.run(["/home/user/tbls/tbls", "out", "sq://" + d + "/testdb.sqlite3", "-t", "json", "-o", d + "/s.json"], env={"PATH": "/usr/bin:/bin", "HOME": d + "/home"})
case("json-rel", ["ls", "json://s.json"], extra=mkjson)
case("json-abs-doc", ["doc", "json://@D/s.json", "jd"], extra=mkjson)
case("json-file-scheme", ["out", "-t", "plantuml", "--dsn", "json://./s.json"], extra=mkjson)
case("json-cfg-modify", ["out"], cfg("comments:\n  - table: posts\n    tableComment: from json\n", dsn="json://s.json"), extra=mkjson)
case("json-missing", ["ls", "json://nope.json"])
case("json-bad", ["ls", "json://b.json"], files={"b.json": '{"name": "x", "tables": [{"name": 1}]}'})
case("json-minimal", ["doc", "json://m.json", "md"], files={"m.json": '{"name":"min","tables":[{"name":"t","type":"TABLE","columns":[{"name":"c","type":"int","nullable":true}]}]}'})
case("json-minimal-xlsx", ["out", "json://m.json", "-t", "xlsx", "-o", "m.xlsx"], files={"m.json": '{"name":"min","tables":[{"name":"t","type":"TABLE","columns":[{"name":"c","type":"int","nullable":true}]}]}'})
case("json-enums", ["doc", "json://m.json", "md"], files={"m.json": '{"name":"e","tables":[{"name":"t","type":"TABLE","columns":[{"name":"c","type":"mood","nullable":false,"default":"\'ok\'","comment":"line1\\nline2"}]}],"enums":[{"name":"mood","values":["ok","sad"]}],"functions":[{"name":"f","return_type":"int","arguments":"a int","type":"FUNCTION"}],"driver":{"name":"postgres","database_version":"16","meta":{"current_schema":"public","search_paths":["public"],"dict":{"Functions":"Funcs"}}}}'})
summary()
