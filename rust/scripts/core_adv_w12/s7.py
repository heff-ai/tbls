import sys, os, json; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from harness import case, summary
S = {
 "name": "rich", "desc": "Rich schema\n\nsecond para", "labels": [{"name": "core", "virtual": True}, {"name": "x"}],
 "tables": [
  {"name": "public.users", "type": "BASE TABLE", "comment": "users table\nline2\n\npara", "labels": [{"name": "pii", "virtual": False}],
   "columns": [
     {"name": "id", "type": "bigint", "nullable": False, "default": "nextval('users_id_seq'::regclass)", "comment": "pk", "extra_def": "GENERATED ALWAYS"},
     {"name": "email", "type": "varchar(255)", "nullable": True, "comment": "mail | addr", "labels": [{"name": "secure"}]},
     {"name": "tags", "type": "text[]", "nullable": True, "occurrences": 10, "percents": 33.333},
     {"name": "status", "type": "mood", "nullable": False, "default": "'ok'::mood"}],
   "indexes": [{"name": "users_pkey", "def": "CREATE UNIQUE INDEX users_pkey ON public.users USING btree (id)", "table": "public.users", "columns": ["id"], "comment": "pk idx"},
               {"name": "users_email_idx", "def": "CREATE INDEX ... (lower(email))", "table": "public.users", "columns": ["email"]}],
   "constraints": [{"name": "users_pkey", "type": "PRIMARY KEY", "def": "PRIMARY KEY (id)", "table": "public.users", "columns": ["id"]},
                   {"name": "users_email_check", "type": "CHECK", "def": "CHECK ((email)::text ~~ '%@%'::text)", "table": "public.users", "columns": ["email"], "comment": "check | it"}],
   "triggers": [{"name": "trg", "def": "CREATE TRIGGER trg BEFORE UPDATE ON public.users FOR EACH ROW EXECUTE FUNCTION f()", "comment": "t c"}],
   "def": ""},
  {"name": "public.posts", "type": "BASE TABLE", "comment": "", 
   "columns": [{"name": "id", "type": "bigint", "nullable": False}, {"name": "user_id", "type": "bigint", "nullable": False}, {"name": "body", "type": "jsonb", "nullable": True, "comment": "a\r\nb"}],
   "indexes": [], "constraints": [{"name": "posts_user_fk", "type": "FOREIGN KEY", "def": "FOREIGN KEY (user_id) REFERENCES users(id)", "table": "public.posts", "referenced_table": "public.users", "columns": ["user_id"], "referenced_columns": ["id"]}],
   "triggers": []},
  {"name": "public.v_posts", "type": "VIEW", "comment": "view", "columns": [{"name": "id", "type": "bigint", "nullable": True}],
   "def": "CREATE VIEW v_posts AS (\n SELECT posts.id\n   FROM posts\n)", "referenced_tables": ["public.posts"]},
  {"name": "public.mv", "type": "MATERIALIZED VIEW", "columns": [{"name": "c", "type": "int", "nullable": True}], "def": "CREATE MATERIALIZED VIEW mv AS (SELECT 1 AS c)"},
  {"name": "other.\"Quoted Name\"", "type": "FOREIGN TABLE", "columns": [{"name": "Weird Col", "type": "text", "nullable": True}]}
 ],
 "relations": [
  {"table": "public.posts", "columns": ["user_id"], "parent_table": "public.users", "parent_columns": ["id"], "cardinality": "zero_or_more", "parent_cardinality": "exactly_one", "def": "FOREIGN KEY (user_id) REFERENCES users(id)"},
  {"table": "public.v_posts", "columns": ["id"], "parent_table": "public.posts", "parent_columns": ["id"], "cardinality": "zero_or_one", "parent_cardinality": "one_or_more", "def": "virtual", "virtual": True}
 ],
 "functions": [{"name": "public.f", "return_type": "trigger", "arguments": "", "type": "FUNCTION"}, {"name": "public.g", "return_type": "integer", "arguments": "a integer, b text DEFAULT 'x'", "type": "PROCEDURE"}],
 "enums": [{"name": "public.mood", "values": ["ok", "sad", "happy | yes"]}],
 "viewpoints": [{"name": "vp1", "desc": "first", "tables": ["public.users", "public.posts"], "labels": ["pii"], "distance": 1, "groups": [{"name": "G", "desc": "g", "tables": ["public.users"], "color": "#ff0000"}]}],
 "driver": {"name": "postgres", "database_version": "PostgreSQL 16.2", "meta": {"current_schema": "public", "search_paths": ["\"$user\"", "public"], "dict": {"Functions": "Stored procedures and functions"}}}
}
F = {"s.json": json.dumps(S)}
J = "json://s.json"
def c(body=""): return dict(F, **{".tbls.yml": f"dsn: {J}\ndocPath: d\n" + body})
for nm, a, files in [
  ("r-doc", ["doc"], c()), ("r-doc-mermaid", ["doc", "-t", "mermaid"], c()), ("r-md", ["out", "-t", "md"], c()),
  ("r-md-users", ["out", "-t", "md", "--table", "public.users"], c()), ("r-md-view", ["out", "-t", "md", "--table", "public.v_posts"], c()),
  ("r-dot", ["out", "-t", "dot"], c()), ("r-puml", ["out", "-t", "plantuml"], c()), ("r-mermaid", ["out", "-t", "mermaid"], c()),
  ("r-yaml", ["out", "-t", "yaml"], c()), ("r-json", ["out", "-t", "json"], c()), ("r-config", ["out", "-t", "config"], c()),
  ("r-ls", ["ls", "-l"], c()), ("r-lint", ["lint"], c("lint:\n  requireTableComment: {enabled: true}\n  requireColumnComment: {enabled: true}\n  labelStyleBigQuery: {enabled: true}\n  requireTableLabels: {enabled: true}\n  requireViewpoints: {enabled: true}\n  requireForeignKeyIndex: {enabled: true}\n")),
  ("r-cov", ["coverage"], c()), ("r-cov-json", ["coverage", "-t", "json"], c()),
  ("r-hide", ["doc"], c("format:\n  hideColumnsWithoutValues: [Occurrences, Percents, Extra Definition, Labels, Default, Comment, Children, Parents]\n  number: true\n  adjust: true\n")),
  ("r-firstpara", ["doc"], c("format:\n  showOnlyFirstParagraph: true\n")),
  ("r-vp-md", ["out", "-t", "md", "--viewpoint", "vp1"], c()),
  ("r-vp-dot", ["out", "-t", "dot", "--viewpoint", "0"], c()),
  ("r-vp-cfg-merge", ["doc"], c("viewpoints:\n  - name: cfgvp\n    desc: from config\n    tables: [public.posts]\n")),
  ("r-coltypes", ["out", "-t", "mermaid"], c("er:\n  showColumnTypes: {related: true, primary: true}\n  comment: true\n")),
  ("r-coltypes-dot", ["out", "-t", "dot"], c("er:\n  showColumnTypes: {related: true}\n  hideDef: true\n")),
  ("r-dict-doc", ["doc"], c("dict:\n  Enums: 列挙\n  Functions: 関数\n  Viewpoints: VPs\n")),
  ("r-xlsx", ["out", "-t", "xlsx", "-o", "r.xlsx"], c()),
  ("r-dvr", ["out"], c("detectVirtualRelations:\n  enabled: true\n")),
  ("r-include-schema", ["ls"], c("include: ['public.*']\nexclude: ['public.mv']\n")),
  ("r-label-flag", ["ls", "--label", "pii"], c()),
  ("r-label-virtual", ["doc", "--label", "core"], c()),
]:
    case(nm, a, files)
# null elements (ADR / P2R): enums/labels with nulls
N = dict(S); N = json.loads(json.dumps(S)); N["labels"] = [None, {"name": "a"}]; N["enums"] = [{"name": "e", "values": None}]
NF = {"s.json": json.dumps(N), ".tbls.yml": "dsn: json://s.json\ndocPath: d\n"}
for nm, a in [("n-json", ["out"]), ("n-yaml", ["out", "-t", "yaml"]), ("n-md", ["out", "-t", "md"]), ("n-doc", ["doc"]), ("n-config", ["out", "-t", "config"])]:
    case(nm, a, NF)
summary()
