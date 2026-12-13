#!/usr/bin/env bash
# Inputs of rust/scripts/sql_adv_w12.py (wave 12 SQL-driver sweep).
#   setup.sh          create the throwaway `w12adv` databases on the compose servers, the
#                     throwaway containers w12-pgtls (PostgreSQL 15, TLS + cert/scram/md5/password
#                     users, unix socket) and w12-mysock (MySQL 8, unix socket), the test PKI and
#                     the SQLite scratch databases, all under $W12_SCRATCH
#   setup.sh down     drop all of it again (the compose servers keep only their own databases)
# Needs the compose databases (docker compose up), docker, openssl, python3.
set -euo pipefail
H=$(cd "$(dirname "$0")" && pwd)
S=${W12_SCRATCH:-/tmp/w12-sql-adv}
PGS="tbls-postgres95-1 tbls-postgres-1 tbls-postgres18-1"
MYS="tbls-mysql56-1 tbls-mysql-1 tbls-mariadb-1"
SQLCMD="/opt/mssql-tools18/bin/sqlcmd -C -I -S localhost -U sa -P MSSQLServer-Passw0rd"

if [ "${1:-}" = down ]; then
  # one statement per psql call: psql 9.5 runs only the last -c
  for c in $PGS; do for db in w12adv w12adv18; do docker exec "$c" psql -U postgres -q -c "DROP DATABASE IF EXISTS $db" 2>/dev/null || true; done; done
  for c in $MYS; do docker exec "$c" mysql -uroot -pmypass -e 'DROP DATABASE IF EXISTS w12adv; DROP DATABASE IF EXISTS w12other' 2>/dev/null || true; done
  docker exec tbls-mssql-1 $SQLCMD -Q "IF DB_ID('w12adv') IS NOT NULL BEGIN ALTER DATABASE w12adv SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE w12adv; END" || true
  docker exec tbls-clickhouse-1 clickhouse-client -q 'DROP DATABASE IF EXISTS w12adv' || true
  docker rm -f w12-pgtls w12-mysock >/dev/null 2>&1 || true
  rm -rf "$S"
  exit 0
fi

mkdir -p "$S/pki" "$S/pgsock" "$S/mysock" "$S/sq"

# ---- PostgreSQL 9.5 / 15 / 18 ----
for c in $PGS; do
  docker exec "$c" psql -U postgres -q -c 'DROP DATABASE IF EXISTS w12adv'
  docker exec "$c" psql -U postgres -q -c 'CREATE DATABASE w12adv'
done
for c in tbls-postgres-1 tbls-postgres18-1; do docker exec -i "$c" psql -U postgres -q -d w12adv < "$H/pg_adv.sql"; done
# 18: a VIRTUAL generated column (Go fails: unsupported pg_attribute.attrgenerated 'v')
docker exec tbls-postgres18-1 psql -U postgres -q -d w12adv -c 'CREATE TABLE s2.virt (a int, b int GENERATED ALWAYS AS (a * 2) VIRTUAL)'
docker exec -i tbls-postgres18-1 psql -U postgres -q -d w12adv < "$H/pg18_extra.sql"
docker exec tbls-postgres18-1 psql -U postgres -q -c 'DROP DATABASE IF EXISTS w12adv18'
docker exec tbls-postgres18-1 psql -U postgres -q -c 'CREATE DATABASE w12adv18'
docker exec -i tbls-postgres18-1 psql -U postgres -q -d w12adv18 < "$H/pg_adv.sql"
docker exec -i tbls-postgres18-1 psql -U postgres -q -d w12adv18 < "$H/pg18_extra.sql"
sed -e 's/GENERATED ALWAYS AS IDENTITY PRIMARY KEY/PRIMARY KEY DEFAULT 1/' -e 's/EXECUTE FUNCTION/EXECUTE PROCEDURE/' "$H/pg_adv.sql" \
  | grep -v -E 'PARTITION|PROCEDURE proc1|GENERATED ALWAYS AS \(|INCLUDE' | docker exec -i tbls-postgres95-1 psql -U postgres -q -d w12adv
for db in "tbls-postgres-1 w12adv" "tbls-postgres18-1 w12adv" "tbls-postgres18-1 w12adv18"; do
  set -- $db; docker exec -i "$1" psql -U postgres -q -d "$2" < "$H/pg_more.sql"; done
grep -v gen_random_uuid "$H/pg_more.sql" | docker exec -i tbls-postgres95-1 psql -U postgres -q -d w12adv

# ---- MySQL 8 / MariaDB 10.5 / MySQL 5.6 ----
docker exec -i tbls-mysql-1 mysql -uroot -pmypass --default-character-set=utf8mb4 < "$H/my_adv.sql"
sed -e 's/ SRID 0//' -e 's/ INVISIBLE//g' -e 's/ 🎉//' "$H/my_adv.sql" | grep -v idx_func \
  | docker exec -i tbls-mariadb-1 mysql -uroot -pmypass --default-character-set=utf8mb4
python3 -I - "$H/my_adv.sql" <<'EOF' | docker exec -i tbls-mysql56-1 mysql -uroot -pmypass --default-character-set=utf8
import re, sys
s = open(sys.argv[1]).read()
for a, b in ((' SRID 0', ''), (' INVISIBLE', ''), ('utf8mb4', 'utf8'), (' DESC', ''), (' 🎉', ''), ('😀', ''),
             ('timestamp(3) NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3)', 'timestamp NULL DEFAULT CURRENT_TIMESTAMP')):
    s = s.replace(a, b)
s = '\n'.join(l for l in s.split('\n') if not re.search(r'idx_func|chk_d|json,|GENERATED|AS \(concat|FULLTEXT|SPATIAL|pt point|CREATE TABLE inv', l))
print(s.replace("KEY idx_desc (d, id),\n) ENGINE", "KEY idx_desc (d, id)\n) ENGINE"))
EOF
for c in $MYS; do docker exec -i "$c" mysql -uroot -pmypass --default-character-set=utf8 < "$H/my_more.sql"; done

# ---- SQL Server 2019 ----
docker cp "$H/ms_adv.sql" tbls-mssql-1:/tmp/ms_adv.sql
docker exec tbls-mssql-1 $SQLCMD -b -i /tmp/ms_adv.sql
docker cp "$H/ms_more.sql" tbls-mssql-1:/tmp/ms_more.sql
docker exec tbls-mssql-1 $SQLCMD -b -d w12adv -i /tmp/ms_more.sql

# ---- ClickHouse 24.4 ----
docker exec -i tbls-clickhouse-1 clickhouse-client -n --allow_experimental_variant_type=1 --allow_experimental_object_type=1 < "$H/ch_adv.sql"
docker exec -i tbls-clickhouse-1 clickhouse-client -n < "$H/ch_more.sql"

# ---- PKI and throwaway servers ----
cd "$S/pki"
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -subj /CN=w12ca -days 2 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout srv.key -out srv.csr -subj /CN=localhost 2>/dev/null
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\n' > ext
openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out srv.pem -days 2 -extfile ext 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout cli.key -out cli.csr -subj /CN=certuser 2>/dev/null
openssl x509 -req -in cli.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out cli.pem -days 2 2>/dev/null
chmod 600 ./*.key; cp srv.key srv999.key; chown 999:999 srv999.key
cp "$H/hba.conf" hba.conf; chmod 644 hba.conf ca.pem srv.pem
docker rm -f w12-pgtls w12-mysock >/dev/null 2>&1 || true
docker run -d --name w12-pgtls -e POSTGRES_PASSWORD=pgpass -e POSTGRES_DB=w12adv -p 55499:5432 -v "$S/pki:/pki:ro" -v "$S/pgsock:/var/run/postgresql" \
  postgres:15 -c ssl=on -c ssl_cert_file=/pki/srv.pem -c ssl_key_file=/pki/srv999.key -c ssl_ca_file=/pki/ca.pem -c hba_file=/pki/hba.conf >/dev/null
docker run -d --name w12-mysock -e MYSQL_ROOT_PASSWORD=mypass -e MYSQL_DATABASE=w12adv -p 33399:3306 -v "$S/mysock:/var/run/mysqld" mysql:8 >/dev/null
until docker exec w12-pgtls pg_isready -q 2>/dev/null; do sleep 1; done; sleep 3
docker exec w12-pgtls psql -U postgres -q -c "CREATE USER certuser; CREATE USER md5user; CREATE USER pwuser PASSWORD 'pw'; GRANT ALL ON DATABASE w12adv TO certuser, md5user, pwuser;"
docker exec w12-pgtls psql -U postgres -q -c "SET password_encryption='md5'; ALTER USER md5user PASSWORD 'md5pw';"
docker exec -i w12-pgtls psql -U postgres -q -d w12adv < "$H/pg_adv.sql"
until docker exec w12-mysock mysql -uroot -pmypass -e 'select 1' >/dev/null 2>&1; do sleep 2; done
docker exec -i w12-mysock mysql -uroot -pmypass --default-character-set=utf8mb4 < "$H/my_adv.sql"

# ---- SQLite scratch databases (python's sqlite3 only makes the inputs) ----
cd "$S/sq"
python3 -I - <<'EOF'
import os, shutil, sqlite3
def mk(name, sql, pragmas=()):
    if os.path.exists(name):
        os.remove(name)
    c = sqlite3.connect(name)
    for p in pragmas:
        c.execute(p)
    c.executescript(sql); c.commit(); c.close()
mk('adv.db', '''
CREATE TABLE "parent table" (id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT NOT NULL UNIQUE COLLATE NOCASE, v "VARCHAR(10, 20)" DEFAULT 'x''y', big "UNSIGNED BIG INT", g INTEGER GENERATED ALWAYS AS (id * 2) VIRTUAL, gs TEXT AS (upper(code)) STORED, CHECK (length(code) > 0));
CREATE TABLE [child] (id INTEGER, a INT, b INT, pc TEXT REFERENCES "parent table"(code) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED, PRIMARY KEY (id, a)) WITHOUT ROWID;
CREATE TABLE "grand child" (x INT, y INT, FOREIGN KEY (x, y) REFERENCES child(id, a) ON UPDATE SET NULL);
CREATE TABLE strict_t (i INTEGER, r REAL, t TEXT, b BLOB, a ANY) STRICT;
CREATE TABLE self_ref (id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES self_ref(id));
CREATE INDEX idx_partial ON "parent table"(code) WHERE big > 10;
CREATE INDEX idx_expr ON "parent table"(lower(code), v DESC);
CREATE UNIQUE INDEX idx_rtrim ON child(b COLLATE RTRIM);
CREATE VIRTUAL TABLE fts USING fts5(title, body, tokenize = 'porter unicode61 remove_diacritics 2', prefix='2 3');
CREATE VIRTUAL TABLE fts4t USING fts4(content, tokenize=unicode61 "remove_diacritics=0");
CREATE VIRTUAL TABLE rt USING rtree(id, minx, maxx, miny, maxy);
CREATE VIEW v_win AS WITH RECURSIVE cnt(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM cnt WHERE n < 3) SELECT n, row_number() OVER (ORDER BY n DESC) AS rn, sum(n) OVER w AS s FROM cnt WINDOW w AS (ORDER BY n ROWS BETWEEN 1 PRECEDING AND CURRENT ROW);
CREATE VIEW v_join AS SELECT p.id, c.a, json_object('k', p.code) AS j FROM "parent table" p LEFT JOIN child c ON c.pc = p.code;
CREATE TRIGGER trg AFTER UPDATE OF code ON "parent table" FOR EACH ROW WHEN NEW.code <> OLD.code BEGIN UPDATE child SET pc = NEW.code WHERE pc = OLD.code; END;
CREATE TABLE "日本語テーブル" ("列" TEXT, "emoji😀" INT);
CREATE TABLE notype (a, b, c);
INSERT INTO "parent table"(code) VALUES ('a'),('b');
ANALYZE;
''')
shutil.copy('adv.db', 'adv2.db')
c = sqlite3.connect('adv2.db'); c.execute('ALTER TABLE "parent table" RENAME TO parent_t'); c.commit(); c.close()
mk('wal.db', 'CREATE TABLE w (a INT); INSERT INTO w VALUES (1);', ['PRAGMA journal_mode=WAL'])
mk('utf16.db', "CREATE TABLE u (a TEXT DEFAULT 'ü'); CREATE VIEW vu AS SELECT a || 'x' AS ax FROM u;", ['PRAGMA encoding="UTF-16le"'])
mk('big_page.db', 'CREATE TABLE p (a INT);', ['PRAGMA page_size=65536'])
mk('name with space#1.db', 'CREATE TABLE s (a INT);')
EOF
echo "ready: $S"
