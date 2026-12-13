#!/usr/bin/env python3
"""Wave 12 pre-lift adversarial sweep of the SQL drivers (PostgreSQL 9.5/15/18, MySQL 5.6/8,
MariaDB 10.5, SQL Server 2019, ClickHouse 24.4): Go `./tbls` vs the Rust front door on cases the
per-crate harnesses do not cover — unusual but valid schemas (a throwaway `w12adv` database on
each compose server, created by `sql_adv_w12/setup.sh`), throwaway TLS/unix-socket servers, SQLite
scratch databases (writes approved by ADR-029.3 included), DSN options and session parameters that
change what the server returns, environment variables, `dsn.tls` configs, dburl scheme aliases
and offline error paths. Compares stdout, stderr, exit code and written files through
frontdoor_matrix.run_seq; normalizes only the binary directory and Go's heap address in
`invalid DSN` texts. Go-random outcomes: `ch_wrong_db` (Go prints code 81 or, under load, its
ping race `driver: bad connection`; the port prints code 81, ADR-026).

usage: python3 rust/scripts/sql_adv_w12.py [prefix,prefix|-]   (J=jobs, OUT=rows.json)
needs: the compose databases (docker compose up) and `rust/scripts/sql_adv_w12/setup.sh` run once
(`setup.sh down` removes everything again; it must run before the drivers' own live tests,
which list routines of every database)
"""
import json, os, sys, re
sys.path.insert(0, '/home/user/tbls/rust/scripts')
import frontdoor_matrix as fm
from concurrent.futures import ThreadPoolExecutor

C = []  # (label, steps, files, env, timeout)
def out(dsn): return [('out-json', ['out', '-t', 'json', dsn])]
def full(dsn): return [('out-json', ['out', '-t', 'json', dsn]), ('out-md', ['out', '-t', 'md', dsn]),
                       ('ls', ['ls', '--dsn', dsn])]
def docs(dsn): return full(dsn) + [('doc', ['doc', '-f', dsn, 'dbdoc']),
                                   ('doc-mermaid', ['doc', '-f', '--er-format', 'mermaid', dsn, 'mm']),
                                   ('lint', ['lint', '--dsn', dsn])]
def add(label, steps, files=None, env=None, timeout=180):
    C.append((label, steps, files or {}, env or {}, timeout))

PG = {'pg95': 55432, 'pg15': 55413, 'pg18': 55418}
MY = {'my56': ('my', 33306), 'my8': ('my', 33308), 'maria': ('mariadb', 33309)}

# ---- unusual schemas ----
for k, port in PG.items():
    add(f'{k}_adv', docs(f'pg://postgres:pgpass@localhost:{port}/w12adv?sslmode=disable'))
for k, (sch, port) in MY.items():
    add(f'{k}_adv', docs(f'{sch}://root:mypass@localhost:{port}/w12adv'))
add('pg18_adv_novirtual', docs('pg://postgres:pgpass@localhost:55418/w12adv18?sslmode=disable'))
add('ms_adv', docs('ms://sa:MSSQLServer-Passw0rd@localhost:11433/w12adv'))
add('ch_adv', docs('ch://default@localhost:9000/w12adv'))
add('ch_adv_http', full('ch+http://default@localhost:8123/w12adv'))

# ---- PostgreSQL DSN options / environment ----
P = 'pg://postgres:pgpass@localhost:55413/w12adv'
for lab, d, env in [
    ('pg_searchpath_param', P + '?sslmode=disable&search_path=s2', {}),
    ('pg_searchpath_odd', P + '?sslmode=disable&search_path=%22Odd%20Schema%22,public', {}),
    ('pg_options_searchpath', P + '?sslmode=disable&options=-csearch_path%3Ds2', {}),
    ('pg_options_bad', P + '?sslmode=disable&options=-cno_such_guc%3D1', {}),
    ('pg_appname', P + '?sslmode=disable&application_name=w12%20app&fallback_application_name=fb', {}),
    ('pg_scheme_postgresql', 'postgresql://postgres:pgpass@localhost:55413/w12adv?sslmode=disable', {}),
    ('pg_scheme_postgres', 'postgres://postgres:pgpass@localhost:55413/w12adv?sslmode=disable', {}),
    ('pg_scheme_pgsql', 'pgsql://postgres:pgpass@localhost:55413/w12adv?sslmode=disable', {}),
    ('pg_scheme_tcp', 'pg+tcp://postgres:pgpass@localhost:55413/w12adv?sslmode=disable', {}),
    ('pg_ipv4', 'pg://postgres:pgpass@127.0.0.1:55413/w12adv?sslmode=disable', {}),
    ('pg_pass_escaped', 'pg://postgres:pg%70ass@localhost:55413/w12adv?sslmode=disable', {}),
    ('pg_pass_env', 'pg://postgres@localhost:55413/w12adv?sslmode=disable', {'PGPASSWORD': 'pgpass'}),
    ('pg_pgpassfile', 'pg://postgres@localhost:55413/w12adv?sslmode=disable', {'PGPASSFILE': '{{W}}/pgpass'}),
    ('pg_pgpassfile_wild', 'pg://postgres@localhost:55413/w12adv?sslmode=disable', {'PGPASSFILE': '{{W}}/pgpass_wild'}),
    ('pg_pghost_env', 'pg://postgres:pgpass@/w12adv?sslmode=disable', {'PGHOST': 'localhost', 'PGPORT': '55413'}),
    ('pg_sslmode_env', P, {'PGSSLMODE': 'disable'}),
    ('pg_sslmode_prefer', P + '?sslmode=prefer', {}),
    ('pg_sslmode_allow', P + '?sslmode=allow', {}),
    ('pg_sslmode_require', P + '?sslmode=require', {}),
    ('pg_sslmode_bogus', P + '?sslmode=bogus', {}),
    ('pg_pgtz', P + '?sslmode=disable', {'PGTZ': 'Asia/Tokyo'}),
    ('pg_datestyle_env', P + '?sslmode=disable', {'PGDATESTYLE': 'SQL, DMY'}),
    ('pg_clientenc_env', P + '?sslmode=disable', {'PGCLIENTENCODING': 'LATIN1'}),
    ('pg_clientenc_utf8', P + '?sslmode=disable&client_encoding=utf-8', {}),
    ('pg_connect_timeout', P + '?sslmode=disable&connect_timeout=5', {}),
    ('pg_connect_timeout_bad', P + '?sslmode=disable&connect_timeout=x', {}),
    ('pg_multihost', 'pg://postgres:pgpass@127.0.0.1:1,localhost:55413/w12adv?sslmode=disable', {}),
    ('pg_tsa_rw', P + '?sslmode=disable&target_session_attrs=read-write', {}),
    ('pg_tsa_standby', P + '?sslmode=disable&target_session_attrs=standby', {}),
    ('pg_hostaddr', 'pg://postgres:pgpass@example.invalid:55413/w12adv?sslmode=disable&hostaddr=127.0.0.1', {}),
    ('pg_service', 'pg:///?service=w12', {'PGSERVICEFILE': '{{W}}/pgservice'}),
    ('pg_wrong_db', 'pg://postgres:pgpass@localhost:55413/nosuchdb?sslmode=disable', {}),
    ('pg_wrong_pass', 'pg://postgres:nope@localhost:55413/w12adv?sslmode=disable', {}),
    ('pg_stmt_timeout', P + '?sslmode=disable&statement_timeout=0', {}),
    ('pg_binary_params', P + '?sslmode=disable&binary_parameters=yes', {}),
    ('pg_disable_prepared_binary', P + '?sslmode=disable&disable_prepared_binary_result=yes', {}),
    ('pg_protocol_32', P + '?sslmode=disable&max_protocol_version=3.2', {}),
    ('pg_sslneg_direct', P + '?sslmode=require&sslnegotiation=direct', {}),
    ('pg18_testdb', 'pg://postgres:pgpass@localhost:55418/testdb?sslmode=disable', {}),
    ('pg_rs_scheme', 'rs://postgres:pgpass@localhost:55413/w12adv?sslmode=disable', {}),
]:
    add(lab, full(d), {'{{W}}/pgpass': 'localhost:55413:w12adv:postgres:pgpass\n',
                       '{{W}}/pgpass_wild': '# c\n*:*:*:*:pgpass\n',
                       '{{W}}/pgservice': '[w12]\nhost=localhost\nport=55413\ndbname=w12adv\nuser=postgres\npassword=pgpass\nsslmode=disable\n'},
        env)

# ---- MySQL / MariaDB DSN options ----
M = 'my://root:mypass@localhost:33308/w12adv'
for lab, d in [
    ('my_ansi_quotes', M + "?sql_mode=%27ANSI_QUOTES%27"),
    ('my_sql_mode_ansi', M + "?sql_mode=ANSI"),
    ('my_charset_latin1', M + '?charset=latin1'),
    ('my_charset_list', M + '?charset=nosuch,utf8mb4'),
    ('my_collation_bin', M + '?collation=utf8mb4_bin'),
    ('my_collation_bad', M + '?collation=nosuch'),
    ('my_parse_time_loc', M + '?parseTime=true&loc=Asia%2FTokyo'),
    ('my_time_zone', M + "?time_zone=%27%2B09:00%27"),
    ('my_tls_preferred', M + '?tls=preferred'),
    ('my_tls_skip', M + '?tls=skip-verify'),
    ('my_tls_true', M + '?tls=true'),
    ('my_tls_bogus', M + '?tls=bogus'),
    ('my_interpolate', M + '?interpolateParams=true'),
    ('my_columns_alias', M + '?columnsWithAlias=true'),
    ('my_found_rows', M + '?clientFoundRows=true&multiStatements=true'),
    ('my_compress', M + '?compress=true'),
    ('my_conn_attrs', M + '?connectionAttributes=program_name:w12,a:b'),
    ('my_max_packet_small', M + '?maxAllowedPacket=1024'),
    ('my_max_packet_zero', M + '?maxAllowedPacket=0'),
    ('my_hide_ai', M + '?hide_auto_increment'),
    ('my_show_ai', M + '?show_auto_increment'),
    ('my_hide_ai_val', M + '?hide_auto_increment=false'),
    ('my_timeout', M + '?timeout=5s&readTimeout=30s&writeTimeout=30s'),
    ('my_timeout_bad', M + '?timeout=5'),
    ('my_native_false', M + '?allowNativePasswords=false'),
    ('my_cleartext', M + '?allowCleartextPasswords=true'),
    ('my_autocommit', M + '?autocommit=1&wait_timeout=100'),
    ('my_unknown_var', M + '?no_such_var=1'),
    ('my_scheme_mysql', 'mysql://root:mypass@localhost:33308/w12adv'),
    ('my_scheme_percona', 'percona://root:mypass@localhost:33308/w12adv'),
    ('my_scheme_aurora', 'aurora://root:mypass@localhost:33308/w12adv'),
    ('my_scheme_tcp', 'my+tcp://root:mypass@localhost:33308/w12adv'),
    ('my_scheme_maria_on_mysql', 'maria://root:mypass@localhost:33308/w12adv'),
    ('my_maria_on_mariadb_testdb', 'mariadb://root:mypass@localhost:33309/testdb'),
    ('my_mysql_on_mariadb', 'my://root:mypass@localhost:33309/w12adv'),
    ('my56_testdb_charset', 'my://root:mypass@localhost:33306/testdb?charset=utf8'),
    ('my56_tls_preferred', 'my://root:mypass@localhost:33306/w12adv?tls=preferred'),
    ('my_no_db', 'my://root:mypass@localhost:33308/'),
    ('my_wrong_db', 'my://root:mypass@localhost:33308/nosuchdb'),
    ('my_wrong_pass', 'my://root:nope@localhost:33308/w12adv'),
    ('my_ipv6_loopback', 'my://root:mypass@[::1]:33308/w12adv'),
    ('my_other_db_xref', 'my://root:mypass@localhost:33308/w12other'),
]:
    add(lab, full(d))

# ---- SQL Server DSN options ----
S = 'ms://sa:MSSQLServer-Passw0rd@localhost:11433/w12adv'
for lab, d in [
    ('ms_encrypt_disable', S + '?encrypt=disable'),
    ('ms_encrypt_true_trust', S + '?encrypt=true&trustservercertificate=true'),
    ('ms_encrypt_true', S + '?encrypt=true'),
    ('ms_encrypt_strict', S + '?encrypt=strict&trustservercertificate=true'),
    ('ms_app_name', S + '?app+name=w12&workstation+id=ws'),
    ('ms_dial_timeout', S + '?dial+timeout=5&connection+timeout=10'),
    ('ms_packet_size', S + '?packet+size=32767'),
    ('ms_keepalive', S + '?keepAlive=0'),
    ('ms_readonly', S + '?ApplicationIntent=ReadOnly'),
    ('ms_protocol_tcp', S + '?protocol=tcp'),
    ('ms_log', S + '?log=1'),
    ('ms_log63', S + '?log=63'),
    ('ms_database_param', 'ms://sa:MSSQLServer-Passw0rd@localhost:11433/?database=w12adv'),
    ('ms_scheme_sqlserver', 'sqlserver://sa:MSSQLServer-Passw0rd@localhost:11433/w12adv'),
    ('ms_scheme_mssql', 'mssql://sa:MSSQLServer-Passw0rd@localhost:11433/w12adv'),
    ('ms_testdb', 'ms://sa:MSSQLServer-Passw0rd@localhost:11433/testdb'),
    ('ms_wrong_db', 'ms://sa:MSSQLServer-Passw0rd@localhost:11433/nosuchdb'),
    ('ms_wrong_pass', 'ms://sa:nope@localhost:11433/w12adv'),
    ('ms_instance_no_browser', 'ms://sa:MSSQLServer-Passw0rd@127.0.0.1/SQLEXPRESS/w12adv?dial+timeout=2'),
    ('ms_failover_partner', S + '?failoverpartner=127.0.0.1:1'),
    ('ms_user_id_param', 'ms://localhost:11433/w12adv?user+id=sa&password=MSSQLServer-Passw0rd'),
    ('ms_language', S + '?language=Japanese'),
    ('ms_tz', S + '?timezone=Asia%2FTokyo'),
    ('ms_multisubnet', S + '?multisubnetfailover=true'),
    ('ms_disableretry', S + '?disableretry=true'),
]:
    add(lab, full(d))

# ---- ClickHouse DSN options ----
H = 'ch://default@localhost:9000/w12adv'
for lab, d in [
    ('ch_compress_lz4', H + '?compress=lz4'),
    ('ch_compress_zstd', H + '?compress=zstd'),
    ('ch_compress_true', H + '?compress=true'),
    ('ch_compress_bogus', H + '?compress=bogus'),
    ('ch_dial_timeout', H + '?dial_timeout=5s&read_timeout=30s'),
    ('ch_dial_timeout_bad', H + '?dial_timeout=5'),
    ('ch_secure_false', H + '?secure=false&skip_verify=true'),
    ('ch_open_strategy_rr', 'ch://default@127.0.0.1:1,localhost:9000/w12adv?connection_open_strategy=round_robin'),
    ('ch_open_strategy_in_order', 'ch://default@127.0.0.1:1,localhost:9000/w12adv?connection_open_strategy=in_order'),
    ('ch_open_strategy_bogus', H + '?connection_open_strategy=bogus'),
    ('ch_block_buffer', H + '?block_buffer_size=1'),
    ('ch_max_comp_buffer', H + '?max_compression_buffer=1024'),
    ('ch_client_info', H + '?client_info_product=w12/1.0,x/2'),
    ('ch_setting', H + '?max_execution_time=60&max_block_size=10'),
    ('ch_setting_bad', H + '?no_such_setting=1'),
    ('ch_username_param', 'ch://localhost:9000/w12adv?username=default'),
    ('ch_scheme_clickhouse', 'clickhouse://default@localhost:9000/w12adv'),
    ('ch_http_compress_gzip', 'ch+http://default@localhost:8123/w12adv?compress=gzip'),
    ('ch_http_compress_deflate', 'ch+http://default@localhost:8123/w12adv?compress=deflate'),
    ('ch_http_compress_lz4', 'ch+http://default@localhost:8123/w12adv?compress=lz4'),
    ('ch_http_path', 'ch+http://default@localhost:8123/w12adv?http_path=/'),
    ('ch_http_settings', 'ch+http://default@localhost:8123/w12adv?max_execution_time=60'),
    ('ch_wrong_db', 'ch://default@localhost:9000/nosuchdb'),
    ('ch_wrong_user', 'ch://nobody:x@localhost:9000/w12adv'),
    ('ch_http_wrong_user', 'ch+http://nobody:x@localhost:8123/w12adv'),
    ('ch_testdb', 'ch://default@localhost:9000/testdb'),
    ('ch_system', 'ch://default@localhost:9000/system'),
]:
    add(lab, full(d))

# ---- dsn.tls configs and config-level options ----
def cfg(dsn_yaml, extra=''):
    return {'.tbls.yml': dsn_yaml + extra}
for lab, y in [
    ('tls_pg_require_nosrv', 'dsn:\n  url: pg://postgres:pgpass@localhost:55413/w12adv\n  tls:\n    verify: identity\n'),
    ('tls_pg_disable_conflict', 'dsn:\n  url: pg://postgres:pgpass@localhost:55413/w12adv?sslmode=disable\n  tls:\n    ca: {{W}}/ca.pem\n'),
    ('tls_my_skip', 'dsn:\n  url: my://root:mypass@localhost:33308/w12adv?tls=skip-verify\n  tls:\n    verify: ""\n'),
    ('tls_my_ca_missing', 'dsn:\n  url: my://root:mypass@localhost:33308/w12adv\n  tls:\n    ca: {{W}}/none.pem\n'),
    ('tls_my_preferred_conflict', 'dsn:\n  url: my://root:mypass@localhost:33308/w12adv?tls=preferred\n  tls:\n    verify: identity\n'),
    ('tls_my_cert_without_key', 'dsn:\n  url: my://root:mypass@localhost:33308/w12adv\n  tls:\n    cert: {{W}}/c.pem\n'),
    ('tls_ms_trust_conflict', 'dsn:\n  url: ms://sa:MSSQLServer-Passw0rd@localhost:11433/w12adv?trustservercertificate=true\n  tls:\n    verify: identity\n'),
    ('tls_ms_ca_selfsigned', 'dsn:\n  url: ms://sa:MSSQLServer-Passw0rd@localhost:11433/w12adv\n  tls:\n    ca: {{W}}/ca.pem\n'),
    ('tls_ch_unsupported', 'dsn:\n  url: ch://default@localhost:9000/w12adv\n  tls:\n    verify: identity\n'),
    ('tls_bad_verify', 'dsn:\n  url: my://root:mypass@localhost:33308/w12adv\n  tls:\n    verify: full\n'),
]:
    add(lab, [('out-json', ['out', '-t', 'json'])], dict(cfg(y), **{'{{W}}/ca.pem': 'not a pem\n', '{{W}}/c.pem': 'x'}))

PGCFG = 'dsn: pg://postgres:pgpass@localhost:55413/w12adv?sslmode=disable\n'
add('cfg_pg_include_exclude', [('out-json', ['out', '-t', 'json']), ('doc', ['doc', '-f'])],
    cfg(PGCFG, 'docPath: dbdoc\ninclude:\n  - "s2.*"\n  - parent\n  - child\nexclude:\n  - s2.measure*\ner:\n  format: mermaid\n'))
add('cfg_pg_relations', [('out-json', ['out', '-t', 'json'])],
    cfg(PGCFG, 'relations:\n  - table: s2.base\n    columns: [id]\n    parentTable: parent\n    parentColumns: [id]\n    def: logical\ndetectVirtualRelations:\n  enabled: true\n  strategy: default\n'))
add('cfg_my_comments_dict', [('out-md', ['out', '-t', 'md'])],
    cfg('dsn: my://root:mypass@localhost:33308/w12adv\n', 'comments:\n  - table: child\n    tableComment: c\n    columnComments:\n      pid: parent id\n    indexComments:\n      idx_inv: invisible\n    labels: [l1]\ndict:\n  Columns: カラム\n'))
add('cfg_ms_viewpoints', [('out-md', ['out', '-t', 'md'])],
    cfg('dsn: ms://sa:MSSQLServer-Passw0rd@localhost:11433/w12adv\n', 'viewpoints:\n  - name: vp\n    desc: d\n    tables: ["dbo.parent", "dbo.child"]\n    distance: 1\n'))
add('cfg_ch_lint', [('lint', ['lint'])],
    cfg('dsn: ch://default@localhost:9000/w12adv\n', 'lint:\n  requireColumnComment:\n    enabled: true\n  requireTableComment:\n    enabled: true\n  unrelatedTable:\n    enabled: true\n'))

# ---- diff against a recorded doc ----
for lab, d in [('diff_pg', 'pg://postgres:pgpass@localhost:55418/w12adv18?sslmode=disable'),
               ('diff_my', 'my://root:mypass@localhost:33308/w12adv'),
               ('diff_ms', 'ms://sa:MSSQLServer-Passw0rd@localhost:11433/w12adv'),
               ('diff_ch', 'ch://default@localhost:9000/w12adv')]:
    add(lab, [('doc', ['doc', '-f', '--er-format', 'mermaid', d, 'dd']), ('diff-same', ['diff', d, 'dd']),
              ('diff-other', ['diff', d.replace('w12adv18', 'w12adv').replace('w12adv', 'testdb'), 'dd'])])

# ---- table selection / output flags over the unusual schemas ----
for lab, d in [('pg', 'pg://postgres:pgpass@localhost:55413/w12adv?sslmode=disable'),
               ('my', 'my://root:mypass@localhost:33308/w12adv'),
               ('ms', 'ms://sa:MSSQLServer-Passw0rd@localhost:11433/w12adv'),
               ('ch', 'ch://default@localhost:9000/w12adv')]:
    add('flags_' + lab, [
        ('out-table-dist', ['out', '-t', 'md', '--dsn', d, '--table', 'child', '--distance', '2']),
        ('out-include-exclude', ['out', '-t', 'yaml', '--dsn', d, '--include', '*parent*', '--include', 'v*', '--exclude', 'v2']),
        ('out-sort-plantuml', ['out', '-t', 'plantuml', '--sort', '--dsn', d]),
        ('out-mermaid', ['out', '-t', 'mermaid', '--dsn', d]),
        ('out-dot', ['out', '-t', 'dot', '--dsn', d]),
        ('out-xlsx', ['out', '-t', 'xlsx', '-o', 'o.xlsx', '--dsn', d]),
        ('out-config', ['out', '-t', 'config', '--dsn', d]),
        ('ls-long', ['ls', '-l', '--dsn', d]),
        ('doc-adjust-sort', ['doc', '-f', '-j', '--sort', '--without-er', '--base-url', 'https://x.example/d', '--dsn', d, 'adj']),
        ('doc-png', ['doc', '-f', '-t', 'png', '--table', 'child', '--dsn', d, 'png']),
    ])

PTR = re.compile(r'\(\*url\.Userinfo\)\(0x[0-9a-f]+\)')
# ---- throwaway servers (sql_adv_w12/setup.sh): TLS PostgreSQL with cert/scram/md5/password users
# and unix sockets for PostgreSQL and MySQL ----
SCR = os.environ.get('W12_SCRATCH', '/tmp/w12-sql-adv')
PKI, PGSOCK, MYSOCK = SCR + '/pki', SCR + '/pgsock', SCR + '/mysock'
T = 'pg://postgres:pgpass@localhost:55499/w12adv'
for lab, d, env in [
    ('pgt_require', T + '?sslmode=require', {}),
    ('pgt_prefer', T + '?sslmode=prefer', {}),
    ('pgt_verify_ca', T + f'?sslmode=verify-ca&sslrootcert={PKI}/ca.pem', {}),
    ('pgt_verify_full', T + f'?sslmode=verify-full&sslrootcert={PKI}/ca.pem', {}),
    ('pgt_verify_full_ip', f'pg://postgres:pgpass@127.0.0.1:55499/w12adv?sslmode=verify-full&sslrootcert={PKI}/ca.pem', {}),
    ('pgt_verify_full_noca', T + '?sslmode=verify-full', {}),
    ('pgt_verify_full_wrongca', T + f'?sslmode=verify-full&sslrootcert={PKI}/srv.pem', {}),
    ('pgt_rootcert_system', T + '?sslmode=verify-full&sslrootcert=system', {}),
    ('pgt_rootcert_env', T + '?sslmode=verify-ca', {'PGSSLROOTCERT': f'{PKI}/ca.pem'}),
    ('pgt_cert_user', f'pg://certuser@localhost:55499/w12adv?sslmode=verify-full&sslrootcert={PKI}/ca.pem&sslcert={PKI}/cli.pem&sslkey={PKI}/cli.key', {}),
    ('pgt_cert_user_nocert', f'pg://certuser@localhost:55499/w12adv?sslmode=require', {}),
    ('pgt_cert_user_inline', 'pg://certuser@localhost:55499/w12adv?sslmode=require&sslinline=true&sslcert=' + __import__('urllib.parse').parse.quote(open(PKI + '/cli.pem').read()) + '&sslkey=' + __import__('urllib.parse').parse.quote(open(PKI + '/cli.key').read()) if os.path.exists(PKI + '/cli.pem') else T, {}),
    ('pgt_cert_key_perms', f'pg://certuser@localhost:55499/w12adv?sslmode=require&sslcert={PKI}/cli.pem&sslkey={{{{W}}}}/cli_open.key', {}),
    ('pgt_sni_off', T + f'?sslmode=verify-full&sslrootcert={PKI}/ca.pem&sslsni=0', {}),
    ('pgt_direct', T + f'?sslmode=verify-full&sslrootcert={PKI}/ca.pem&sslnegotiation=direct', {}),
    ('pgt_minproto', T + '?sslmode=require&min_protocol_version=3.2', {}),
    ('pgt_md5', 'pg://md5user:md5pw@localhost:55499/w12adv?sslmode=disable', {}),
    ('pgt_md5_wrong', 'pg://md5user:nope@localhost:55499/w12adv?sslmode=disable', {}),
    ('pgt_password', 'pg://pwuser:pw@localhost:55499/w12adv?sslmode=disable', {}),
    ('pgt_scram_nossl', T + '?sslmode=disable', {}),
    ('pgt_unix_host', f'pg:///w12adv?host={PGSOCK}&user=postgres', {}),
    ('pgt_unix_hostpath', f'pg://postgres@{PGSOCK.replace("/", "%2F")}/w12adv', {}),
    ('pgt_unix_scheme', f'pg+unix:{PGSOCK}/w12adv?user=postgres', {}),
    ('pgt_unix_require', f'pg:///w12adv?host={PGSOCK}&user=postgres&sslmode=require', {}),
    ('pgt_unix_pghost', 'pg:///w12adv?user=postgres', {'PGHOST': PGSOCK}),
    ('pgt_unix_missing', f'pg:///w12adv?host={SCR}/nosock&user=postgres', {}),
    ('myu_socket', f'my+unix://root:mypass@{MYSOCK}/mysqld.sock:/w12adv', {}),
    ('myu_socket_alt', f'mysql+unix://root:mypass@{MYSOCK}/mysqld.sock:/w12adv', {}),
    ('myu_socket_dbname', f'my+unix://root:mypass@{MYSOCK}/mysqld.sock?dbname=w12adv', {}),
    ('myu_socket_nouser', f'my+unix:{MYSOCK}/mysqld.sock?dbname=w12adv', {}),
    ('myu_socket_params', f'my+unix://root:mypass@{MYSOCK}/mysqld.sock?dbname=w12adv&charset=utf8mb4&hide_auto_increment', {}),
    ('pgt_unix_scheme_pass', f'pg+unix:{PGSOCK}/w12adv?user=md5user&password=md5pw', {}),
    ('myu_tcp_tls_true_ca', 'my://root:mypass@localhost:33399/w12adv?tls=true', {}),
    ('myu_tcp_skip', 'my://root:mypass@localhost:33399/w12adv?tls=skip-verify', {}),
]:
    add(lab, full(d), {'{{W}}/cli.key': open(PKI + '/cli.key').read() if os.path.exists(PKI + '/cli.key') else '',
                       '{{W}}/cli_open.key': open(PKI + '/cli.key').read() if os.path.exists(PKI + '/cli.key') else ''},
        env)
for lab, y in [
    ('tlscfg_pg_ca', f'dsn:\n  url: pg://postgres:pgpass@localhost:55499/w12adv\n  tls:\n    ca: {PKI}/ca.pem\n'),
    ('tlscfg_pg_identity', f'dsn:\n  url: pg://postgres:pgpass@127.0.0.1:55499/w12adv\n  tls:\n    ca: {PKI}/ca.pem\n    verify: identity\n'),
    ('tlscfg_pg_client', f'dsn:\n  url: pg://certuser@localhost:55499/w12adv\n  tls:\n    ca: {PKI}/ca.pem\n    cert: {PKI}/cli.pem\n    key: {PKI}/cli.key\n'),
    ('tlscfg_pg_require_mode', f'dsn:\n  url: pg://postgres:pgpass@localhost:55499/w12adv?sslmode=require\n  tls:\n    ca: {PKI}/ca.pem\n'),
    ('tlscfg_my_noca', 'dsn:\n  url: my://root:mypass@localhost:33399/w12adv\n  tls:\n    verify: identity\n'),
]:
    add(lab, [('out-json', ['out', '-t', 'json'])],
        {'.tbls.yml': y, '{{W}}/cli.key': open(PKI + '/cli.key').read() if os.path.exists(PKI + '/cli.key') else ''})

# ---- SQLite: scratch databases made by sql_adv_w12/setup.sh (W12_SCRATCH/sq), copied into
# each step's work directory first (WAL opens and approved writes change them) ----
SQ = SCR + '/sq'
SQCASES = []
def sq(label, steps, env=None):
    SQCASES.append(label)
    add(label, steps, None, env)
for lab, d in [
    ('sq_adv', 'sq://{{W}}/db/adv.db'),
    ('sq_adv2', 'sq://{{W}}/db/adv2.db'),
    ('sq_adv2_ro_fk', 'sq://{{W}}/db/adv2.db?mode=ro&_fk=1'),
    ('sq_scheme_sqlite', 'sqlite://{{W}}/db/adv2.db'),
    ('sq_scheme_sqlite3', 'sqlite3://{{W}}/db/adv2.db'),
    ('sq_scheme_file', 'file:{{W}}/db/adv2.db'),
    ('sq_ro', 'sq://{{W}}/db/adv2.db?mode=ro'),
    ('sq_immutable', 'sq://{{W}}/db/adv2.db?immutable=1'),
    ('sq_fk_loc', 'sq://{{W}}/db/adv2.db?_fk=1&_loc=auto&_busy_timeout=100'),
    ('sq_cache_shared', 'sq://{{W}}/db/adv2.db?cache=shared&_txlock=immediate'),
    ('sq_vfs_excl', 'sq://{{W}}/db/adv2.db?vfs=unix-excl'),
    ('sq_wal', 'sq://{{W}}/db/wal.db'),
    ('sq_wal_ro', 'sq://{{W}}/db/wal.db?mode=ro'),
    ('sq_wal_immutable', 'sq://{{W}}/db/wal.db?immutable=1'),
    ('sq_journal_wal_write', 'sq://{{W}}/db/adv2.db?_journal=WAL'),
    ('sq_journal_delete', 'sq://{{W}}/db/wal.db?_journal_mode=DELETE'),
    ('sq_auto_vacuum', 'sq://{{W}}/db/adv2.db?_auto_vacuum=full'),
    ('sq_missing_file', 'sq://{{W}}/db/nosuch.db'),
    ('sq_missing_file_ro', 'sq://{{W}}/db/nosuch.db?mode=ro'),
    ('sq_utf16', 'sq://{{W}}/db/utf16.db'),
    ('sq_big_page', 'sq://{{W}}/db/big_page.db'),
    ('sq_space_hash', 'sq://{{W}}/db/name%20with%20space%231.db'),
    ('sq_space_raw', 'sq://{{W}}/db/name with space#1.db'),
    ('sq_relative', 'sq://db/adv2.db'),
    ('sq_dir', 'sq://{{W}}/db'),
    ('sq_rel_journal_wal_write', 'sq://db/adv2.db?_journal=WAL'),
    ('sq_rel_auto_vacuum', 'sq://db/adv2.db?_auto_vacuum=incremental'),
    ('sq_rel_missing_file', 'sq://db/new.db'),
    ('sq_rel_wal', 'sq://db/wal.db'),
]:
    sq(lab, docs(d))
def sq_hook(name, env):
    work = os.path.dirname(env['HOME'])
    import shutil as _sh
    for dst in (os.path.join(work, 'db'), os.path.join(work, 'cwd', 'db')):
        _sh.rmtree(dst, ignore_errors=True)
        os.makedirs(dst)
        for f in os.listdir(SQ):
            _sh.copy(os.path.join(SQ, f), dst)
    return None

UNREL = re.compile(r'(unrelated \(isolated\) table exists\. \[)([^\]]*)\]')
def norm(s):
    # lint.unrelatedTable lists Go map order (D8: the port sorts); compare as sets
    s = UNREL.sub(lambda m: m.group(1) + ' '.join(sorted(m.group(2).split(' '))) + ']', s)
    # Go prints the heap address of the parsed URL's Userinfo (%#v); it differs between runs
    s = PTR.sub('(*url.Userinfo)(<ptr>)', s)
    return s.replace('/home/user/tbls/rust/app/target/debug', '<bindir>')

only = sys.argv[1].split(',') if len(sys.argv) > 1 and sys.argv[1] != '-' else None
cases = [c for c in C if not only or any(c[0].startswith(o) for o in only)]
RIDN = re.compile(r'rId@?[0-9]+')
def xlsx_contents(res):
    # ADR-028 (D15): the port's workbook ids are deterministic, Go's are random: compare the
    # parts' contents (sheets, shared strings, workbook) with relationship ids masked
    for st in res.values():
        # output-xlsx-rs removes Go's leaked $TMPDIR/tbls.xlsx<random> copy (privacy deviation,
        # see its lib.rs go_temp_files and README)
        st['tmp_leaks'] = [t for t in st['tmp_leaks'] if t != 'tbls.xlsxN']
        for f, v in st['files'].items():
            if 'xlsx' in v:
                st['files'][f] = {'xlsx': sorted([p[0], RIDN.sub('rId#', p[-1])] for p in v['xlsx']
                                                 if p[0].startswith(('xl/worksheets/', 'xl/sharedStrings', 'xl/workbook.xml')))}
    return res
def one(c):
    lab, steps, files, env, to = c
    hook = sq_hook if lab in SQCASES else None
    g = xlsx_contents(fm.run_seq(fm.GO, steps, files, env, norm, step_hook=hook, timeout=to))
    r = xlsx_contents(fm.run_seq(fm.RUST, steps, files, env, norm, step_hook=hook, timeout=to))
    if lab == 'ch_wrong_db':  # Go's ping race (see the module doc): either Go outcome is accepted
        for st in g:
            if g[st]['stdout'] == 'driver: bad connection\n' and r[st]['stdout'].startswith('code: 81, '):
                g[st]['stdout'] = r[st]['stdout']
    return lab, g, r
tot = {'identical': 0, 'declined': 0, 'mismatch': 0}; rows = []
with ThreadPoolExecutor(int(os.environ.get('J', '6'))) as ex:
    for lab, g, r in ex.map(one, cases):
        t = fm.report(lab, g, r, rows)
        print('%-40s %s go_code=%s' % (lab, t, [g[s]['code'] for s in g]), flush=True)
        for k in t: tot[k] += t[k]
print('TOTAL cases=%d steps=%d %s' % (len(cases), sum(tot.values()), tot))
if os.environ.get('OUT'):
    json.dump(rows, open(os.environ['OUT'], 'w'), indent=1)
sys.exit(1 if tot['mismatch'] else 0)
