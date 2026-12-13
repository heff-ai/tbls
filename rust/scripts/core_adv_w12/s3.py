import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from harness import case, summary
PG = "postgres:pgpass@localhost:55413/testdb"
cases = [
 ("pg-postgres-scheme", ["out", f"postgres://{PG}?sslmode=disable"]),
 ("pg-postgresql-ls", ["ls", "-l", "--dsn", f"postgresql://{PG}?sslmode=disable"]),
 ("pg-pgsql", ["ls", "--dsn", f"pgsql://{PG}?sslmode=disable"]),
 ("pg-opts", ["out", "-t", "md", f"pg://{PG}?sslmode=disable&connect_timeout=5&application_name=tbls_x&search_path=administrator"]),
 ("pg-ip", ["ls", "--dsn", f"pg://postgres:pgpass@127.0.0.1:55413/testdb?sslmode=disable"]),
 ("pg-ipv6", ["ls", "--dsn", f"pg://postgres:pgpass@[::1]:55413/testdb?sslmode=disable"]),
 ("pg-prefer", ["ls", "--dsn", f"pg://{PG}?sslmode=prefer"]),
 ("pg-allow", ["ls", "--dsn", f"pg://{PG}?sslmode=allow"]),
 ("pg-require", ["ls", "--dsn", f"pg://{PG}?sslmode=require"]),
 ("pg-verify-full", ["ls", "--dsn", f"pg://{PG}?sslmode=verify-full"]),
 ("pg-pw-param", ["ls", "--dsn", "pg://postgres@localhost:55413/testdb?sslmode=disable&password=pgpass"]),
 ("pg-badpw", ["ls", "--dsn", "pg://postgres:nope@localhost:55413/testdb?sslmode=disable"]),
 ("pg-nodb", ["ls", "--dsn", "pg://postgres:pgpass@localhost:55413/nosuchdb?sslmode=disable"]),
 ("pg-unknown-param", ["ls", "--dsn", f"pg://{PG}?sslmode=disable&foo=bar"]),
 ("pg95-doc", ["doc", "pg://postgres:pgpass@localhost:55432/testdb?sslmode=disable", "d"]),
 ("pg18-json", ["out", "pg://postgres:pgpass@localhost:55418/testdb?sslmode=disable"]),
 ("pg18-dot-table", ["out", "-t", "dot", "--table", "administrator.blogs", "pg://postgres:pgpass@localhost:55418/testdb?sslmode=disable"]),
 ("pg-lint", ["lint", f"pg://{PG}?sslmode=disable"]),
 ("pg-coverage", ["coverage", f"pg://{PG}?sslmode=disable"]),
 ("my-mysql-scheme", ["out", "mysql://root:mypass@localhost:33308/testdb"]),
 ("my-hide-ai", ["out", "-t", "md", "my://root:mypass@localhost:33308/testdb?hide_auto_increment"]),
 ("my-params", ["ls", "-l", "--dsn", "my://root:mypass@127.0.0.1:33308/testdb?charset=utf8mb4&collation=utf8mb4_general_ci&parseTime=true&loc=Local&timeout=3s&readTimeout=10s"]),
 ("my-tls-skip", ["ls", "--dsn", "my://root:mypass@localhost:33308/testdb?tls=skip-verify"]),
 ("my-tls-pref", ["ls", "--dsn", "my://root:mypass@localhost:33308/testdb?tls=preferred"]),
 ("my-tls-true", ["ls", "--dsn", "my://root:mypass@localhost:33308/testdb?tls=true"]),
 ("my-native-false", ["ls", "--dsn", "my://root:mypass@localhost:33308/testdb?allowNativePasswords=false"]),
 ("my-unknown-param", ["ls", "--dsn", "my://root:mypass@localhost:33308/testdb?foo=bar"]),
 ("my-badpw", ["ls", "--dsn", "my://root:x@localhost:33308/testdb"]),
 ("my-nodb", ["ls", "--dsn", "my://root:mypass@localhost:33308/nosuch"]),
 ("my56-doc", ["doc", "my://root:mypass@localhost:33306/testdb", "d"]),
 ("maria-json", ["out", "maria://root:mypass@localhost:33309/testdb"]),
 ("mariadb-scheme", ["ls", "--dsn", "mariadb://root:mypass@localhost:33309/testdb"]),
 ("my-relations-dvr", ["out", "-t", "mermaid", "my://root:mypass@localhost:33308/relations"]),
 ("ms-json", ["out", "ms://SA:MSSQLServer-Passw0rd@localhost:11433/testdb"]),
 ("ms-sqlserver-q", ["ls", "--dsn", "sqlserver://SA:MSSQLServer-Passw0rd@localhost:11433?database=testdb"]),
 ("ms-mssql", ["ls", "--dsn", "mssql://SA:MSSQLServer-Passw0rd@localhost:11433/testdb"]),
 ("ms-encrypt-disable", ["ls", "--dsn", "ms://SA:MSSQLServer-Passw0rd@localhost:11433/testdb?encrypt=disable"]),
 ("ms-encrypt-true-tsc", ["ls", "--dsn", "ms://SA:MSSQLServer-Passw0rd@localhost:11433/testdb?encrypt=true&TrustServerCertificate=true"]),
 ("ms-encrypt-true", ["ls", "--dsn", "ms://SA:MSSQLServer-Passw0rd@localhost:11433/testdb?encrypt=true"]),
 ("ms-appname", ["ls", "--dsn", "ms://SA:MSSQLServer-Passw0rd@localhost:11433/testdb?app+name=tbls&connection+timeout=5"]),
 ("ms-badpw", ["ls", "--dsn", "ms://SA:wrong@localhost:11433/testdb"]),
 ("ms-doc", ["doc", "ms://SA:MSSQLServer-Passw0rd@localhost:11433/testdb", "d"]),
 ("ch-json", ["out", "ch://default@localhost:9000/testdb"]),
 ("ch-clickhouse-opts", ["ls", "-l", "--dsn", "clickhouse://default@localhost:9000/testdb?dial_timeout=3s&compress=lz4"]),
 ("ch-zstd", ["ls", "--dsn", "clickhouse://default@localhost:9000/testdb?compress=zstd"]),
 ("ch-http", ["ls", "--dsn", "clickhouse://default@localhost:8123/testdb?protocol=http"]),
 ("ch-baddb", ["ls", "--dsn", "ch://default@localhost:9000/nosuch"]),
 ("ch-doc", ["doc", "ch://default@localhost:9000/testdb", "d"]),
 ("mongo-json", ["out", "mongodb://mongoadmin:secret@localhost:27017/test?authSource=admin"]),
 ("mongo-sample", ["ls", "-l", "--dsn", "mongodb://mongoadmin:secret@localhost:27017/test?authSource=admin&sampleSize=3&directConnection=true"]),
 ("mongo-zlib", ["ls", "--dsn", "mongodb://mongoadmin:secret@localhost:27017/test?authSource=admin&compressors=zlib&connectTimeoutMS=3000"]),
 ("mongo-badpw", ["ls", "--dsn", "mongodb://mongoadmin:nope@localhost:27017/test?authSource=admin"]),
 ("mongo-doc", ["doc", "mongodb://mongoadmin:secret@localhost:27017/test?authSource=admin", "d"]),
]
for name, args in cases:
    case(name, args)
AWS = {"AWS_ENDPOINT_URL": "http://localhost:18000", "AWS_ACCESS_KEY_ID": "dummy", "AWS_SECRET_ACCESS_KEY": "dummy"}
case("dyn-json", ["out", "dynamodb://ap-northeast-1"], env=AWS)
case("dyn-doc", ["doc", "dynamodb://ap-northeast-1", "d"], env=AWS)
case("dyn-region-env", ["ls", "--dsn", "dynamodb://"], env=dict(AWS, AWS_REGION="ap-northeast-1"))
case("dyn-profile-file", ["ls", "--dsn", "dynamodb://ap-northeast-1"], env={"AWS_ENDPOINT_URL": "http://localhost:18000", "AWS_PROFILE": "p", "AWS_SHARED_CREDENTIALS_FILE": "@D/creds"}, files={"creds": "[p]\naws_access_key_id = dummy\naws_secret_access_key = dummy\n"})
case("dyn-nocreds", ["ls", "--dsn", "dynamodb://ap-northeast-1"], env={"AWS_ENDPOINT_URL": "http://localhost:18000", "AWS_EC2_METADATA_DISABLED": "true"})
summary()
