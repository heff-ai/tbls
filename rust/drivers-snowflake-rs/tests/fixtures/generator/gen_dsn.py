import itertools, json, random
random.seed(7)
users = ['', 'u@', 'u:p@', 'user%40x:p%2Fw@', ':p@', 'u:@', 'u:p:q@', 'a@b@']
hosts = ['acct', 'acct.us-east-1', 'acct.us-west-2', 'org-acct', 'org-acct.global', 'acct.cn-north-1', 'acct.eu-west-1.aws',
         'acct.snowflakecomputing.com', 'acct.us-east-1.snowflakecomputing.com', 'org-acct.global.snowflakecomputing.com',
         'acct.privatelink.snowflakecomputing.com', 'localhost:8080', 'localhost', '127.0.0.1:443', 'host:abc', 'host:', ':8080', '',
         'ACCT.Snowflakecomputing.COM', 'acct.snowflakecomputing.cn', 'https://acct', 'acct x', 'acct_1', 'snowflakecomputing.com']
paths = ['', '/db', '/db/sch', '/db/sch/extra', '/', '//', '/db%20x/sch%2Fy', '/db/']
queries = ['', '?account=other', '?region=us-east-1', '?account=a.b&region=eu', '?warehouse=w&role=r%20x', '?protocol=http&port=1',
           '?authenticator=oauth&token=t', '?authenticator=snowflake_jwt', '?authenticator=externalbrowser', '?authenticator=https%3A%2F%2Fokta.example.com',
           '?authenticator=http%3A%2F%2Fokta', '?authenticator=', '?loginTimeout=5&requestTimeout=7&jwtTimeout=9&clientTimeout=11&jwtClientTimeout=3',
           '?maxRetryCount=2', '?maxRetryCount=-1', '?validateDefaultParameters=false', '?validateDefaultParameters=TRUE', '?ocspFailOpen=false',
           '?disableOCSPChecks=true', '?QUERY_TAG=x&TIMEZONE=UTC', '?a%20b=c%20d', '?noeq&x=1', '?x=1?y=2', '?database=d2&schema=s2', '?passcode=123&passcodeInPassword=true',
           '?application=myapp', '?serverSessionKeepAlive=true', '?includeRetryReason=false', '?disableQueryContextCache=1', '?clientRequestMfaToken=false',
           '?clientStoreTemporaryCredential=t', '?token=abc&tokenFilePath=/x', '?account=', '?region=', '?region=us-west-2', '?account=acct.us-west-2',
           '?proxyHost=p&proxyPort=8080', '?proxyPort=x', '?proxyPort=x&a=b', '?crlAllowCertificatesWithoutCrlURL=x', '?singleAuthenticationPrompt=maybe',
           '?loginTimeout=x', '?authenticator=PROGRAMMATIC_ACCESS_TOKEN', '?authenticator=PROGRAMMATIC_ACCESS_TOKEN&token=x', '?authenticator=OAUTH_AUTHORIZATION_CODE&oauthClientId=a&oauthClientSecret=b',
           '?workloadIdentityHost=h&workloadIdentityProvider=gcp', '?account=%zz', '?role=%zz', '?account=my_acct-1&region=ap-southeast-2']
seen = []
for u, h, p, q in itertools.product(users, hosts, paths, queries):
    seen.append(u + h + p + q)
random.shuffle(seen)
corpus = sorted(set(seen[:2500] + [u + 'acct' + p + q for u in users for p in paths for q in queries[:5]]))
open('/home/user/tbls/rust/drivers-snowflake-rs/tests/fixtures/dsn/corpus.json', 'w').write(json.dumps(corpus, indent=0) + '\n')
print(len(corpus))
