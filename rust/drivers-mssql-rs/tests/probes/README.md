# Differential harness (SQL Server and Azure AD)

Python scripts (renamed `.txt` so nothing in the repository runs or packages them) that
compare Go `./tbls` with the Rust front door / driver. Copy them to a scratch directory
`<S>/h` (strip `.txt`), with a PKI in `<S>/pki`; the case files hard-code
`/tmp/claude-0/s/471792556918/scratchpad/w7-mssql` as `<S>`: adjust `P` / `H` there.

1. PKI (`openssl`): `ca.pem`/`ca.key`, `other-ca.pem`, `server.pem`/`server.key` signed by
   `ca.pem` for `localhost`, `w7ms.test`, `127.0.0.1`, `::1` (also `server.der`,
   `server-full.pem` = cert + key), `entra.pem`/`entra.key` for `login.microsoftonline.com`,
   `localhost`, `127.0.0.1`.
2. A throwaway SQL Server 2019 (never the compose one):

       docker run -d --name w7-ms --memory 2g -e ACCEPT_EULA=Y \
         -e MSSQL_SA_PASSWORD=MSSQLServer-Passw0rd -p 47433:1433 -v <S>/msconf:/tlsconf:ro \
         mcr.microsoft.com/mssql/server:2019-latest \
         sh -c "cp /tlsconf/mssql.conf /var/opt/mssql/mssql.conf; exec /opt/mssql/bin/sqlservr"

   with `msconf/` holding `server.pem`, `server.key` and an `mssql.conf` with `tlscert`,
   `tlskey`, `tlsprotocols = 1.2`, `forceencryption = 0`; then load `coll.sql.txt` with
   `sqlcmd -C -f 65001` inside the container.
3. `start_fakes.sh` (from `<S>/h`): `fakesql.py` fronts on 47501-47512 and 47520
   (SQL passthrough, TLS required, NTLM v2 / NTLM2 session / v1, routing, TDS 8 strict,
   bad PRELOGIN replies, federated authentication), `fakebrowser.py` on UDP 127.0.0.1:1434
   (needs root), `fakeentra.py` (HTTPS on 47443, HTTP proxy on 47480).
4. `python3 run.py ms_cases.py.txt` (front door vs Go, `RUST_ANYTHING_FALLBACK_LOG` counts
   declines) and `python3 azcmp.py az_cases.py.txt` (the driver example vs Go, comparing
   output and every request the fakes logged; `FRONT=1` runs the front door instead of the
   example; `RS=<path>` picks the example binary).

`qcmp.py` / `az.py` run one URL by hand.
