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

## Adversarial verification (`verify_*`)

A second agent's cases, all front door vs Go (`run.py` for `verify_adv*.py.txt`, `FRONT=1
azcmp.py` for `verify_az_adv.py.txt`; adjust `P` / `H` / `K` paths at their top):

- Databases: load `verify_adv.sql.txt` and `verify_adv3.sql.txt` into the throwaway server
  with `sqlcmd -C -f 65001 -I` (QUOTED_IDENTIFIER on, for the spatial / XML indexes).
- Certificates for `verify_adv5` (all signed by `ca.pem` unless noted, SAN `localhost`,
  `127.0.0.1`): `wronghost` (SAN `other.test`), `cnonly` (CN `localhost`, no SAN), `wild`
  (`*.test`), `iponly`, `sha1` (SHA-1 signature), `rsa1024`, `expired` / `notyet` (2020-2021,
  2040-2041), `ecdsa` (P-256), `p384`, `ed` (Ed25519), `pss` (RSA-PSS key), `v1` / `selfv1`
  (self-signed v1 / v3), `inter.pem` (intermediate CA) with `leaf` (signed by it) and
  `leafchain.pem` (leaf + intermediate). `verify_az_adv` also uses `ecdsa-full.pem`,
  `server-pk8.pem` (PKCS#8 key), `server-enc.pem` (encrypted PKCS#8, password `pw`),
  `server-keyfirst.pem` and `leaf-full-chain.pem`; `ca.key.pem` is `ca.key` (not a
  certificate).
- `start_verify_fakes.sh.txt` starts the TLS fronts on 47530-47551 and 47560-47564
  (`fakesql.py` options `cert=`, `key=`, `tls12=1`, `tls13=1`, `seclevel0=1`), two NTLM fronts
  with a `ſtraße` password, and restarts `fakebrowser.py` with UTF-8 instance names.
- `verify_adv4` resets the MUST_CHANGE login before each program runs (`pre`): Go changes the
  password, so without the reset the second program sees a different server.
- `azcmp.py` collapses a repeated `Client-Request-Id` header: Go's user realm request sends
  one or two depending on map order (see the azidentity README); the Rust port sends one.
- Run Azure shards in parallel only with one `fakeentra.py` per shard (its own ports, log and
  scenario file), and make sure no program of an interrupted run is still talking to it.
