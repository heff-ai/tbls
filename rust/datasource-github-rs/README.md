# datasource-github-rs

Rust port of tbls `datasource.AnalyzeGitHubContent` (the `github://owner/repo/path`
datasource) and the Go packages it runs: `github.com/k1LoW/ghfs` v1.6.0,
`github.com/k1LoW/go-github-client/v90` v90.0.24 (`factory.NewGithubClient`),
`github.com/cli/go-gh/v2` v2.12.2 (`pkg/auth`), and the parts of
`github.com/google/go-github/v90` v90.0.0 ghfs uses, over `crates/gohttp` (Go 1.27.3's
`net/http` client, `crypto/tls`, `crypto/x509`; pure Rust, ADR-011). The front door calls it
from `cmd-rs/src/source.rs` when `dsn.tls` is not set (with `dsn.tls`, `datasource-rs` gives
Go's `dsn.tls is not supported for this datasource`).

A separate crate rather than a module of `datasource-rs`: like `datasource-http-rs`, it needs
the network stack (`gohttp`, rustls) that `datasource-rs` (DSN parsing, used by every driver
crate) stays free of, and it carries its own Go-checked JSON decoding tables.

## What Go does, and what is reproduced

1. `SplitN(TrimPrefix(url, "github://"), "/", 3)`; not 3 parts: `invalid dsn: <url>`.
2. Credentials and endpoints (`src/auth.rs`): host = `GH_HOST` or `github.com`. For
   `github.com`, `*.github.com`, `*.ghe.com` and `github.localhost` (normalized) the token is
   `GH_TOKEN`, then `GITHUB_TOKEN`; for other hosts `GH_ENTERPRISE_TOKEN`, then
   `GITHUB_ENTERPRISE_TOKEN`. Endpoint: `https://<GH_HOST>/api/v3` when `GH_HOST` is not
   exactly `github.com`, else `GITHUB_API_URL` or `https://api.github.com`. No token:
   GitHub App authentication when `GITHUB_APP_ID` and `GITHUB_APP_PRIVATE_KEY` are set
   (below), else `no credentials found`. URL parse errors are Go's (`parse
   "https://a b/api/v3": invalid character " " in host name`).
3. The HTTP client (`src/client.rs`): `http.Transport{DialContext: 5s dialer,
   TLSHandshakeTimeout: 5s}` behind a round tripper that sets `Authorization: token <t>` on
   every request, including every redirect hop, in `http.Client{Timeout: 30s}`. That transport
   has no proxy (`HTTPS_PROXY` is ignored, as in Go), speaks HTTP/1.1 only and offers no ALPN
   (a custom dialer turns HTTP/2 off). Requests carry `Accept`, `User-Agent:
   go-github/v90.0.0`, `X-Github-Api-Version: 2022-11-28` (and gzip).
4. ghfs `New`: `GET repos/{o}/{r}` (the four preview media types in `Accept`), then
   `GetBranch(default_branch)` with `Transport.RoundTrip` (no redirects, no timeout, no rate
   tracking): any failure (status not 200, decode error, network error, `..` in the branch)
   means "empty repository", so the file is then not found. Then `GET
   git/trees/{sha}?recursive=1`: blob entries become a `fstest.MapFS` of path to SHA (mode
   parsed with `strconv.ParseUint(mode, 8, 32)`, Go's `*NumError` text on failure).
5. `ReadFile(path)`: `fs.ValidPath`, lookup, directories (synthesized) and missing files give
   `open <path>: file does not exist`; then `GET git/blobs/{sha}` and the content decoded:
   `base64` (Go's `StdEncoding`, `\r`/`\n` skipped, `illegal base64 data at input byte N`;
   null content: `malformed response: base64 encoding of null content`), `""` (raw), other:
   `unsupported content encoding: X`. Then `json.NewDecoder(...).Decode(s)` and `s.Repair()`
   (schema-rs).
6. go-github's `NewRequest` (`path must not contain '..' due to auth vulnerability issue`,
   relative URL parse errors, base URL resolution), `bareDo` (the primary rate-limit pre-check
   `API rate limit of N still exceeded until <time>, not making remote request. [rate reset in
   ..]` per category, `*url.Error` URLs with `token`/`access_token`/`client_secret` redacted)
   and `CheckResponse`: `ErrorResponse` (`GET <url>: 404 Not Found []`, `%+v` of the errors),
   `TwoFactorAuthError`, `RateLimitError` (`[rate reset in 59m59s]`, `[rate limit was reset
   -16s ago]` for a missing reset), `AbuseRateLimitError` (`[retry after 1m0s]` from
   `Retry-After` or `X-RateLimit-Reset`), `RedirectionError` (3xx without `Location`:
   `location <nil>`), `AcceptedError` (202). Error bodies that do not unmarshal into
   `ErrorResponse` reset it (empty message), as in Go.
7. Response decoding (`src/godecode.rs`, adapted from `drivers-bq-rs/src/gojson.rs`): Go
   1.27's `encoding/json` (v1 API on json/v2) into `**Repository`, `**Branch`, `**Tree`,
   `**Blob` and `*ErrorResponse` (type table `src/gotypes.rs` generated from a `reflect` dump):
   type errors with Go's paths (`json: cannot unmarshal number into Go struct field
   .default_branch of type string`), case-insensitive member matching, duplicate keys, `null`
   semantics, first-error-wins, `github.Timestamp` and `github.Error`'s own `UnmarshalJSON`.
   Syntax errors as `json.Decoder` reports them on a stream (same rules as
   `datasource-http-rs`).

## What happens where the port used to decline (wave 11: nothing falls back to Go)

- gh configuration files in full YAML (`src/ghyaml.rs`): go-gh's `yamlmap` over yaml.v3 is
  reproduced with a vendored, patched pure-Rust port of libyaml (`vendor/libyaml-safer`,
  libyaml-safer 0.3.0, MIT; the patches marked `[tbls]` give it yaml.v3's two-token lookahead,
  lazy simple-key checks, tag URIs with `,[]`, no `found unexpected ':'` error, and no panics
  at the end of the input). Sequences, anchors and aliases (an alias node's value is its
  anchor name, as in a `yaml.Node`), flow collections, block scalars, tags, quoted scalars
  with escapes, duplicate keys (the first wins), documents (the first is read), `~` (its text
  `~`). Invalid YAML or a root that is not a mapping leaves go-gh without a configuration.
  Proof: `ghyaml::tests::corpus_matches_yaml_v3` (1,561 documents, yaml.v3 v3.0.1 via
  `tests/probes/ghyaml_probe.go.txt`), plus 4,500 more (seeds 2-4) and 30,000 random small
  documents checked in scratch: 29,997 identical; the 3 others are an empty flow collection
  followed by more text on its line (`{}a: b`), which Go reads as an empty mapping and the
  port as invalid YAML: both mean "no hosts", so the token and host are the same.
- GitHub App authentication (`src/app.rs`): go-github-client's `newHTTPClientUsingGitHubApp`
  and ghinstallation v2.19.0: `repairKey`, the RSA key (PKCS#1/PKCS#8 PEM, parsed and checked
  as Go's x509 by `crates/gcpauth`), the installation from `GITHUB_APP_INSTALLATION_ID` or
  `GET repos/{owner}/{repo}/installation` (owner-only DSNs: the `app/installations` pages and
  `account.login`) with an RS256 app JWT (`iss`, `iat` = now - 30 s, `exp` = `iat` + 2 min),
  any failure up to there `no credentials found`; then every request through
  `http.DefaultTransport` (proxy, HTTP/2) with `Authorization: token <installation token>`
  from `POST app/installations/{id}/access_tokens`, refreshed a minute before `expires_at`,
  with ghinstallation's error texts. Not type-checked (documented): the token response's
  `permissions` / `repositories` and an installation's members other than `id` and
  `account.login`.
- The client's 30 s timeout: still waiting for headers, Go's `Get "<url>": context deadline
  exceeded (Client.Timeout exceeded while awaiting headers)`; while reading a body, the
  decoder gets `context deadline exceeded (Client.Timeout or context cancellation while
  reading body)` (`CheckResponse` then has no error body). `GetBranch`'s round trip has no
  timeout in Go and none here.
- URL user info (base URL or redirect target): accepted; the token round tripper's
  `Authorization` wins over the basic auth `http.Client` would add, `*url.Error` URLs show the
  password as `***`, `Referer` drops the user info, API errors show the URL as Go does.
- `null` tree or blob responses: Go panics (nil dereference): first line, exit 2 (D7).
- `github.Timestamp` strings: Go's `time.Parse` with the quoted RFC 3339 layout and its error
  texts (`tbls_expr::gotime`), returned as is.
- Tree entries with `fs.ModeDir` or `fs.ModeSymlink`: `fstest.MapFS` (Go 1.27.3): a directory
  entry is not a file (`open <path>: file does not exist`), symlinks are followed (their data
  is the blob SHA: a relative target from the link's directory; absolute targets fail; a
  cycle is Go's stack overflow, D7).
- The rate-limit pre-check message in any `time.Local` (`TZ`, `/etc/localtime`, Go's
  embedded tzdata; zone abbreviations) and for any year (`Time.String` via
  `tbls_expr::gotime`).
- JSON syntax errors whose text depends on network read sizes, and a body failing right
  after a complete value: as for a whole-body read (deterministic; Go's text varies with
  read sizes); a number at the very end still needs one more byte (Go then reports the read
  error).
- A `gh auth token` output that is not UTF-8 (never one gh prints): its invalid bytes are
  sent as U+FFFD in the header (Go sends them raw).
- `GH_HOST` with non-ASCII letters: Go's `strings.ToLower` tables.
- Unrecognized `*url.Error` texts are printed unchanged (none are expected).
- What `gohttp` or `goexec` report as `Unsupported` is passed on unchanged (those crates'
  own closure).

## `gh auth token` (ADR-020 item 5)

With no token in the environment, go-gh's `TokenForHost` runs the user's GitHub CLI:
`GH_PATH`, else `safeexec.LookPath("gh")` (a match in a relative `PATH` entry is kept; a bare
name is looked up again by `exec.Command`, where Go's `ErrDot` makes it fail), as
`exec.Command(gh, "auth", "token", "--secure-storage", "--hostname", <host>).Output()`
(`crates/goexec`: no shell, stdin `/dev/null`, stderr captured and dropped, the environment
inherited in order). Its stdout, `strings.TrimSpace`d, is the token; any failure (not found,
not executable, non-zero exit, signal) means no token (`no credentials found`). The token is
only used for the `Authorization` header. `gen_cases_ghauth.py` proves argv, fds, cwd,
environment, the header sent, PATH lookups and failures against Go.

Before that, go-gh's `config.Read` (`src/auth.rs` `read_gh_config`, `src/ghyaml.rs`): the
`config.yml` mapping with a non-empty `hosts.yml` appended under `hosts` (a file that cannot
be read other than a missing one leaves no configuration), `DefaultHost` = `GH_HOST`, else the
only key of `hosts` when there is exactly one, else `github.com`, and `TokenForHost` takes
`hosts.<normalized host>.oauth_token` (the node's `Value`: a scalar's text, "" for a
mapping or sequence, the anchor name for an alias) after the environment tokens and before
`gh`. The YAML is all of YAML as yaml.v3 reads it (see above); `%AppData%\GitHub CLI` is the
default directory on windows.

## Proof (differential against Go; Go 1.27.3, the reference `./tbls`)

| test | oracle | cases | identical | declined | different |
|---|---|---:|---:|---:|---:|
| `tests/probes/e2e.py` (front door vs `./tbls`, scripted fake API) | `fakegh.go.txt` | 167 | 156 | 11 | 0 |
| same, `gen_cases_adversarial.py` (independent verification pass) | `fakegh.go.txt` | 179 | 172 | 7 | 0 |
| same, `gen_cases_ghauth.py` (`gh auth token` and gh config files, ADR-020 item 5, 2026-12-11; incl. the verification pass's adversarial cases) | `fakegh.go.txt` + fake `gh` | 70 | 67 | 3 | 0 |
| `tests/json_corpus.rs` (committed) | `jsoncheck.go.txt` (go-github v90 decoding) | 1,500 | 1,493 | 7 | 0 |
| same, seeds 2-5 in scratch | `jsoncheck.go.txt` | 20,000 | 19,823 | 177 | 0 |
| `tests/b64_corpus.rs` | `b64check.go.txt` (`base64.StdEncoding`) | 3,000 | 3,000 | 0 | 0 |

The end-to-end cases (`tests/probes/gen_cases.py`; per-case verdicts, Go's exit status and
output in `tests/fixtures/e2e_results.json`) run `out -t json` (and `doc`, `ls`, `diff`) through the
real front door (`rust/app/target/debug/tbls` with `RUST_ANYTHING_FALLBACK_LOG`, so a decline is
counted as declined) and Go `./tbls`, each against a fresh `fakegh`: an HTTPS (test CA via
`SSL_CERT_FILE`) and plain-HTTP fake GitHub API reached through `GITHUB_API_URL` or `GH_HOST`
(go-github-client's transport ignores `HTTPS_PROXY`, so no MITM proxy is needed or used).
Compared: stdout, stderr, exit status, `doc` output files and every request the fake received
(scheme, method, URI, `Host`, protocol, ALPN, all headers including `Authorization`). They
cover: success (root and nested `schema.json`, plain HTTP, `GITHUB_API_URL` with and without
path/slash, enterprise `GH_HOST` by name and IP with both enterprise token variables, token
precedence, `HTTPS_PROXY` ignored, gzip, escaped branch names, same-host and cross-host
redirects with the token on every hop, `doc`/`ls`), the empty-repository paths of
`GetBranch`, file system lookups, blob encodings, every API error type above, rate-limit
pre-checks, JSON syntax/type errors, network errors (refused, reset, garbage, TLS to a plain
port, unknown CA, DNS failure, truncated bodies), configuration errors, and two live requests
to `api.github.com` with a dummy token (`401 Bad credentials`, identical). Time-dependent
parts (`[rate reset in ..]`, `until <time>` for resets relative to now) are normalized in the
cases that use them; fixed resets are compared exactly.

The adversarial cases (`tests/probes/gen_cases_adversarial.py`) add: gh config paths joined and
cleaned lexically as `filepath.Join` does (`GH_CONFIG_DIR=<dir>/missing/..`, relative
`XDG_CONFIG_HOME`, empty `HOME`), `exec.LookPath` details (`PATH` empty: no `./gh`), `GH_HOST`
shapes (upper case, trailing slash, query, fragment, empty or bad port, IPv6, tenancy),
`GITHUB_API_URL` shapes (fragment, `?`, `%20`, `%2F`, upper-case scheme, raw space, `..`,
IPv6, opaque, control characters), tokens with newlines, UTF-8 or tabs, DSN shapes (empty
owner or repo, `?`/`#`/`%` in names, leading slash, `.`, Unicode and spaces), tree modes
(irregular and pipe bits, `+`, `_`, out of range), blob contents (upper-case encoding, spaces,
CRLF, missing padding, trailing JSON, BOM, `Repair` errors, null content), raw HTTP responses
(bad Content-Length, status 999, HTTP/1.0, bad gzip, truncated chunks, 1xx), API errors
(1 MiB bodies, `errors` as an object, `block: null`, 308/303/10-hop redirects, redacted
`access_token`/`client_secret`), rate-limit header shapes, bodies that stall after the JSON
value (on every request, including `GetBranch`), and connection reuse (Go's transport retries
an idempotent request once when a reused connection is closed before the response).

Re-run (outside the repository; Go module as in `drivers-bq-rs/tests/probes/README.md`):

```sh
P=/tmp/ghprobe; mkdir -p $P/go/{fakegh,jsoncheck,b64check,typegen}
sed 's#^module github.com/k1LoW/tbls#module ghprobe#' /home/user/tbls/go.mod > $P/go/go.mod
printf '\nrequire github.com/k1LoW/tbls v0.0.0\n\nreplace github.com/k1LoW/tbls => /home/user/tbls\n' >> $P/go/go.mod
cp /home/user/tbls/go.sum $P/go/
for n in fakegh jsoncheck b64check typegen; do cp tests/probes/$n.go.txt $P/go/$n/main.go; done
(cd $P/go && for n in fakegh jsoncheck b64check; do GOFLAGS=-mod=mod go build -o ../$n ./$n; done)
(cd $P/go && GOFLAGS=-mod=mod go run ./typegen) > tests/fixtures/gotypes.json && python3 tests/probes/gen_types.py
python3 tests/probes/gen_cases.py > $P/cases.json
python3 tests/probes/e2e.py $P/fakegh $P/cases.json $P/results.json -j 6
python3 tests/probes/gen_cases_adversarial.py > $P/adv.json   # tests/fixtures/e2e_results_adversarial.json
python3 tests/probes/e2e.py $P/fakegh $P/adv.json $P/adv_results.json -j 6
python3 tests/probes/gen_corpus.py 1 1500 > tests/fixtures/json_corpus.jsonl
$P/jsoncheck < tests/fixtures/json_corpus.jsonl > tests/fixtures/json_corpus_go.jsonl
GH_JSON_CORPUS=<corpus>:<go output> cargo test --test json_corpus   # other seeds
```

## Needs live-account verification (real api.github.com / GitHub Enterprise)

Only error paths were exercised live (a dummy token; no user token was sent). With a real
token, against `api.github.com`:

- A successful read of a public and a private repository's `schema.json` (default branch,
  nested path), compared with Go (`out -t json`, `doc`).
- A renamed repository (301 to `/repositories/<id>`) and a repository with a non-default
  default branch name needing escaping.
- A large file (> 1 MB blobs use the same API; base64 with line breaks) and a truncated tree
  (`truncated: true` for very large repositories: ghfs does not page, nor does the port).
- Real rate-limit responses (primary 403/429 with `X-RateLimit-*`, secondary with
  `Retry-After`) and an expired or under-scoped token (`401`/`403`/`404`).
- GitHub Enterprise Server (`GH_HOST`, `GH_ENTERPRISE_TOKEN`) and a `*.ghe.com` tenancy host.
- HTTP/2 is not involved (the transport disables it); real servers' TLS (ECDSA/RSA chains,
  session tickets) goes through gohttp's verifier with the system roots.
