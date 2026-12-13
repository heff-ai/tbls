# tlskit

A native, sans-I/O TLS and DTLS library in Rust: the caller moves octets, supplies the time and the randomness, and
decides trust through an `Authenticator` it implements. The core crate is `no_std` with `alloc`, forbids `unsafe`, and has no
dependency of any kind (a test checks the manifest). It sits in a Cargo workspace with first-party member crates for the operating
system entropy, a clock and blocking socket drivers (`tlskit-io`), the adapter over the first-party `pemkit` and `x509kit` (`tlskit-pki`: private keys, certificate keys, pins, a display summary) and a command line (`tlskit-cli`); none has a third-party dependency. The core parses no X.509. The member crates need sibling checkouts of `pemkit` and `x509kit` beside this repository, and `berkit` too because their manifests name it (`docs/notes/workspace.md`).

## Status

`ROADMAP.md` is the authority: every obligation with its test and whether it is `[ok]` or `[open]`. This section
summarises it; if they disagree, the matrix is right.

**Built and tested**

- Clients: TLS 1.3 (`tls13`), TLS 1.2 with ECDHE and AEAD suites, CBC-HMAC opt-in (`tls12`, `tls12_msg`), and one front
  end that offers both and continues as the server chooses (`tls`). Session resumption in both engines (`resume`), the
  keying material exporter and channel bindings (`exporter`), KeyUpdate, HelloRetryRequest, the extended main secret
  policy, deferred authentication verdicts, one-record-per-write, and the RFC 8448 traces byte for byte.
- Record layer for TLS 1.2, TLS 1.3 and DTLS 1.2 records with a replay window (`record`).
- Primitives: `hash`, `sha1`, `sha2`, `hmac`, `hkdf`, `prf`, `ct`, `aes`, `cbc`, `gcm`, `chacha`, `aead`, `bignum`,
  `rsa` (verify; PKCS#1 v1.5 encryption and decryption only for the flagged RSA key exchange), `x25519`, `ffdhe`, `p256`, `p384`, `p521`,
  `ecdsa`, and `sigverify` (the signature check an `Authenticator` calls). Support: `wire`, `error`, `auth`.
- Server roles, as **test peers** and not hardened for internet exposure: `tls13_server`, `tls12_server`, with resumption (`tls13_server_resume`, `tls12_server_resume`).
- **Deprecated, opt-in only:** a TLS 1.0 and TLS 1.1 client (`tls10`, with `md5`; RFC 8996 says MUST NOT be used, decision D12) that no default path reaches: `tls::Config::legacy_tls` is `Refused` unless the caller opts in, and a connection that does negotiate one reports `Event::LegacyProtocol` first. Its test-peer server is `tls10_server`.
- DTLS 1.2 client (`dtls`): one datagram in, datagrams out, the caller's clock on every call, retransmission by
  deadline, over its parts `dtls_frag` (handshake framing and reassembly), `dtls_cookie` (the cookie exchange) and
  `dtls_timer` (the retransmission state machine, clock-free). AEAD ECDHE suites only; no resumption.

**Backlog** (the `[open]` rows of `ROADMAP.md`; the 28 open when this was written)

- DTLS 1.3 beyond the record layer (handshake framing, flights and ACKs, the engines, KeyUpdate, Connection IDs, RFC 9853).
- DTLS 1.2 refinements: Connection ID (RFC 9146), path-MTU back-off on the server, a caller-side association table.
- Extensions: raw public keys, `signature_algorithms_cert`, certificate status (`status_request`), `max_fragment_length`.
- Servers: a combined TLS 1.3 and TLS 1.2 server, TLS 1.2 client authentication (both roles, rows still open), a server that requires `server_name`.
- Legacy TLS 1.0 and 1.1 extras (3DES, session-id resumption, client certificates, exporters).
- The compiled-code check of the secret operations and the standing timing measurements (D6).

The DTLS 1.2 client and the test-peer server with their lossy-channel loopback are built.

**Not provided, by design:** X.509 (certificate parsing and validation belong to the caller's `Authenticator`), I/O,
randomness, a clock, renegotiation, TLS 1.0 and 1.1, DTLS 1.0 and 1.3 (0-RTT early data and externally provisioned PSKs are built and off unless the caller opts in, `docs/notes/psk-early.md`). Interoperability was checked once, by hand, on loopback against OpenSSL 3.5, Python's ssl, Windows Schannel (.NET `SslStream`) and curl (`docs/notes/interop.md`); that harness is not part of the test suite, which still tests against the specifications and against itself.

`docs/usage.md` shows how to drive a client, with examples that `cargo test` compiles and runs. `PLAN.md` holds the
design and the ladder, `docs/layout.md` the module map and the notes list, `docs/integration.md` what `rdpkit` asks of
the library.

The crate is not published (`publish = false`, the name is not cleared: `ROADMAP.md` D1) and nothing in this repository publishes it; `docs/publishing.md` and `docs/notes/packaging.md` say what a release needs.

## Usage

Add `tlskit` (the sans-I/O core), and for sockets and entropy `tlskit-io`. The core moves no octets: you feed it what the socket read and write what it queued.

```rust
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::tls::{Client, Config, Random, RandomError};
use tlskit::Alert;

/// A counter, NOT entropy: a real caller draws from the operating system (`tlskit-io` has `OsRandom`).
struct Counter(u8);
impl Random for Counter {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for b in out {
            self.0 = self.0.wrapping_mul(37).wrapping_add(11);
            *b = self.0;
        }
        Ok(())
    }
}

/// Trust is the caller's decision, made here. This one refuses every server.
struct RefuseAll;
impl Authenticator for RefuseAll {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Reject(Alert::BadCertificate)
    }
}

fn main() -> tlskit::Result<()> {
    let config = Config::builder().build().expect("the default configuration is valid");
    let mut client = Client::new(config, Box::new(Counter(1)), RefuseAll)?;
    // Octets for the socket: the ClientHello, one TLS record (content type 22, handshake).
    let hello = client.take_output();
    assert_eq!(hello[0], 22);
    // Octets from the socket go in through `handle_input`; events (`poll_event`) come out. The whole loop,
    // with a server, resumption, DTLS and the Authenticator contract, is in docs/usage.md.
    Ok(())
}
```

`docs/usage.md` has the complete, tested walk-through (the call pattern, randomness and time, the `Authenticator` contract, resumption, the exporter, DTLS). For a TCP connection see `tlskit-io`; to read a private key or pin a certificate see `tlskit-pki`; for a ready-made tool see the `tlskit` command line below.

## Off by default (opt-in)

These are built, tested and **off**. A default `Config`, the facade, the command line and every default feature set leave them off; each needs an explicit call or flag, and none is reached by accident.

| Feature | Why it is off | How to turn it on |
|---|---|---|
| TLS 1.3 0-RTT early data (D23) | the data is replayable by nature; a client offers it only with `PskConfig::early_data` and a ticket that allows it, a server only with an `EarlyDataPolicy` | library only; the command line never offers or accepts it (`connect --json` reports `"early_data":"not_offered"`) |
| Externally provisioned PSKs (`psk_ke`) | trust comes from a secret agreed out of band | `tls13::PskConfig` (library only) |
| TLS 1.0 and TLS 1.1 | RFC 8996 says MUST NOT be used | `tls::Config::legacy_tls` / `ConfigBuilder::with_legacy_tls`; CLI `--legacy-tls 1.0\|1.1` (a warning is printed) |
| An RSA PKCS#1 v1.5 signature whose DigestInfo lacks the NULL parameters | RFC 5246 section 4.7 says to accept it, the default refuses it (D23) | `rsa::RsaVerifyPolicy::AcceptMissingNullParameters`; CLI `--allow-missing-digest-null` |
| CBC-HMAC suites, finite-field groups, `secp521r1` | not in the default lists | `ConfigBuilder::suites` / `groups`; CLI `--suites`, `--groups` |

There is no Cargo feature in any crate of the workspace: nothing is selected at build time, so no default feature set can switch one on.

## Compliance and evidence

`docs/compliance/README.md` and its tab-separated matrices (RFC 9846, RFC 5246 and the documents that update it, RFC 6347, RFC 9147) list every normative statement with its status and the test that would fail on a regression; `tests/compliance_sync.rs` keeps them honest. `ROADMAP.md` counts the obligations (289 `[ok]`, 28 `[open]` when this was written; the matrix is right if this number is not). The RFC 8448 example traces pass byte for byte and the published vectors of the primitives (NIST, RFC, Wycheproof) are tests.

**Interoperability evidence, honestly:** there is no third-party peer in the test suite. The crate is tested against the specifications and against its own client and server roles. The one-off hand runs on loopback against OpenSSL 3.5, Python's `ssl`, Windows Schannel (.NET `SslStream`) and curl are recorded in `docs/notes/interop.md`; they show agreement with one other implementation each, are not repeatable from `cargo test`, and are not a conformance certificate. The servers (`tls13_server`, `tls12_server`, `dtls_server`, `tlskit listen`) are test peers, not hardened for the internet. No third-party audit has been done.

## Security

Report a vulnerability privately to the maintainers through the repository's GitHub security advisories (`SECURITY.md`); do not open a public issue for it. In scope: a flaw in the record layer, the handshake engines, the primitives, the `Authenticator` contract, or a panic or unbounded allocation reachable from peer-controlled input. Out of scope: the test-peer servers used as an internet-facing service, certificate path validation (the crate does none: `tlskit-pki` is display-only and pins, D3), and side channels beyond what D6 promises (secret-dependent work is written constant-time at the level of the source and of the operation trace, with no hardware, compiler or microarchitectural guarantee and no third-party audit).

## Command line

`cargo build --workspace` builds `tlskit` (workspace member `tlskit-cli`): `connect`, `listen` (alias `serve`), `dtls connect|listen`, `probe`,
`inspect` and `cert`, with a readable report, `--json`, pinned or `--insecure` trust (no trust store yet), `--keylog`,
`--session-file`, and fixed exit codes. `tlskit help <command>` prints the help of one command.

```text
tlskit connect example.org:443 --pin spki-sha256:9f2c...      # handshake report on stderr, data on stdout
tlskit connect lab:4433 --insecure --json                     # one JSON object per line, last line is the result
tlskit listen 4433 --cert chain.pem --key key.pem             # a test peer, lab use only (alias: serve)
tlskit probe lab:4433                                         # which versions, suites, groups the server accepts
tlskit inspect capture.hex                                    # decode a captured record stream
tlskit cert chain.pem                                         # subject, validity, names, fingerprints, the --pin text
```

Exit codes: 0 ok, 1 handshake or peer failure, 2 usage, 3 trust failure, 4 I/O or timeout, 5 closed without `close_notify`. Keys and passwords are never taken from the command line (a key is read from the file `--key` names). `docs/cli.md` is the reference with every command's flags, exit codes and examples; `docs/notes/cli.md` the design and the evidence.

## Modules

| Layer | Modules |
|---|---|
| Hashes and MACs | `hash`, `sha1`, `sha2`, `hmac`, `hkdf`, `prf`, `md5` (TLS 1.0 and 1.1 only) |
| Symmetric ciphers | `aes`, `cbc`, `gcm`, `chacha`, `aead` |
| Public key | `bignum`, `rsa`, `x25519`, `ffdhe`, `p256`, `p384`, `p521`, `ecdsa`, `sigverify` |
| Support | `ct`, `error`, `wire` |
| Record layer | `record` |
| Client front end | `tls` |
| Handshake engines | `tls13`, `tls12`, `tls12_msg`, `tls10` (deprecated TLS 1.0 and 1.1 client, opt-in) |
| Server test peers | `tls13_server`, `tls12_server`, `tls13_server_resume`, `tls12_server_resume`, `dtls_server`, `tls10_server`, `signer` |
| DTLS 1.2 | `dtls` (client), `dtls_server` (test peer), `dtls_frag`, `dtls_cookie`, `dtls_timer` |
| DTLS 1.3 | `dtls13` (record layer only) |
| Policy and extras | `auth`, `resume`, `exporter` |

## Develop

Run from this directory; all must pass:

```text
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                                 # includes the doctests of docs/usage.md and this file
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo build --workspace
```

Also checked in CI:

```text
cargo +1.85 build --workspace && cargo +1.85 test --workspace   # minimum supported Rust version
cargo build -p tlskit --lib --target thumbv7em-none-eabi        # the core, with no operating system, so no `std`
cargo test --release --test ec_x25519 rfc7748_5_2_iterated_1000000   # skipped in debug builds
```

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing and the rules: `CONTRIBUTING.md` and
`AGENTS.md`.
