# Driving tlskit

How a caller uses the client engines. Every code block below is compiled and run by `cargo test --doc`
(`src/lib.rs` includes this file under `cfg(doctest)`), so an example that stops matching the API fails the build.
What is built and what is not is decided by `ROADMAP.md`; this file only describes the call pattern.

There are four client types. The three stream clients share one shape; the DTLS client has its own (section 8):

| Type | Use it for |
|---|---|
| `tlskit::tls::Client` | The front end: offers TLS 1.3 and TLS 1.2 in one `ClientHello` and continues as whichever the server picks. One validated `tls::Config`, one fallible `tls::Random`. |
| `tlskit::tls13::Client` | TLS 1.3 only, with the engine's own `tls13::Config` and `ClientInputs` (the randomness you draw yourself). Also has resumption and the exporter. |
| `tlskit::tls12::Client` | TLS 1.2 only, with `tls12::Config` and an infallible `tls12::Random`. Also has resumption and the exporter. |
| `tlskit::dtls::Client` | DTLS 1.2 over datagrams (section 8): a different call pattern, with the time passed on every call. |

Each is **sans-I/O**: it owns no socket, no clock and no entropy source. Your code moves octets.

## 1. The call pattern

```text
let mut c = Client::new(config, random, authenticator)?;   // queues the ClientHello
loop {
    socket.write_all(&c.take_output());                    // whatever is queued, possibly nothing
    while let Some(event) = c.poll_event() { ... }         // handshake done, data, alerts, close
    c.handle_input(&socket.read()?)?;                      // any slicing, down to one octet
}
c.send_application_data(b"...")?;                          // after HandshakeComplete
socket.write_all(&c.take_output());
c.close()?;                                                // close_notify
```

`take_output` returns every octet queued since the last call. After any call that can queue something
(`new`, `handle_input`, `send_application_data`, `close`, `resolve_authentication`, `abort_with_alert`) take the output
and send it before you wait for more input. A fatal error is returned from `handle_input` as an `Error`; if an alert
is to be sent it is already in `take_output`, so send it and then drop the connection.

The example below runs a whole TLS 1.3 handshake in memory against the crate's own test-peer server
(`tls13::Server`, "not hardened for internet exposure"), moves application data both ways and closes. The
`DemoRandom` is **not** a random source: it is a counter, there to keep the example short and deterministic. The
`Pinned` authenticator is a real one (section 3): it verifies the server's signature against a key it already knows.

```rust
use tlskit::auth::{Authenticator, ServerAuth, SignatureScheme, Verdict};
use tlskit::hash::Hash;
use tlskit::sha2::Sha256;
use tlskit::sigverify::{self, ProtocolVersion, PublicKeyMaterial};
use tlskit::tls::{Client, Config, Event, Random, RandomError};
use tlskit::tls13::{Event as ServerEvent, Server, ServerConfig, ServerInputs, Signer};
use tlskit::{Alert, Error, ecdsa, p256};

/// A counter, not entropy. A real caller draws from the operating system.
struct DemoRandom(u8);
impl Random for DemoRandom {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for b in out {
            self.0 = self.0.wrapping_mul(37).wrapping_add(11);
            *b = self.0;
        }
        Ok(())
    }
}

/// Trust by pinning: accept exactly the server that proves possession of this P-256 key.
struct Pinned([u8; 65]);
impl Authenticator for Pinned {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        let key = PublicKeyMaterial::Ec(&self.0);
        match sigverify::verify(a.scheme, &key, a.signed_content, a.signature, ProtocolVersion::Tls13) {
            Ok(()) => Verdict::Accept,
            Err(Error::Alert(alert)) => Verdict::Reject(alert),
            Err(_) => Verdict::Reject(Alert::HandshakeFailure),
        }
    }
}

/// The test peer's signing key; the crate has no certificate code, so the chain is opaque octets.
struct DemoSigner(p256::SecretKey);
impl Signer for DemoSigner {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    }
    fn sign(&mut self, content: &[u8]) -> tlskit::Result<Vec<u8>> {
        let digest = Sha256::digest(content);
        let sig = ecdsa::p256::sign_with_nonce(&self.0, digest.as_bytes(), &[0x33; 32])?;
        ecdsa::p256::encode_der(&sig)
    }
}

fn main() -> tlskit::Result<()> {
    let key = p256::SecretKey::from_random_octets(&[0x42; 32])?;
    let pinned = Pinned(key.public_key().to_sec1_uncompressed());

    let config = Config::builder().build().expect("the default configuration is valid");
    let mut client = Client::new(config, Box::new(DemoRandom(1)), pinned)?;

    let server_config = ServerConfig {
        certificate_chain: vec![vec![0x30, 0x03, 0x02, 0x01, 0x05]],
        ..ServerConfig::default()
    };
    let inputs = ServerInputs {
        random: [0x5a; 32],
        x25519_secret: Some([0x21; 32]),
        p256_secret: Some([0x22; 32]),
        p384_secret: Some([0x23; 48]),
    };
    let mut server = Server::new(server_config, inputs, DemoSigner(key))?;

    // Move octets until both sides are quiet. Your loop reads and writes a socket instead.
    let pump = |c: &mut Client<Pinned>, s: &mut Server<DemoSigner>| -> tlskit::Result<()> {
        loop {
            let to_server = c.take_output();
            let to_client = s.take_output();
            if to_server.is_empty() && to_client.is_empty() {
                return Ok(());
            }
            s.handle_input(&to_server)?;
            c.handle_input(&to_client)?;
        }
    };
    pump(&mut client, &mut server)?;

    assert_eq!(client.poll_event(), Some(Event::HandshakeComplete));
    assert!(client.is_established() && server.is_connected());

    client.send_application_data(b"ping")?;
    pump(&mut client, &mut server)?;
    assert_eq!(server.poll_event(), Some(ServerEvent::HandshakeComplete));
    assert_eq!(server.poll_event(), Some(ServerEvent::ApplicationData(b"ping".to_vec())));

    server.send_application_data(b"pong")?;
    pump(&mut client, &mut server)?;
    assert_eq!(client.poll_event(), Some(Event::ApplicationData(b"pong".to_vec())));

    client.close()?;
    pump(&mut client, &mut server)?;
    assert_eq!(server.poll_event(), Some(ServerEvent::PeerClosed));
    Ok(())
}
```

Things the example shows that hold for every client:

* The first output exists right after `new`: the `ClientHello` is already queued.
* `HandshakeComplete` is the only signal that application data may be sent. Before it, `send_application_data` is an
  `Error::Invalid`.
* Events are polled, not called back. `tls::Event` is `HandshakeComplete`, `ApplicationData(Vec<u8>)`, `PeerClosed`,
  `AlertReceived(Alert)`, `AuthenticationNeeded`, `TruncatedClose` and `AlertSent(Alert)`. `tls12::Event` has `Closed`
  where the others have `PeerClosed`. `Debug` of an event shows only the length of application data.
* `is_established`, `is_closed` (and on `tls13::Client` `is_connected`, `is_dead`) answer from state, for a caller that
  does not want to track events.

## 2. Randomness and time

There is no entropy source in the crate and no clock; the caller supplies both.

* **Randomness.** The one contract is `tls::Random`: `fill(&mut self, out: &mut [u8]) -> Result<(), RandomError>`,
  cryptographically secure octets, which may fail. `tls::Client::new` takes a `Box<dyn tls::Random>` and checks every
  use: a failing source makes `new` return an `Error` and queue nothing, or, if it fails later (the TLS 1.2 engine
  draws its ECDHE secret after the `ServerHello`), makes `handle_input` return an error with one fatal
  `internal_error` alert queued and the connection gone. A failed draw never reaches the wire as a zero or repeated
  value. The engines below it take the same source in these forms:

  | Engine | How a `tls::Random` drives it |
  |---|---|
  | `tls13::Client` | `ClientInputs::from_random(&mut rng, &groups, compatibility_mode)?` draws the client random, the 32-octet session id when `compatibility_mode` is set and one secret per key-share group (a scalar the curve refuses is drawn again); it returns the error. Never reuse a `ClientInputs`. |
  | `tls13_server::Server` | `ServerInputs::from_random(&mut rng, &config.groups)?`, the same for the server random and the group secrets. |
  | `tls12::Client`, `tls12_server::Server`, `dtls::Client`, `dtls_server::Server` | These take a `Box<dyn tls12::Random>` whose `fill` cannot fail. Wrap yours with `tls::FailClosedRandom::new(Box::new(rng))`, which returns the adapter and a `RandomFailure` handle. After a failed draw the adapter hands out zeroes and never asks the source again. **Check `failure.has_failed()` after every call into the engine** (construction, each input, send or timer call) and, once true, drop the engine and everything it queued. `tls::Client` does this for you. |

  The signers of `tlskit::signer` take a `Box<dyn tls::Random>` too (the RSASSA-PSS salt); a failing source is an
  error and no signature.

  **A caller with no operating-system generator in `std`** (Windows has none in `std`: the standard library only seeds
  its hash maps privately) implements `tls::Random` over whatever its platform offers, and the crate never calls an
  operating-system API itself. On Windows that is `BCryptGenRandom` with `BCRYPT_USE_SYSTEM_PREFERRED_RNG` (through
  your own FFI declaration or a platform crate of your choosing), or `RtlGenRandom` (`SystemFunction036`); on Unix
  `getrandom(2)` or `/dev/urandom`; on a microcontroller the hardware TRNG, conditioned. Whatever the source, it must
  be cryptographically secure and must not be a deterministic generator with a fixed seed outside tests: a repeated
  ECDHE secret or client random breaks the handshake's security. Fill `out` completely or return `RandomError`;
  never return a partial fill as success.

```text
struct SystemRandom;                       // yours: wraps BCryptGenRandom, getrandom, a TRNG, ...
impl tlskit::tls::Random for SystemRandom {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), tlskit::tls::RandomError> {
        os_fill(out).map_err(|_| tlskit::tls::RandomError)
    }
}
let client = tlskit::tls::Client::new(config, Box::new(SystemRandom), authenticator)?;
```
* **Time.** The TLS engines need no clock to handshake: certificate validity is the Authenticator's business. Time
  enters for resumption, as `now_ms` on one monotonic scale of your choosing (section 7), and for the DTLS client,
  which takes `now_ms` on every call (section 8).

## 3. The Authenticator contract

The crate parses no X.509 and never decides trust. When the server's authentication arrives, the engine calls
`Authenticator::authenticate_server(&mut self, &ServerAuth) -> Verdict` once:

* `ServerAuth::version` is the protocol version the handshake negotiated (`auth::ProtocolVersion`: `Tls12`, which
  also covers DTLS 1.2, or `Tls13`; the same type as `sigverify::ProtocolVersion` and `tls::ProtocolVersion`).
* `ServerAuth::server_name` is the name you configured, if any.
* `ServerAuth::certificates` is the chain exactly as sent, leaf first, one opaque DER string per certificate. The chain
  can be the leaf alone.
* `ServerAuth::scheme`, `signed_content` and `signature` are what the server signed. For TLS 1.3 the content is the
  `CertificateVerify` content (64 spaces, the context string, a zero octet, the transcript hash); for TLS 1.2 it is
  `client_random || server_random || ServerKeyExchange parameters`.
* **You** must check the chain, the name, the validity period and **the signature**. The engine does not verify the
  `CertificateVerify` or `ServerKeyExchange` signature itself; an Authenticator that returns `Accept` without checking
  it has authenticated nothing.
* The verdict is `Accept`, `Reject(Alert)` (the engine sends exactly that alert, once, and accepts no application
  data) or `Defer`.
* Pass `ServerAuth::version` to `sigverify::verify` unchanged: it decides which schemes are valid (an
  `rsa_pkcs1_*` signature is never valid in a TLS 1.3 `CertificateVerify`). Do not infer the version from the content.

`tlskit::sigverify::verify` does the signature half for you once you have parsed the leaf's public key out of the
certificate with your own X.509 code: `PublicKeyMaterial::Rsa { modulus, exponent }` or `PublicKeyMaterial::Ec(sec1)`.
It applies the scheme's hash, refuses schemes not allowed for the version or not fitting the key, and returns
`Error::Alert(DecryptError)` for a bad signature and `Error::Alert(IllegalParameter)` for a scheme that is not valid
there, which map straight onto `Verdict::Reject` as the example above does. SHA-1 schemes and an ECDSA pair with a hash
weaker than the curve are refused in TLS 1.2 unless `verify_with_policy` is given `Policy { allow_legacy: true }`.

`peer_certificates()` (on `tls::Client`, `tls13::Client` and `tls12::Client`) returns the chain the Authenticator saw:
empty until the server's `Certificate` has been accepted, and available while a deferred verdict is pending as well as
after the handshake, so you can take the leaf's public key from it without keeping your own copy. A failed handshake
may discard it (TLS 1.3 does), so an Authenticator that needs the chain of a failed handshake records it in its own
`authenticate_server`.

`authenticate_rsa_key_transport` exists for TLS 1.2 RSA key transport only. That key exchange is refused unless the
caller sets `allow_rsa_key_transport` (RFC 10015 deprecates it), and the default implementation rejects it.

### Deferring the verdict

A prompt for a self-signed certificate cannot block a sans-I/O core. Return `Verdict::Defer`: the client stops, sends
nothing further and raises `Event::AuthenticationNeeded`. Octets that arrive meanwhile are held, not parsed. Answer with
`resolve_authentication(Verdict::Accept | Verdict::Reject(alert))`, or end the connection with
`abort_with_alert(alert)`. Your Authenticator saw the whole `ServerAuth` in the call that deferred, so it must keep what
it needs (the signature check belongs in that call). Not available for TLS 1.2 RSA key transport.

```rust
use tlskit::auth::{Authenticator, ServerAuth, SignatureScheme, Verdict};
use tlskit::hash::Hash;
use tlskit::sha2::Sha256;
use tlskit::sigverify::{self, ProtocolVersion, PublicKeyMaterial};
use tlskit::tls12::{Client, Config, Event, Random};
use tlskit::tls12_server::{Credential, Server, ServerConfig, Signer, SignerKind};
use tlskit::{Alert, Error, ecdsa, p256};

struct DemoRandom(u8);
impl Random for DemoRandom {
    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            self.0 = self.0.wrapping_mul(37).wrapping_add(11);
            *b = self.0;
        }
    }
}

/// Verifies the signature in the call (the Authenticator must), then leaves the trust decision to the application.
struct Ask {
    key: [u8; 65],
    chain_len: usize,
}
impl Authenticator for Ask {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        self.chain_len = a.certificates.len();
        let key = PublicKeyMaterial::Ec(&self.key);
        match sigverify::verify(a.scheme, &key, a.signed_content, a.signature, ProtocolVersion::Tls12) {
            Ok(()) => Verdict::Defer,
            Err(Error::Alert(alert)) => Verdict::Reject(alert),
            Err(_) => Verdict::Reject(Alert::HandshakeFailure),
        }
    }
}

struct DemoSigner {
    key: p256::SecretKey,
    schemes: [SignatureScheme; 1],
}
impl Signer for DemoSigner {
    fn kind(&self) -> SignerKind {
        SignerKind::Ecdsa
    }
    fn schemes(&self) -> &[SignatureScheme] {
        &self.schemes
    }
    fn sign(&mut self, _scheme: SignatureScheme, content: &[u8]) -> tlskit::Result<Vec<u8>> {
        let digest = Sha256::digest(content);
        let sig = ecdsa::p256::sign_with_nonce(&self.key, digest.as_bytes(), &[0x33; 32])?;
        ecdsa::p256::encode_der(&sig)
    }
}

fn main() -> tlskit::Result<()> {
    let key = p256::SecretKey::from_random_octets(&[0x42; 32])?;
    let ask = Ask { key: key.public_key().to_sec1_uncompressed(), chain_len: 0 };
    let config = Config { server_name: Some("example.test".to_owned()), ..Config::default() };
    let mut client = Client::new(config, Box::new(DemoRandom(7)), ask)?;

    let signer = DemoSigner { key, schemes: [SignatureScheme::ECDSA_SECP256R1_SHA256] };
    let credential = Credential::ecdhe(vec![vec![0x30, 0x03, 0x02, 0x01, 0x05]], Box::new(signer));
    let mut server = Server::new(ServerConfig::new(vec![credential]), Box::new(DemoRandom(99)))?;

    let pump = |c: &mut Client<Ask>, s: &mut Server| -> tlskit::Result<()> {
        loop {
            let to_server = c.take_output();
            let to_client = s.take_output();
            if to_server.is_empty() && to_client.is_empty() {
                return Ok(());
            }
            s.handle_input(&to_server)?;
            c.handle_input(&to_client)?;
        }
    };

    // The engine stops at the certificate decision: no Finished goes out, no application data is possible.
    pump(&mut client, &mut server)?;
    assert_eq!(client.poll_event(), Some(Event::AuthenticationNeeded));
    assert!(!client.is_established());
    assert_eq!(client.authenticator().chain_len, 1);
    assert_eq!(client.peer_certificates().len(), 1, "the chain is kept for the caller");

    // ... the application asks its user, then answers:
    client.resolve_authentication(Verdict::Accept)?;
    pump(&mut client, &mut server)?;
    assert_eq!(client.poll_event(), Some(Event::HandshakeComplete));
    assert!(client.is_established());
    Ok(())
}
```

If you decide against the peer, answer `resolve_authentication(Verdict::Reject(alert))` (the alert is queued and the call
returns `Error::Alert(alert)`) or call `abort_with_alert(alert)` instead.

## 4. One record per write, and flights

* A `send_application_data` call of at most 2^14 octets (`record::MAX_PLAINTEXT_LEN`) is exactly one TLS record: no
  padding, no splitting, no coalescing with an earlier write. A longer write is cut into records of that size. An empty
  write queues nothing. (A protocol that needs a whole message in one unfragmented record, such as a CredSSP
  `TSRequest`, relies on this.) The one exception on TLS 1.3 is a `KeyUpdate` record that goes first when the record
  layer reaches its key-usage limit.
* `take_output()` concatenates every flight queued so far. `take_flight()` on `tls13::Client` and `tls12::Client`
  returns the oldest flight as one contiguous buffer: what one call queued. The client's last TLS 1.2 handshake flight
  (`ClientKeyExchange`, `ChangeCipherSpec`, `Finished`) is therefore one buffer to put in a single transport write.
  `tls::Client` offers `take_output` only.
* Input may be split at any octet and may carry several records; the result is the same as for one whole buffer.

## 5. Errors and alerts

* `Error` is `Truncated`, `Invalid`, `Unsupported`, `TooLong` or `Alert(Alert)`. Its text names a rule and never
  carries input data, a key or a secret.
* `handle_input` returning `Err` means the connection is over. If the engine detected the fault, the fatal alert record
  is already in `take_output`; if the peer sent a fatal alert, nothing is sent back.
* **A received alert is reported the same way by every engine.** When it ends the connection, `handle_input` (or
  `handle_datagram` for DTLS) returns `Error::Alert(alert)` carrying the peer's description and the engine queues an
  alert event with the same `Alert`: `Event::AlertReceived(alert)` on `tls::Client`, `tls13::Client`, `tls12::Client`
  and the servers, `dtls::Event::Alert(alert)` for both DTLS engines. The description is typed, with `Alert::Unknown(u8)`
  for codes the crate has no name for (RDP's `Unknown(21)`, `decryption_failed`). A closure is a different thing and
  is never an `Error` or an alert event: `close_notify` is `Event::PeerClosed` (`Event::Closed` on `tls12::Client`,
  `tls12_server::Server` and the DTLS engines), answered with our own `close_notify` where the protocol says so. The
  level decides in TLS 1.2 and DTLS 1.2, the description alone in TLS 1.3:

  | Alert received | TLS 1.2 and DTLS 1.2 | TLS 1.3 |
  |---|---|---|
  | Fatal level (2), any code (including `close_notify` and `user_canceled`) | `Error::Alert` and the alert event | `close_notify` after the handshake is a closure; `user_canceled` is ignored; every other code, and `close_notify` before the handshake is done, is `Error::Alert` and the alert event |
  | Warning level (1) `close_notify` | closure | closure after the handshake, fatal before it |
  | Warning level `user_canceled`, `unrecognized_name`, `no_renegotiation` | ignored | `user_canceled` ignored; the others are fatal |
  | Warning level, any other code | fatal: `Error::Alert` and the alert event | fatal: `Error::Alert` and the alert event |
  | Level other than 1 or 2 | TLS 1.2: `illegal_parameter` sent; DTLS: the record is discarded | ignored (no levels) |

  A DTLS engine used to report a received fatal alert only as the event; it now returns the error as well, so that
  `?` on `handle_datagram` ends the association the way `?` on `handle_input` does.
* `Event::AlertSent` reports every alert the engine queued, including the `no_renegotiation` refusal of a TLS 1.2
  `HelloRequest` (the default; `set_hello_request_policy` changes it).
* `abort_with_alert(alert)` ends the connection with a fatal alert of your choosing (a closure alert is refused: use
  `close`). Alerts you receive, such as RDP's `Alert::Unknown(21)`, are typed with an `Unknown(u8)` fallback, never a
  decode error.
* `close()` queues `close_notify`. The peer's arrives as `PeerClosed` (`Closed` on `tls12::Client`).
* **Call `transport_closed()` when your socket ends** (end of stream, reset, timeout). Unless the peer's
  `close_notify` was already seen, the client raises `TruncatedClose`, which is never a clean close: an end of stream
  without `close_notify` can be a truncation attack.
* Nothing secret appears in `Debug` output: key and secret types print a redacted form, and keys are overwritten on
  drop on a best-effort basis (Rust gives no stronger guarantee).

## 6. Exporter and channel binding

After the handshake `tls13::Client::export_keying_material(label, context, length)` gives the RFC 9846 section 7.5
exporter, and `tls12::Client::export_keying_material(label, Option<&[u8]>, length)` the RFC 5705 one (a TLS 1.2 session
without the extended main secret is refused unless you call `export_keying_material_without_ems`). `tls::Client` has the
same: `export_keying_material(label, Option<&[u8]>, length)` for whichever version was negotiated (TLS 1.3 treats no
context as an empty one), `tls_exporter_channel_binding()` for RFC 9266 and `tls_server_end_point(CertSignatureHash)` for
RFC 5929 (you say which hash the certificate's signature uses; the crate parses no certificate). The pure functions are in
`tlskit::exporter` (`Tls12Exporter`, `Tls13Exporter`, `tls_server_end_point`, `tls_unique`, and `channel_binding` for
RFC 9266 `tls-exporter`), over secrets you hold. Labels that RFC 5705 reserves, empty or non-printable labels,
oversized contexts and outputs are refused.

```rust
use tlskit::exporter::{Tls13Exporter, CHANNEL_BINDING_LEN};
use tlskit::sha2::Sha256;

fn main() -> tlskit::Result<()> {
    // The exporter secret of a TLS 1.3 connection is as long as the suite's hash (32 octets for SHA-256).
    let secret = [0x07u8; 32];
    let exporter = Tls13Exporter::<Sha256>::new(&secret)?;

    let key = exporter.export(b"EXPERIMENTAL demo", b"context", 16)?;
    assert_eq!(key.len(), 16);
    assert_eq!(key, exporter.export(b"EXPERIMENTAL demo", b"context", 16)?, "deterministic");
    assert_ne!(key, exporter.export(b"EXPERIMENTAL demo", b"other", 16)?, "the context matters");

    // A label RFC 5705 reserves is refused.
    assert!(exporter.export(b"master secret", b"", 16).is_err());

    assert_eq!(exporter.channel_binding()?.len(), CHANNEL_BINDING_LEN);
    Ok(())
}
```

## 7. Resumption

Resumption is off unless you ask.

* **TLS 1.3**: build `tls13::ResumeConfig::from_store(&mut store, server_name, now_ms)` (it removes one unexpired
  ticket for the name from your `resume::SessionStore` and keeps the tickets this connection receives), and construct
  with `tls13::Client::new_with_resumption`. Feed input with `handle_input_at(data, now_ms)` so tickets are stamped
  with your clock, then `store_tickets(&mut store, now_ms)` after the handshake. `is_resumed()` says whether the server
  accepted. A ticket is single use. Only `psk_dhe_ke` is offered unless the caller lists `psk_ke` in `ClientExtension::PskKeyExchangeModes`; 0-RTT is used only with `tls13::PskConfig::early_data` (see the 0-RTT section of `tls13::Client::send_early_data`).
* **TLS 1.2**: `tls12::Resume12` with `tls12::Client::new_resuming` for session id or ticket resumption;
  `set_time(now_ms)`, `session()`, `update_store(&mut store, now_ms)` and `resumed()` on the client.
* `resume::MemorySessionStore` is a bounded in-memory store; implement `SessionStore` to persist elsewhere (a stored
  ticket carries the PSK, so protect it like a key).
* **`tls::Client`** does both with one `ClientHello`: set `ConfigBuilder::resumption = true`, give it a
  `SessionStoreHandle` (`session_store`, an `Arc<dyn SharedSessionStore>` you can keep a clone of: `tlskit_io::store::LockedStore` is one over a `Mutex`) and a server name,
  and start the connection with `Client::new_at(config, rng, auth, now_ms)` (`Client::new` refuses an active
  configuration: resumption needs a clock; `set_time` moves it). The stored TLS 1.3 ticket for the name goes out as
  the `pre_shared_key` (it leaves the store: single use), the stored TLS 1.2 session as the hello's session id and
  ticket; the server's answer decides the version and whether it resumed (`Client::resumed()`), and a server that
  declines gets a full handshake on the same connection. Tickets and sessions that the handshake produces are put in the
  store as they arrive. With the switch off (the default) nothing is offered or kept, also when a store is configured.

```rust
use tlskit::resume::{MemorySessionStore, Policy12, SessionStore};

fn main() {
    // At most 8 tickets and 8 sessions; TLS 1.2 sessions and tickets age out under `Policy12`.
    let mut store = MemorySessionStore::new(8, Policy12::default());
    assert_eq!(store.ticket_count(), 0);
    // Nothing stored for the name, so the caller does a full handshake.
    assert!(store.take("example.test", 1_000).is_none());
}
```

## 8. DTLS 1.2: datagrams, time and deadlines

`tlskit::dtls::Client` is sans-I/O in the same way but works on whole datagrams and needs the time. There is no clock in
the crate: pass `now_ms`, a monotonic count of milliseconds, to `new` and to every `handle_datagram` and
`handle_timeout`.

* `poll_transmit()` returns one datagram at a time, each at most `Config::pmtu` octets (default 1200; at least
  `dtls::MIN_PMTU`), until `None`. Send each as one UDP datagram. Handshake messages are fragmented to fit.
* `handle_datagram(now_ms, datagram)` takes **exactly one** received datagram. Records that do not authenticate, are
  replays, or belong to an epoch that is gone are discarded silently (they are not errors, so an attacker cannot end
  the handshake with junk); an `Err` means the association failed, with its fatal alert already queued.
* `next_deadline()` says when `handle_timeout(now_ms)` must be called. Calling it earlier does nothing; calling it at
  the deadline retransmits the last flight (sealed afresh) and backs off; when the retransmission budget is spent it
  returns an `Error` and the handshake has failed. The timer values are `Config::timer`.
* Events are `HandshakeComplete`, `ApplicationData` (one record per datagram), `Alert(Alert)` and `Closed`.
  `send_application_data` is one record in one datagram.

```rust
use tlskit::Alert;
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::dtls::{Client, Config};
use tlskit::tls12::Random;

struct DemoRandom(u8);
impl Random for DemoRandom {
    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            self.0 = self.0.wrapping_mul(37).wrapping_add(11);
            *b = self.0;
        }
    }
}

struct Refuse;
impl Authenticator for Refuse {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Reject(Alert::BadCertificate)
    }
}

fn main() -> tlskit::Result<()> {
    let now = 10_000; // the caller's clock, milliseconds
    let mut client = Client::new(Config::default(), Box::new(DemoRandom(1)), Refuse, now)?;

    // Flight 1, the ClientHello, is one datagram no larger than the path MTU setting.
    let hello = client.poll_transmit().expect("flight 1");
    assert!(hello.len() <= 1200);
    assert!(client.poll_transmit().is_none());

    // The engine reports when it wants to be called again; the caller arms its own timer.
    let deadline = client.next_deadline().expect("the retransmission timer runs");
    assert!(deadline > now);

    client.handle_timeout(deadline - 1)?; // too early: nothing happens
    assert!(client.poll_transmit().is_none());

    client.handle_timeout(deadline)?; // the flight is sent again, and the timer backs off
    assert!(client.poll_transmit().is_some());
    assert!(client.next_deadline().expect("still running") > deadline);

    // A datagram of junk is discarded silently: not an error, and nothing is sent in answer.
    client.handle_datagram(deadline + 1, &[0xff; 40])?;
    assert!(client.poll_transmit().is_none());
    Ok(())
}
```

## 9. What is not provided

* **No X.509.** No certificate parser, path validation, name matching, revocation or trust store. That is your
  Authenticator.
* **No I/O.** No sockets, no threads, no async runtime, no timers.
* **No randomness source and no clock.** Both are supplied by the caller (section 2).
* **0-RTT is off by default.** `early_data` is offered only through `tls13::Client::new_with_psks` with `PskConfig::early_data` (not through `tls::Client`), is accepted by the test-peer server only under an `EarlyDataPolicy`, and is replayable: send only what is safe to replay (RFC 9846 section 8, appendix F.5). External PSKs go through the same `PskConfig` (`docs/notes/psk-early.md`).
* **Client certificates are the caller's.** Give the client `ClientCredential`s (`Client::set_client_credentials`: the chain as
  DER and a signer, no certificate is parsed) and it answers a `CertificateRequest` with a Certificate and a CertificateVerify in
  TLS 1.3 and TLS 1.2; with no credential that fits, it sends an empty `Certificate` (or aborts, by `ConfigBuilder::certificate_request`).
  `ConfigBuilder::post_handshake_auth` offers TLS 1.3 post-handshake authentication. The test-peer servers request and judge
  client certificates through `Authenticator::authenticate_client` (`docs/notes/clientauth.md`).
* **No renegotiation**, no compression, no TLS 1.0 or 1.1 (an owner decision, not an oversight: RFC 8996 forbids
  negotiating them; the `ROADMAP.md` row `Legacy TLS 1.0 and 1.1` records the question), no finite-field Diffie-Hellman
  unless you ask for it (the RFC 7919 groups exist for TLS 1.3 only, are in no default list, and never reach TLS 1.2;
  see below), and RSA key transport only behind an explicit flag.
* **secp521r1 and the RFC 7919 groups are opt-in.** List the group in `tls13::Config::supported_groups` (or the facade's
  `ConfigBuilder::groups`), and hand the secret to `tls13::Client::new_with_groups` as a `tls13::ExtraSecrets` (the facade
  draws it from its `Random`); `ClientInputs` and `ServerInputs` keep their three curve fields. A finite-field
  group costs one 2048- to 8192-bit exponentiation per side, which is why it is not a default
  (`docs/notes/groups.md`).
* **No DTLS server, no DTLS resumption.** The DTLS 1.2 client exists (section 8); the DTLS server, and the loopback of
  the crate's own DTLS client against it over a lossy channel, are open rows in `ROADMAP.md` (M7, M8). The DTLS client
  offers AEAD ECDHE suites only (no CBC), and no DTLS 1.0 or 1.3.
* **The server roles are test peers**, not hardened for internet exposure (decision D3): `tls13::Server` and
  `tls12_server::Server`.
* **Interoperability is a one-off check, not a test.** The suite agrees with the specifications and with itself; no OpenSSL,
  rustls or Schannel runs in `cargo test`. A loopback run against OpenSSL, Python ssl, Schannel and curl is recorded in
  `docs/notes/interop.md`.

## 10. The command line

The `tlskit` binary (workspace member `tlskit-cli`, `docs/notes/cli.md`) drives the engines over real sockets, for
labs and for testing. Commands take long flags only (`--flag value` or `--flag=value`), `--help` per command, and never
prompt. The report goes to stderr, data to stdout, `--json` makes stdout one JSON object per line ending with a
`result` line. Exit codes: 0 ok, 1 handshake or peer failure, 2 usage, 3 trust failure, 4 I/O or timeout, 5 closed without
`close_notify`.

```text
tlskit connect lab:4433                           # refused (exit 3): no trust store yet; the chain and the pins are shown
tlskit connect lab:4433 --pin spki-sha256:9f2c... # accepted only when the leaf's public key matches; signature verified
tlskit connect lab:4433 --insecure --send hi      # any chain; warns loudly and prints the fingerprints
tlskit connect lab:4433 --pin sha256:... --alpn h2 --keylog keys.log --session-file lab.session --json
tlskit listen 4433 --cert chain.pem --key key.pem --alpn h2 --reply hello    # test peer, lab use only
tlskit dtls listen 4444 --cert chain.pem --key key.pem --mtu 600
tlskit dtls connect lab:4444 --pin sha256:... --mtu 600 --send ping
tlskit probe lab:4433 --json                      # versions, suites, groups, signature schemes accepted
tlskit inspect capture.hex                        # decode a TLS record stream (--dtls for datagrams)
tlskit cert chain.pem                             # display-only summary, fingerprints and --pin texts
```

Trust is a pin (`sha256:` of the leaf certificate, or `spki-sha256:` of its public key) or `--insecure`: real chain
validation is not implemented (the first-party certificate-path crate is planned). The handshake signature is always
verified under the leaf's key through `sigverify`. A key log (`--keylog`) is the only place a secret is written; a session
file (`--session-file`) holds a secret too and is created with mode 0600 where the platform has modes.

