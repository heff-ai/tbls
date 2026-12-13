# Vendored crates and their patches

Crates of crates.io that the port patches, wired with `[patch.crates-io]`. Cargo reads
`[patch]` only from the root manifest of a build, so every manifest that is built as a root
and reaches the patched crate carries the same entry:

| manifest | why |
|---|---|
| `rust/output-gviz-rs/Cargo.toml` | its own builds and tests |
| `rust/cmd-rs/Cargo.toml` | its own builds and tests (depends on output-gviz-rs) |
| `rust/app/Cargo.toml` | the `tbls` front door (`[workspace]` root; also what rust-anything builds) |

A build without the entry does not compile (`graphviz_pure_core::font::with_text_measurer`
is missing in the crates.io release), so a root that misses it fails loudly instead of
drawing unmeasured text. `cargo tree -i graphviz-pure-core` shows the path source.

Each crate is the crates.io release unpacked unchanged (its `Cargo.toml` as published,
`LICENSE`, `LICENSES/`, `NOTICE`, `README.md`, `.cargo_vcs_info.json` kept; only the
registry marker `.cargo-ok` dropped), plus the changes below. Its own lint attributes stay
(`unsafe_code = "forbid"`).

## graphviz-pure-core 1.2.0 (EPL-2.0 AND MIT)

Upstream: https://github.com/graphviz-pure/graphviz-pure, commit
234fc35f116bceca2c34579879a6e6893112ccf8 (`crates/graphviz-pure-core`).

### 1. Pluggable text measurer (`src/font.rs`, the only file changed)

Why: graphviz-pure measures every text span with Graphviz's built-in metric tables
(`estimate_textspan_size`; C Graphviz without a `gvtextlayout` plugin): `Arial` with
Arial's widths, unknown faces (tbls' `Arial Bold`) with Times', and each byte of a UTF-8
character as a space. tbls draws its PNG/JPG with real fonts (`er.font`, or bundled Arimo),
so text measured that way overran its cells (ADR-014). C Graphviz solves this with the
Pango text-layout plugin; graphviz-pure 1.2.0 has no such hook.

What: `estimate_text_size_styled`, through which every text size passes (node and HTML
labels incl. table cells, edge, head/tail and x labels via `make_simple_label`/`storeline`,
HTML spans in `graphviz-pure-geom`'s `html_label.rs`, xdot text), asks a measurer for the
width when one is installed on the current thread, and uses the built-in tables otherwise
or when the measurer returns `None` (or a width that is not finite and non-negative).
New public items: trait `font::TextMeasurer` (`text_width(text, font_name, font_size, bold,
italic) -> Option<f64>`) and `font::with_text_measurer(Rc<dyn TextMeasurer>, f)`, which
installs it for the duration of `f` and restores the previous one afterwards (also on
panic, through a drop guard). The height stays `font_size * LINESPACING`: the HTML-label
code in graphviz-pure-geom derives the baseline from it (`yoffset_layout`,
`yoffset_centerline`, a `debug_assert` on the height), so changing it would need a patch of
that crate as well.

Default output: without a measurer the code path is the 1.2.0 one, so every output is
byte identical to graphviz-pure 1.2.0 (checked: the 284 recorded SVG diagrams of
`output-gviz-rs` are unchanged, `tests/raster.rs` `svg_is_unchanged_by_the_patch`).

Diff (against the crates.io release):

```diff
@@ -915,7 +915,11 @@
     bold: bool,
     italic: bool,
 ) -> (f64, f64) {
-    let width = font_size * estimate_text_width_1pt(font_name, text, bold, italic);
+    // tbls patch (PATCHES.md): a measurer set with `with_text_measurer` gives the width.
+    let width = match measured_text_width(text, font_name, font_size, bold, italic) {
+        Some(width) => width,
+        None => font_size * estimate_text_width_1pt(font_name, text, bold, italic),
+    };
     let height = font_size * LINESPACING;
     // textspan_size: with no text layout plugin, estimate_textspan_size resolves every font
     if crate::diag::verbose_on() && crate::diag::reporting() && crate::diag::emit_once(font_name) {
@@ -926,6 +930,58 @@
     (width, height)
 }
 
+/// tbls patch (PATCHES.md): measures text with real fonts instead of the built-in metric
+/// tables, the role of a `gvtextlayout` plugin (Pango) in C Graphviz. Only the width is
+/// replaced; the height stays `font_size * LINESPACING`, which the HTML-label code assumes.
+pub trait TextMeasurer {
+    /// The advance width in points of `text` (one line, entities already decoded) set in
+    /// `font_name` at `font_size` points, `bold`/`italic` from HTML `<B>`/`<I>`. `None`
+    /// measures it with the built-in tables.
+    fn text_width(
+        &self,
+        text: &str,
+        font_name: &str,
+        font_size: f64,
+        bold: bool,
+        italic: bool,
+    ) -> Option<f64>;
+}
+
+thread_local! {
+    static TEXT_MEASURER: std::cell::RefCell<Option<Rc<dyn TextMeasurer>>> =
+        const { std::cell::RefCell::new(None) };
+}
+
+/// tbls patch (PATCHES.md): runs `f` (a parse and layout on this thread) with every text
+/// span measured by `measurer`; the previous measurer (normally none) is restored after,
+/// also when `f` panics. Without a measurer the built-in tables measure, as in 1.2.0.
+pub fn with_text_measurer<R>(measurer: Rc<dyn TextMeasurer>, f: impl FnOnce() -> R) -> R {
+    struct Restore(Option<Rc<dyn TextMeasurer>>);
+    impl Drop for Restore {
+        fn drop(&mut self) {
+            let previous = self.0.take();
+            TEXT_MEASURER.with(|m| *m.borrow_mut() = previous);
+        }
+    }
+    let previous = TEXT_MEASURER.with(|m| m.borrow_mut().replace(measurer));
+    let _restore = Restore(previous);
+    f()
+}
+
+/// The width the current [`TextMeasurer`] gives, if one is set and it gives a usable one.
+fn measured_text_width(
+    text: &str,
+    font_name: &str,
+    font_size: f64,
+    bold: bool,
+    italic: bool,
+) -> Option<f64> {
+    let measurer = TEXT_MEASURER.with(|m| m.borrow().clone())?;
+    measurer
+        .text_width(text, font_name, font_size, bold, italic)
+        .filter(|w| w.is_finite() && *w >= 0.0)
+}
+
 /// Kind of graph object a label belongs to, deciding which `strdup_and_subst_obj0`
 /// substitutions are available.
 #[derive(Debug, Clone, Copy, PartialEq, Eq)]
```

Upstream: a feature request for an equivalent public API (ideally a full text-layout
hook returning width, height and baseline offsets, like C's `gvtextlayout` plugin) is
drafted in `rust/research/graphviz-pure-review.md`, section "er.font measured layout".
When a release has it, drop this vendored copy and the three `[patch]` entries.

## tlskit 0.1.0 (Apache-2.0)

Upstream: https://github.com/b1tninja-labs/tlskit, commit
4a7f00160d7e59eb0664a8a51d4092bc2cda6219 (`.cargo_vcs_info.json`). Wired differently from the
crates above: `crates/gohttp` and `drivers-mssql-rs` depend on it by path
(`tlskit = { path = "../../vendor/tlskit" }`), so every build that reaches gohttp gets the
patched copy without a `[patch]` entry. The release's files keep their CRLF line ends and
their own formatting (not `cargo fmt`ed: upstream's rustfmt settings are not in the package);
`cargo clippy --all-targets` warns only in unpatched upstream files (`gcm.rs`, 5 pedantic
warnings). Apache-2.0 section 4(b): every changed place is marked `Vendored patch (tbls)`.
User decision ADR-031 point 2 (2026-12-13): narrowly scoped, pure Rust, documented, tested
against Go; no upstream submission as part of the migration.

### 1. Client certificates over TLS 1.0/1.1 (`auth.rs`, `tls10.rs`, `tls10_msg.rs`, `tls.rs`)

Why: tlskit 0.1.0 answers a TLS 1.0/1.1 CertificateRequest with an empty Certificate; Go
1.27.3 sends the configured chain and a CertificateVerify, so lib/pq `sslcert` (and S2A
configurations) with `ssl_min_protocol_version` TLSv1.0/1.1 connected in Go and not in Rust.

What: `ClientSigner` gets two methods with defaults that keep the unpatched behaviour:
`legacy_fits(certificate_types)` (default `false`) and `sign_legacy(md5_sha1)` (default
error). `tls10::Client` keeps the request's certificate types and authorities
(`decode_certificate_request`, formerly `check_certificate_request`), takes credentials
(`set_client_credentials`, also passed on by the combined `tls::Client` when the ServerHello
picks TLS 1.0/1.1), sends the first credential whose signer fits and whose issuers match the
request's authorities (when both are given), and after ClientKeyExchange a CertificateVerify
over `MD5 || SHA-1` of the handshake messages through ClientKeyExchange (RFC 2246 7.4.8; the
same octets as the RFC 7627 session hash, computed before the CertificateVerify is added). No
fitting credential: the empty Certificate, as before.

### 2. ML-DSA client signatures in TLS 1.3 (`tls13.rs`, one line)

Why: Go 1.27.3 signs a TLS 1.3 CertificateVerify with an ML-DSA client key (schemes
0x0904-0x0906) when the server lists them; the engine's credential filter allowed only the
classic schemes. What: the client-credential filter also accepts 0x0904-0x0906 (the signer,
gohttp's, makes the signature). The server CertificateVerify check is unchanged.

Proof: `crates/gohttp/tests/tls_fallback.rs` against Go servers (182 cases identical,
including RSA/P-256/P-384 client certificates over TLS 1.0 and 1.1 verified by Go's
`RequireAndVerifyClientCert`, `RequireAnyClientCert`, Ed25519 refused as Go, ML-DSA-65 over
TLS 1.3); lib/pq front door vs `./tbls` against PostgreSQL 15 limited to TLS 1.0 / 1.1 with
`clientcert=verify-ca` (20 cases identical); tlskit's own tests pass (63 + 16).

Diff (against the crates.io release, line ends normalized):

```diff
--- a/src/auth.rs
+++ b/src/auth.rs
@@ -295,6 +295,27 @@
         scheme: SignatureScheme,
         content: &[u8],
     ) -> core::result::Result<Vec<u8>, Error>;
+
+    /// Vendored patch (tbls, `rust/vendor/PATCHES.md`): whether this key may answer a TLS 1.0/1.1
+    /// `CertificateRequest` listing `certificate_types` (RFC 2246 section 7.4.4; `rsa_sign` = 1,
+    /// `ecdsa_sign` = 64). The default, `false`, keeps the unpatched behaviour (an empty `Certificate`).
+    fn legacy_fits(&self, certificate_types: &[u8]) -> bool {
+        let _ = certificate_types;
+        false
+    }
+
+    /// Vendored patch (tbls): the TLS 1.0/1.1 `CertificateVerify` signature (RFC 2246 section 7.4.8, RFC 4492
+    /// section 5.8; no algorithm field) over `md5_sha1`, the 36 octets `MD5(handshake_messages) ||
+    /// SHA-1(handshake_messages)`: an RSA key signs all 36 with PKCS #1 v1.5 block type 1 and no `DigestInfo`, an
+    /// ECDSA key signs the SHA-1 half (the last 20 octets) and returns the DER signature.
+    ///
+    /// # Errors
+    ///
+    /// Any error ends the handshake with `internal_error`; the default refuses.
+    fn sign_legacy(&mut self, md5_sha1: &[u8; 36]) -> core::result::Result<Vec<u8>, Error> {
+        let _ = md5_sha1;
+        Err(Error::Unsupported("TLS 1.0/1.1 client signature"))
+    }
 }
 
 /// A client certificate chain with the key that signs for it.
--- a/src/tls.rs
+++ b/src/tls.rs
@@ -1897,11 +1897,13 @@
 
     fn pass_credentials(&mut self) {
         // Moved only into an engine that can use them: a connection whose version is not yet decided keeps them
-        // (`Pending`), and the deprecated TLS 1.0/1.1 engine has no client authentication (open ROADMAP row).
+        // (`Pending`). Vendored patch (tbls): the TLS 1.0/1.1 engine takes them too (`tls10::Client`
+        // `set_client_credentials`).
         match &mut self.inner {
             Inner::Tls13(c) => c.set_client_credentials(core::mem::take(&mut self.credentials)),
             Inner::Tls12(c) => c.set_client_credentials(core::mem::take(&mut self.credentials)),
-            Inner::Failed | Inner::Legacy(_) | Inner::Pending(_) => {}
+            Inner::Legacy(c) => c.set_client_credentials(core::mem::take(&mut self.credentials)),
+            Inner::Failed | Inner::Pending(_) => {}
         }
     }
 
--- a/src/tls10.rs
+++ b/src/tls10.rs
@@ -49,7 +49,7 @@
 use alloc::vec;
 use alloc::vec::Vec;
 
-use crate::auth::{Authenticator, ProtocolVersion, ServerAuth, SignatureScheme, Verdict};
+use crate::auth::{Authenticator, ClientCredential, ProtocolVersion, ServerAuth, SignatureScheme, Verdict};
 use crate::error::{Alert, Error, Result};
 use crate::hash::Hash;
 use crate::md5::Md5;
@@ -64,6 +64,7 @@
 use crate::tls12::{DOWNGRADE_TLS11, DOWNGRADE_TLS12, alert_body};
 pub use crate::tls12_events::HelloRequestPolicy;
 use crate::tls12_msg::{self as msg, CipherSuite, NamedGroup, extension_type, handshake_type};
+use crate::wire::Writer;
 use crate::{ct, p256, p384, x25519};
 
 /// The `ProtocolVersion` of TLS 1.0 on the wire, `{3,1}` (RFC 2246 section 6.2.1 and appendix A.1).
@@ -504,6 +505,10 @@
     kex_group: Option<NamedGroup>,
     server_scheme: Option<SignatureScheme>,
     cert_requested: bool,
+    /// Vendored patch (tbls): the credentials a `CertificateRequest` may be answered with, and the request's
+    /// certificate types and authorities.
+    credentials: Vec<ClientCredential>,
+    cert_request: (Vec<u8>, Vec<Vec<u8>>),
     master: Secret,
     read_keys: Option<LegacyKeys>,
     expected_server_finished: Vec<u8>,
@@ -632,6 +637,8 @@
             kex_group: None,
             server_scheme: None,
             cert_requested: false,
+            credentials: Vec::new(),
+            cert_request: (Vec::new(), Vec::new()),
             master: Secret(Vec::new()),
             read_keys: None,
             expected_server_finished: Vec::new(),
@@ -703,6 +710,15 @@
         &self.server_extensions
     }
 
+    /// Vendored patch (tbls): the client credentials a TLS 1.0/1.1 `CertificateRequest` may be answered with, in
+    /// order of preference. The first one whose signer fits the request's certificate types
+    /// ([`crate::auth::ClientSigner::legacy_fits`]) and whose issuers (when it states any) include one of the
+    /// request's authorities (when it lists any) is sent, with a `CertificateVerify` made by
+    /// [`crate::auth::ClientSigner::sign_legacy`]; with none, an empty `Certificate`.
+    pub fn set_client_credentials(&mut self, credentials: Vec<ClientCredential>) {
+        self.credentials = credentials;
+    }
+
     /// The 48-octet master secret, once derived and until the connection is forgotten. It is a key: for a key-log
     /// file the caller asked for and nothing else.
     #[must_use]
@@ -1083,7 +1099,7 @@
             }
             (State::WaitCertificateRequestOrDone, handshake_type::CERTIFICATE_REQUEST) => {
                 self.transcript.extend_from_slice(message);
-                dec(m10::check_certificate_request(body))?;
+                self.cert_request = dec(m10::decode_certificate_request(body))?;
                 self.cert_requested = true;
                 self.state = State::WaitServerHelloDone;
                 Ok(())
@@ -1481,12 +1497,26 @@
         let (Some((_, kx, key_len)), Some(version)) = (self.suite, self.version) else {
             return fail(Alert::InternalError, "no suite");
         };
+        // Vendored patch (tbls): the credential that answers the CertificateRequest, if one fits.
+        let chosen = if self.cert_requested { self.choose_credential() } else { None };
         if self.cert_requested {
-            // No client certificate: an empty Certificate (RFC 2246 section 7.4.6).
-            let m = dec(msg::encode_handshake(
-                handshake_type::CERTIFICATE,
-                &[0, 0, 0],
-            ))?;
+            // The chosen chain, or no client certificate: an empty Certificate (RFC 2246 section 7.4.6).
+            let mut w = Writer::new();
+            let chain: &[Vec<u8>] = chosen.map_or(&[], |i| self.credentials[i].chain.as_slice());
+            if w.vec24(|w| {
+                for c in chain {
+                    w.vec24(|w| {
+                        w.bytes(c);
+                        Ok(())
+                    })?;
+                }
+                Ok(())
+            })
+            .is_err()
+            {
+                return fail(Alert::InternalError, "client certificate chain too long");
+            }
+            let m = dec(msg::encode_handshake(handshake_type::CERTIFICATE, &w.into_vec()))?;
             self.transcript.extend_from_slice(&m);
             self.queue(ContentType::Handshake, &m)?;
         }
@@ -1500,6 +1530,27 @@
 
         // The session hash covers the messages up to and including ClientKeyExchange (RFC 7627 section 3).
         let session_hash = handshake_hash(&self.transcript);
+        if let Some(i) = chosen {
+            // Vendored patch (tbls). CertificateVerify (RFC 2246 section 7.4.8), after the session hash (RFC 7627
+            // section 3 ends it at ClientKeyExchange): `digitally-signed struct { MD5 || SHA-1 of the handshake
+            // messages so far }`, no algorithm field; ECDSA signs the SHA-1 half (RFC 4492 section 5.8).
+            let signature = self.credentials[i]
+                .signer
+                .sign_legacy(&session_hash)
+                .map_err(|error| Fail { alert: Alert::InternalError, error })?;
+            let mut w = Writer::new();
+            if w.vec16(|w| {
+                w.bytes(&signature);
+                Ok(())
+            })
+            .is_err()
+            {
+                return fail(Alert::InternalError, "client signature too long");
+            }
+            let cv = dec(msg::encode_handshake(handshake_type::CERTIFICATE_VERIFY, &w.into_vec()))?;
+            self.transcript.extend_from_slice(&cv);
+            self.queue(ContentType::Handshake, &cv)?;
+        }
         let mut master = derive_master_secret(
             &pms.0,
             &self.client_random,
@@ -1533,6 +1584,15 @@
         Ok(())
     }
 
+    /// Vendored patch (tbls): the first credential that fits the `CertificateRequest`.
+    fn choose_credential(&self) -> Option<usize> {
+        let (types, authorities) = &self.cert_request;
+        self.credentials.iter().position(|c| {
+            c.signer.legacy_fits(types)
+                && (authorities.is_empty() || c.issuers.is_empty() || c.issuers.iter().any(|i| authorities.contains(i)))
+        })
+    }
+
     fn queue(&mut self, ct: ContentType, data: &[u8]) -> Step<()> {
         self.write_record(ct, data).map_err(|error| Fail {
             alert: Alert::InternalError,
--- a/src/tls10_msg.rs
+++ b/src/tls10_msg.rs
@@ -143,8 +143,10 @@
 }
 
 /// Checks a TLS 1.0 or 1.1 `CertificateRequest`: certificate types, then distinguished names (RFC 2246 section 7.4.4);
-/// there is no scheme list. An empty authority list is accepted.
-pub(crate) fn check_certificate_request(body: &[u8]) -> Result<()> {
+/// there is no scheme list. An empty authority list is accepted. Vendored patch (tbls): returns what it checked, the
+/// certificate types and the distinguished names (DER, as listed), for choosing a client credential (was
+/// `check_certificate_request`, which returned nothing).
+pub(crate) fn decode_certificate_request(body: &[u8]) -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
     let mut r = Reader::new(body);
     let types = r.vec8()?;
     if types.is_empty() {
@@ -152,11 +154,13 @@
     }
     let mut cas = r.vec16()?;
     r.finish()?;
+    let mut names = Vec::new();
     while !cas.is_empty() {
         let dn = cas.vec16()?;
         if dn.is_empty() {
             return Err(Error::Invalid("empty distinguished name"));
         }
+        names.push(dn.peek_rest().to_vec());
     }
-    Ok(())
+    Ok((types.peek_rest().to_vec(), names))
 }
--- a/src/tls13.rs
+++ b/src/tls13.rs
@@ -2220,8 +2220,10 @@
             }
         }
         let cas: Vec<&[u8]> = authorities.iter().map(Vec::as_slice).collect();
+        // Vendored patch (tbls): a client key may also sign with ML-DSA-44/65/87 (0x0904-0x0906, Go 1.27
+        // crypto/tls; the signer makes the signature, so the engine only passes the scheme through).
         let chosen = select_credential(&self.credentials, &signature_algorithms, &cas, |s| {
-            valid_in_certificate_verify(s.0)
+            valid_in_certificate_verify(s.0) || matches!(s.0, 0x0904..=0x0906)
         });
         if chosen.is_none() {
             if let CertificateRequestPolicy::Abort(a) = self.cfg.certificate_request {
```

### 3. secp521r1 in the TLS 1.0/1.1 engine (`tls10.rs`, `sigverify.rs`)

Why: Go 1.27.3 offers X25519, P-256, P-384 and P-521 in every ClientHello (the ML-KEM hybrids
only with TLS 1.3) and connects over TLS 1.0/1.1 to a server that accepts only P-521 for
ECDHE, or whose certificate key is a P-521 ECDSA key. tlskit 0.1.0's TLS 1.0/1.1 engine had
neither (its TLS 1.2 engine has both), so gohttp left P-521 out of the legacy ClientHello and
such servers refused the handshake (`remote error: tls: handshake failure`) or Rust refused the
server's signature (`ECDSA verification failure`) where Go connected (pre-lift audit, T3).

What: `tls10::Config::validate` accepts `secp521r1`; a `ServerKeyExchange` naming it is decoded
with tlskit's own `p521` (as the TLS 1.2 engine does) and the client's ephemeral key is drawn and
the shared secret computed the same way (`draw_p521`, `p521::ecdh`); `sigverify`'s TLS 1.0/1.1
`ecdsa_sha1` verification accepts a 133-octet (P-521) point, with the SHA-1 digest zero-extended
on the left (`ecdsa::p521::verify_der`). No new dependency (tlskit's own `p521` module). gohttp
(`tls/legacy.rs` `tk_config`) now offers P-521 on the legacy path too, Go's group list; and its
legacy P-521 client signature pads the SHA-1 half to 65 octets (`tls/legacy/key.rs`: RustCrypto's
`bits2int` keeps only the leftmost 521 bits of a 66-octet prehash, which shifted the value).

Proof: `crates/gohttp/tests/tls_fallback.rs` `legacy_p521_as_go` against Go servers
(`tests/probes/tlsfallback.go.txt`, new `-curves` flag; the server reports the group it used):
TLS 1.0, TLS 1.1 and TLS 1.0-1.1 servers limited to P-521 with RSA, P-256 and P-521 certificates
and with `RequireAndVerifyClientCert` (RSA and P-521 client keys), plus TLS 1.2 CBC / AEAD and
TLS 1.3 servers limited to P-521, times 7 client configurations: 56/56 identical (`kx=0019`),
connection counts checked; the 182 earlier cases unchanged. Unit test `gohttp`
`tls::legacy::tests::legacy_tls_with_p521`.

Diff (against the state after patches 1 and 2, line ends normalized):

```diff
--- a/src/sigverify.rs
+++ b/src/sigverify.rs
@@ -249,6 +249,12 @@ fn verify_legacy(
                     let q = p384::PublicKey::from_sec1_uncompressed(point).map_err(|_| BAD_KEY)?;
                     ecdsa::p384::verify_der(&q, digest.as_bytes(), sig)
                 }
+                // Vendored patch (tbls, `rust/vendor/PATCHES.md`): a P-521 server key over TLS 1.0/1.1 (Go 1.27.3
+                // accepts it; the SHA-1 digest is zero-extended on the left).
+                133 => {
+                    let q = p521::PublicKey::from_sec1_uncompressed(point).map_err(|_| BAD_KEY)?;
+                    ecdsa::p521::verify_der(&q, digest.as_bytes(), sig)
+                }
                 _ => return Err(BAD_KEY),
             };
             r.map_err(|_| DECRYPT)
--- a/src/tls10.rs
+++ b/src/tls10.rs
@@ -65,7 +65,8 @@ use crate::tls12::{DOWNGRADE_TLS11, DOWNGRADE_TLS12, alert_body};
 pub use crate::tls12_events::HelloRequestPolicy;
 use crate::tls12_msg::{self as msg, CipherSuite, NamedGroup, extension_type, handshake_type};
 use crate::wire::Writer;
-use crate::{ct, p256, p384, x25519};
+// Vendored patch (tbls): `p521` for the secp521r1 ECDHE exchange.
+use crate::{ct, p256, p384, p521, x25519};
 
 /// The `ProtocolVersion` of TLS 1.0 on the wire, `{3,1}` (RFC 2246 section 6.2.1 and appendix A.1).
 pub const TLS10_VERSION: u16 = 0x0301;
@@ -249,6 +250,8 @@ impl Config {
                 NamedGroup::X25519,
                 NamedGroup::SECP256R1,
                 NamedGroup::SECP384R1,
+                // Vendored patch (tbls): secp521r1 too (Go 1.27.3 offers it with TLS 1.0/1.1).
+                NamedGroup::SECP521R1,
             ]
             .contains(g)
             {
@@ -459,6 +462,8 @@ enum ServerShare {
     X25519([u8; 32]),
     P256(p256::PublicKey),
     P384(p384::PublicKey),
+    /// Vendored patch (tbls): secp521r1.
+    P521(p521::PublicKey),
 }
 
 /// What an externally built `ClientHello` offered beyond the suites and groups of the [`Config`] (the combined client
@@ -1331,6 +1336,11 @@ impl<A: Authenticator> Client<A> {
                 Ok(k) => ServerShare::P384(k),
                 Err(_) => return fail(Alert::IllegalParameter, "invalid P-384 point"),
             },
+            // Vendored patch (tbls): secp521r1, as in the TLS 1.2 engine.
+            NamedGroup::SECP521R1 => match p521::PublicKey::from_sec1_uncompressed(ske.point) {
+                Ok(k) => ServerShare::P521(k),
+                Err(_) => return fail(Alert::IllegalParameter, "invalid P-521 point"),
+            },
             _ => return fail(Alert::IllegalParameter, "unsupported group"),
         };
         // The signature has no algorithm field: the key exchange fixes it (RFC 2246 section 7.4.3, RFC 4492 5.4).
@@ -1400,6 +1410,23 @@ impl<A: Authenticator> Client<A> {
         )
     }
 
+    /// Vendored patch (tbls): an ephemeral secp521r1 key, as the TLS 1.2 engine draws it.
+    fn draw_p521(&mut self) -> Step<p521::SecretKey> {
+        for _ in 0..8 {
+            let mut buf = [0u8; p521::SCALAR_LEN];
+            self.rng.fill(&mut buf);
+            let k = p521::SecretKey::from_random_octets(&buf);
+            ct::zeroize(&mut buf);
+            if let Ok(k) = k {
+                return Ok(k);
+            }
+        }
+        fail(
+            Alert::InternalError,
+            "random source gave no valid P-521 scalar",
+        )
+    }
+
     /// Builds the `ClientKeyExchange` body and the premaster secret.
     fn client_key_exchange(&mut self, kx: LegacyKx) -> Step<(Vec<u8>, Secret)> {
         let mut w = crate::wire::Writer::new();
@@ -1477,6 +1504,20 @@ impl<A: Authenticator> Client<A> {
                         Secret(shared.as_bytes().to_vec()),
                     )
                 }
+                // Vendored patch (tbls): secp521r1.
+                ServerShare::P521(peer) => {
+                    let sk = self.draw_p521()?;
+                    let Ok(shared) = p521::ecdh(&sk, &peer) else {
+                        return fail(
+                            Alert::IllegalParameter,
+                            "P-521 shared point is the identity",
+                        );
+                    };
+                    (
+                        sk.public_key().to_sec1_uncompressed().to_vec(),
+                        Secret(shared.as_bytes().to_vec()),
+                    )
+                }
             };
             // ClientECDiffieHellmanPublic: ECPoint public<1..2^8-1> (RFC 4492 section 5.7). The premaster secret is
             // the x coordinate at full field length, leading zeros kept (RFC 4492 section 5.10).
```
