//! MSAL v1.8.0's WS-Trust flow for a federated user realm (`ActiveDirectoryPassword` with an
//! account whose realm is `Federated`): the MEX document (`wstrust.Client.Mex`,
//! `defs.NewFromDef`), the WS-Trust 1.3 username/password request
//! (`Endpoint.BuildTokenRequestMessageUsernamePassword`, `SOAPCall`), the SAML assertion of
//! the reply (`samlAssertion`) and the SAML bearer grant (`accesstokens.FromSamlGrant`).
//!
//! The XML replies are read as `encoding/xml.Unmarshal` reads them into MSAL's structs:
//! elements and attributes match by local name, a repeated non-slice element is unmarshaled
//! into the same value again (its attributes and text are overwritten by the later one), a
//! slice element appends, unknown elements are skipped; the tokenizer (and its syntax error
//! texts) is `awscore::xml`, Go's decoder.

use std::collections::BTreeMap;

use base64::Engine as _;

use crate::msal::{
    Fail, MResult, MsalErr, UserRealm, call, scope_param, std_headers, token_request, uuid4,
};
use crate::pipeline::{Pipeline, Req};

/// One element of a reply: local name, attributes (local name, value) in order, the
/// character data directly inside it, the raw inner XML and the child elements.
#[derive(Debug, Default)]
struct Node {
    local: String,
    attrs: Vec<(String, String)>,
    text: String,
    inner: String,
    children: Vec<Node>,
}

fn local(name: &str) -> &str {
    match name.split_once(':') {
        Some((_, l)) if !l.is_empty() => l,
        _ => name,
    }
}

/// `xml.Unmarshal(data, &v)`'s reading: the first start element (anything before it is
/// skipped) and its subtree; the root must be `root` (`expected element type <root> but
/// have <x>`).
fn unmarshal_root(data: &[u8], root: &str) -> Result<Node, String> {
    use awscore::xml::{Decoder, Tok, XErr};
    let text = awscore::xml::decoder_text(data);
    let mut d = Decoder::new(&text);
    let err = |e: XErr| match e {
        XErr::Eof => "EOF".to_string(),
        XErr::Go(t) | XErr::Unsupported(t) => t,
    };
    fn build(
        d: &mut Decoder<'_>,
        src: &str,
        local_name: String,
        attrs: Vec<(String, String)>,
    ) -> Result<Node, XErr> {
        let start = d.offset();
        let mut n = Node {
            local: local_name,
            attrs: attrs
                .into_iter()
                .map(|(k, v)| (local(&k).to_string(), v))
                .collect(),
            ..Node::default()
        };
        loop {
            let before = d.offset();
            match d.token()? {
                Tok::Start { local, attrs } => {
                    let c = build(d, src, local, attrs)?;
                    n.children.push(c);
                }
                Tok::Text(t) => n.text.push_str(&t),
                Tok::Other(_) => {}
                Tok::End { .. } => {
                    n.inner = src.get(start..before).unwrap_or_default().to_string();
                    return Ok(n);
                }
            }
        }
    }
    loop {
        match d.token() {
            Ok(Tok::Start { local, attrs }) => {
                if local != root {
                    return Err(format!("expected element type <{root}> but have <{local}>"));
                }
                return build(&mut d, &text, local, attrs).map_err(err);
            }
            Ok(_) => {}
            Err(e) => return Err(err(e)),
        }
    }
}

/// The elements a non-slice struct field named `name` is unmarshaled from (all children
/// named `name` of every element of `of`, in document order).
fn field<'a>(of: &[&'a Node], name: &str) -> Vec<&'a Node> {
    of.iter()
        .flat_map(|n| n.children.iter().filter(|c| c.local == name))
        .collect()
}

/// A string attribute field: the last matching attribute of the last element that has one.
fn attr(of: &[&Node], name: &str) -> String {
    of.iter()
        .rev()
        .find_map(|n| n.attrs.iter().rev().find(|(k, _)| k == name))
        .map(|(_, v)| v.clone())
        .unwrap_or_default()
}

/// A `,chardata` field: the text of the last element.
fn text(of: &[&Node]) -> String {
    of.last().map(|n| n.text.clone()).unwrap_or_default()
}

/// `defs.Version`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Version {
    Unknown,
    Trust2005,
    Trust13,
}

impl Version {
    fn name(self) -> &'static str {
        match self {
            Version::Unknown => "TrustUnknown",
            Version::Trust2005 => "Trust2005",
            Version::Trust13 => "Trust13",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndpointType {
    UsernamePassword,
    WindowsTransport,
}

/// `defs.Endpoint`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Endpoint {
    version: Version,
    url: String,
}

impl Default for Endpoint {
    fn default() -> Self {
        Endpoint {
            version: Version::Unknown,
            url: String::new(),
        }
    }
}

const TRUST13_SPEC: &str = "http://docs.oasis-open.org/ws-sx/ws-trust/200512/RST/Issue";
const TRUST2005_SPEC: &str = "http://schemas.xmlsoap.org/ws/2005/02/trust/RST/Issue";

/// `updateEndpoint`.
fn update_endpoint(cached: &mut Endpoint, found: Endpoint) {
    if cached.version == Version::Unknown
        || (cached.version == Version::Trust2005 && found.version == Version::Trust13)
    {
        *cached = found;
    }
}

/// `defs.NewFromDef`: the username/password endpoint of a MEX document.
fn mex_endpoint(defs: &Node) -> Result<Endpoint, String> {
    let root = [defs];
    // policies
    let mut policies: BTreeMap<String, EndpointType> = BTreeMap::new();
    for policy in field(&root, "Policy") {
        let p = [policy];
        let all = field(&field(&p, "ExactlyOne"), "All");
        let id = attr(&p, "Id");
        let sp = attr(&field(&all, "TransportBinding"), "sp");
        if !field(&all, "NegotiateAuthentication").is_empty() && !sp.is_empty() && !id.is_empty() {
            policies.insert(format!("#{id}"), EndpointType::WindowsTransport);
        }
        let username_token = |outer: &str| {
            let t = field(&field(&all, outer), "Policy");
            let t = field(&field(&t, "UsernameToken"), "Policy");
            !field(&t, "WssUsernameToken10").is_empty()
        };
        if username_token("SignedEncryptedSupportingTokens") && !sp.is_empty() && !id.is_empty() {
            policies.insert(format!("#{id}"), EndpointType::UsernamePassword);
        }
        if username_token("SignedSupportingTokens") && !sp.is_empty() && !id.is_empty() {
            policies.insert(format!("#{id}"), EndpointType::UsernamePassword);
        }
    }
    if policies.is_empty() {
        return Err("no policies for mex document".into());
    }
    // bindings
    let mut bindings: BTreeMap<String, (Version, EndpointType)> = BTreeMap::new();
    for binding in field(&root, "binding") {
        let b = [binding];
        let policy_name = attr(&field(&b, "PolicyReference"), "URI");
        let transport = attr(&field(&b, "binding"), "transport");
        if transport != "http://schemas.xmlsoap.org/soap/http" {
            continue;
        }
        let Some(policy) = policies.get(&policy_name) else {
            continue;
        };
        let spec = attr(&field(&field(&b, "operation"), "operation"), "soapAction");
        let version = match spec.as_str() {
            TRUST13_SPEC => Version::Trust13,
            TRUST2005_SPEC => Version::Trust2005,
            _ => return Err("found unknown spec version in mex document".into()),
        };
        bindings.insert(attr(&b, "name"), (version, *policy));
    }
    // endpoints
    let mut user_pass = Endpoint::default();
    let service = field(&root, "service");
    for port in field(&service, "port") {
        let p = [port];
        let mut binding_name = attr(&p, "binding");
        if let Some(i) = binding_name.find(':') {
            binding_name = binding_name[i + 1..].to_string();
        }
        let Some((version, kind)) = bindings.get(&binding_name) else {
            continue;
        };
        let url = text(&field(&field(&p, "EndpointReference"), "Address"));
        let url = url.trim_matches(|c: char| c.is_whitespace()).to_string();
        if url.is_empty() {
            return Err("MexDocument cannot have blank URL endpoint".into());
        }
        let endpoint = Endpoint {
            version: *version,
            url,
        };
        match kind {
            EndpointType::UsernamePassword => update_endpoint(&mut user_pass, endpoint),
            // The Windows transport endpoint (integrated auth) is not used by tbls' flows.
            EndpointType::WindowsTransport => {}
        }
    }
    Ok(user_pass)
}

/// Go's `xml.EscapeText` / `EscapeString` (newlines escaped).
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c if matches!(c as u32, 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF) => {
                out.push(c)
            }
            _ => out.push('\u{FFFD}'),
        }
    }
    out
}

/// `buildTimeString`: `2006-01-02T15:04:05.000Z` (UTC).
fn time_string(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let millis = ms.rem_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // civil_from_days
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// `Endpoint.buildTokenRequestMessage(ATUsernamePassword, ...)`: `xml.Marshal` of the
/// request envelope (`now_ms`: `time.Now().UTC()` in milliseconds).
fn token_request_message(
    e: &Endpoint,
    cloud_audience_urn: &str,
    username: &str,
    password: &str,
    now_ms: i64,
    message_id: &str,
    endpoint_id: &str,
) -> Result<String, String> {
    let (soap_action, trust_ns, key_type, request_type, trust_id) = match e.version {
        Version::Trust2005 => (
            TRUST2005_SPEC,
            "http://schemas.xmlsoap.org/ws/2005/02/trust",
            "http://schemas.xmlsoap.org/ws/2005/05/identity/NoProofKey",
            "http://schemas.xmlsoap.org/ws/2005/02/trust/Issue",
            format!("UnPwSecTok2005-{endpoint_id}"),
        ),
        Version::Trust13 => (
            TRUST13_SPEC,
            "http://docs.oasis-open.org/ws-sx/ws-trust/200512",
            "http://docs.oasis-open.org/ws-sx/ws-trust/200512/Bearer",
            "http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue",
            format!("UnPwSecTok13-{endpoint_id}"),
        ),
        Version::Unknown => {
            return Err(format!(
                "buildTokenRequestMessage had Version == \"{}\", which is not recognized",
                e.version.name()
            ));
        }
    };
    let created = time_string(now_ms);
    let expires = time_string(now_ms + 10 * 60 * 1000);
    let x = escape;
    Ok(format!(
        concat!(
            "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:wsa=\"http://www.w3.org/2005/08/addressing\" xmlns:wsu=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\">",
            "<s:Header><wsa:Action s:mustUnderstand=\"1\">{action}</wsa:Action><wsa:messageID>urn:uuid:{mid}</wsa:messageID>",
            "<wsa:ReplyTo><wsa:Address>http://www.w3.org/2005/08/addressing/anonymous</wsa:Address></wsa:ReplyTo>",
            "<wsa:To s:mustUnderstand=\"1\">{to}</wsa:To>",
            "<wsse:Security s:mustUnderstand=\"1\" xmlns:wsse=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd\">",
            "<wsu:Timestamp wsu:Id=\"MSATimeStamp\"><wsu:Created>{created}</wsu:Created><wsu:Expires>{expires}</wsu:Expires></wsu:Timestamp>",
            "<wsse:UsernameToken wsu:Id=\"{tid}\"><wsse:Username>{user}</wsse:Username><wsse:Password>{pass}</wsse:Password></wsse:UsernameToken>",
            "</wsse:Security></s:Header>",
            "<s:Body><wst:RequestSecurityToken xmlns:wst=\"{wst}\"><wsp:AppliesTo xmlns:wsp=\"http://schemas.xmlsoap.org/ws/2004/09/policy\">",
            "<wsa:EndpointReference><wsa:Address>{urn}</wsa:Address></wsa:EndpointReference></wsp:AppliesTo>",
            "<wst:KeyType>{kt}</wst:KeyType><wst:RequestType>{rt}</wst:RequestType></wst:RequestSecurityToken></s:Body></s:Envelope>"
        ),
        action = x(soap_action),
        mid = x(message_id),
        to = x(&e.url),
        created = created,
        expires = expires,
        tid = x(&trust_id),
        user = x(username),
        pass = x(password),
        wst = x(trust_ns),
        urn = x(cloud_audience_urn),
        kt = x(key_type),
        rt = x(request_type),
    ))
}

const SAML_V1: &str = "urn:ietf:params:oauth:grant-type:saml1_1-bearer";
const SAML_V2: &str = "urn:ietf:params:oauth:grant-type:saml2-bearer";

/// `samlAssertion`: (grant type, assertion XML).
fn saml_assertion(env: &Node) -> Result<(&'static str, String), String> {
    let root = [env];
    let coll = field(
        &field(&root, "Body"),
        "RequestSecurityTokenResponseCollection",
    );
    for resp in field(&coll, "RequestSecurityTokenResponse") {
        let token = field(&[resp], "RequestedSecurityToken");
        let assertion = field(&token, "Assertion");
        if assertion.is_empty() {
            continue;
        }
        let raw = token.last().map(|n| n.inner.clone()).unwrap_or_default();
        let version = attr(&assertion, "saml");
        return match version.as_str() {
            "urn:oasis:names:tc:SAML:1.0:assertion" => Ok((SAML_V1, raw)),
            "urn:oasis:names:tc:SAML:2.0:assertion" => Ok((SAML_V2, raw)),
            _ => Err(format!(
                "couldn't parse SAML assertion, version unknown: {}",
                crate::gostr::quote(&version)
            )),
        };
    }
    Err("unknown WS-Trust version".into())
}

/// `url.Parse(endpoint)` with `RawQuery = url.Values{}.Encode()` (the query dropped), or
/// `could not parse path URL(...)`.
fn call_url(endpoint: &str) -> Result<String, String> {
    match gohttp::url::parse(endpoint) {
        Ok(mut u) => {
            u.raw_query = String::new();
            u.force_query = false;
            Ok(u.string())
        }
        Err(gohttp::Error::Go(t)) | Err(gohttp::Error::Unsupported(t)) => {
            Err(format!("could not parse path URL({endpoint}): {t}"))
        }
    }
}

fn plain(t: impl Into<String>) -> Fail {
    Fail::Go(MsalErr::plain(t))
}

/// `wstrust.Client.Mex` + `SAMLTokenInfo` + `FromSamlGrant`: the token of a federated
/// account.
pub(crate) fn federated_token(
    p: &Pipeline,
    token_endpoint: &str,
    realm: &UserRealm,
    client_id: &str,
    username: &str,
    password: &str,
    scopes: &[String],
) -> MResult<String> {
    let mex_err = |f: Fail| match f {
        Fail::Go(e) => Fail::Go(e.wrap(&format!(
            "problem getting mex doc from federated url({}): ",
            realm.federation_metadata_url
        ))),
    };
    // XMLCall (GET)
    let url = call_url(&realm.federation_metadata_url).map_err(|t| mex_err(plain(t)))?;
    let mut headers = vec![("Content-Type", "application/xml; charset=utf-8".to_string())];
    headers.extend(std_headers());
    let resp = call(
        p,
        Req {
            method: "GET",
            url,
            headers,
            body: None,
        },
    )
    .map_err(mex_err)?;
    let defs = unmarshal_root(&resp.body, "definitions").map_err(|t| mex_err(plain(t)))?;
    let endpoint = mex_endpoint(&defs).map_err(|t| mex_err(plain(t)))?;

    // SAMLTokenInfo
    let saml_err = |f: Fail| match f {
        Fail::Go(e) => Fail::Go(e.wrap("problem getting SAML token info: ")),
    };
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let message = token_request_message(
        &endpoint,
        &realm.cloud_audience_urn,
        username,
        password,
        now_ms,
        &uuid4(),
        &uuid4(),
    )
    .map_err(|t| saml_err(plain(t)))?;
    match endpoint.version {
        Version::Trust13 => {}
        Version::Trust2005 => {
            return Err(saml_err(plain("WS Trust 2005 support is not implemented")));
        }
        Version::Unknown => {
            return Err(saml_err(plain(format!(
                "the SOAP endpoint for a wstrust call had an invalid version: {}",
                endpoint.version.name()
            ))));
        }
    }
    // SOAPCall (POST)
    let url = call_url(&endpoint.url).map_err(|t| saml_err(plain(t)))?;
    let mut headers = vec![("SOAPAction", TRUST13_SPEC.to_string())];
    headers.extend(std_headers());
    let resp = call(
        p,
        Req {
            method: "POST",
            url,
            headers,
            body: Some((message.into_bytes(), "application/soap+xml; charset=utf-8")),
        },
    )
    .map_err(saml_err)?;
    let env = unmarshal_root(&resp.body, "Envelope").map_err(|t| saml_err(plain(t)))?;
    let (grant, assertion) = saml_assertion(&env).map_err(|t| saml_err(plain(t)))?;

    // FromSamlGrant
    let mut qv = BTreeMap::new();
    qv.insert("username".to_string(), username.to_string());
    qv.insert("password".to_string(), password.to_string());
    qv.insert("client_id".to_string(), client_id.to_string());
    qv.insert("client_info".to_string(), "1".to_string());
    qv.insert(
        "assertion".to_string(),
        base64::engine::general_purpose::STANDARD.encode(assertion.as_bytes()),
    );
    qv.insert("scope".to_string(), scope_param(scopes));
    qv.insert("grant_type".to_string(), grant.to_string());
    token_request(p, token_endpoint, &qv, scopes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn mex(policy_extra: &str, port_addr: &str) -> String {
        format!(
            r##"<?xml version="1.0" encoding="utf-8"?>
<wsdl:definitions name="SecurityTokenService" xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:wsu="u" xmlns:wsp="p">
  <wsp:Policy wsu:Id="UserNameWSTrustBinding_IWSTrust13Async_policy">
    <wsp:ExactlyOne><wsp:All>
      <sp:TransportBinding xmlns:sp="http://docs.oasis-open.org/ws-sx/ws-securitypolicy/200702"/>
      <sp:SignedEncryptedSupportingTokens xmlns:sp="x"><wsp:Policy><sp:UsernameToken><wsp:Policy><sp:WssUsernameToken10/></wsp:Policy></sp:UsernameToken></wsp:Policy></sp:SignedEncryptedSupportingTokens>
      {policy_extra}
    </wsp:All></wsp:ExactlyOne>
  </wsp:Policy>
  <wsdl:binding name="UserNameWSTrustBinding_IWSTrust13Async" type="t">
    <wsp:PolicyReference URI="#UserNameWSTrustBinding_IWSTrust13Async_policy"/>
    <soap12:binding transport="http://schemas.xmlsoap.org/soap/http" xmlns:soap12="s12"/>
    <wsdl:operation name="Trust13IssueAsync"><soap12:operation soapAction="http://docs.oasis-open.org/ws-sx/ws-trust/200512/RST/Issue" style="document"/></wsdl:operation>
  </wsdl:binding>
  <wsdl:service name="SecurityTokenService">
    <wsdl:port name="p" binding="tns:UserNameWSTrustBinding_IWSTrust13Async">
      <soap12:address location="https://fs.example.com/adfs/services/trust/13/usernamemixed"/>
      <wsa10:EndpointReference><wsa10:Address>{port_addr}</wsa10:Address></wsa10:EndpointReference>
    </wsdl:port>
  </wsdl:service>
</wsdl:definitions>"##
        )
    }

    /// A loopback federation server (MEX, WS-Trust 1.3, token endpoint): replies in order,
    /// records each request (line, headers, body).
    fn server(
        replies: impl FnOnce(&str) -> Vec<(u16, String)>,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::{BufRead as _, BufReader, Read as _, Write as _};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let replies = replies(&addr);
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            let mut replies = replies.into_iter();
            for c in l.incoming() {
                let Ok(c) = c else { break };
                let mut r = BufReader::new(c.try_clone().unwrap());
                let mut w = c;
                loop {
                    let mut req = String::new();
                    if r.read_line(&mut req).unwrap_or(0) == 0 {
                        break;
                    }
                    let mut len = 0usize;
                    loop {
                        let mut h = String::new();
                        if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                            break;
                        }
                        if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                            len = v.trim().parse().unwrap_or(0);
                        }
                        req.push_str(&h);
                    }
                    let mut body = vec![0; len];
                    let _ = r.read_exact(&mut body);
                    req.push_str(&String::from_utf8_lossy(&body));
                    seen2.lock().unwrap().push(req);
                    let Some((status, body)) = replies.next() else {
                        return;
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = w.write_all(resp.as_bytes());
                }
            }
        });
        (addr, seen)
    }

    /// The whole federated flow: MEX, the RST to the username/password endpoint, the SAML
    /// assertion exchanged at the token endpoint (SAML 1.1 bearer grant).
    #[test]
    fn federated_flow_as_go() {
        let saml = r#"<s:Envelope xmlns:s="e"><s:Body><t:RequestSecurityTokenResponseCollection><t:RequestSecurityTokenResponse><t:RequestedSecurityToken><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:1.0:assertion">A</saml:Assertion></t:RequestedSecurityToken></t:RequestSecurityTokenResponse></t:RequestSecurityTokenResponseCollection></s:Body></s:Envelope>"#;
        let (addr, seen) = server(|addr| {
            vec![
                (
                    200,
                    mex("", &format!("http://{addr}/adfs/trust/13/usernamemixed")),
                ),
                (200, saml.to_string()),
                (
                    200,
                    r#"{"access_token":"tok","expires_in":3600}"#.to_string(),
                ),
            ]
        });
        let realm = UserRealm {
            account_type: "Federated".into(),
            cloud_audience_urn: "urn:federation:MicrosoftOnline".into(),
            federation_metadata_url: format!("http://{addr}/adfs/mex?x=1"),
        };
        let p = Pipeline::new(crate::pipeline::DEFAULT_RETRY);
        let scopes = ["https://database.windows.net//.default".to_string()];
        let tok = federated_token(
            &p,
            &format!("http://{addr}/tenant/oauth2/v2.0/token"),
            &realm,
            "cid",
            "user@example.com",
            "pw",
            &scopes,
        );
        let seen = seen.lock().unwrap().clone();
        assert_eq!(tok.ok(), Some("tok".to_string()), "{seen:#?}");
        assert!(
            seen[0].starts_with("GET /adfs/mex HTTP/1.1\r\n"),
            "{}",
            seen[0]
        );
        assert!(seen[0].contains("Content-Type: application/xml; charset=utf-8\r\n"));
        assert!(
            seen[1].starts_with("POST /adfs/trust/13/usernamemixed HTTP/1.1\r\n"),
            "{}",
            seen[1]
        );
        assert!(
            seen[1].contains(
                "Soapaction: http://docs.oasis-open.org/ws-sx/ws-trust/200512/RST/Issue\r\n"
            ),
            "{}",
            seen[1]
        );
        assert!(seen[1].contains(
            "<wsse:Username>user@example.com</wsse:Username><wsse:Password>pw</wsse:Password>"
        ));
        assert!(
            seen[2].starts_with("POST /tenant/oauth2/v2.0/token HTTP/1.1\r\n"),
            "{}",
            seen[2]
        );
        let assertion = base64::engine::general_purpose::STANDARD.encode(
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:1.0:assertion">A</saml:Assertion>"#,
        );
        let form = seen[2].rsplit("\r\n").next().unwrap().to_string();
        let mut want = BTreeMap::new();
        for (k, v) in [
            ("assertion", assertion.as_str()),
            ("client_id", "cid"),
            ("client_info", "1"),
            ("grant_type", SAML_V1),
            ("password", "pw"),
            (
                "scope",
                "https://database.windows.net//.default openid offline_access profile",
            ),
            ("username", "user@example.com"),
        ] {
            want.insert(k.to_string(), v.to_string());
        }
        assert_eq!(form, crate::msal::encode_values(&want));
    }

    #[test]
    fn mex_documents_as_go() {
        let d = unmarshal_root(
            mex(
                "",
                " https://fs.example.com/adfs/services/trust/13/usernamemixed ",
            )
            .as_bytes(),
            "definitions",
        )
        .unwrap();
        assert_eq!(
            mex_endpoint(&d).unwrap(),
            Endpoint {
                version: Version::Trust13,
                url: "https://fs.example.com/adfs/services/trust/13/usernamemixed".into()
            }
        );
        let d = unmarshal_root(mex("", "  ").as_bytes(), "definitions").unwrap();
        assert_eq!(
            mex_endpoint(&d).unwrap_err(),
            "MexDocument cannot have blank URL endpoint"
        );
        assert_eq!(
            unmarshal_root(b"<x/>", "definitions").unwrap_err(),
            "expected element type <definitions> but have <x>"
        );
        assert_eq!(unmarshal_root(b"", "definitions").unwrap_err(), "EOF");
        assert_eq!(
            unmarshal_root(b"<definitions><a></b></definitions>", "definitions").unwrap_err(),
            "XML syntax error on line 1: element <a> closed by </b>"
        );
        let d = unmarshal_root(b"<definitions/>", "definitions").unwrap();
        assert_eq!(
            mex_endpoint(&d).unwrap_err(),
            "no policies for mex document"
        );
    }

    #[test]
    fn saml_assertions_as_go() {
        let env = r#"<s:Envelope xmlns:s="e"><s:Body><t:RequestSecurityTokenResponseCollection><t:RequestSecurityTokenResponse><t:RequestedSecurityToken><saml:Assertion MajorVersion="1" xmlns:saml="urn:oasis:names:tc:SAML:1.0:assertion"><x>&amp;</x></saml:Assertion></t:RequestedSecurityToken></t:RequestSecurityTokenResponse></t:RequestSecurityTokenResponseCollection></s:Body></s:Envelope>"#;
        let n = unmarshal_root(env.as_bytes(), "Envelope").unwrap();
        assert_eq!(
            saml_assertion(&n).unwrap(),
            (
                SAML_V1,
                r#"<saml:Assertion MajorVersion="1" xmlns:saml="urn:oasis:names:tc:SAML:1.0:assertion"><x>&amp;</x></saml:Assertion>"#.to_string()
            )
        );
        let n = unmarshal_root(b"<Envelope><Body/></Envelope>", "Envelope").unwrap();
        assert_eq!(saml_assertion(&n).unwrap_err(), "unknown WS-Trust version");
        let other = env.replace("SAML:1.0", "SAML:3.0");
        let n = unmarshal_root(other.as_bytes(), "Envelope").unwrap();
        assert_eq!(
            saml_assertion(&n).unwrap_err(),
            "couldn't parse SAML assertion, version unknown: \"urn:oasis:names:tc:SAML:3.0:assertion\""
        );
    }

    #[test]
    fn request_message_as_go() {
        let e = Endpoint {
            version: Version::Trust13,
            url: "https://fs/x?a=1&b=2".into(),
        };
        let m = token_request_message(
            &e,
            "urn:federation:MicrosoftOnline",
            "u<1>",
            "p\"&'\n",
            1_765_000_000_123,
            "M",
            "E",
        )
        .unwrap();
        // Recorded from Go (MSAL v1.8.0 defs, encoding/xml Marshal) with the same inputs.
        assert_eq!(
            m,
            r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://www.w3.org/2005/08/addressing" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"><s:Header><wsa:Action s:mustUnderstand="1">http://docs.oasis-open.org/ws-sx/ws-trust/200512/RST/Issue</wsa:Action><wsa:messageID>urn:uuid:M</wsa:messageID><wsa:ReplyTo><wsa:Address>http://www.w3.org/2005/08/addressing/anonymous</wsa:Address></wsa:ReplyTo><wsa:To s:mustUnderstand="1">https://fs/x?a=1&amp;b=2</wsa:To><wsse:Security s:mustUnderstand="1" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"><wsu:Timestamp wsu:Id="MSATimeStamp"><wsu:Created>2025-12-06T05:46:40.123Z</wsu:Created><wsu:Expires>2025-12-06T05:56:40.123Z</wsu:Expires></wsu:Timestamp><wsse:UsernameToken wsu:Id="UnPwSecTok13-E"><wsse:Username>u&lt;1&gt;</wsse:Username><wsse:Password>p&#34;&amp;&#39;&#xA;</wsse:Password></wsse:UsernameToken></wsse:Security></s:Header><s:Body><wst:RequestSecurityToken xmlns:wst="http://docs.oasis-open.org/ws-sx/ws-trust/200512"><wsp:AppliesTo xmlns:wsp="http://schemas.xmlsoap.org/ws/2004/09/policy"><wsa:EndpointReference><wsa:Address>urn:federation:MicrosoftOnline</wsa:Address></wsa:EndpointReference></wsp:AppliesTo><wst:KeyType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/Bearer</wst:KeyType><wst:RequestType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue</wst:RequestType></wst:RequestSecurityToken></s:Body></s:Envelope>"#
        );
        assert_eq!(
            token_request_message(&Endpoint::default(), "", "", "", 0, "M", "E").unwrap_err(),
            "buildTokenRequestMessage had Version == \"TrustUnknown\", which is not recognized"
        );
    }
}
