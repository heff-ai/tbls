//! `golang.org/x/net/http/httpproxy` as vendored in Go 1.27.3's `net/http`
//! (`http.ProxyFromEnvironment`): `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` (and lower-case
//! forms), the CGI rule (`REQUEST_METHOD`), and `NO_PROXY` matching.

use std::sync::OnceLock;

use gonet::ip::{Ip, join_host_port, parse_addr};

use crate::url::{self, Url};
use crate::{Error, Result};

/// `httpproxy.Config`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config {
    pub http_proxy: String,
    pub https_proxy: String,
    pub no_proxy: String,
    pub cgi: bool,
}

fn get_env_any(names: &[&str]) -> String {
    for n in names {
        if let Ok(v) = std::env::var(n)
            && !v.is_empty()
        {
            return v;
        }
    }
    String::new()
}

impl Config {
    /// `httpproxy.FromEnvironment()`.
    pub fn from_environment() -> Config {
        Config {
            http_proxy: get_env_any(&["HTTP_PROXY", "http_proxy"]),
            https_proxy: get_env_any(&["HTTPS_PROXY", "https_proxy"]),
            no_proxy: get_env_any(&["NO_PROXY", "no_proxy"]),
            cgi: std::env::var("REQUEST_METHOD").is_ok_and(|v| !v.is_empty()),
        }
    }

    /// `Config.ProxyFunc()`.
    pub fn proxy_func(&self) -> ProxyFunc {
        ProxyFunc::new(self.clone())
    }

    /// `cfg.ProxyFunc()(reqURL)` for a request URL with `scheme` and `host` (the URL's
    /// `Host`, with or without a port): the proxy URL string, if any.
    pub fn proxy_for(&self, scheme: &str, host: &str) -> Result<Option<String>> {
        let u = Url {
            scheme: scheme.to_string(),
            host: host.to_string(),
            ..Url::default()
        };
        Ok(self.proxy_func().proxy_for_url(&u)?.map(|p| p.string()))
    }
}

#[derive(Debug, Clone)]
enum Matcher {
    All,
    Cidr {
        net: [u8; 16],
        prefix: u32,
        v4: bool,
    },
    Ip {
        ip: [u8; 16],
        port: String,
    },
    Domain {
        host: String,
        port: String,
        match_host: bool,
    },
}

/// The proxy function built from a [`Config`] (`config.init` done once).
#[derive(Debug, Clone)]
pub struct ProxyFunc {
    cfg: Config,
    http_proxy: Option<Url>,
    https_proxy: Option<Url>,
    ip_matchers: Vec<Matcher>,
    domain_matchers: Vec<Matcher>,
}

/// `parseProxy`.
fn parse_proxy(proxy: &str) -> Option<Url> {
    if proxy.is_empty() {
        return None;
    }
    let first = url::parse(proxy);
    let bad = match &first {
        Err(_) => true,
        Ok(u) => u.scheme.is_empty() || u.host.is_empty(),
    };
    if bad && let Ok(u) = url::parse(&format!("http://{proxy}")) {
        return Some(u);
    }
    first.ok()
}

/// `net.ParseIP` (no zones).
fn parse_ip(s: &str) -> Option<Ip> {
    match parse_addr(s) {
        Some((ip, z)) if z.is_empty() => Some(ip),
        _ => None,
    }
}

/// `net.ParseCIDR`.
fn parse_cidr(s: &str) -> Option<([u8; 16], u32, bool)> {
    let (addr, bits) = s.split_once('/')?;
    let ip = parse_ip(addr)?;
    if bits.is_empty() || bits.len() > 6 || !bits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let n: u32 = bits.parse().ok()?;
    let v4 = ip.is4() && !addr.contains(':');
    let max = if v4 { 32 } else { 128 };
    if n > max {
        return None;
    }
    let prefix = if v4 { n + 96 } else { n };
    let mut net = ip.to16();
    for (i, b) in net.iter_mut().enumerate() {
        let bit_start = (i as u32) * 8;
        if bit_start >= prefix {
            *b = 0;
        } else if prefix - bit_start < 8 {
            *b &= 0xffu8 << (8 - (prefix - bit_start));
        }
    }
    Some((net, prefix, v4))
}

fn cidr_contains(net: &[u8; 16], prefix: u32, v4: bool, ip: &Ip) -> bool {
    // IPNet.Contains: `To4()` shortens IPv4 addresses, and lengths must agree.
    if v4 != ip.is4() {
        return false;
    }
    let b = ip.to16();
    for i in 0..16usize {
        let bit_start = (i as u32) * 8;
        if bit_start >= prefix {
            break;
        }
        let mask = if prefix - bit_start >= 8 {
            0xff
        } else {
            0xffu8 << (8 - (prefix - bit_start))
        };
        if b.get(i).copied().unwrap_or(0) & mask != net.get(i).copied().unwrap_or(0) {
            return false;
        }
    }
    true
}

impl ProxyFunc {
    fn new(cfg: Config) -> ProxyFunc {
        let mut p = ProxyFunc {
            http_proxy: parse_proxy(&cfg.http_proxy),
            https_proxy: parse_proxy(&cfg.https_proxy),
            cfg,
            ip_matchers: Vec::new(),
            domain_matchers: Vec::new(),
        };
        let no_proxy = p.cfg.no_proxy.clone();
        for entry in no_proxy.split(',') {
            let e = entry.trim().to_lowercase();
            if e.is_empty() {
                continue;
            }
            if e == "*" {
                p.ip_matchers = vec![Matcher::All];
                p.domain_matchers = vec![Matcher::All];
                return p;
            }
            if let Some((net, prefix, v4)) = parse_cidr(&e) {
                p.ip_matchers.push(Matcher::Cidr { net, prefix, v4 });
                continue;
            }
            let (mut phost, pport) = match gonet::dial::split_host_port(&e) {
                Ok((h, port)) => {
                    if h.is_empty() {
                        continue;
                    }
                    let h = if h.starts_with('[') && h.ends_with(']') && h.len() >= 2 {
                        h.get(1..h.len() - 1).unwrap_or_default().to_string()
                    } else {
                        h
                    };
                    (h, port)
                }
                Err(_) => (e.clone(), String::new()),
            };
            if let Some(ip) = parse_ip(&phost) {
                p.ip_matchers.push(Matcher::Ip {
                    ip: ip.to16(),
                    port: pport,
                });
                continue;
            }
            if phost.is_empty() {
                continue;
            }
            if let Some(rest) = phost.strip_prefix("*.") {
                phost = format!(".{rest}");
            }
            let mut match_host = false;
            if !phost.starts_with('.') {
                match_host = true;
                phost = format!(".{phost}");
            }
            if let Ok(v) = idna_ascii(&phost) {
                phost = v;
            }
            p.domain_matchers.push(Matcher::Domain {
                host: phost,
                port: pport,
                match_host,
            });
        }
        p
    }

    /// `proxyForURL`: the proxy URL for a request URL, or `None` (direct).
    pub fn proxy_for_url(&self, req: &Url) -> Result<Option<Url>> {
        let proxy = match req.scheme.as_str() {
            "https" => self.https_proxy.as_ref(),
            "http" => {
                if self.http_proxy.is_some() && self.cfg.cgi {
                    return Err(Error::Go("refusing to use HTTP_PROXY value in CGI environment; see golang.org/s/cgihttpproxy".into()));
                }
                self.http_proxy.as_ref()
            }
            _ => None,
        };
        let Some(proxy) = proxy else { return Ok(None) };
        if !self.use_proxy(&canonical_addr(req)?)? {
            return Ok(None);
        }
        Ok(Some(proxy.clone()))
    }

    /// `useProxy`.
    fn use_proxy(&self, addr: &str) -> Result<bool> {
        if addr.is_empty() {
            return Ok(true);
        }
        let Ok((host, port)) = gonet::dial::split_host_port(addr) else {
            return Ok(false);
        };
        if host == "localhost" {
            return Ok(false);
        }
        // netip.ParseAddr accepts zones; net.IP drops them.
        let ip = parse_addr(&host).map(|(ip, _)| ip);
        if let Some(ip) = &ip {
            let b = ip.to16();
            let loopback = if ip.is4() {
                b.get(12) == Some(&127)
            } else {
                b == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
            };
            if loopback {
                return Ok(false);
            }
        }
        let addr = host.trim().to_lowercase();
        if let Some(ip) = &ip {
            for m in &self.ip_matchers {
                if matches(m, &addr, &port, Some(ip)) {
                    return Ok(false);
                }
            }
        }
        for m in &self.domain_matchers {
            if matches(m, &addr, &port, ip.as_ref()) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

fn matches(m: &Matcher, host: &str, port: &str, ip: Option<&Ip>) -> bool {
    match m {
        Matcher::All => true,
        Matcher::Cidr { net, prefix, v4 } => {
            ip.is_some_and(|ip| cidr_contains(net, *prefix, *v4, ip))
        }
        Matcher::Ip {
            ip: mip,
            port: mport,
        } => {
            if ip.is_some_and(|ip| ip.to16() == *mip) {
                return mport.is_empty() || mport == port;
            }
            false
        }
        Matcher::Domain {
            host: mhost,
            port: mport,
            match_host,
        } => {
            if ip.is_some() {
                return false;
            }
            if host.ends_with(mhost.as_str()) || (*match_host && Some(host) == mhost.get(1..)) {
                return mport.is_empty() || mport == port;
            }
            false
        }
    }
}

/// `idnaASCII(v)` (transport's and httpproxy's): an ASCII name as it is, any other through
/// `idna.Lookup.ToASCII` (UTS 46 non-transitional mapping with STD3 rules, hyphen, joiner
/// and bidi checks, Punycode); `Err` when that profile rejects the name (Go's callers
/// then keep the name unchanged).
pub(crate) fn idna_ascii(v: &str) -> std::result::Result<String, ()> {
    if v.is_ascii() {
        return Ok(v.to_string());
    }
    idna::uts46::Uts46::new()
        .to_ascii(
            v.as_bytes(),
            idna::uts46::AsciiDenyList::STD3,
            idna::uts46::Hyphens::Check,
            idna::uts46::DnsLength::Ignore,
        )
        .map(std::borrow::Cow::into_owned)
        .map_err(|_| ())
}

/// `idna.ToASCII(s)` (the Punycode profile `httpguts.PunycodeHostPort` uses): no mapping
/// or validation; `xn--` labels are decoded (an invalid one is
/// `idna: invalid label "<label without xn-->"`) and every non-ASCII label is
/// Punycode-encoded.
pub(crate) fn idna_punycode(s: &str) -> std::result::Result<String, crate::Error> {
    let mut err: Option<crate::Error> = None;
    let mut out: Vec<String> = Vec::new();
    for label in s.split('.') {
        let mut label = label.to_string();
        if let Some(rest) = label.strip_prefix("xn--") {
            match idna::punycode::decode_to_string(rest) {
                Some(u) => label = u,
                None => {
                    // `punyError(encoded)`: the label without its `xn--` prefix; the label
                    // is kept as it is.
                    if err.is_none() {
                        err = Some(crate::Error::Go(format!(
                            "idna: invalid label {}",
                            gojson::quote::quote_str(rest)
                        )));
                    }
                    out.push(label);
                    continue;
                }
            }
        }
        if !label.is_ascii() {
            match idna::punycode::encode_str(&label) {
                Some(a) => label = format!("xn--{a}"),
                None => {
                    if err.is_none() {
                        err = Some(crate::Error::Go(format!(
                            "idna: invalid label {}",
                            gojson::quote::quote_str(&label)
                        )));
                    }
                }
            }
        }
        out.push(label);
    }
    match err {
        Some(e) => Err(e),
        None => Ok(out.join(".")),
    }
}

/// `canonicalAddr` (httpproxy's): host (IDNA-ASCII) and port, defaulting by scheme.
fn canonical_addr(u: &Url) -> Result<String> {
    let mut addr = u.hostname().to_string();
    if let Ok(v) = idna_ascii(&addr) {
        addr = v;
    }
    let mut port = u.port().to_string();
    if port.is_empty() {
        port = match u.scheme.as_str() {
            "http" => "80",
            "https" => "443",
            "socks5" => "1080",
            _ => "",
        }
        .to_string();
    }
    Ok(join_host_port(&addr, &port))
}

static ENV_PROXY: OnceLock<ProxyFunc> = OnceLock::new();

/// `envProxyFunc()`: read from the environment once per process, as Go does.
pub fn env_proxy_func() -> &'static ProxyFunc {
    ENV_PROXY.get_or_init(|| Config::from_environment().proxy_func())
}
