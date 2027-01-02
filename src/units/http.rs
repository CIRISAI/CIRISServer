//! The way out: one request to one place, and nothing that was not asked for.
//!
//! What the signed row describes is what the adapter asked, before any secret is
//! opened (CC 3.1.9.4): the method and the address, and the body where one is
//! sent. Headers are left out of it, and a secret stands in a header alone, so
//! no digest is ever taken over one.

use std::net::IpAddr;
use std::time::Duration;

use ciris_units::{BytesOf, Zeroizing};
use flate2::read::MultiGzDecoder;
use futures_util::StreamExt as _;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Method, Url};

/// Which program asks, and where its makers are found. Never who the person is.
const USER_AGENT: &str = concat!("CIRISServer/", env!("CARGO_PKG_VERSION"), " (+https://ciris.ai)");

/// What an adapter asks.
#[derive(Debug, Clone)]
pub(super) struct Request {
    method: Method,
    address: Url,
    headers: Vec<(&'static str, String)>,
    secret: Option<Secret>,
    body: Vec<u8>,
    /// The longest answer that is read, its coding undone.
    pub most: usize,
    /// The time it may take, where that is less than what its call has left.
    pub within: Option<Duration>,
    /// How long nothing may come from the service, where that is less than the
    /// time it may take. One that sends a sign of life now and then is at work.
    pub silence: Option<Duration>,
    /// The address is the owner's own choice, so it may be a machine on their
    /// network that has no certificate.
    pub owners_own: bool,
}

/// A secret in a header, after `before` (`Bearer `).
#[derive(Debug, Clone)]
pub(super) struct Secret {
    pub header: &'static str,
    pub before: &'static str,
    pub name: String,
}

impl Request {
    fn new(method: Method, address: Url, body: Vec<u8>) -> Self {
        let accept = ("accept", "application/json".to_owned());
        Self { method, address, headers: vec![accept], secret: None, body, most: 4 << 20, within: None, silence: None, owners_own: false }
    }

    /// A `GET`.
    pub(super) fn get(address: Url) -> Self {
        Self::new(Method::GET, address, Vec::new())
    }

    /// A `POST` of the JSON text `body`.
    pub(super) fn post_json(address: Url, body: String) -> Self {
        Self::new(Method::POST, address, body.into_bytes()).header("content-type", "application/json")
    }

    /// With the header `name`, which is all lower case.
    pub(super) fn header(mut self, name: &'static str, value: &str) -> Self {
        self.headers.push((name, value.to_owned()));
        self
    }

    /// With a secret.
    pub(super) fn secret(mut self, secret: Secret) -> Self {
        self.secret = Some(secret);
        self
    }

    /// The secret it needs, where it needs one.
    pub(super) fn needs(&self) -> Option<&Secret> {
        self.secret.as_ref()
    }

    /// Where it goes.
    pub(super) fn address(&self) -> &Url {
        &self.address
    }

    /// The bytes that describe it: the method, one space and the address; where
    /// it sends a body, a line feed and the body. The Constitution names the
    /// three parts; that a line feed joins the last is this node's choice, since
    /// no text fixes it yet.
    pub(super) fn described(&self) -> BytesOf {
        let mut bytes = format!("{} {}", self.method, self.address).into_bytes();
        if !self.body.is_empty() {
            bytes.push(b'\n');
            bytes.extend_from_slice(&self.body);
        }
        BytesOf::of(&bytes)
    }

    /// Host and path, never the query: a query can hold the question.
    pub(super) fn endpoint(&self) -> String {
        let port = self.address.port().map(|p| format!(":{p}")).unwrap_or_default();
        let all = format!("{}{port}{}", self.address.host_str().unwrap_or_default(), self.address.path());
        all.chars().take(512).collect()
    }
}

/// What came back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Reply {
    pub status: u16,
    /// Its coding undone.
    pub body: Vec<u8>,
    /// How long the service wants to be left alone, where it said so.
    pub retry_after: Option<Duration>,
}

/// Why there is no reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NoReply {
    /// The address is not one that may be asked. Nothing was sent.
    NotAllowed,
    /// Nobody answered.
    Unreachable,
    /// Not within the time.
    Late,
    /// Longer than the most.
    TooLong,
    /// Not in a form that reads.
    Garbled,
}

/// The client. It follows no redirect: a request with a question in its body, or
/// with a key, goes where it was sent or nowhere.
#[derive(Clone)]
pub(super) struct Client {
    far: reqwest::Client,
    /// For a machine of the owner's: a proxy set for this process would be
    /// handed what is meant to stay at home.
    near: reqwest::Client,
}

impl Client {
    /// # Errors
    /// The TLS set-up's.
    pub(super) fn new() -> reqwest::Result<Self> {
        let own = own_authorities(std::env::var_os("SSL_CERT_FILE").as_deref());
        let usual = || {
            let client = reqwest::Client::builder()
                // Without this the system's TLS, which Persist's model loader
                // brings into the build, is taken.
                .use_rustls_tls()
                .user_agent(USER_AGENT)
                .connect_timeout(Duration::from_secs(10))
                .pool_idle_timeout(Duration::from_secs(60))
                .redirect(reqwest::redirect::Policy::none());
            own.iter().cloned().fold(client, reqwest::ClientBuilder::add_root_certificate)
        };
        Ok(Self { far: usual().build()?, near: usual().no_proxy().build()? })
    }

    /// Send `r`, with `opened` for the secret it names.
    ///
    /// # Errors
    /// [`NoReply`]. Its log line names no address: a path can hold a question.
    pub(super) async fn send(&self, r: &Request, opened: Option<Zeroizing<String>>, within: Duration) -> Result<Reply, NoReply> {
        if !allowed(&r.address, r.owners_own) {
            return Err(NoReply::NotAllowed);
        }
        let mut headers = HeaderMap::new();
        for (name, value) in &r.headers {
            headers.append(HeaderName::from_static(name), value.parse().map_err(|_| NoReply::NotAllowed)?);
        }
        if let (Some(s), Some(value)) = (&r.secret, &opened) {
            let text = Zeroizing::new(format!("{}{}", s.before, value.as_str()));
            let mut value = HeaderValue::from_str(&text).map_err(|_| NoReply::NotAllowed)?;
            value.set_sensitive(true);
            headers.insert(HeaderName::from_static(s.header), value);
        }
        // reqwest is built without its own gzip, and undoes none.
        headers.insert(reqwest::header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        let client = if near(&r.address) { &self.near } else { &self.far };
        let asked = client.request(r.method.clone(), r.address.clone()).headers(headers).body(r.body.clone());
        tokio::time::timeout(within, read(asked, r.most, r.silence.unwrap_or(within))).await.unwrap_or(Err(NoReply::Late))
    }
}

/// The authorities whose certificates are taken besides the public ones: those
/// in the file that `SSL_CERT_FILE` names, as most programs read it. Without
/// them a model server with a certificate of one's own could not be asked, nor
/// anybody at all from a network that opens what leaves it.
fn own_authorities(file: Option<&std::ffi::OsStr>) -> Vec<reqwest::Certificate> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    let Some(file) = file.filter(|f| !f.is_empty()) else { return Vec::new() };
    let pem = std::fs::read(file).unwrap_or_else(|why| {
        tracing::warn!(%why, "units: SSL_CERT_FILE does not read, so only the public authorities are taken");
        Vec::new()
    });
    // Each by itself: a system's file can hold one that does not read, or that
    // TLS has no form for, and together such a one would cost all the others.
    let pem = String::from_utf8_lossy(&pem);
    let each = pem.split(BEGIN).skip(1).map(|rest| {
        let one = reqwest::Certificate::from_pem_bundle(format!("{BEGIN}{rest}").as_bytes()).ok()?.pop()?;
        let alone = reqwest::Client::builder().use_rustls_tls().tls_built_in_root_certs(false);
        alone.add_root_certificate(one.clone()).build().is_ok().then_some(one)
    });
    let (taken, left): (Vec<_>, Vec<_>) = each.partition(Option::is_some);
    if !left.is_empty() {
        tracing::warn!(left_out = left.len(), "units: not every certificate in SSL_CERT_FILE reads");
    }
    taken.into_iter().flatten().collect()
}

async fn read(asked: reqwest::RequestBuilder, most: usize, silence: Duration) -> Result<Reply, NoReply> {
    let broken = |e: reqwest::Error| {
        let late = e.is_timeout();
        tracing::info!(error = %e.without_url(), "units: a service could not be asked");
        if late {
            NoReply::Late
        } else {
            NoReply::Unreachable
        }
    };
    let silent = |_| NoReply::Late;
    let answer = tokio::time::timeout(silence, asked.send()).await.map_err(silent)?.map_err(broken)?;
    let (status, h) = (answer.status().as_u16(), answer.headers().clone());
    let mut body = Vec::new();
    let mut parts = answer.bytes_stream();
    while let Some(part) = tokio::time::timeout(silence, parts.next()).await.map_err(silent)? {
        let part = part.map_err(broken)?;
        if body.len() + part.len() > most {
            return Err(NoReply::TooLong);
        }
        body.extend_from_slice(&part);
    }
    let codings: Vec<_> = h.get_all(reqwest::header::CONTENT_ENCODING).iter().collect();
    let coding = match codings.as_slice() {
        [] => "",
        [one] => one.to_str().map_err(|_| NoReply::Garbled)?,
        _ => return Err(NoReply::Garbled),
    };
    Ok(Reply { status, body: unfold(coding, body, most)?, retry_after: retry_after(&h) })
}

/// Whether `address` is this machine or one in the owner's own network: what
/// the internet has no way to. The same as the agent's own rule for a model
/// that runs at its owner's (`llm_budget.py` there).
pub(super) fn near(address: &Url) -> bool {
    let Some(host) = address.host_str() else { return false };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    match host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
        Ok(ip) => match ip.to_canonical() {
            // 100.64.0.0/10: between machines joined over the internet, as by
            // Tailscale (RFC 6598). 0.0.0.0, which is often written for it, is
            // this machine.
            IpAddr::V4(v4) => {
                let joined = v4.octets()[0] == 100 && v4.octets()[1] & 0xc0 == 64;
                v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified() || joined
            }
            IpAddr::V6(v6) => {
                let [first, ..] = v6.segments();
                v6.is_loopback() || v6.is_unspecified() || first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80
            }
        },
        // A name without a dot, and the endings nobody can register: `.internal`
        // is kept for private use, and a container finds its host there.
        Err(_) => !host.contains('.') || [".localhost", ".local", ".lan", ".home.arpa", ".internal"].iter().any(|end| host.ends_with(end)),
    }
}

/// `https` to anybody. `http` to this machine and to the owner's own network,
/// and only where the owner named the address.
pub(super) fn allowed(address: &Url, owners_own: bool) -> bool {
    address.username().is_empty()
        && address.password().is_none()
        && address.host_str().is_some_and(|h| !h.is_empty())
        && match address.scheme() {
            "https" => true,
            "http" => owners_own && near(address),
            _ => false,
        }
}

/// `path` below the base address of a service.
pub(super) fn below(base: &Url, path: &str) -> Url {
    let mut address = base.clone();
    address.set_path(&format!("{}/{path}", base.path().trim_end_matches('/')));
    address
}

/// The body without its coding, never more than `most` bytes of it: a small
/// answer can unfold into a very long one.
fn unfold(coding: &str, body: Vec<u8>, most: usize) -> Result<Vec<u8>, NoReply> {
    use std::io::Read as _;
    match coding.trim().to_ascii_lowercase().as_str() {
        "" | "identity" => Ok(body),
        "gzip" | "x-gzip" => {
            let mut out = Vec::new();
            let read = MultiGzDecoder::new(body.as_slice()).take(most as u64 + 1).read_to_end(&mut out);
            read.map_err(|_| NoReply::Garbled)?;
            if out.len() > most {
                Err(NoReply::TooLong)
            } else {
                Ok(out)
            }
        }
        _ => Err(NoReply::Garbled),
    }
}

/// `Retry-After` in seconds, or as a date.
fn retry_after(h: &HeaderMap) -> Option<Duration> {
    let said = h.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?.trim();
    said.parse::<f64>().ok().and_then(|s| Duration::try_from_secs_f64(s).ok()).or_else(|| {
        let at = chrono::DateTime::parse_from_rfc2822(said).ok()?;
        (at.with_timezone(&chrono::Utc) - chrono::Utc::now()).to_std().ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(a: &str) -> Url {
        Url::parse(a).expect(a)
    }

    #[test]
    fn what_is_described_holds_no_secret_and_the_endpoint_no_question() {
        let r = Request::post_json(url("https://api.example.com/v1/chat?q=private"), "{\"a\":1}".into()).secret(Secret {
            header: "authorization",
            before: "Bearer ",
            name: "model.main".into(),
        });
        assert_eq!(r.described(), BytesOf::of(b"POST https://api.example.com/v1/chat?q=private\n{\"a\":1}"));
        assert_eq!(r.endpoint(), "api.example.com/v1/chat");
        let asked = Request::get(url("http://127.0.0.1:11434/v1/x?q=1"));
        assert_eq!((asked.endpoint().as_str(), asked.described()), ("127.0.0.1:11434/v1/x", BytesOf::of(b"GET http://127.0.0.1:11434/v1/x?q=1")));
    }

    #[test]
    fn plain_http_goes_to_the_owners_own_machines_alone() {
        for a in [
            "http://127.0.0.1:8080/",
            "http://0.0.0.0:11434/",
            "http://localhost/",
            "http://192.168.1.4/",
            "http://100.64.0.1/",
            "http://100.127.255.254:11434/",
            "http://jetson.local:8080/",
            "http://jetson/",
            "http://host.docker.internal:8080/",
            "http://[::1]/",
            "http://[::]/",
            "http://[fd00::1]/",
            "http://[::ffff:10.0.0.1]/",
        ] {
            assert!(near(&url(a)) && allowed(&url(a), true) && !allowed(&url(a), false), "{a}");
        }
        for a in [
            "http://example.com/",
            "http://8.8.8.8/",
            "http://100.63.255.255/",
            "http://100.128.0.1/",
            "http://127.0.0.1.example.com/",
            "http://internal.example.com/",
            "http://docker-internal.example/",
            "ftp://localhost/",
            "http://[2001:db8::1]/",
            "http://[::ffff:8.8.8.8]/",
            "http://local.example.com/",
        ] {
            assert!(!allowed(&url(a), true), "{a}");
        }
        assert!(allowed(&url("https://example.com/"), false) && !allowed(&url("https://me:pw@example.com/"), true));
    }

    /// A service that sends `parts`, `pause` before each of them.
    async fn a_service(parts: &'static [&'static str], pause: Duration) -> Url {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a port");
        let at = url(&format!("http://{}/", listener.local_addr().expect("its address")));
        tokio::spawn(async move {
            let (mut asker, _) = listener.accept().await.expect("an asker");
            asker.read(&mut [0; 4096]).await.expect("a request");
            for part in parts {
                tokio::time::sleep(pause).await;
                asker.write_all(part.as_bytes()).await.expect("sent");
            }
        });
        at
    }

    #[tokio::test]
    async fn a_service_that_gives_signs_of_life_gets_its_time_and_a_silent_one_does_not() {
        const SLOW: &[&str] = &["HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\n", "\n", "\n", "\n", "ja!"];
        let client = Client::new().expect("a client");
        let ms = Duration::from_millis;
        let ask = |at: Url, silence: Option<Duration>, within: Duration| {
            let r = Request { silence, owners_own: true, ..Request::get(at) };
            let client = client.clone();
            async move { client.send(&r, None, within).await.map(|reply| reply.body) }
        };
        // 1.5 seconds in all, 0.3 between two signs.
        assert_eq!(ask(a_service(SLOW, ms(300)).await, Some(ms(1000)), ms(20_000)).await, Ok(b"\n\n\nja!".to_vec()));
        let before = std::time::Instant::now();
        assert_eq!(ask(a_service(SLOW, ms(5000)).await, Some(ms(300)), ms(20_000)).await, Err(NoReply::Late), "before the headers");
        const STUCK: &[&str] = &["HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\n"];
        assert_eq!(ask(a_service(STUCK, ms(1)).await, Some(ms(300)), ms(20_000)).await, Err(NoReply::Unreachable), "gone in the middle");
        assert_eq!(ask(a_service(SLOW, ms(300)).await, None, ms(700)).await, Err(NoReply::Late), "the whole has its end too");
        assert!(before.elapsed() < ms(4000), "{:?}", before.elapsed());
    }

    #[test]
    fn the_machines_own_authorities_are_taken_and_a_broken_one_costs_no_other() {
        const OWN: &str = include_str!("../yubico_attestation_ca.pem");
        let folder = std::env::temp_dir().join(format!("units-authorities-{}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("a folder");
        let held = |name: &str, text: &str| {
            let file = folder.join(name);
            std::fs::write(&file, text).expect("written");
            own_authorities(Some(file.as_os_str())).len()
        };
        let all = OWN.matches("BEGIN CERTIFICATE").count();
        assert!(all > 1);
        assert_eq!((held("own", OWN), held("none", "no certificate")), (all, 0));
        // No certificate, no base64, no end.
        for broken in ["AAAA\n-----END CERTIFICATE-----\n", "?\n-----END CERTIFICATE-----\n", "AAAA\n"] {
            let broken = format!("-----BEGIN CERTIFICATE-----\n{broken}");
            assert_eq!((held("before", &format!("{broken}{OWN}")), held("after", &format!("{OWN}{broken}"))), (all, all), "{broken}");
        }
        assert_eq!((own_authorities(None).len(), own_authorities(Some(folder.join("gone").as_os_str())).len()), (0, 0));
        std::fs::remove_dir_all(&folder).expect("cleared");
    }

    #[test]
    fn a_small_answer_does_not_unfold_into_an_endless_one() {
        use std::io::Write as _;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gz.write_all(&vec![b'a'; 1 << 20]).expect("packed");
        let packed = gz.finish().expect("packed");
        assert!(packed.len() < 4096);
        assert_eq!(unfold("gzip", packed.clone(), 1 << 10), Err(NoReply::TooLong));
        assert_eq!(unfold("GZIP", packed.clone(), 1 << 20).map(|b| b.len()), Ok(1 << 20));
        assert_eq!((unfold("br", packed.clone(), 1 << 20), unfold("gzip", b"no".to_vec(), 9)), (Err(NoReply::Garbled), Err(NoReply::Garbled)));
        assert_eq!(unfold("", packed.clone(), 1 << 20), Ok(packed));
    }
}
