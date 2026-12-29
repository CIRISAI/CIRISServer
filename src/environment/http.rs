//! The way out: one `GET` to one host, and nothing that was not asked for.

use std::time::Duration;

use chrono::{DateTime, Utc};
use flate2::read::MultiGzDecoder;
use futures_util::StreamExt as _;
use reqwest::header::{HeaderMap, HeaderName};
use reqwest::redirect::Policy;
use reqwest::Url;

use super::host::{FetchError, Request, Response};

/// Which program asks, and where to find who makes it. Never who the person
/// is, and no address to write to. api.met.no and api.weather.gov want a
/// program and a way to its makers.
pub(super) const USER_AGENT: &str = concat!("CIRISServer/", env!("CARGO_PKG_VERSION"), " (+https://ciris.ai)");

/// The client. `https_only` is false only in this file's tests, which have no
/// certificate.
pub(super) fn client(https_only: bool) -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .https_only(https_only)
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(90))
        .redirect(Policy::custom(|a| {
            let stays = a.previous().first().is_some_and(|first| same_place(first, a.url()));
            if stays && a.previous().len() <= 3 { a.follow() } else { a.stop() }
        }))
        .build()
}

fn same_place(first: &Url, next: &Url) -> bool {
    first.scheme() == next.scheme()
        && first.host_str() == next.host_str()
        && first.port_or_known_default() == next.port_or_known_default()
}

/// The body without its `Content-Encoding`, never more than `most` bytes of
/// it: a small answer can unfold into a very long one.
fn unfold(coding: &str, body: Vec<u8>, most: usize) -> Result<Vec<u8>, FetchError> {
    use std::io::Read as _;
    match coding.trim().to_ascii_lowercase().as_str() {
        "" | "identity" => Ok(body),
        "gzip" | "x-gzip" => {
            let mut out = Vec::new();
            let read = MultiGzDecoder::new(body.as_slice()).take(most as u64 + 1).read_to_end(&mut out);
            read.map_err(|_| FetchError::Garbled)?;
            if out.len() > most { Err(FetchError::TooLarge) } else { Ok(out) }
        }
        _ => Err(FetchError::Garbled),
    }
}

/// Send `r`. api.met.no wants every client to take gzip; it is undone here,
/// for this module's client alone. The errors carry no address: the address holds the question.
pub(super) async fn fetch(client: &reqwest::Client, r: Request, now: DateTime<Utc>) -> Result<Response, FetchError> {
    let mut ask = client.get(&r.url).header(reqwest::header::ACCEPT, r.accept).header(reqwest::header::ACCEPT_ENCODING, "gzip");
    if let Some(t) = &r.etag {
        ask = ask.header(reqwest::header::IF_NONE_MATCH, t);
    }
    if let Some(t) = &r.last_modified {
        ask = ask.header(reqwest::header::IF_MODIFIED_SINCE, t);
    }
    let answer = ask.send().await.map_err(|e| {
        tracing::info!(error = %e.without_url(), "environment: a source could not be asked");
        FetchError::Unreachable
    })?;
    let h = answer.headers().clone();
    let mut out = Response {
        status: answer.status().as_u16(),
        body: Vec::new(),
        fresh_for: fresh_for(&h, now),
        retry_after: retry_after(&h, now),
        etag: text(&h, &reqwest::header::ETAG),
        last_modified: text(&h, &reqwest::header::LAST_MODIFIED),
    };
    if matches!(out.status, 200 | 203) {
        let mut parts = answer.bytes_stream();
        while let Some(part) = parts.next().await {
            let part = part.map_err(|_| FetchError::Unreachable)?;
            if out.body.len() + part.len() > r.max_bytes {
                return Err(FetchError::TooLarge);
            }
            out.body.extend_from_slice(&part);
        }
        // Several codings, or one that is no text, are not what was asked for.
        let codings: Vec<_> = h.get_all(reqwest::header::CONTENT_ENCODING).iter().collect();
        let coding = match codings.as_slice() {
            [] => "",
            [one] => one.to_str().map_err(|_| FetchError::Garbled)?,
            _ => return Err(FetchError::Garbled),
        };
        out.body = unfold(coding, out.body, r.max_bytes)?;
    }
    Ok(out)
}

fn text(h: &HeaderMap, name: &HeaderName) -> Option<String> {
    h.get(name)?.to_str().ok().filter(|t| t.len() <= 512).map(str::to_owned)
}

fn date(t: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc2822(t.trim()).ok().map(|d| d.with_timezone(&Utc))
}

/// `Cache-Control: max-age`, else `Expires` by the source's own clock.
fn fresh_for(h: &HeaderMap, now: DateTime<Utc>) -> Option<Duration> {
    let control = text(h, &reqwest::header::CACHE_CONTROL).unwrap_or_default().to_ascii_lowercase();
    for part in control.split(',').map(str::trim) {
        if matches!(part, "no-store" | "no-cache") {
            return Some(Duration::ZERO);
        }
        if let Some(secs) = part.strip_prefix("max-age=").and_then(|s| s.parse().ok()) {
            return Some(Duration::from_secs(secs));
        }
    }
    let expires = date(&text(h, &reqwest::header::EXPIRES)?)?;
    let here = text(h, &reqwest::header::DATE).and_then(|d| date(&d)).unwrap_or(now);
    Some((expires - here).to_std().unwrap_or_default())
}

/// `Retry-After`, in seconds or as a date.
fn retry_after(h: &HeaderMap, now: DateTime<Utc>) -> Option<Duration> {
    let said = text(h, &reqwest::header::RETRY_AFTER)?;
    match said.trim().parse() {
        Ok(secs) => Some(Duration::from_secs(secs)),
        Err(_) => (date(&said)? - now).to_std().ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap as Sent;
    use axum::response::Redirect;
    use axum::routing::get;

    fn request(url: String) -> Request {
        Request { url, accept: "application/json", etag: Some("\"a\"".into()), last_modified: None, max_bytes: 1000 }
    }

    async fn serve(r: axum::Router) -> u16 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = l.local_addr().expect("address").port();
        tokio::spawn(async move { axum::serve(l, r).await });
        port
    }

    #[tokio::test]
    async fn one_host_one_length_and_no_person() {
        let port = serve(
            axum::Router::new()
                .route("/who", get(|h: Sent| async move {
                    format!("{}|{}", h["user-agent"].to_str().unwrap_or(""), h["if-none-match"].to_str().unwrap_or(""))
                }))
                .route("/long", get(|| async { "x".repeat(1001) }))
                .route("/here", get(|| async { Redirect::temporary("/who") }))
                .route("/away", get(|h: Sent| async move {
                    let port = h["host"].to_str().unwrap_or("").rsplit(':').next().unwrap_or("").to_owned();
                    Redirect::temporary(&format!("http://localhost:{port}/who"))
                })),
        )
        .await;
        let c = client(false).expect("client");
        let ask = |p: &str| fetch(&c, request(format!("http://127.0.0.1:{port}{p}")), Utc::now());
        let who = ask("/who").await.expect("an answer");
        assert_eq!(String::from_utf8_lossy(&who.body), format!("{USER_AGENT}|\"a\""));
        assert!(!USER_AGENT.contains('@') && USER_AGENT.contains("https://ciris.ai"));
        assert_eq!(ask("/long").await, Err(FetchError::TooLarge));
        assert_eq!(ask("/here").await.map(|r| r.status), Ok(200), "a redirect on the same host is followed");
        assert_eq!(ask("/away").await.map(|r| r.status), Ok(307), "a redirect to another host is not");
        let strict = client(true).expect("client");
        assert_eq!(fetch(&strict, request(format!("http://127.0.0.1:{port}/who")), Utc::now()).await, Err(FetchError::Unreachable));
    }

    #[tokio::test]
    async fn gzip_is_undone_and_the_limit_is_on_what_comes_out() {
        fn gz(body: &[u8]) -> Vec<u8> {
            use std::io::Write as _;
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
            e.write_all(body).expect("written");
            e.finish().expect("finished")
        }
        const SAID: &[u8] = b"{\"n\":1}";
        let exact = gz(&[b'x'; 1000]);
        let bomb = gz(&[b'x'; 100_000]);
        assert!(bomb.len() < 1000, "short on the wire: {}", bomb.len());
        let cut = gz(SAID)[..15].to_vec();
        let coded = |coding: &'static str, body: Vec<u8>| {
            get(move |h: Sent| async move {
                assert_eq!(h["accept-encoding"], "gzip");
                ([("content-encoding", coding)], body)
            })
        };
        let port = serve(
            axum::Router::new()
                .route("/plain", get(|| async { SAID }))
                .route("/gzip", coded("gzip", gz(SAID)))
                .route("/exact", coded("GZIP", exact))
                .route("/bomb", coded("gzip", bomb))
                .route("/cut", coded("gzip", cut))
                .route("/not", coded("gzip", SAID.to_vec()))
                .route("/other", coded("br", SAID.to_vec())),
        )
        .await;
        let c = client(false).expect("client");
        let ask = async |p: &str| fetch(&c, request(format!("http://127.0.0.1:{port}{p}")), Utc::now()).await.map(|r| r.body);
        assert_eq!(ask("/gzip").await.as_deref(), Ok(SAID));
        assert_eq!(ask("/gzip").await, ask("/plain").await, "the same answer has the same digest");
        assert_eq!(ask("/exact").await.map(|b| b.len()), Ok(1000));
        assert_eq!(ask("/bomb").await, Err(FetchError::TooLarge));
        for p in ["/cut", "/not", "/other"] {
            assert_eq!(ask(p).await, Err(FetchError::Garbled), "{p}");
        }
    }

    #[test]
    fn the_sources_own_caching_words() {
        let now = date("Tue, 29 Dec 2026 05:00:00 GMT").expect("a date");
        let h = |pairs: &[(&'static str, &str)]| {
            pairs.iter().map(|(k, v)| (HeaderName::from_static(k), v.parse().expect("a value"))).collect::<HeaderMap>()
        };
        let secs = |d: Option<Duration>| d.map(|d| d.as_secs());
        assert_eq!(secs(fresh_for(&h(&[("cache-control", "public, max-age=60"), ("expires", "0")]), now)), Some(60));
        // By the source's clock: this device's may be hours off.
        let e = [("date", "Tue, 29 Dec 2026 07:00:00 GMT"), ("expires", "Tue, 29 Dec 2026 07:31:00 GMT")];
        assert_eq!(secs(fresh_for(&h(&e), now)), Some(1860));
        assert_eq!(secs(fresh_for(&h(&[]), now)), None);
        assert_eq!(secs(retry_after(&h(&[("retry-after", "120")]), now)), Some(120));
        assert_eq!(secs(retry_after(&h(&[("retry-after", "Tue, 29 Dec 2026 05:01:00 GMT")]), now)), Some(60));
    }
}
