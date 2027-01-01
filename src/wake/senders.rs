//! **The three ways a wake leaves the gateway**: Apple, Google, and any push
//! service of the open standard (Web Push, RFC 8030; UnifiedPush on Android).
//!
//! The keys are files in `<home>/modules/notify/secrets/`, put there by whoever
//! runs the node, mode 600:
//! * Apple: `AuthKey_<key id>.p8` as Apple names it, or `apns_key` with the
//!   setting `notify.apns_key_id`;
//! * Google: `fcm_service_account`, the service account's JSON;
//! * the open standard: `vapid.pem`, which the gateway makes itself.
//!
//! They are read at the start and again within a minute of a change, so a key can
//! be put in place or replaced while the node runs. Each new key is tried at once
//! ([`Keys::check`]) and the log says whether its service takes it: nothing of a
//! key is ever logged.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use serde::Deserialize;

use super::seal::Vapid;
use super::{now_ms, Phone, Platform, Push, Pushed, Sender};

/// Apple's production and development hosts.
const APNS_HOST: &str = "https://api.push.apple.com";
const APNS_SANDBOX_HOST: &str = "https://api.sandbox.push.apple.com";
/// Google's, fixed: the file of a service account names an address for the
/// sign-in as well, and a file must not decide where a signed request goes.
const GOOGLE_TOKEN: &str = "https://oauth2.googleapis.com/token";
const GOOGLE_SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";
/// The publisher of the CIRIS app at Apple, and the app: both are in the app's
/// public source. Another publisher sets `notify.apns_team_id` and `_topic`.
const TEAM: &str = "MHX9MGJ62V";
const TOPIC: &str = "ai.ciris.mobile";
/// Apple refuses a provider token older than an hour and one renewed more often
/// than every 20 minutes; Google's access token lives an hour.
const APNS_JWT_FOR: Duration = Duration::from_secs(40 * 60);
/// How long a service keeps a wake for a phone that is off.
const KEPT_S: u64 = 24 * 3_600;
/// Every wake replaces the one before it.
const COLLAPSE: &str = "ciris-wake";
/// The app's own words for the notification, by their ids in its language files.
pub const APNS_TITLE_KEY: &str = "push_wake_title";
/// See [`APNS_TITLE_KEY`].
pub const APNS_BODY_KEY: &str = "push_wake_body";
/// So often the folder is looked at again.
const LOOK_EVERY: Duration = Duration::from_secs(60);
/// So often a key that did not change is tried again: one that was withdrawn would
/// otherwise be noticed only by the first phone that is not woken.
const CHECK_EVERY: Duration = Duration::from_secs(24 * 3_600);
/// The longest endpoint of the open standard taken.
pub const MAX_ENDPOINT: usize = 1_000;

/// The body of a wake through Apple: the app's own neutral words, and beside
/// them what only the phone opens.
#[must_use]
pub fn apns_body(push: &Push) -> serde_json::Value {
    let mut aps = serde_json::json!({
        "alert": { "title-loc-key": APNS_TITLE_KEY, "loc-key": APNS_BODY_KEY },
        "content-available": 1,
        "mutable-content": 1,
        "interruption-level": if push.loud { "active" } else { "passive" },
    });
    if push.loud {
        aps["sound"] = "default".into();
    }
    let mut v = serde_json::json!({ "aps": aps });
    if let Some(s) = &push.sealed {
        v["ciris"] = super::b64(s).into();
    }
    v
}

/// The body of a wake through Google: a data message; the app shows its own
/// notification. `quiet` is there where the person wants no sound for what it is
/// about, which the app cannot know: it is not told what that is. Do not disturb is
/// the app's to add. It is as much as Apple is told by a sound that is not there.
#[must_use]
pub fn fcm_body(token: &str, push: &Push) -> serde_json::Value {
    let mut data = serde_json::json!({ "ciris": "wake" });
    if let Some(s) = &push.sealed {
        data["sealed"] = super::b64(s).into();
    }
    // While the phone is out of reach the newest of one name is kept: a quiet one
    // is not to take the place of one that rings.
    let mut collapse = COLLAPSE.to_owned();
    if !push.loud {
        data["quiet"] = "1".into();
        collapse.push_str("-quiet");
    }
    serde_json::json!({
        "message": {
            "token": token,
            "data": data,
            "android": { "priority": "HIGH", "collapse_key": collapse, "ttl": format!("{KEPT_S}s") },
        }
    })
}

struct ApnsKey {
    key: jsonwebtoken::EncodingKey,
    key_id: String,
    team_id: String,
    topic: String,
}

impl ApnsKey {
    /// The provider token Apple asks for.
    fn token(&self, iat_s: u64) -> Result<String, String> {
        let mut h = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        h.kid = Some(self.key_id.clone());
        jsonwebtoken::encode(&h, &serde_json::json!({ "iss": self.team_id, "iat": iat_s }), &self.key).map_err(|e| format!("apns_sign: {e}"))
    }
}

#[derive(Deserialize)]
struct ServiceAccount {
    project_id: String,
    client_email: String,
    private_key: String,
}

struct Cached {
    token: String,
    until: Instant,
}

/// The settings beside the keys (`notify.*`); each has a default or is read off
/// the key's file name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Named {
    pub apns_key_id: Option<String>,
    pub apns_team_id: Option<String>,
    pub apns_topic: Option<String>,
}

/// The keys as read from the folder.
#[derive(Default)]
struct Keys {
    apns: Option<ApnsKey>,
    fcm: Option<ServiceAccount>,
    vapid: Option<Vapid>,
    apns_token: tokio::sync::Mutex<Option<Cached>>,
    fcm_token: tokio::sync::Mutex<Option<Cached>>,
}

/// The key id in the name Apple gives the file.
fn key_id_of(file: &str) -> Option<&str> {
    let id = file.strip_prefix("AuthKey_")?.strip_suffix(".p8")?;
    (id.len() == 10 && id.bytes().all(|b| b.is_ascii_alphanumeric())).then_some(id)
}

fn read_private(path: &Path) -> Option<Vec<u8>> {
    let what = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o077 != 0) {
            tracing::warn!(file = %what, "wake: other users of this machine can read this key file; set its mode to 600");
        }
    }
    std::fs::read(path).map_err(|e| tracing::warn!(file = %what, error = %e, "wake: a key file was not read")).ok()
}

impl Keys {
    fn read(dir: &Path, named: &Named) -> Self {
        let mut files: Vec<PathBuf> = std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).collect();
        // Two of Apple's files while a key is replaced: the newer one.
        files.sort_by_key(|p| std::fs::metadata(p).and_then(|m| m.modified()).unwrap_or(SystemTime::UNIX_EPOCH));
        let apple = files.iter().rev().find_map(|p| Some((p.clone(), key_id_of(p.file_name()?.to_str()?)?.to_owned())));
        let apple = apple.or_else(|| {
            let p = dir.join("apns_key");
            if !p.exists() {
                return None;
            }
            let Some(id) = named.apns_key_id.clone() else {
                tracing::warn!("wake: there is an Apple key and no `notify.apns_key_id`; name the file AuthKey_<key id>.p8 or set it");
                return None;
            };
            Some((p, id))
        });
        let apns = apple.and_then(|(p, key_id)| {
            let key = jsonwebtoken::EncodingKey::from_ec_pem(&read_private(&p)?)
                .map_err(|e| tracing::warn!(error = %e, "wake: the Apple key file is not such a key"))
                .ok()?;
            let team_id = named.apns_team_id.clone().unwrap_or_else(|| TEAM.to_owned());
            Some(ApnsKey { key, key_id, team_id, topic: named.apns_topic.clone().unwrap_or_else(|| TOPIC.to_owned()) })
        });
        let google = dir.join("fcm_service_account");
        let fcm = google.exists().then(|| read_private(&google)).flatten().and_then(|b| {
            serde_json::from_slice::<ServiceAccount>(&b)
                // The error names a field and its place, never a value.
                .map_err(|e| tracing::warn!(line = e.line(), "wake: the Google key file is not a service account's"))
                .ok()
        });
        let vapid = std::fs::read_to_string(dir.join("vapid.pem")).ok().and_then(|t| {
            Vapid::read(&t).map_err(|e| tracing::warn!(error = %e, "wake: vapid.pem is not such a key")).ok()
        });
        Self { apns, fcm, vapid, ..Self::default() }
    }

    async fn apns_bearer(&self, key: &ApnsKey) -> Result<String, String> {
        let mut c = self.apns_token.lock().await;
        if let Some(t) = c.as_ref().filter(|t| t.until > Instant::now()) {
            return Ok(t.token.clone());
        }
        let token = key.token(now_ms() / 1000)?;
        *c = Some(Cached { token: token.clone(), until: Instant::now() + APNS_JWT_FOR });
        Ok(token)
    }

    async fn fcm_bearer(&self, http: &reqwest::Client, sa: &ServiceAccount) -> Result<String, String> {
        #[derive(Deserialize)]
        struct Tok {
            access_token: String,
            #[serde(default)]
            expires_in: u64,
        }
        let mut c = self.fcm_token.lock().await;
        if let Some(t) = c.as_ref().filter(|t| t.until > Instant::now()) {
            return Ok(t.token.clone());
        }
        let now = now_ms() / 1000;
        let claims = serde_json::json!({ "iss": sa.client_email, "scope": GOOGLE_SCOPE, "aud": GOOGLE_TOKEN, "iat": now, "exp": now + 3_600 });
        let key = jsonwebtoken::EncodingKey::from_rsa_pem(sa.private_key.as_bytes()).map_err(|_| "fcm_key".to_owned())?;
        let jwt = jsonwebtoken::encode(&jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256), &claims, &key).map_err(|_| "fcm_sign".to_owned())?;
        let r = http
            .post(GOOGLE_TOKEN)
            .form(&[("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"), ("assertion", jwt.as_str())])
            .send()
            .await
            .map_err(|e| format!("fcm_token_{}", transport_word(&e)))?;
        if !r.status().is_success() {
            return Err(format!("fcm_token_status_{}", r.status().as_u16()));
        }
        let t: Tok = r.json().await.map_err(|_| "fcm_token_body".to_owned())?;
        let life = Duration::from_secs(t.expires_in.clamp(120, 3_600) - 60);
        *c = Some(Cached { token: t.access_token.clone(), until: Instant::now() + life });
        Ok(t.access_token)
    }

    async fn apple(&self, http: &reqwest::Client, token: &str, sandbox: bool, push: &Push) -> Pushed {
        let Some(key) = &self.apns else { return Pushed::Failed("apns_no_key".into()) };
        let bearer = match self.apns_bearer(key).await {
            Ok(b) => b,
            Err(e) => return Pushed::Failed(e),
        };
        let host = if sandbox { APNS_SANDBOX_HOST } else { APNS_HOST };
        let sent = http
            .post(format!("{host}/3/device/{token}"))
            .bearer_auth(bearer)
            .header("apns-topic", &key.topic)
            .header("apns-push-type", "alert")
            .header("apns-priority", if push.loud { "10" } else { "5" })
            .header("apns-collapse-id", COLLAPSE)
            .header("apns-expiration", (now_ms() / 1000 + KEPT_S).to_string())
            .json(&apns_body(push))
            .send()
            .await;
        let r = match sent {
            Ok(r) => r,
            Err(e) => return Pushed::Failed(format!("apns_{}", transport_word(&e))),
        };
        let code = r.status().as_u16();
        if r.status().is_success() {
            return Pushed::Sent;
        }
        let said = r.json::<serde_json::Value>().await.unwrap_or_default();
        // Apple's own word, one of a fixed list.
        let why: String = said["reason"].as_str().unwrap_or_default().chars().filter(char::is_ascii_alphanumeric).take(40).collect();
        if code == 410 || matches!(why.as_str(), "BadDeviceToken" | "DeviceTokenNotForTopic" | "Unregistered") {
            Pushed::Gone(format!("apns_{code}_{why}"))
        } else {
            Pushed::Failed(format!("apns_{code}_{why}"))
        }
    }

    async fn google(&self, http: &reqwest::Client, token: &str, push: &Push) -> Pushed {
        let Some(sa) = &self.fcm else { return Pushed::Failed("fcm_no_key".into()) };
        let bearer = match self.fcm_bearer(http, sa).await {
            Ok(b) => b,
            Err(e) => return Pushed::Failed(e),
        };
        let url = format!("https://fcm.googleapis.com/v1/projects/{}/messages:send", sa.project_id);
        match http.post(url).bearer_auth(bearer).json(&fcm_body(token, push)).send().await {
            Ok(r) if r.status().is_success() => Pushed::Sent,
            // UNREGISTERED: the app is gone from that device.
            Ok(r) if r.status().as_u16() == 404 => Pushed::Gone("fcm_404".into()),
            Ok(r) => Pushed::Failed(format!("fcm_{}", r.status().as_u16())),
            Err(e) => Pushed::Failed(format!("fcm_{}", transport_word(&e))),
        }
    }

    async fn web(&self, http: &reqwest::Client, endpoint: &str, push: &Push) -> Pushed {
        let Some(vapid) = &self.vapid else { return Pushed::Failed("web_no_key".into()) };
        let (Some(url), Some(sealed)) = (endpoint_url(endpoint), &push.sealed) else { return Pushed::Failed("web_endpoint".into()) };
        let auth = match vapid.header(&url.origin().ascii_serialization(), now_ms() / 1000) {
            Ok(a) => a,
            Err(e) => return Pushed::Failed(e),
        };
        let sent = http
            .post(url)
            .header("authorization", auth)
            .header("content-encoding", "aes128gcm")
            .header("content-type", "application/octet-stream")
            .header("ttl", KEPT_S.to_string())
            .header("urgency", if push.loud { "high" } else { "normal" })
            .header("topic", COLLAPSE)
            .body(sealed.clone())
            .send()
            .await;
        match sent {
            Ok(r) if r.status().is_success() => Pushed::Sent,
            Ok(r) if matches!(r.status().as_u16(), 404 | 410) => Pushed::Gone(format!("web_{}", r.status().as_u16())),
            Ok(r) => Pushed::Failed(format!("web_{}", r.status().as_u16())),
            Err(e) => Pushed::Failed(format!("web_{}", transport_word(&e))),
        }
    }

    /// Ask each service whether it takes its key, and say so in the log. Apple is
    /// sent a wake for a device that does not exist: with a good key it answers
    /// that there is no such device.
    async fn check(&self, http: &reqwest::Client) {
        if self.apns.is_some() {
            let nobody = "0".repeat(64);
            match self.apple(http, &nobody, false, &Push { loud: false, sealed: None }).await {
                Pushed::Gone(_) | Pushed::Sent => tracing::info!("wake: Apple takes this node's key"),
                Pushed::Failed(why) => tracing::warn!(why = %why, "wake: Apple does not take this node's key, or cannot be reached"),
            }
        }
        if let Some(sa) = &self.fcm {
            match self.fcm_bearer(http, sa).await {
                Ok(_) => tracing::info!("wake: Google takes this node's key"),
                Err(why) => tracing::warn!(why = %why, "wake: Google does not take this node's key, or cannot be reached"),
            }
        }
    }
}

/// A transport failure in one word: a `reqwest` error's text can carry the URL,
/// and that ends in the device's token.
fn transport_word(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        "timeout"
    } else if e.is_connect() {
        "connect"
    } else {
        "request"
    }
}

/// An endpoint of the open standard, where it may be posted to: https on its own
/// port, a name or a public address, nothing secret in front of it. The phone
/// names the address, so without this a phone could have the gateway knock at
/// doors inside its own network.
#[must_use]
pub fn endpoint_url(s: &str) -> Option<reqwest::Url> {
    if s.len() > MAX_ENDPOINT {
        return None;
    }
    let u = reqwest::Url::parse(s).ok()?;
    let plain = u.scheme() == "https" && u.port().is_none() && u.username().is_empty() && u.password().is_none();
    let host = u.host_str()?.trim_matches(['[', ']']);
    let public = match host.parse::<IpAddr>() {
        Ok(ip) => is_public(ip),
        Err(_) => host.contains('.') && !host.ends_with(".local") && !host.ends_with(".internal") && !host.ends_with(".localhost"),
    };
    (plain && public).then_some(u)
}

/// Whether an address is one of the open internet.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let [x, y, z, _] = a.octets();
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_documentation()
                || x == 0
                || x >= 224
                || (x == 100 && (64..128).contains(&y))
                || (x == 192 && y == 0 && z == 0)
                || (x == 198 && (18..20).contains(&y)))
        }
        IpAddr::V6(a) => {
            // An IPv4 address in IPv6 clothes is judged as what it is.
            if let Some(v4) = a.to_ipv4_mapped() {
                return is_public(v4.into());
            }
            let s = a.segments();
            // Of the open internet is 2000::/3, less what translates to IPv4
            // (6to4, Teredo) and the documentation's range.
            (s[0] & 0xE000) == 0x2000 && s[0] != 0x2002 && !(s[0] == 0x2001 && (s[1] == 0 || s[1] == 0x0DB8))
        }
    }
}

/// Names answered with public addresses only: a name is looked up when it is
/// used, and can by then point inside.
struct PublicOnly;

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let found: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 0)).await?.filter(|a| is_public(a.ip())).collect();
            if found.is_empty() {
                return Err("no public address".into());
            }
            Ok(Box::new(found.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// What the folder held at the last look: names, sizes and times.
type Seen = Vec<(PathBuf, u64, Option<SystemTime>)>;

fn seen(dir: &Path) -> Seen {
    let mut v: Seen = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.metadata().ok().map(|m| (e.path(), m.len(), m.modified().ok())))
        .collect();
    v.sort();
    v
}

/// Whether the folder holds a key of Apple's or Google's: then this node is a
/// gateway.
#[must_use]
pub fn holds_keys(dir: &Path) -> bool {
    seen(dir).iter().filter_map(|(p, ..)| p.file_name()?.to_str()).any(|n| n == "apns_key" || n == "fcm_service_account" || key_id_of(n).is_some())
}

/// A client for all of them. Apple takes HTTP/2 and nothing else, and which one is
/// spoken is agreed in the TLS handshake. `rustls` is named because another crate
/// of the tree brings in the system's TLS, reqwest then prefers that one, and it
/// was found not to offer HTTP/2 here: Apple closed the connection.
fn https() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .use_rustls_tls()
        .timeout(Duration::from_secs(15))
        .connect_timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
}

/// The sender that talks to the services.
pub struct Services {
    dir: PathBuf,
    named: Named,
    http: reqwest::Client,
    /// For endpoints the phones name.
    http_web: reqwest::Client,
    keys: std::sync::RwLock<Arc<Keys>>,
}

impl Services {
    /// Read the keys in `dir`, look at them again every minute, and try them. The
    /// key for the open standard is made where there is none.
    ///
    /// # Errors
    /// No HTTPS client could be made.
    pub fn start(dir: PathBuf, named: Named) -> Result<Arc<Self>, String> {
        let http = https().build().map_err(|e| format!("https client: {e}"))?;
        let http_web = https().dns_resolver(Arc::new(PublicOnly)).no_proxy().build().map_err(|e| format!("https client: {e}"))?;
        let own = dir.join("vapid.pem");
        if !own.exists() {
            match Vapid::new_file().and_then(|t| super::write_private(&own, t.as_bytes()).map_err(|e| e.to_string())) {
                Ok(()) => tracing::info!("wake: this gateway made its key for push services of the open standard"),
                Err(e) => tracing::warn!(error = %e, "wake: no key for the open standard; Apple and Google are served"),
            }
        }
        let mut last = seen(&dir);
        let me = Arc::new(Self { keys: std::sync::RwLock::new(Arc::new(Keys::read(&dir, &named))), dir, named, http, http_web });
        let weak = Arc::downgrade(&me);
        tokio::spawn(async move {
            if let Some(s) = weak.upgrade() {
                s.keys().check(&s.http).await;
            }
            let mut checked = Instant::now();
            loop {
                tokio::time::sleep(LOOK_EVERY).await;
                let Some(s) = weak.upgrade() else { return };
                let now = seen(&s.dir);
                if now != last {
                    last = now;
                    let k = Arc::new(Keys::read(&s.dir, &s.named));
                    tracing::info!(apple = k.apns.is_some(), google = k.fcm.is_some(), open = k.vapid.is_some(), "wake: the key files changed and were read again");
                    *s.keys.write().unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::clone(&k);
                    k.check(&s.http).await;
                    checked = Instant::now();
                } else if checked.elapsed() >= CHECK_EVERY {
                    s.keys().check(&s.http).await;
                    checked = Instant::now();
                }
            }
        });
        Ok(me)
    }

    fn keys(&self) -> Arc<Keys> {
        Arc::clone(&self.keys.read().unwrap_or_else(std::sync::PoisonError::into_inner))
    }
}

#[async_trait::async_trait]
impl Sender for Services {
    fn serves(&self, platform: Platform) -> bool {
        let k = self.keys();
        match platform {
            Platform::Apns => k.apns.is_some(),
            Platform::Fcm => k.fcm.is_some(),
            Platform::Web => k.vapid.is_some(),
        }
    }

    fn vapid(&self) -> Option<String> {
        self.keys().vapid.as_ref().map(|v| v.public.clone())
    }

    async fn push(&self, to: &Phone, push: &Push) -> Pushed {
        let k = self.keys();
        match to.platform {
            Platform::Apns => k.apple(&self.http, &to.token, to.sandbox, push).await,
            Platform::Fcm => k.google(&self.http, &to.token, push).await,
            Platform::Web => k.web(&self.http_web, &to.token, push).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_leaves_says_nothing_but_that_there_is_something() {
        let loud = Push { loud: true, sealed: Some(vec![1, 2, 3]) };
        let a = apns_body(&loud);
        assert_eq!(a["aps"]["alert"], serde_json::json!({ "title-loc-key": "push_wake_title", "loc-key": "push_wake_body" }));
        assert_eq!((&a["aps"]["sound"], &a["aps"]["mutable-content"], &a["ciris"]), (&"default".into(), &1.into(), &"AQID".into()));
        let quiet = apns_body(&Push { loud: false, sealed: None });
        assert!(quiet["aps"].get("sound").is_none() && quiet.get("ciris").is_none());
        assert_eq!(quiet["aps"]["interruption-level"], "passive");
        let g = fcm_body("t", &loud);
        assert_eq!(g["message"]["data"], serde_json::json!({ "ciris": "wake", "sealed": "AQID" }));
        assert!(g["message"].get("notification").is_none(), "the app draws its own");
        assert_eq!(g["message"]["android"]["priority"], "HIGH");
        let q = fcm_body("t", &Push { loud: false, sealed: None });
        assert_eq!(q["message"]["data"], serde_json::json!({ "ciris": "wake", "quiet": "1" }));
        assert_ne!(q["message"]["android"]["collapse_key"], g["message"]["android"]["collapse_key"]);
    }

    #[test]
    fn a_phone_cannot_send_the_gateway_into_its_own_network() {
        for ok in ["https://ntfy.example.org/up?x=1", "https://8.8.8.8/p", "https://[2a00:1450::1]/p"] {
            assert!(endpoint_url(ok).is_some(), "{ok}");
        }
        for bad in [
            "http://ntfy.example.org/up",
            "https://ntfy.example.org:8443/up",
            "https://u:p@ntfy.example.org/up",
            "https://localhost/up",
            "https://db.internal/up",
            "https://127.0.0.1/up",
            "https://10.0.0.1/up",
            "https://100.64.0.1/up",
            "https://169.254.169.254/latest/meta-data",
            "https://192.168.1.1/up",
            "https://0.0.0.0/up",
            "https://[::1]/up",
            "https://[fe80::1]/up",
            "https://[fd00::1]/up",
            "https://[::ffff:10.0.0.1]/up",
            "https://[2002:a00:1::]/up",
            "file:///etc/passwd",
            "nonsense",
        ] {
            assert!(endpoint_url(bad).is_none(), "{bad}");
        }
        assert!(endpoint_url(&format!("https://ntfy.example.org/{}", "a".repeat(1_000))).is_none());
    }

    #[tokio::test]
    async fn a_name_that_points_inside_is_not_followed() {
        use reqwest::dns::Resolve;
        assert!(PublicOnly.resolve("localhost".parse().unwrap()).await.is_err());
    }

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("wake-keys-{tag}-{}-{}", std::process::id(), now_ms()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn apples_file_names_its_own_key_and_everything_else_has_a_default() {
        let d = dir("apple");
        assert!(!holds_keys(&d));
        std::fs::write(d.join("vapid.pem"), Vapid::new_file().unwrap()).unwrap();
        assert!(!holds_keys(&d), "the key a gateway makes itself makes no gateway");
        std::fs::write(d.join("AuthKey_ABCDE12345.p8"), Vapid::new_file().unwrap()).unwrap();
        assert!(holds_keys(&d));
        let k = Keys::read(&d, &Named::default());
        let a = k.apns.as_ref().unwrap();
        assert_eq!((a.key_id.as_str(), a.team_id.as_str(), a.topic.as_str()), ("ABCDE12345", TEAM, TOPIC));
        assert!(a.token(1_800_000_000).unwrap().split('.').count() == 3 && k.vapid.is_some() && k.fcm.is_none());
        std::fs::rename(d.join("AuthKey_ABCDE12345.p8"), d.join("apns_key")).unwrap();
        assert!(Keys::read(&d, &Named::default()).apns.is_none(), "which key it is must be said");
        let named = Named { apns_key_id: Some("ZZZZZ99999".into()), apns_team_id: Some("OTHERTEAM1".into()), apns_topic: Some("org.other".into()) };
        let k = Keys::read(&d, &named);
        let a = k.apns.as_ref().unwrap();
        assert_eq!((a.key_id.as_str(), a.team_id.as_str(), a.topic.as_str()), ("ZZZZZ99999", "OTHERTEAM1", "org.other"));
        std::fs::write(d.join("fcm_service_account"), r#"{"project_id":"p","client_email":"e","private_key":"k","token_uri":"https://evil.example/token"}"#).unwrap();
        assert!(Keys::read(&d, &named).fcm.is_some());
        std::fs::write(d.join("fcm_service_account"), "{}").unwrap();
        assert!(Keys::read(&d, &named).fcm.is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Against Apple and Google themselves, with keys made here that belong to
    /// nobody: the way there works, and they say no. Not in CI.
    /// `cargo test --lib wake::senders -- --ignored --nocapture`
    #[tokio::test]
    #[ignore = "asks Apple and Google"]
    async fn apple_and_google_answer() {
        let d = dir("live");
        std::fs::write(d.join("AuthKey_AAAAAAAAAA.p8"), Vapid::new_file().unwrap()).unwrap();
        let k = Keys::read(&d, &Named { apns_team_id: Some("AAAAAAAAAA".into()), apns_topic: Some("org.example.app".into()), ..Named::default() });
        let http = https().build().unwrap();
        let push = Push { loud: true, sealed: None };
        for sandbox in [true, false] {
            match k.apple(&http, &"0".repeat(64), sandbox, &push).await {
                Pushed::Failed(w) => assert_eq!(w, "apns_403_InvalidProviderToken"),
                other => panic!("{other:?}"),
            }
        }
        let r = http.post(GOOGLE_TOKEN).form(&[("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"), ("assertion", "a.b.c")]).send().await.unwrap();
        println!("google answers {}", r.status());
        assert_eq!(r.status().as_u16(), 400);
        let _ = std::fs::remove_dir_all(&d);
    }
}
