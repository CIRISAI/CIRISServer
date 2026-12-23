//! **Push-to-wake: the gateway a canonical runs** (CIRISEdge#1193, CIRISClient#675;
//! the owner's rulings of 2026-12-23: a push through Apple and Google that
//! carries no content, and "the gateways are all the canonicals").
//!
//! A phone's node sleeps 30 s after its app leaves the screen
//! ([`crate::node_lifecycle`]) and hears nothing until the app is opened. A
//! platform push is the only prompt way to reach a closed app on iOS, and the
//! key that may send one is issued to the app's publisher. So the nodes that
//! hold that key are the gateways, and every other node asks one of them.
//!
//! What a gateway is told, and what it sends:
//! * `register {platform, token, sandbox?}`: a node hands over ITS OWN push
//!   token. The request door has verified the sender's node key
//!   (`IncomingRequest::sender_key_id`), and a token is only ever filed under
//!   that key, so nobody registers for another node;
//! * `unregister`: the same node takes it back (sign-out, erase);
//! * `wake {target}`: any node with a verified key asks that `target`'s phone
//!   be woken. The gateway sends one push that says nothing: no sender, no
//!   room, no count, no text of ours (the phone shows its own words for "there
//!   is something new", in its own language). The phone then pulls over the
//!   mesh as it does at any opening.
//!
//! What Apple and Google learn: that this device was woken, and when. What the
//! gateway learns beyond what a canonical already sees: a node key's push
//! token, and who asked for whom. Neither is ever a row: the registry is a
//! file in this node's home ([`REGISTRY_FILE`], mode 600), read by nothing
//! else and replicated to nobody.
//!
//! A wake is answered `accepted` whether or not the target is registered here,
//! so an asker cannot use the gateway to learn who has a phone. An asker over
//! its own rate is refused by name; a target's own limit is silent.
//!
//! Limits ([`Limits`]): a target is pushed at most once a minute and twenty
//! times an hour, whoever asks; one asker may ask thirty times a minute. A
//! push is collapsed with the one before it on the device, so several are
//! shown as one.
//!
//! NOT BUILT HERE YET (the tracking list is on CIRISServer's push-to-wake
//! issue): the phone's side (taking the token from its host and registering
//! it), the asker's side (asking when a peer cannot be reached), and wake
//! permissions a person can take back.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// The request kind (the server's own range; `0x0A02` is the device seat).
pub const WAKE_KIND: u32 = 0x0000_0A03;
/// The payload version.
pub const PAYLOAD_V: u64 = 1;
/// The registry's file in the node's home.
pub const REGISTRY_FILE: &str = "wake_registry.json";
/// The longest push token taken (an FCM token is about 160 characters, an
/// APNs one 64 to 200).
pub const MAX_TOKEN_LEN: usize = 512;
/// A registration not renewed for this long is dropped. A phone registers at
/// every opening, so one this old belongs to an app that is gone.
pub const REGISTRATION_TTL_MS: u64 = 60 * 24 * 3_600_000;
/// Most registrations kept.
pub const MAX_REGISTRATIONS: usize = 200_000;

/// Refusal: the payload is not a wake request of this version.
pub const REFUSED_PAYLOAD: &str = "wake_bad_payload";
/// Refusal: this gateway holds no key for the platform named.
pub const REFUSED_PLATFORM: &str = "wake_platform_unavailable";
/// Refusal: the token is empty, too long or not printable ASCII.
pub const REFUSED_TOKEN: &str = "wake_bad_token";
/// Refusal: this asker asked too often.
pub const REFUSED_RATE: &str = "wake_rate";
/// Refusal: the registry is full.
pub const REFUSED_FULL: &str = "wake_registry_full";

/// The push service a token belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    /// Apple Push Notification service.
    Apns,
    /// Firebase Cloud Messaging.
    Fcm,
}

/// One node's push token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registration {
    /// The service.
    pub platform: Platform,
    /// The token the service gave the app.
    pub token: String,
    /// APNs only: the token is for Apple's development environment.
    #[serde(default)]
    pub sandbox: bool,
    /// When it was last registered.
    pub at_ms: u64,
}

/// A request's payload (JSON).
#[derive(Debug, Deserialize)]
struct Ask {
    v: u64,
    op: String,
    #[serde(default)]
    platform: Option<Platform>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    sandbox: bool,
    #[serde(default)]
    target: Option<String>,
}

/// The gateway's limits.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The least time between two pushes to one target.
    pub target_gap_ms: u64,
    /// Most pushes to one target in an hour.
    pub target_per_hour: u32,
    /// Most asks from one asker in a minute.
    pub asker_per_minute: u32,
    /// Most keys the limiter remembers.
    pub tracked: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { target_gap_ms: 60_000, target_per_hour: 20, asker_per_minute: 30, tracked: 100_000 }
    }
}

#[derive(Default)]
struct Window {
    start_ms: u64,
    count: u32,
    last_ms: u64,
}

#[derive(Default)]
struct Limiter {
    askers: HashMap<String, Window>,
    targets: HashMap<String, Window>,
}

impl Limiter {
    fn asker_ok(&mut self, l: &Limits, asker: &str, now: u64) -> bool {
        Self::prune(&mut self.askers, l.tracked, now, 60_000);
        let w = self.askers.entry(asker.to_owned()).or_default();
        if now.saturating_sub(w.start_ms) >= 60_000 {
            *w = Window { start_ms: now, count: 0, last_ms: now };
        }
        w.count += 1;
        w.last_ms = now;
        w.count <= l.asker_per_minute
    }

    fn target_ok(&mut self, l: &Limits, target: &str, now: u64) -> bool {
        Self::prune(&mut self.targets, l.tracked, now, 3_600_000);
        let w = self.targets.entry(target.to_owned()).or_default();
        if w.count > 0 && now.saturating_sub(w.last_ms) < l.target_gap_ms {
            return false;
        }
        if now.saturating_sub(w.start_ms) >= 3_600_000 {
            w.start_ms = now;
            w.count = 0;
        }
        if w.count >= l.target_per_hour {
            return false;
        }
        w.count += 1;
        w.last_ms = now;
        true
    }

    /// At the bound, forget every window that has run out; if none has, forget all
    /// (a flood of distinct keys must not grow the table, and a forgotten
    /// window only ever allows one more push).
    fn prune(m: &mut HashMap<String, Window>, max: usize, now: u64, span: u64) {
        if m.len() < max {
            return;
        }
        m.retain(|_, w| now.saturating_sub(w.last_ms) < span);
        if m.len() >= max {
            m.clear();
        }
    }
}

/// The tokens this gateway holds, kept in one file in the node's home.
pub struct Registry {
    path: Option<PathBuf>,
    by_key: Mutex<HashMap<String, Registration>>,
}

impl Registry {
    /// Open the registry at `path` (`None`: memory only). A file that cannot be
    /// read starts an empty registry: every phone registers again at its next
    /// opening.
    #[must_use]
    pub fn open(path: Option<PathBuf>) -> Self {
        let by_key = path
            .as_deref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice::<HashMap<String, Registration>>(&b).ok())
            .unwrap_or_default();
        Self { path, by_key: Mutex::new(by_key) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Registration>> {
        self.by_key.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// How many nodes are registered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether nothing is registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The registration of `key`, if it is still within [`REGISTRATION_TTL_MS`].
    #[must_use]
    pub fn get(&self, key: &str, now: u64) -> Option<Registration> {
        self.lock().get(key).filter(|r| now.saturating_sub(r.at_ms) < REGISTRATION_TTL_MS).cloned()
    }

    fn put(&self, key: &str, reg: Registration, now: u64) -> bool {
        {
            let mut m = self.lock();
            if !m.contains_key(key) && m.len() >= MAX_REGISTRATIONS {
                m.retain(|_, r| now.saturating_sub(r.at_ms) < REGISTRATION_TTL_MS);
                if m.len() >= MAX_REGISTRATIONS {
                    return false;
                }
            }
            m.insert(key.to_owned(), reg);
        }
        self.save();
        true
    }

    fn remove(&self, key: &str) {
        if self.lock().remove(key).is_some() {
            self.save();
        }
    }

    /// Remove `key`'s registration only if it still holds `token` (the service
    /// said that token is dead; a newer one registered meanwhile stays).
    fn remove_token(&self, key: &str, token: &str) {
        let gone = {
            let mut m = self.lock();
            if m.get(key).is_some_and(|r| r.token == token) {
                m.remove(key);
                true
            } else {
                false
            }
        };
        if gone {
            self.save();
        }
    }

    /// Write the file whole, beside itself, then rename over it. A failure is
    /// logged and costs nothing but the registrations since the last write.
    fn save(&self) {
        let Some(path) = self.path.as_deref() else { return };
        let bytes = match serde_json::to_vec(&*self.lock()) {
            Ok(b) => b,
            Err(e) => return tracing::warn!(error = %e, "wake: the registry was not written"),
        };
        if let Err(e) = write_private(path, &bytes) {
            tracing::warn!(error = %e, "wake: the registry was not written");
        }
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("json.tmp");
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// What became of one push.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pushed {
    /// The service took it.
    Sent,
    /// The service says the token is dead: the registration goes.
    Gone,
    /// It was not sent, and why (a status or a transport word; never a token).
    Failed(String),
}

/// The thing that talks to Apple and Google. A test has one that records.
#[async_trait::async_trait]
pub trait Sender: Send + Sync {
    /// Whether this sender holds a key for `platform`.
    fn serves(&self, platform: Platform) -> bool;
    /// Send one content-free push.
    async fn push(&self, reg: &Registration) -> Pushed;
}

/// The gateway: the registry, the limits and a sender.
pub struct Gateway {
    registry: Registry,
    limits: Limits,
    limiter: Mutex<Limiter>,
    sender: Arc<dyn Sender>,
}

/// A request's answer: `Ok(body)` or `Err(refusal name)`.
pub type Answer = Result<Vec<u8>, &'static str>;

fn state(word: &str) -> Vec<u8> {
    serde_json::json!({ "v": PAYLOAD_V, "state": word }).to_string().into_bytes()
}

impl Gateway {
    /// A gateway over `registry` that pushes through `sender`.
    #[must_use]
    pub fn new(registry: Registry, limits: Limits, sender: Arc<dyn Sender>) -> Arc<Self> {
        Arc::new(Self { registry, limits, limiter: Mutex::new(Limiter::default()), sender })
    }

    /// The gateway this node runs, when its environment names a push key
    /// ([`HttpSender::from_env`]); `None` on every other node.
    #[must_use]
    pub fn from_env(home: &Path) -> Option<Arc<Self>> {
        let sender = HttpSender::from_env()?;
        let registry = Registry::open(Some(home.join(REGISTRY_FILE)));
        tracing::info!(
            apns = sender.serves(Platform::Apns),
            fcm = sender.serves(Platform::Fcm),
            registered = registry.len(),
            "wake: this node is a push-to-wake gateway"
        );
        Some(Self::new(registry, Limits::default(), Arc::new(sender)))
    }

    /// The registry, for a count.
    #[must_use]
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Answer one request from the node whose verified key is `sender_key`.
    pub async fn answer(&self, sender_key: &str, payload: &[u8], now: u64) -> Answer {
        let ask: Ask = serde_json::from_slice(payload).map_err(|_| REFUSED_PAYLOAD)?;
        if ask.v != PAYLOAD_V {
            return Err(REFUSED_PAYLOAD);
        }
        let asker_ok = self
            .limiter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .asker_ok(&self.limits, sender_key, now);
        if !asker_ok {
            return Err(REFUSED_RATE);
        }
        match ask.op.as_str() {
            "register" => {
                let (Some(platform), Some(token)) = (ask.platform, ask.token) else {
                    return Err(REFUSED_PAYLOAD);
                };
                if token.is_empty() || token.len() > MAX_TOKEN_LEN || !token.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err(REFUSED_TOKEN);
                }
                if !self.sender.serves(platform) {
                    return Err(REFUSED_PLATFORM);
                }
                let reg = Registration { platform, token, sandbox: ask.sandbox, at_ms: now };
                if !self.registry.put(sender_key, reg, now) {
                    return Err(REFUSED_FULL);
                }
                Ok(state("registered"))
            }
            "unregister" => {
                self.registry.remove(sender_key);
                Ok(state("unregistered"))
            }
            "wake" => {
                let target = ask.target.filter(|t| !t.is_empty() && t.len() <= 256).ok_or(REFUSED_PAYLOAD)?;
                self.wake(&target, now).await;
                // The same answer whatever happened: see the module text.
                Ok(state("accepted"))
            }
            _ => Err(REFUSED_PAYLOAD),
        }
    }

    async fn wake(&self, target: &str, now: u64) {
        let Some(reg) = self.registry.get(target, now) else { return };
        let ok = self
            .limiter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .target_ok(&self.limits, target, now);
        if !ok {
            return;
        }
        match self.sender.push(&reg).await {
            Pushed::Sent => tracing::info!(platform = ?reg.platform, "wake: pushed"),
            Pushed::Gone => {
                tracing::info!(platform = ?reg.platform, "wake: the service says the token is dead; registration dropped");
                self.registry.remove_token(target, &reg.token);
            }
            Pushed::Failed(why) => tracing::warn!(platform = ?reg.platform, why = %why, "wake: push not sent"),
        }
    }
}

/// The gateway as edge's handler for [`WAKE_KIND`].
pub struct Handler(pub Arc<Gateway>);

#[async_trait::async_trait]
impl ciris_edge::mesh::node::RequestHandler for Handler {
    async fn handle(&self, req: ciris_edge::mesh::node::IncomingRequest) -> (ciris_edge::mesh::frame::Status, Vec<u8>) {
        use ciris_edge::mesh::frame::Status;
        match self.0.answer(&req.sender_key_id, &req.payload, now_ms()).await {
            Ok(body) => (Status::Ok, body),
            Err(name) => (Status::Refused(name.to_owned()), Vec::new()),
        }
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

// ─── Apple and Google ────────────────────────────────────────────────────────

/// Apple's production and development hosts.
const APNS_HOST: &str = "https://api.push.apple.com";
const APNS_SANDBOX_HOST: &str = "https://api.sandbox.push.apple.com";
/// Apple refuses a provider token older than an hour and one renewed more
/// often than every 20 minutes; Google's access token lives an hour.
const APNS_JWT_FOR: Duration = Duration::from_secs(40 * 60);
/// How long an undelivered push waits at the service. A wake for something an
/// hour old is still worth an alert; a day old is not.
const PUSH_TTL_S: u64 = 3_600;
/// Every wake replaces the one before it on the device.
const COLLAPSE: &str = "ciris-wake";
/// The app's own string ids for the alert (it shows them in its language).
pub const APNS_TITLE_KEY: &str = "push_wake_title";
/// See [`APNS_TITLE_KEY`].
pub const APNS_BODY_KEY: &str = "push_wake_body";

/// The body of an APNs wake: an alert in the app's own words, and leave to
/// run in the background where the app declares it.
#[must_use]
pub fn apns_body() -> serde_json::Value {
    serde_json::json!({
        "aps": {
            "alert": { "title-loc-key": APNS_TITLE_KEY, "loc-key": APNS_BODY_KEY },
            "sound": "default",
            "content-available": 1,
        }
    })
}

/// The body of an FCM wake: a high-priority data message with one fixed word.
/// The app draws its own notification.
#[must_use]
pub fn fcm_body(token: &str) -> serde_json::Value {
    serde_json::json!({
        "message": {
            "token": token,
            "data": { "ciris": "wake" },
            "android": { "priority": "HIGH", "collapse_key": COLLAPSE, "ttl": format!("{PUSH_TTL_S}s") },
        }
    })
}

/// Apple's key: the `.p8` file, its key id, the team and the app's bundle id.
pub struct ApnsKey {
    key: jsonwebtoken::EncodingKey,
    key_id: String,
    team_id: String,
    topic: String,
}

impl ApnsKey {
    /// A key from its parts.
    #[must_use]
    pub fn new(key: jsonwebtoken::EncodingKey, key_id: &str, team_id: &str, topic: &str) -> Self {
        Self { key, key_id: key_id.to_owned(), team_id: team_id.to_owned(), topic: topic.to_owned() }
    }

    /// The provider token Apple asks for: ES256 over `{iss, iat}`, `kid` in
    /// the header.
    ///
    /// # Errors
    /// The key does not sign.
    pub fn provider_token(&self, iat_s: u64) -> Result<String, String> {
        let mut h = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        h.kid = Some(self.key_id.clone());
        jsonwebtoken::encode(&h, &serde_json::json!({ "iss": self.team_id, "iat": iat_s }), &self.key)
            .map_err(|e| format!("apns_sign: {e}"))
    }
}

/// Google's key: a service account's JSON file.
#[derive(Deserialize)]
struct ServiceAccount {
    project_id: String,
    client_email: String,
    private_key: String,
    #[serde(default = "google_token_uri")]
    token_uri: String,
}

fn google_token_uri() -> String {
    "https://oauth2.googleapis.com/token".to_owned()
}

struct Cached {
    token: String,
    until: std::time::Instant,
}

/// The sender that talks to Apple and Google over HTTPS.
pub struct HttpSender {
    http: reqwest::Client,
    apns: Option<ApnsKey>,
    fcm: Option<ServiceAccount>,
    apns_token: tokio::sync::Mutex<Option<Cached>>,
    fcm_token: tokio::sync::Mutex<Option<Cached>>,
}

impl HttpSender {
    /// Read the keys this node's environment names. Apple:
    /// `CIRIS_WAKE_APNS_KEY_FILE` (the `.p8`), `CIRIS_WAKE_APNS_KEY_ID`,
    /// `CIRIS_WAKE_APNS_TEAM_ID`, `CIRIS_WAKE_APNS_TOPIC` (the bundle id).
    /// Google: `CIRIS_WAKE_FCM_SERVICE_ACCOUNT_FILE`. `None` when neither is
    /// whole; a key that is named and cannot be read is logged, never fatal.
    #[must_use]
    pub fn from_env() -> Option<Self> {
        let var = |n: &str| std::env::var(n).ok().filter(|v| !v.trim().is_empty());
        let apns = (|| {
            let file = var("CIRIS_WAKE_APNS_KEY_FILE")?;
            let (id, team, topic) =
                (var("CIRIS_WAKE_APNS_KEY_ID")?, var("CIRIS_WAKE_APNS_TEAM_ID")?, var("CIRIS_WAKE_APNS_TOPIC")?);
            let pem = std::fs::read(&file).map_err(|e| tracing::warn!(error = %e, "wake: the APNs key file was not read")).ok()?;
            let key = jsonwebtoken::EncodingKey::from_ec_pem(&pem)
                .map_err(|e| tracing::warn!(error = %e, "wake: the APNs key file is not an EC key"))
                .ok()?;
            Some(ApnsKey::new(key, &id, &team, &topic))
        })();
        let fcm = (|| {
            let file = var("CIRIS_WAKE_FCM_SERVICE_ACCOUNT_FILE")?;
            let bytes =
                std::fs::read(&file).map_err(|e| tracing::warn!(error = %e, "wake: the FCM service account was not read")).ok()?;
            serde_json::from_slice::<ServiceAccount>(&bytes)
                .map_err(|e| tracing::warn!(error = %e, "wake: the FCM service account file is not one"))
                .ok()
        })();
        if apns.is_none() && fcm.is_none() {
            return None;
        }
        let http = reqwest::Client::builder().timeout(Duration::from_secs(15)).build().ok()?;
        Some(Self { http, apns, fcm, apns_token: tokio::sync::Mutex::new(None), fcm_token: tokio::sync::Mutex::new(None) })
    }

    async fn apns_bearer(&self, key: &ApnsKey) -> Result<String, String> {
        let mut c = self.apns_token.lock().await;
        if let Some(t) = c.as_ref().filter(|t| t.until > std::time::Instant::now()) {
            return Ok(t.token.clone());
        }
        let token = key.provider_token(now_ms() / 1000)?;
        *c = Some(Cached { token: token.clone(), until: std::time::Instant::now() + APNS_JWT_FOR });
        Ok(token)
    }

    async fn fcm_bearer(&self, sa: &ServiceAccount) -> Result<String, String> {
        let mut c = self.fcm_token.lock().await;
        if let Some(t) = c.as_ref().filter(|t| t.until > std::time::Instant::now()) {
            return Ok(t.token.clone());
        }
        let now = now_ms() / 1000;
        let claims = serde_json::json!({
            "iss": sa.client_email,
            "scope": "https://www.googleapis.com/auth/firebase.messaging",
            "aud": sa.token_uri,
            "iat": now,
            "exp": now + 3_600,
        });
        let key = jsonwebtoken::EncodingKey::from_rsa_pem(sa.private_key.as_bytes()).map_err(|e| format!("fcm_key: {e}"))?;
        let jwt = jsonwebtoken::encode(&jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256), &claims, &key)
            .map_err(|e| format!("fcm_sign: {e}"))?;
        #[derive(Deserialize)]
        struct Tok {
            access_token: String,
            #[serde(default)]
            expires_in: u64,
        }
        let r = self
            .http
            .post(&sa.token_uri)
            .form(&[("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"), ("assertion", jwt.as_str())])
            .send()
            .await
            .map_err(|e| format!("fcm_token_transport: {}", transport_word(&e)))?;
        if !r.status().is_success() {
            return Err(format!("fcm_token_status_{}", r.status().as_u16()));
        }
        let t: Tok = r.json().await.map_err(|_| "fcm_token_body".to_owned())?;
        let life = Duration::from_secs(t.expires_in.clamp(120, 3_600) - 60);
        *c = Some(Cached { token: t.access_token.clone(), until: std::time::Instant::now() + life });
        Ok(t.access_token)
    }
}

/// A transport failure in one word: a `reqwest` error's text can carry the
/// URL, and an APNs URL ends in the device's token.
fn transport_word(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        "timeout"
    } else if e.is_connect() {
        "connect"
    } else {
        "request"
    }
}

#[async_trait::async_trait]
impl Sender for HttpSender {
    fn serves(&self, platform: Platform) -> bool {
        match platform {
            Platform::Apns => self.apns.is_some(),
            Platform::Fcm => self.fcm.is_some(),
        }
    }

    async fn push(&self, reg: &Registration) -> Pushed {
        match reg.platform {
            Platform::Apns => {
                let Some(key) = &self.apns else { return Pushed::Failed("apns_no_key".into()) };
                let bearer = match self.apns_bearer(key).await {
                    Ok(b) => b,
                    Err(e) => return Pushed::Failed(e),
                };
                let host = if reg.sandbox { APNS_SANDBOX_HOST } else { APNS_HOST };
                let r = self
                    .http
                    .post(format!("{host}/3/device/{}", reg.token))
                    .bearer_auth(bearer)
                    .header("apns-topic", &key.topic)
                    .header("apns-push-type", "alert")
                    .header("apns-priority", "10")
                    .header("apns-collapse-id", COLLAPSE)
                    .header("apns-expiration", (now_ms() / 1000 + PUSH_TTL_S).to_string())
                    .json(&apns_body())
                    .send()
                    .await;
                match r {
                    Ok(r) if r.status().is_success() => Pushed::Sent,
                    // 410 Unregistered; 400 BadDeviceToken / DeviceTokenNotForTopic.
                    Ok(r) if r.status().as_u16() == 410 => Pushed::Gone,
                    Ok(r) => {
                        let code = r.status().as_u16();
                        let reason = r
                            .json::<serde_json::Value>()
                            .await
                            .ok()
                            .and_then(|v| v.get("reason").and_then(|x| x.as_str()).map(str::to_owned))
                            .unwrap_or_default();
                        if code == 400 && matches!(reason.as_str(), "BadDeviceToken" | "DeviceTokenNotForTopic") {
                            Pushed::Gone
                        } else {
                            Pushed::Failed(format!("apns_status_{code}_{reason}"))
                        }
                    }
                    Err(e) => Pushed::Failed(format!("apns_transport: {}", transport_word(&e))),
                }
            }
            Platform::Fcm => {
                let Some(sa) = &self.fcm else { return Pushed::Failed("fcm_no_key".into()) };
                let bearer = match self.fcm_bearer(sa).await {
                    Ok(b) => b,
                    Err(e) => return Pushed::Failed(e),
                };
                let url = format!("https://fcm.googleapis.com/v1/projects/{}/messages:send", sa.project_id);
                match self.http.post(url).bearer_auth(bearer).json(&fcm_body(&reg.token)).send().await {
                    Ok(r) if r.status().is_success() => Pushed::Sent,
                    // 404 UNREGISTERED: the app is gone from that device.
                    Ok(r) if r.status().as_u16() == 404 => Pushed::Gone,
                    Ok(r) => Pushed::Failed(format!("fcm_status_{}", r.status().as_u16())),
                    Err(e) => Pushed::Failed(format!("fcm_transport: {}", transport_word(&e))),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Recorder {
        pushed: Mutex<Vec<Registration>>,
        answer: Mutex<Option<Pushed>>,
        apns_only: bool,
    }

    #[async_trait::async_trait]
    impl Sender for Recorder {
        fn serves(&self, p: Platform) -> bool {
            !self.apns_only || p == Platform::Apns
        }
        async fn push(&self, reg: &Registration) -> Pushed {
            self.pushed.lock().unwrap().push(reg.clone());
            self.answer.lock().unwrap().clone().unwrap_or(Pushed::Sent)
        }
    }

    fn gw(rec: &Arc<Recorder>, path: Option<PathBuf>) -> Arc<Gateway> {
        Gateway::new(Registry::open(path), Limits::default(), Arc::clone(rec) as Arc<dyn Sender>)
    }

    fn register(token: &str) -> Vec<u8> {
        serde_json::json!({"v": 1, "op": "register", "platform": "fcm", "token": token}).to_string().into_bytes()
    }

    fn wake(target: &str) -> Vec<u8> {
        serde_json::json!({"v": 1, "op": "wake", "target": target}).to_string().into_bytes()
    }

    fn pushes(rec: &Recorder) -> usize {
        rec.pushed.lock().unwrap().len()
    }

    #[tokio::test]
    async fn a_token_is_filed_under_the_key_that_sent_it_and_a_wake_pushes_it_once() {
        let rec = Arc::new(Recorder::default());
        let g = gw(&rec, None);
        assert_eq!(g.answer("phone", &register("tok-1"), 1_000).await, Ok(state("registered")));
        assert_eq!(g.answer("friend", &wake("phone"), 2_000).await, Ok(state("accepted")));
        let sent = rec.pushed.lock().unwrap().clone();
        assert_eq!(sent.len(), 1);
        assert_eq!((sent[0].platform, sent[0].token.as_str()), (Platform::Fcm, "tok-1"));
        // A payload that names another key registers nothing for it: there is no such member.
        let forged = br#"{"v":1,"op":"register","platform":"fcm","token":"evil","key":"phone"}"#;
        assert!(g.answer("mallory", forged, 3_000).await.is_ok());
        assert_eq!(g.registry().get("phone", 3_000).unwrap().token, "tok-1");
        assert_eq!(g.registry().get("mallory", 3_000).unwrap().token, "evil");
    }

    #[tokio::test]
    async fn a_wake_for_nobody_is_answered_like_any_other_and_pushes_nothing() {
        let rec = Arc::new(Recorder::default());
        let g = gw(&rec, None);
        assert_eq!(g.answer("friend", &wake("nobody"), 1_000).await, Ok(state("accepted")));
        assert_eq!(pushes(&rec), 0);
    }

    #[tokio::test]
    async fn a_target_is_pushed_once_a_minute_and_twenty_times_an_hour_whoever_asks() {
        let rec = Arc::new(Recorder::default());
        let g = gw(&rec, None);
        g.answer("phone", &register("t"), 0).await.unwrap();
        for i in 0..5 {
            assert_eq!(g.answer(&format!("asker{i}"), &wake("phone"), 1_000 + i).await, Ok(state("accepted")));
        }
        assert_eq!(pushes(&rec), 1, "five askers inside a minute are one push");
        for m in 1..40u64 {
            g.answer("friend", &wake("phone"), 1_000 + m * 61_000).await.unwrap();
        }
        assert_eq!(pushes(&rec), 20, "an hour holds twenty");
        g.answer("friend", &wake("phone"), 1_000 + 3_700_000).await.unwrap();
        assert_eq!(pushes(&rec), 21, "and the next hour starts again");
    }

    #[tokio::test]
    async fn an_asker_over_its_rate_is_refused_by_name() {
        let rec = Arc::new(Recorder::default());
        let g = gw(&rec, None);
        for _ in 0..30 {
            assert!(g.answer("loud", &wake("x"), 5_000).await.is_ok());
        }
        assert_eq!(g.answer("loud", &wake("x"), 5_001).await, Err(REFUSED_RATE));
        assert!(g.answer("quiet", &wake("x"), 5_001).await.is_ok());
        assert!(g.answer("loud", &wake("x"), 66_000).await.is_ok(), "a minute later it may ask again");
    }

    #[tokio::test]
    async fn a_dead_token_is_dropped_and_a_newer_one_is_kept() {
        let rec = Arc::new(Recorder::default());
        *rec.answer.lock().unwrap() = Some(Pushed::Gone);
        let g = gw(&rec, None);
        g.answer("phone", &register("old"), 0).await.unwrap();
        g.answer("friend", &wake("phone"), 1).await.unwrap();
        assert!(g.registry().get("phone", 2).is_none());
        g.answer("phone", &register("new"), 3).await.unwrap();
        g.registry().remove_token("phone", "old");
        assert_eq!(g.registry().get("phone", 4).unwrap().token, "new");
    }

    #[tokio::test]
    async fn unregister_takes_only_the_senders_own_token() {
        let rec = Arc::new(Recorder::default());
        let g = gw(&rec, None);
        g.answer("a", &register("ta"), 0).await.unwrap();
        g.answer("b", &register("tb"), 0).await.unwrap();
        assert_eq!(g.answer("a", br#"{"v":1,"op":"unregister"}"#, 1).await, Ok(state("unregistered")));
        assert!(g.registry().get("a", 2).is_none());
        assert!(g.registry().get("b", 2).is_some());
    }

    #[tokio::test]
    async fn what_is_not_a_wake_request_is_refused_by_name() {
        let rec = Arc::new(Recorder { apns_only: true, ..Recorder::default() });
        let g = gw(&rec, None);
        assert_eq!(g.answer("k", b"not json", 0).await, Err(REFUSED_PAYLOAD));
        assert_eq!(g.answer("k", br#"{"v":2,"op":"wake","target":"x"}"#, 0).await, Err(REFUSED_PAYLOAD));
        assert_eq!(g.answer("k", br#"{"v":1,"op":"sing"}"#, 0).await, Err(REFUSED_PAYLOAD));
        assert_eq!(g.answer("k", br#"{"v":1,"op":"wake"}"#, 0).await, Err(REFUSED_PAYLOAD));
        assert_eq!(g.answer("k", &register("has space"), 0).await, Err(REFUSED_TOKEN));
        assert_eq!(g.answer("k", &register(&"x".repeat(MAX_TOKEN_LEN + 1)), 0).await, Err(REFUSED_TOKEN));
        assert_eq!(g.answer("k", &register("fine"), 0).await, Err(REFUSED_PLATFORM), "no FCM key here");
        assert!(g.registry().is_empty());
    }

    #[tokio::test]
    async fn the_registry_is_a_private_file_that_a_restart_reads_and_an_old_entry_is_not_used() {
        let dir = std::env::temp_dir().join(format!("ciris-wake-test-{}-{}", std::process::id(), now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(REGISTRY_FILE);
        let rec = Arc::new(Recorder::default());
        gw(&rec, Some(path.clone())).answer("phone", &register("kept"), 10).await.unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let again = gw(&rec, Some(path));
        assert_eq!(again.registry().get("phone", 20).unwrap().token, "kept");
        assert!(again.registry().get("phone", 10 + REGISTRATION_TTL_MS).is_none());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_push_says_nothing() {
        let a = apns_body().to_string();
        let f = fcm_body("TOKEN").to_string();
        assert_eq!(a, r#"{"aps":{"alert":{"loc-key":"push_wake_body","title-loc-key":"push_wake_title"},"content-available":1,"sound":"default"}}"#);
        assert_eq!(
            f,
            r#"{"message":{"android":{"collapse_key":"ciris-wake","priority":"HIGH","ttl":"3600s"},"data":{"ciris":"wake"},"token":"TOKEN"}}"#
        );
    }

    #[test]
    fn the_apns_provider_token_is_es256_with_the_key_id_and_the_team() {
        use base64::Engine as _;
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(&ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key = ApnsKey::new(jsonwebtoken::EncodingKey::from_ec_der(pkcs8.as_ref()), "KEYID12345", "TEAMID1234", "ai.ciris.mobile");
        let jwt = key.provider_token(1_700_000_000).unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let part = |i: usize| -> serde_json::Value {
            serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(parts[i]).unwrap()).unwrap()
        };
        assert_eq!(part(0)["alg"], "ES256");
        assert_eq!(part(0)["kid"], "KEYID12345");
        assert_eq!(part(1), serde_json::json!({"iss": "TEAMID1234", "iat": 1_700_000_000u64}));
        let pair = ring::signature::EcdsaKeyPair::from_pkcs8(&ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, ring::signature::KeyPair::public_key(&pair).as_ref())
            .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
            .expect("Apple verifies this signature with the key's public half");
    }
}
