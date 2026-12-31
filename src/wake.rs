//! **Waking a phone** (`FSD/NOTIFICATIONS.md` sections 4 and 5; CIRISServer#1106,
//! CIRISEdge#1193): the gateway a canonical runs, and what the nodes say to it.
//!
//! A phone's node sleeps soon after its app leaves the screen
//! ([`crate::node_lifecycle`]) and hears nothing until it is opened. Only a push
//! service reaches it then, and the keys of Apple's and Google's belong to the
//! app's publisher. So the nodes that hold those keys are the gateways ("the
//! gateways are all the canonicals", the owner, 2026-12-23), and every other node
//! asks one of them. The phone then fetches over the mesh, as at any opening.
//!
//! WHO MAY WAKE (the owner, 2026-12-30: only contacts and people one shares a room
//! with). The phone's node gives each device in each of its rooms a random handle
//! of its own ([`crate::rooms`], `rooms/wake.rs`) and tells the gateway only the
//! handles' hashes, each with what it may do ([`flag`]). Who shows no handle, or
//! one the phone took back, wakes nobody.
//!
//! WHO LEARNS WHAT. Apple, Google or the push service: that this device was woken,
//! and when; the words are the app's own and the same every time, and what is sent
//! beside them is sealed to the phone. The gateway: a phone's push token, how many
//! handles it gave and what each may do, when it wants quiet, which node asked with
//! which handle, and whether for a call or a message. No name, no room, no content.
//! Nothing of it is a row: a file for each phone in this node's home, mode 600,
//! read by nothing else.
//!
//! An asker learns nothing: the answer is `accepted`, at once, whether or not the
//! phone is known here, the handle holds, or anything was sent.
//!
//! LIMITS ([`Limits`]). Calls and messages are counted apart: a message must not
//! hold back the call that follows it, nor the second call of an emergency.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub mod seal;
pub mod senders;

/// The request kind to a gateway.
pub const WAKE_KIND: u32 = 0x0000_0A05;
/// The version of what is said.
pub const V: u64 = 1;
/// The longest push token taken.
const MAX_TOKEN: usize = senders::MAX_ENDPOINT;
/// A registration not renewed for this long is dropped: a phone renews it at every
/// opening, so its app is gone.
const KEPT_MS: u64 = 60 * 24 * 3_600_000;
/// Most phones, and most handles of one.
const MOST_PHONES: usize = 200_000;
pub const MOST_HANDLES: usize = 4_000;
/// Most quiet spans of one phone.
pub const MOST_QUIET: usize = 40;
/// How much of a handle's hash is kept.
pub const HASH: usize = 16;

/// The payload is no request of this version.
pub const REFUSED_PAYLOAD: &str = "wake_bad_payload";
/// This gateway holds no key for that service.
pub const REFUSED_PLATFORM: &str = "wake_platform_unavailable";
/// The token, or what is sealed to, is none.
pub const REFUSED_TOKEN: &str = "wake_bad_token";
/// The registry is full.
pub const REFUSED_FULL: &str = "wake_registry_full";
/// Handles from a phone that is not registered: it registers first.
pub const REFUSED_UNKNOWN: &str = "wake_not_registered";

pub(crate) fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

pub(crate) fn unb64(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).ok()
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// What a gateway keeps of a handle.
#[must_use]
pub fn hash_of(handle: &[u8]) -> [u8; HASH] {
    let mut h = [0; HASH];
    h.copy_from_slice(&Sha256::digest(handle)[..HASH]);
    h
}

/// What a handle may do.
pub mod flag {
    /// Wake for a message, for a call.
    pub const MESSAGES: u8 = 1;
    pub const CALLS: u8 = 2;
    /// And with a sound.
    pub const MESSAGES_SOUND: u8 = 4;
    pub const CALLS_SOUND: u8 = 8;
    /// Also while the phone wants quiet.
    pub const ALWAYS: u8 = 16;
}

/// The push service a phone is reached by.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    /// Apple's.
    Apns,
    /// Google's.
    Fcm,
    /// One of the open standard (Web Push; UnifiedPush); the token is its endpoint.
    Web,
}

/// What a wake is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Message,
    Call,
}

/// A phone as registered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Phone {
    pub platform: Platform,
    pub token: String,
    /// Apple's development environment.
    #[serde(default)]
    pub sandbox: bool,
    /// What is sealed to (Web Push's `p256dh` and `auth`). The open standard has to
    /// have them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p256dh: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<String>,
    /// When it wants no sound, from and to, ms; `to` null has no end. Sent only for
    /// a phone whose app cannot decide while it is closed (Apple).
    #[serde(default)]
    pub quiet: Vec<(i64, Option<i64>)>,
    /// Somebody who calls again gets through the quiet.
    #[serde(default)]
    pub repeat_calls: bool,
    /// The handles' hashes (base64url) and what each may do.
    #[serde(default)]
    handles: BTreeMap<String, u8>,
    #[serde(default)]
    at_ms: u64,
}

/// Whether this can be how a push service reaches a phone. The phone's own node
/// asks it as well, so that its app hears of it at once.
#[must_use]
pub fn is_an_address(platform: Platform, token: &str, p256dh: Option<&str>, auth: Option<&str>) -> bool {
    if token.is_empty() || token.len() > MAX_TOKEN || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return false;
    }
    let sealed_to = match (p256dh, auth) {
        (None, None) => false,
        (Some(k), Some(a)) if seal::Receiver::read(k, a).is_some() => true,
        _ => return false,
    };
    match platform {
        // It goes into the path of the address.
        Platform::Apns => token.bytes().all(|b| b.is_ascii_hexdigit()),
        Platform::Fcm => true,
        Platform::Web => sealed_to && senders::endpoint_url(token).is_some(),
    }
}

/// What leaves for a phone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Push {
    pub loud: bool,
    /// What only the phone opens.
    pub sealed: Option<Vec<u8>>,
}

/// What became of it. The words are for the log and name no device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pushed {
    Sent,
    /// The service knows no such device any more.
    Gone(String),
    Failed(String),
}

/// Whoever brings a push to its service.
#[async_trait::async_trait]
pub trait Sender: Send + Sync {
    fn serves(&self, platform: Platform) -> bool;
    /// The gateway's key towards services of the open standard.
    fn vapid(&self) -> Option<String>;
    async fn push(&self, to: &Phone, push: &Push) -> Pushed;
}

/// What a node says to a gateway.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum Say {
    /// Which services do you serve?
    Serves { v: u64 },
    /// This is how I am reached. The handles come after it.
    Register {
        v: u64,
        #[serde(flatten)]
        phone: Phone,
    },
    /// A part of my handles, `[hash, flags]` as 17 bytes each. The parts replace
    /// the earlier handles once the last is here.
    Handles { v: u64, part: u32, last: bool, list: Vec<String> },
    /// Forget me.
    Unregister { v: u64 },
    /// Wake that phone.
    Wake { v: u64, target: String, handle: String, kind: Kind },
}

impl Say {
    const fn v(&self) -> u64 {
        match self {
            Self::Serves { v } | Self::Register { v, .. } | Self::Handles { v, .. } | Self::Unregister { v } | Self::Wake { v, .. } => *v,
        }
    }
}

/// `hash` and `flags` as [`Say::Handles`] carries them.
#[must_use]
pub fn handle_entry(hash: &[u8; HASH], flags: u8) -> String {
    let mut b = hash.to_vec();
    b.push(flags);
    b64(&b)
}

/// The limits.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// For messages, to one phone, whoever asks: the least time between two, and
    /// the most in an hour.
    pub messages_gap_ms: u64,
    pub messages_per_hour: usize,
    /// For calls, by one handle: the least time between two, and the most in an
    /// hour; and the most in an hour to one phone.
    pub calls_gap_ms: u64,
    pub calls_per_hour: usize,
    pub calls_to_one_per_hour: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { messages_gap_ms: 60_000, messages_per_hour: 20, calls_gap_ms: 10_000, calls_per_hour: 12, calls_to_one_per_hour: 40 }
    }
}

const HOUR_MS: u64 = 3_600_000;

/// When something was sent, by what is counted; nothing older than an hour.
#[derive(Default)]
struct Sent(HashMap<String, VecDeque<u64>>);

impl Sent {
    fn of(&mut self, k: &str, now: u64) -> &mut VecDeque<u64> {
        if self.0.len() > 50_000 {
            self.0.retain(|_, q| q.back().is_some_and(|t| now.saturating_sub(*t) < HOUR_MS));
        }
        let q = self.0.entry(k.to_owned()).or_default();
        while q.front().is_some_and(|t| now.saturating_sub(*t) >= HOUR_MS) {
            q.pop_front();
        }
        q
    }

    fn fits(&mut self, k: &str, gap_ms: u64, per_hour: usize, now: u64) -> bool {
        let q = self.of(k, now);
        q.len() < per_hour && q.back().is_none_or(|t| now.saturating_sub(*t) >= gap_ms)
    }
}

/// The phones, each in a file of its own.
struct Registry {
    dir: Option<PathBuf>,
    phones: HashMap<String, Phone>,
    /// Handles of which the last part is not here yet.
    coming: HashMap<String, (u32, BTreeMap<String, u8>)>,
}

#[derive(Serialize, Deserialize)]
struct Kept {
    node: String,
    phone: Phone,
}

pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension("tmp");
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

impl Registry {
    /// A file that does not read is left out: its phone registers again at its
    /// next opening.
    fn open(dir: Option<PathBuf>) -> Self {
        let kept = dir.as_deref().and_then(|d| std::fs::read_dir(d).ok()).into_iter().flatten().flatten();
        let phones = kept
            .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
            .filter_map(|e| serde_json::from_slice::<Kept>(&std::fs::read(e.path()).ok()?).ok())
            .map(|k| (k.node, k.phone))
            .collect();
        Self { dir, phones, coming: HashMap::new() }
    }

    fn file(&self, node: &str) -> Option<PathBuf> {
        Some(self.dir.as_ref()?.join(format!("{}.json", hex::encode(Sha256::digest(node)))))
    }

    fn put(&mut self, node: &str, phone: Phone) {
        if let Some(f) = self.file(node) {
            let kept = Kept { node: node.to_owned(), phone: phone.clone() };
            if let Err(e) = serde_json::to_vec(&kept).map_err(std::io::Error::from).and_then(|b| write_private(&f, &b)) {
                tracing::warn!(error = %e, "wake: a registration was not written; it holds until this node stops");
            }
        }
        self.phones.insert(node.to_owned(), phone);
    }

    fn remove(&mut self, node: &str) {
        self.coming.remove(node);
        if self.phones.remove(node).is_some() {
            if let Some(f) = self.file(node) {
                let _ = std::fs::remove_file(f);
            }
        }
    }

    fn drop_old(&mut self, now: u64) {
        let old: Vec<String> = self.phones.iter().filter(|(_, p)| now.saturating_sub(p.at_ms) >= KEPT_MS).map(|(k, _)| k.clone()).collect();
        for k in old {
            self.remove(&k);
        }
    }
}

/// The gateway.
pub struct Gateway {
    registry: Mutex<Registry>,
    limits: Limits,
    sent: Mutex<Sent>,
    sender: Arc<dyn Sender>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What is sent for one request: to whom, and how.
type Due = (Phone, Push);

impl Gateway {
    /// A gateway that keeps its phones in `dir` (`None`: in memory).
    #[must_use]
    pub fn new(dir: Option<PathBuf>, limits: Limits, sender: Arc<dyn Sender>) -> Arc<Self> {
        let mut registry = Registry::open(dir);
        registry.drop_old(now_ms());
        Arc::new(Self { registry: Mutex::new(registry), limits, sent: Mutex::default(), sender })
    }

    /// How many phones are registered.
    #[must_use]
    pub fn phones(&self) -> usize {
        lock(&self.registry).phones.len()
    }

    /// Answer the node whose verified key is `from`.
    ///
    /// # Errors
    /// The refusal's token.
    pub fn answer(self: &Arc<Self>, from: &str, payload: &[u8], now: u64) -> Result<serde_json::Value, &'static str> {
        let say: Say = serde_json::from_slice(payload).map_err(|_| REFUSED_PAYLOAD)?;
        if say.v() != V {
            return Err(REFUSED_PAYLOAD);
        }
        let state = |s: &str| Ok(serde_json::json!({ "v": V, "state": s }));
        match say {
            Say::Serves { .. } => {
                let platforms: Vec<Platform> = [Platform::Apns, Platform::Fcm, Platform::Web].into_iter().filter(|p| self.sender.serves(*p)).collect();
                Ok(serde_json::json!({ "v": V, "platforms": platforms, "vapid": self.sender.vapid() }))
            }
            Say::Register { mut phone, .. } => {
                self.takes(&phone)?;
                let mut r = lock(&self.registry);
                if !r.phones.contains_key(from) && r.phones.len() >= MOST_PHONES {
                    r.drop_old(now);
                    if r.phones.len() >= MOST_PHONES {
                        return Err(REFUSED_FULL);
                    }
                }
                // Its handles hold until the new ones are here.
                phone.handles = r.phones.get(from).map(|p| p.handles.clone()).unwrap_or_default();
                phone.at_ms = now;
                r.put(from, phone);
                state("registered")
            }
            Say::Handles { part, last, list, .. } => {
                let mut r = lock(&self.registry);
                let Some(mut phone) = r.phones.get(from).cloned() else { return Err(REFUSED_UNKNOWN) };
                let (next, mut have) = if part == 0 { (0, BTreeMap::new()) } else { r.coming.remove(from).ok_or(REFUSED_PAYLOAD)? };
                if next != part {
                    return Err(REFUSED_PAYLOAD);
                }
                for e in &list {
                    let b = unb64(e).filter(|b| b.len() == HASH + 1).ok_or(REFUSED_PAYLOAD)?;
                    have.insert(b64(&b[..HASH]), b[HASH]);
                }
                if have.len() > MOST_HANDLES {
                    return Err(REFUSED_PAYLOAD);
                }
                if last {
                    phone.handles = have;
                    phone.at_ms = now;
                    r.put(from, phone);
                } else {
                    r.coming.insert(from.to_owned(), (part + 1, have));
                }
                state("taken")
            }
            Say::Unregister { .. } => {
                lock(&self.registry).remove(from);
                state("unregistered")
            }
            Say::Wake { target, handle, kind, .. } => {
                if let Some((phone, push)) = self.due(&target, &handle, kind, now) {
                    let me = Arc::clone(self);
                    tokio::spawn(async move { me.send(&target, &phone, &push).await });
                }
                // The same, and as soon, whatever was found.
                state("accepted")
            }
        }
    }

    /// Whether a phone can be reached as it says.
    fn takes(&self, p: &Phone) -> Result<(), &'static str> {
        if !is_an_address(p.platform, &p.token, p.p256dh.as_deref(), p.auth.as_deref()) || p.quiet.len() > MOST_QUIET {
            return Err(REFUSED_TOKEN);
        }
        if self.sender.serves(p.platform) { Ok(()) } else { Err(REFUSED_PLATFORM) }
    }

    /// What is to be sent for a wake; none where the phone, the handle or a limit
    /// says no.
    fn due(&self, target: &str, handle: &str, kind: Kind, now: u64) -> Option<Due> {
        let phone = lock(&self.registry).phones.get(target).filter(|p| now.saturating_sub(p.at_ms) < KEPT_MS).cloned()?;
        let hash = b64(&hash_of(&unb64(handle)?));
        let may = *phone.handles.get(&hash)?;
        let (wakes, sounds) = match kind {
            Kind::Message => (flag::MESSAGES, flag::MESSAGES_SOUND),
            Kind::Call => (flag::CALLS, flag::CALLS_SOUND),
        };
        if may & wakes == 0 {
            return None;
        }
        let by_handle = format!("c {target} {hash}");
        let to_phone = format!("{} {target}", if kind == Kind::Call { 'C' } else { 'm' });
        let mut again = false;
        {
            let (l, mut sent) = (&self.limits, lock(&self.sent));
            let fits = match kind {
                Kind::Message => sent.fits(&to_phone, l.messages_gap_ms, l.messages_per_hour, now),
                Kind::Call => {
                    again = sent.of(&by_handle, now).back().is_some_and(|t| now.saturating_sub(*t) <= crate::notifications::CALLS_AGAIN_WITHIN_MS as u64);
                    sent.fits(&by_handle, l.calls_gap_ms, l.calls_per_hour, now) && sent.fits(&to_phone, 0, l.calls_to_one_per_hour, now)
                }
            };
            if !fits {
                return None;
            }
            sent.of(&to_phone, now).push_back(now);
            if kind == Kind::Call {
                sent.of(&by_handle, now).push_back(now);
            }
        }
        let at = now as i64;
        let quiet = phone.quiet.iter().any(|(from, to)| *from <= at && to.is_none_or(|t| at < t));
        let through = may & flag::ALWAYS != 0 || (again && phone.repeat_calls);
        let loud = may & sounds != 0 && (!quiet || through);
        let sealed = match (&phone.p256dh, &phone.auth) {
            (Some(k), Some(a)) => {
                let text = serde_json::json!({ "v": V, "kind": kind, "handle": hash, "at_ms": now }).to_string();
                seal::Receiver::read(k, a).and_then(|r| r.seal(text.as_bytes()).map_err(|e| tracing::warn!(error = %e, "wake: a wake was not sealed")).ok())
            }
            _ => None,
        };
        Some((phone, Push { loud, sealed }))
    }

    async fn send(&self, target: &str, phone: &Phone, push: &Push) {
        match self.sender.push(phone, push).await {
            Pushed::Sent => tracing::info!(platform = ?phone.platform, loud = push.loud, "wake: a phone was woken"),
            Pushed::Gone(why) => {
                tracing::info!(platform = ?phone.platform, why = %why, "wake: its service knows this phone no more; it is taken off");
                let mut r = lock(&self.registry);
                // Not one that registered anew meanwhile.
                if r.phones.get(target).is_some_and(|p| p.token == phone.token) {
                    r.remove(target);
                }
            }
            Pushed::Failed(why) => tracing::warn!(platform = ?phone.platform, why = %why, "wake: a phone was not woken"),
        }
    }
}

/// The gateway as edge's handler of [`WAKE_KIND`].
struct Handler(Arc<Gateway>);

#[async_trait::async_trait]
impl ciris_edge::mesh::node::RequestHandler for Handler {
    async fn handle(&self, req: ciris_edge::mesh::node::IncomingRequest) -> (ciris_edge::mesh::frame::Status, Vec<u8>) {
        use ciris_edge::mesh::frame::Status;
        match self.0.answer(&req.sender_key_id, &req.payload, now_ms()) {
            Ok(v) => (Status::Ok, v.to_string().into_bytes()),
            Err(why) => (Status::Refused(why.to_owned()), Vec::new()),
        }
    }
}

/// Where the gateway's things lie in a node's home.
fn home_of(home: &Path) -> PathBuf {
    home.join("modules").join("notify")
}

/// Have `mesh` answer as `gateway`.
pub async fn install(mesh: &crate::mesh_runtime::MeshRuntime, gateway: Arc<Gateway>) {
    if let Some(h) = mesh.handle().await.as_ref() {
        h.on_request(WAKE_KIND, Arc::new(Handler(gateway)));
    }
}

/// Run the gateway where this node's home holds the keys for it, and as soon as it
/// does. Every other node answers no such request.
pub fn start(home: &Path, engine: Arc<ciris_persist::prelude::Engine>, mesh: Arc<crate::mesh_runtime::MeshRuntime>) {
    let home = home_of(home);
    tokio::spawn(async move {
        let secrets = home.join("secrets");
        while !senders::holds_keys(&secrets) {
            tokio::select! {
                () = tokio::time::sleep(std::time::Duration::from_secs(60)) => {}
                () = crate::node_control::stopping() => return,
            }
        }
        let text = |k: &'static str| {
            let engine = Arc::clone(&engine);
            async move { crate::graph_config::get_config(&engine, k).await.ok().flatten().and_then(|e| e.value.as_str().map(str::to_owned)) }
        };
        let named = senders::Named {
            apns_key_id: text("notify.apns_key_id").await,
            apns_team_id: text("notify.apns_team_id").await,
            apns_topic: text("notify.apns_topic").await,
        };
        match senders::Services::start(secrets, named) {
            Ok(sender) => {
                let (apple, google) = (sender.serves(Platform::Apns), sender.serves(Platform::Fcm));
                let gateway = Gateway::new(Some(home.join("phones")), Limits::default(), sender);
                tracing::info!(apple, google, phones = gateway.phones(), "wake: this node is a gateway; it wakes phones for those the phones allow");
                install(&mesh, gateway).await;
            }
            Err(e) => tracing::error!(error = %e, "wake: this node holds push keys and is NO gateway"),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Recorder {
        pushed: Mutex<Vec<(String, Push)>>,
        answer: Mutex<Option<Pushed>>,
        no_google: bool,
    }

    #[async_trait::async_trait]
    impl Sender for Recorder {
        fn serves(&self, p: Platform) -> bool {
            !(self.no_google && p == Platform::Fcm)
        }
        fn vapid(&self) -> Option<String> {
            Some("vapid".into())
        }
        async fn push(&self, to: &Phone, push: &Push) -> Pushed {
            lock(&self.pushed).push((to.token.clone(), push.clone()));
            lock(&self.answer).clone().unwrap_or(Pushed::Sent)
        }
    }

    const NOW: u64 = 1_800_000_000_000;
    const ALL: u8 = flag::MESSAGES | flag::CALLS | flag::MESSAGES_SOUND | flag::CALLS_SOUND;

    fn gw(rec: &Arc<Recorder>, dir: Option<PathBuf>) -> Arc<Gateway> {
        Gateway::new(dir, Limits::default(), Arc::clone(rec) as Arc<dyn Sender>)
    }
    fn say(g: &Arc<Gateway>, from: &str, v: serde_json::Value, at: u64) -> Result<serde_json::Value, &'static str> {
        g.answer(from, v.to_string().as_bytes(), at)
    }
    fn register(g: &Arc<Gateway>, node: &str, more: serde_json::Value, handles: &[(&[u8], u8)]) {
        let mut v = serde_json::json!({ "v": 1, "op": "register", "platform": "apns", "token": "ab12" });
        for (k, x) in more.as_object().unwrap() {
            v[k] = x.clone();
        }
        assert_eq!(say(g, node, v, NOW).unwrap()["state"], "registered");
        let list: Vec<String> = handles.iter().map(|(h, f)| handle_entry(&hash_of(h), *f)).collect();
        assert_eq!(say(g, node, serde_json::json!({ "v": 1, "op": "handles", "part": 0, "last": true, "list": list }), NOW).unwrap()["state"], "taken");
    }
    fn wake(g: &Arc<Gateway>, handle: &[u8], kind: Kind, at: u64) -> Option<Push> {
        g.due("phone", &b64(handle), kind, at).map(|(_, p)| p)
    }
    fn loud(p: Option<Push>) -> Option<bool> {
        p.map(|p| p.loud)
    }

    #[test]
    fn only_a_handle_the_phone_gave_wakes_it_and_only_for_what_it_may() {
        let g = gw(&Arc::default(), None);
        register(&g, "phone", serde_json::json!({}), &[(b"ada", ALL), (b"bob", flag::MESSAGES), (b"off", 0)]);
        assert_eq!(loud(wake(&g, b"ada", Kind::Call, NOW)), Some(true));
        assert_eq!(wake(&g, b"eve", Kind::Call, NOW), None);
        assert_eq!(wake(&g, b"off", Kind::Message, NOW), None);
        assert_eq!(wake(&g, b"bob", Kind::Call, NOW), None);
        assert_eq!(loud(wake(&g, b"bob", Kind::Message, NOW)), Some(false), "shown without a sound");
        assert!(g.due("nobody", &b64(b"ada"), Kind::Call, NOW).is_none());
        // Taken back.
        register(&g, "phone", serde_json::json!({}), &[(b"bob", ALL)]);
        assert_eq!(wake(&g, b"ada", Kind::Call, NOW + 60_000), None);
    }

    #[tokio::test]
    async fn an_asker_learns_nothing_and_the_right_phone_is_woken() {
        let rec = Arc::new(Recorder::default());
        let g = gw(&rec, None);
        register(&g, "phone", serde_json::json!({}), &[(b"ada", ALL)]);
        let ask = |target: &str, handle: &[u8]| serde_json::json!({ "v": 1, "op": "wake", "target": target, "handle": b64(handle), "kind": "call" });
        let answers: Vec<_> = [("phone", &b"ada"[..]), ("phone", &b"eve"[..]), ("nobody", &b"ada"[..])].into_iter().map(|(t, h)| say(&g, "asker", ask(t, h), NOW)).collect();
        assert!(answers.windows(2).all(|w| w[0] == w[1]) && answers[0].as_ref().unwrap()["state"] == "accepted");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(lock(&rec.pushed).iter().map(|(t, _)| t.as_str()).collect::<Vec<_>>(), ["ab12"]);
    }

    #[test]
    fn a_message_does_not_hold_back_the_call_after_it_nor_the_second_call() {
        let g = gw(&Arc::default(), None);
        register(&g, "phone", serde_json::json!({}), &[(b"ada", ALL), (b"bob", ALL)]);
        assert!(wake(&g, b"ada", Kind::Message, NOW).is_some());
        assert!(wake(&g, b"bob", Kind::Message, NOW + 5_000).is_none(), "one notification stands there already");
        assert!(wake(&g, b"ada", Kind::Call, NOW + 5_000).is_some());
        assert!(wake(&g, b"ada", Kind::Call, NOW + 6_000).is_none(), "the same press");
        assert!(wake(&g, b"bob", Kind::Call, NOW + 6_000).is_some(), "somebody else's call");
        assert!(wake(&g, b"ada", Kind::Call, NOW + 50_000).is_some());
        assert!(wake(&g, b"ada", Kind::Message, NOW + 60_000).is_some());
        let more = (0..200u64).filter(|n| wake(&g, b"ada", Kind::Call, NOW + 60_000 + n * 11_000).is_some()).count();
        assert!(more <= 12, "{more} calls of one person in 40 minutes");
    }

    #[test]
    fn in_quiet_times_it_is_silent_but_for_who_may_and_who_calls_again() {
        let g = gw(&Arc::default(), None);
        let quiet = serde_json::json!({ "quiet": [[NOW, NOW + 3_600_000]], "repeat_calls": true });
        register(&g, "phone", quiet, &[(b"ada", ALL), (b"mum", ALL | flag::ALWAYS), (b"mute", flag::CALLS)]);
        assert_eq!(loud(wake(&g, b"ada", Kind::Call, NOW)), Some(false));
        assert_eq!(loud(wake(&g, b"mum", Kind::Call, NOW)), Some(true));
        assert_eq!(loud(wake(&g, b"ada", Kind::Call, NOW + 60_000)), Some(true), "calls again");
        assert_eq!(loud(wake(&g, b"mute", Kind::Call, NOW)), Some(false));
        assert_eq!(loud(wake(&g, b"mute", Kind::Call, NOW + 60_000)), Some(false), "silenced on purpose");
        assert_eq!(loud(wake(&g, b"ada", Kind::Call, NOW + 60_000 + 200_000)), Some(false), "too long ago");
        assert_eq!(loud(wake(&g, b"ada", Kind::Message, NOW + 3_600_000)), Some(true), "the quiet is over");
        register(&g, "phone", serde_json::json!({ "quiet": [[NOW, null]] }), &[(b"ada", ALL)]);
        assert_eq!(loud(wake(&g, b"ada", Kind::Call, NOW + 90 * 24 * 3_600_000 / 2)), Some(false), "until it is turned off");
    }

    #[test]
    fn what_it_was_about_only_the_phone_reads() {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let key = p256::SecretKey::from_slice(&[7; 32]).unwrap();
        let (p, a) = (b64(key.public_key().to_encoded_point(false).as_bytes()), b64(&[9; 16]));
        let g = gw(&Arc::default(), None);
        register(&g, "phone", serde_json::json!({ "p256dh": p, "auth": a }), &[(b"ada", ALL)]);
        let sealed = wake(&g, b"ada", Kind::Call, NOW).unwrap().sealed.unwrap();
        let text = seal::open_for_tests(&key, &[9; 16], &sealed).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&text).unwrap();
        assert_eq!(v, serde_json::json!({ "v": 1, "kind": "call", "handle": b64(&hash_of(b"ada")), "at_ms": NOW }));
    }

    #[test]
    fn many_handles_come_in_parts_and_hold_from_the_last_one_on() {
        let g = gw(&Arc::default(), None);
        register(&g, "phone", serde_json::json!({}), &[(b"old", ALL)]);
        let part = |n: u32, last: bool, h: &[u8]| serde_json::json!({ "v": 1, "op": "handles", "part": n, "last": last, "list": [handle_entry(&hash_of(h), ALL)] });
        say(&g, "phone", part(0, false, b"one"), NOW).unwrap();
        assert!(wake(&g, b"old", Kind::Call, NOW).is_some() && wake(&g, b"one", Kind::Call, NOW).is_none());
        assert_eq!(say(&g, "phone", part(2, true, b"three"), NOW), Err(REFUSED_PAYLOAD), "one is missing");
        say(&g, "phone", part(0, false, b"one"), NOW).unwrap();
        say(&g, "phone", part(1, true, b"two"), NOW).unwrap();
        for (h, may) in [(&b"one"[..], true), (&b"two"[..], true), (&b"old"[..], false)] {
            assert_eq!(wake(&g, h, Kind::Call, NOW + 60_000).is_some(), may);
        }
        assert_eq!(say(&g, "stranger", part(0, true, b"x"), NOW), Err(REFUSED_UNKNOWN));
    }

    #[test]
    fn what_is_no_registration_is_refused_by_name() {
        let g = gw(&Arc::new(Recorder { no_google: true, ..Recorder::default() }), None);
        let r = |v: serde_json::Value| say(&g, "phone", v, NOW).err();
        assert_eq!(r(serde_json::json!({ "v": 2, "op": "register", "platform": "apns", "token": "ab" })), Some(REFUSED_PAYLOAD));
        assert_eq!(r(serde_json::json!({ "v": 1, "op": "dance" })), Some(REFUSED_PAYLOAD));
        assert_eq!(r(serde_json::json!({ "v": 1, "op": "register", "platform": "fcm", "token": "ab" })), Some(REFUSED_PLATFORM));
        for bad in [
            serde_json::json!({ "platform": "apns", "token": "" }),
            serde_json::json!({ "platform": "apns", "token": "ab/../cd" }),
            serde_json::json!({ "platform": "apns", "token": "ab", "p256dh": "AAAA", "auth": "AAAA" }),
            serde_json::json!({ "platform": "web", "token": "https://push.example.org/x" }),
        ] {
            let mut v = bad.clone();
            v["v"] = 1.into();
            v["op"] = "register".into();
            assert_eq!(r(v), Some(REFUSED_TOKEN), "{bad}");
        }
        assert_eq!(say(&g, "phone", serde_json::json!({ "v": 1, "op": "serves" }), NOW).unwrap(), serde_json::json!({ "v": 1, "platforms": ["apns", "web"], "vapid": "vapid" }));
    }

    #[tokio::test]
    async fn phones_outlast_a_restart_and_one_that_is_gone_is_taken_off() {
        let d = std::env::temp_dir().join(format!("wake-phones-{}-{}", std::process::id(), now_ms()));
        let rec = Arc::new(Recorder::default());
        let g = gw(&rec, Some(d.clone()));
        let real = now_ms();
        for (n, t) in [("phone", "aa"), ("tablet", "bb")] {
            let v = serde_json::json!({ "v": 1, "op": "register", "platform": "apns", "token": t });
            say(&g, n, v, real).unwrap();
            let list = [handle_entry(&hash_of(b"ada"), ALL)];
            say(&g, n, serde_json::json!({ "v": 1, "op": "handles", "part": 0, "last": true, "list": list }), real).unwrap();
        }
        #[cfg(unix)]
        for f in std::fs::read_dir(&d).unwrap().flatten() {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(f.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
        let g = gw(&rec, Some(d.clone()));
        assert_eq!(g.phones(), 2);
        let (phone, push) = g.due("phone", &b64(b"ada"), Kind::Call, real).expect("its handles are kept");
        *lock(&rec.answer) = Some(Pushed::Gone("apns_410_Unregistered".into()));
        g.send("phone", &phone, &push).await;
        assert_eq!(g.phones(), 1);
        say(&g, "tablet", serde_json::json!({ "v": 1, "op": "unregister" }), real).unwrap();
        assert_eq!(gw(&rec, Some(d.clone())).phones(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }
}
