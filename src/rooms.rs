//! 0.6 rev 6: rooms and chat on persist's producers and edge's room keys.
//!
//! Ownership (the project lead's ruling): persist owns every row shape (the
//! drafts of `ciris_persist::ask::produce`), edge owns the room crypto
//! (`ciris_edge::rooms::keys::Rooms`, the sealed mailbox), the server signs
//! and wires. Nothing here builds a row by hand: a body map is the server's
//! and the client's (Constitution 2026-11-29), everything around it is
//! persist's.
//!
//! # Who is in a room
//!
//! People join rooms, not nodes. In a PUBLIC room the roster names the
//! person (their identity reference) and the person's key signs. In a
//! PRIVATE room the roster names a ROOM KEY (a voice, CC 2.6.1.11): a fresh
//! composite key minted on this node for (person, room), with its own
//! `key:record` carrying `room`, `kem_xwing_pubkey` and the seat commitment
//! (`SHA-256(CDE(["CEG-seat/2", room, room_key, person, nonce]))`). Every
//! private-room row is signed by that key and names its voice head (the
//! key's own record, a voice of one key) under `refs.also.voice`. The node
//! key never signs a room row and is never a leaf.
//!
//! # Keys (no MLS on day one)
//!
//! The MINTER of an epoch key is the writing voice itself, with its own epoch
//! count (edge's `Rooms::mint` / `next_epoch` under the voice's identity
//! reference). Before its first sealed write a voice mints and grants to every
//! key of the wrap set (persist `seats::wrap_set`), one `key_grant:epoch:v1`
//! row per recipient (persist `produce::key_grant`, `GrantAt::PrivateRoom`
//! with the roster head), carrying edge's `xwing_hpke_aes256_gcm_hkdf_sha256`
//! wrap to the recipient room key's `kem_xwing_pubkey`. On an admission the
//! voice grants its CURRENT key to the joiner (no new epoch). After a removal
//! or a resignation every key held for the room is closed for sealing
//! (`Rooms::require_fresh_epoch`) and the next write mints a new epoch, which
//! the departed key is not granted.
//!
//! # Invitations
//!
//! A private room's invitation and its answer are SEALED ENVELOPES (edge's
//! mailbox, `SealedScope::Stranger`), never rows: the invitation to the
//! invitee's identity thumbprint, sealed (`Rooms::seal_to`, info
//! `CEG-invitation/2`) to the invitee's room-binding X-Wing key; the answer
//! to the inviting voice's thumbprint, sealed to its `kem_xwing_pubkey`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, Result};
use ciris_crypto::xwing::XWingSecretKey;
use ciris_edge::mesh::frame::SealedScope;
use ciris_edge::mesh::mailbox::SendOutcome;
use ciris_edge::mesh::wire::mailbox::MailHost;
use ciris_edge::mesh::wire::rooms::chat_aad;
use ciris_edge::rooms::keys::{KeyName, OpenOutcome, RecipientKey, RoomId, Rooms, RoomsError};
use ciris_edge::store_port::persist::{PersistStore, SealedKv};
use ciris_edge::store_port::PeerRef;
use ciris_persist::ask::produce::{
    self as pr, Change, ContentFacts, Founder, Founding, GrantAt, GrantAxis, GroupKind, KeyRecord,
    Pen, ResignRefs, Retraction, RoomKeyFacts, RoomVoice,
};
use ciris_persist::ask::rows;
use ciris_persist::ask::seats;
use ciris_persist::federation::edition2::emit::{family_of_dimension, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::prelude::{Engine, LocalSigner};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::room::INVITATION_INFO;
use ciris_verify_core::edition2::{identity_ref, identity_ref_thumbprint, thumbprint, Digest32};

/// The chat content dimension: text, reaction and small inline files ride
/// one row kind, told apart by the sealed inner map's `t`.
pub const CHAT_DIMENSION: &str = "chat:message:v1";
/// The file dimension (CC: a file is its own `file:v1` row).
pub const FILE_DIMENSION: &str = "file:v1";
/// The key grant dimension of an epoch key.
pub const KEY_GRANT_DIMENSION: &str = "key_grant:epoch:v1";
/// The one wrap the rooms use (`edition2::room::ROOM_WRAP_ALGORITHM`).
pub const WRAP_ALGORITHM: &str = "xwing_hpke_aes256_gcm_hkdf_sha256";
/// The largest file carried INLINE (in a chat message's sealed map, or a
/// `file:v1` row's own body when the Files plane is unavailable). A row is
/// replicated whole to every member; past this a file goes through edge's
/// Files plane or is refused by name.
pub const MAX_INLINE_FILE_BYTES: usize = 48 * 1024;
/// The largest text body.
pub const MAX_TEXT_BYTES: usize = 16 * 1024;
/// The duty every founding declares, and names its founder for (the server's
/// own founding producer always names a holder for every declared duty).
pub const FOUNDING_DUTY: &str = "moderate";
/// The room's counting rule, one word of CC 3.3.4.
pub const CONSENSUS: &str = "majority";
/// How long an invitation envelope may live, seconds (edge's ceiling).
pub const INVITE_TTL_S: u32 = 7200;
/// The sealed store this module keeps its voices and binding keys in.
const VOICES_FILE: &str = "server-room-voices.db";

// ─── Refusals ───────────────────────────────────────────────────────────────

/// A refusal of a room verb, by stable token.
#[derive(Debug, Clone)]
pub struct Refusal {
    /// The HTTP status.
    pub status: u16,
    /// The stable token.
    pub reason: &'static str,
    /// Words for a log or a person.
    pub detail: String,
}

impl Refusal {
    pub(crate) fn new(status: u16, reason: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status,
            reason,
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({}): {}", self.reason, self.status, self.detail)
    }
}

fn store(e: impl std::fmt::Display) -> Refusal {
    Refusal::new(503, "chat.store_unavailable", e.to_string())
}

fn write_failed(what: &str, e: impl std::fmt::Display) -> Refusal {
    Refusal::new(502, "chat.write_failed", format!("{what}: {e}"))
}

// ─── Small helpers ──────────────────────────────────────────────────────────

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

fn rand32() -> Result<[u8; 32]> {
    let mut b = [0u8; 32];
    ciris_crypto::random::fill(&mut b).map_err(|e| anyhow!("rng: {e}"))?;
    Ok(b)
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// A CDE map in the deterministic order.
pub(crate) fn map(members: Vec<(&str, Value)>) -> Value {
    let mut m: Vec<(Value, Value)> = members.into_iter().map(|(k, v)| (t(k), v)).collect();
    m.sort_by_key(|(k, _)| cde::encode(k));
    Value::Map(m)
}

fn text_of(v: &Value, k: &str) -> Option<String> {
    v.get_text(k).and_then(Value::as_text).map(str::to_owned)
}

fn bytes_of(v: &Value, k: &str) -> Option<Vec<u8>> {
    v.get_text(k).and_then(Value::as_bytes).map(<[u8]>::to_vec)
}

fn row_hex(r: &RowId) -> String {
    hex::encode(r.0)
}

/// A row id from its lowercase hex.
pub fn row_of_hex(s: &str) -> Option<RowId> {
    hex::decode(s).ok()?.try_into().ok().map(RowId)
}

/// The rows a payload names under a `refs` role.
fn ref_of(payload: &Value, role: &str) -> Option<RowId> {
    let r = payload.get_text("refs")?.get_text(role)?;
    digest_of_ref(r).map(RowId)
}

fn digest_of_ref(v: &Value) -> Option<Digest32> {
    // A row reference is `[label, [-16, bytes32]]` or `[-16, bytes32]`.
    let a = v.as_array()?;
    match a {
        [_, inner] if inner.as_array().is_some() => digest_of_ref(inner),
        [_, b] => b.as_bytes()?.try_into().ok(),
        _ => None,
    }
}

// ─── A pen: a composite key that signs persist's drafts ─────────────────────

/// A signer and the pen persist drafts for.
#[derive(Clone)]
pub struct Writer {
    signer: Arc<LocalSigner>,
    /// The pen (`kid`, `iss`).
    pub pen: Pen,
}

impl Writer {
    /// The writer of a composite signer (its identity reference is its own
    /// key's: a person who never rotated, or a room key).
    ///
    /// # Errors
    /// A signer with no ML-DSA half.
    pub async fn of(signer: Arc<LocalSigner>) -> Result<Self> {
        let key = ciris_persist::federation::edition2::produce::composite_public_key(&signer)
            .await
            .map_err(|e| anyhow!("composite key: {e}"))?;
        let kid = thumbprint(&key);
        Ok(Self {
            signer,
            pen: Pen {
                kid,
                iss: identity_ref(&kid),
            },
        })
    }

    /// The identity reference.
    #[must_use]
    pub fn iss(&self) -> &str {
        &self.pen.iss
    }

    /// Sign a draft into a statement.
    ///
    /// # Errors
    /// The signer's.
    pub async fn sign(&self, d: &Draft) -> Result<Vec<u8>> {
        let sig = self
            .signer
            .sign_composite(&d.sig_structure)
            .await
            .map_err(|e| anyhow!("sign: {e}"))?;
        Ok(d.assemble(sig))
    }
}

// ─── Voices: this node's room keys, sealed at rest ──────────────────────────

/// One room key of a person in one private room.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Voice {
    /// The room's group id.
    pub group: String,
    /// The person the key speaks for (never on a row).
    pub person: String,
    ed_seed: String,
    pqc_seed: String,
    xwing_seed: String,
    nonce: String,
    /// The key's own `key:record` row (the voice head), hex.
    pub record_row: String,
    /// The record statement, hex (carried in an answer envelope).
    pub record_statement: String,
}

impl std::fmt::Debug for Voice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Voice")
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

fn h32(s: &str) -> Result<[u8; 32]> {
    hex::decode(s)?
        .try_into()
        .map_err(|_| anyhow!("not 32 bytes"))
}

impl Voice {
    fn signer(&self) -> Result<Arc<LocalSigner>> {
        let ed = ed25519_dalek::SigningKey::from_bytes(&h32(&self.ed_seed)?);
        let alias = format!("room-voice-{}", &self.group);
        let pqc = ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(
            &h32(&self.pqc_seed)?,
            format!("{alias}-pqc"),
        )
        .map_err(|e| anyhow!("room key pqc: {e}"))?;
        Ok(Arc::new(LocalSigner::from_parts(
            ed,
            alias.clone(),
            Some(Arc::new(pqc)),
            Some(format!("{alias}-pqc")),
        )))
    }

    /// The writer of this room key.
    ///
    /// # Errors
    /// A corrupt seed.
    pub async fn writer(&self) -> Result<Writer> {
        Writer::of(self.signer()?).await
    }

    fn xwing(&self) -> Result<XWingSecretKey> {
        Ok(XWingSecretKey::from_seed(h32(&self.xwing_seed)?))
    }

    /// The X-Wing public key (1216 bytes).
    ///
    /// # Errors
    /// A corrupt seed.
    pub fn kem_pub(&self) -> Result<Vec<u8>> {
        Ok(self.xwing()?.public_key().as_bytes().to_vec())
    }

    /// The voice head (the key's own record row).
    ///
    /// # Errors
    /// A corrupt store.
    pub fn head(&self) -> Result<Digest32> {
        h32(&self.record_row)
    }
}

/// The sealed store of voices and of the person's room-binding key.
pub struct Voices {
    kv: SealedKv,
}

impl Voices {
    async fn open(engine: &Arc<Engine>, data_dir: &std::path::Path) -> Result<Self> {
        std::fs::create_dir_all(data_dir).map_err(|e| anyhow!("data dir: {e}"))?;
        let store = PersistStore::new(Arc::clone(engine));
        let kv = SealedKv::open(&store, data_dir.join(VOICES_FILE))
            .await
            .map_err(|e| anyhow!("sealed voices store: {e}"))?;
        Ok(Self { kv })
    }

    async fn get(&self, group: &str) -> Result<Option<Voice>> {
        let Some(v) = self
            .kv
            .get(format!("voice/{group}").as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))?
        else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_slice(&v)?))
    }

    async fn put(&self, v: &Voice) -> Result<()> {
        self.kv
            .put(
                format!("voice/{}", v.group).as_bytes(),
                &serde_json::to_vec(v)?,
            )
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    async fn all(&self) -> Result<Vec<Voice>> {
        let rows = self.kv.list(b"voice/").await.map_err(|e| anyhow!("{e}"))?;
        rows.into_iter()
            .map(|(_, v)| serde_json::from_slice(&v).map_err(Into::into))
            .collect()
    }

    /// The person's room-binding X-Wing key: the key an invitation to them
    /// is sealed to. Minted here once, sealed at rest.
    async fn binding(&self, person: &str) -> Result<XWingSecretKey> {
        let k = format!("binding/{person}");
        if let Some(seed) = self.kv.get(k.as_bytes()).await.map_err(|e| anyhow!("{e}"))? {
            let s: [u8; 32] = seed.try_into().map_err(|_| anyhow!("binding seed"))?;
            return Ok(XWingSecretKey::from_seed(s));
        }
        let seed = rand32()?;
        self.kv
            .put(k.as_bytes(), &seed)
            .await
            .map_err(|e| anyhow!("{e}"))?;
        Ok(XWingSecretKey::from_seed(seed))
    }

    async fn put_invite(&self, inv: &Invitation) -> Result<()> {
        self.kv
            .put(
                format!("invite/{}", inv.room).as_bytes(),
                &serde_json::to_vec(inv)?,
            )
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    async fn invites(&self) -> Result<Vec<Invitation>> {
        let rows = self.kv.list(b"invite/").await.map_err(|e| anyhow!("{e}"))?;
        rows.into_iter()
            .map(|(_, v)| serde_json::from_slice(&v).map_err(Into::into))
            .collect()
    }

    async fn drop_invite(&self, room: &str) -> Result<()> {
        self.kv
            .delete(format!("invite/{room}").as_bytes())
            .await
            .map_err(|e| anyhow!("{e}"))
    }
}

// ─── The mailbox's host side ─────────────────────────────────────────────────

/// Sealed envelopes edge delivered to this node, kept until a room verb
/// reads them (an answer is acted on with the room's own key, an invitation
/// is shown to the person). In memory: an envelope's sender re-sends while
/// it lives.
#[derive(Default)]
pub struct Inbox {
    held: Mutex<Vec<([u8; 32], Vec<u8>)>>,
    outcomes: Mutex<BTreeMap<[u8; 16], String>>,
    /// 0.6 rev 7: every delivered envelope is also offered to the call
    /// ringer, which opens only a ring (`crate::call_ring::RING_INFO`).
    ring_sink: Mutex<Option<tokio::sync::mpsc::UnboundedSender<([u8; 32], Vec<u8>)>>>,
}

impl Inbox {
    /// An empty inbox.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn take(&self) -> Vec<([u8; 32], Vec<u8>)> {
        std::mem::take(&mut *self.held.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    /// What became of an envelope this node sent (`delivered`, `held`,
    /// `expired`, `no_route`).
    #[must_use]
    pub fn outcome(&self, id: &[u8; 16]) -> Option<String> {
        self.outcomes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .cloned()
    }
}

impl MailHost for Inbox {
    fn deliver(&self, _id: [u8; 16], recipient: [u8; 32], bytes: Arc<[u8]>) {
        tracing::info!(recipient = %hex::encode(&recipient[..6]), len = bytes.len(), "rooms: sealed envelope delivered");
        if let Some(tx) = self
            .ring_sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            let _ = tx.send((recipient, bytes.to_vec()));
        }
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((recipient, bytes.to_vec()));
    }

    fn outcome(&self, id: [u8; 16], outcome: SendOutcome) {
        let o = match outcome {
            SendOutcome::Delivered => "delivered",
            SendOutcome::Held => "held",
            SendOutcome::Expired => "expired",
            SendOutcome::NoRoute => "no_route",
        };
        tracing::info!(envelope = %hex::encode(id), outcome = o, "rooms: sealed envelope outcome");
        self.outcomes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id, o.to_owned());
    }

    fn count(&self, _token: &'static str) {}

    fn is_forwarder(&self, _peer: &PeerRef) -> bool {
        false
    }

    fn is_carrier(&self, _peer: &PeerRef) -> bool {
        false
    }
}

/// An invitation held for the person.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Invitation {
    /// The room.
    pub room: String,
    /// Its name, as the founding states it.
    pub name: Option<String>,
    /// Private or public.
    pub private: bool,
    /// The inviting voice (a room key in a private room, a person in a
    /// public one).
    pub inviter: String,
    inviter_kem: String,
    /// The founding statement, hex.
    founding: String,
    /// When it arrived, ms.
    pub received_at_ms: u64,
}

// ─── The host ───────────────────────────────────────────────────────────────

/// Everything the room verbs need: the engine, the running mesh (its room
/// keys and mailbox), the inbox and the sealed voices.
#[derive(Clone)]
pub struct RoomsHost {
    /// The engine.
    pub engine: Arc<Engine>,
    mesh: Option<Arc<crate::mesh_runtime::MeshRuntime>>,
    inbox: Arc<Inbox>,
    data_dir: std::path::PathBuf,
    voices: Arc<tokio::sync::OnceCell<Voices>>,
    recipients: Arc<Mutex<BTreeSet<[u8; 32]>>>,
    notes: Arc<Mutex<Vec<String>>>,
    calls: Arc<std::sync::OnceLock<Arc<crate::call_routes::Calls>>>,
}

impl RoomsHost {
    /// This node's calls (0.6 rev 7), made on first use.
    #[must_use]
    pub fn calls(&self) -> Arc<crate::call_routes::Calls> {
        Arc::clone(
            self.calls
                .get_or_init(|| crate::call_routes::Calls::new(self.clone())),
        )
    }

    /// The running mesh this host uses.
    #[must_use]
    pub fn mesh_runtime(&self) -> Option<Arc<crate::mesh_runtime::MeshRuntime>> {
        self.mesh()
    }

    pub(crate) fn set_ring_sink(&self, tx: tokio::sync::mpsc::UnboundedSender<([u8; 32], Vec<u8>)>) {
        *self
            .inbox
            .ring_sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(tx);
    }

    /// What became of an envelope this node sent.
    #[must_use]
    pub fn envelope_outcome(&self, id: &[u8; 16]) -> Option<String> {
        self.inbox.outcome(id)
    }

    /// The voice held here whose thumbprint is `rcpt`: its room, its X-Wing
    /// secret and its identity reference.
    pub(crate) async fn voice_secret(&self, rcpt: &[u8; 32]) -> Option<(String, XWingSecretKey, String)> {
        let voices = self.voices().await.ok()?;
        for v in voices.all().await.ok()? {
            let w = v.writer().await.ok()?;
            if w.pen.kid == *rcpt {
                return Some((v.group.clone(), v.xwing().ok()?, w.pen.iss));
            }
        }
        None
    }

    /// The person's voice in a private room held here, and its X-Wing
    /// public key. The voice is announced to the mailbox (so a ring to it
    /// is delivered here).
    pub async fn voice_kem(&self, room: &RoomView, person: &str) -> Option<(String, Vec<u8>)> {
        let v = self
            .voices()
            .await
            .ok()?
            .get(&room.group)
            .await
            .ok()??;
        if v.person != person {
            return None;
        }
        let _ = self.answer_for(person).await;
        Some((v.writer().await.ok()?.pen.iss, v.kem_pub().ok()?))
    }

    /// The person's voice's current epoch in a private room, minting (and
    /// granting to the wrap set) when it has none.
    pub async fn ensure_key(&self, room: &RoomView, person: &Writer) -> Result<u64, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        let Some(voice) = voice else {
            return Err(Refusal::new(409, "call_room_has_no_key", "a public room has no room key"));
        };
        let _ = self.ensure_mint(room, &w, &voice).await?;
        let rid = RoomId(room.group.clone());
        let g = self.keys().await?;
        g.k().current_key(&rid, w.iss())
            .map(|(n, _)| n.epoch)
            .ok_or_else(|| keys_err(RoomsError::KeyNotHeld))
    }

    /// A room key's `kem_xwing_pubkey`, from its held `key:record`.
    pub async fn voice_kem_of(&self, voice: &str) -> Option<Vec<u8>> {
        self.kem_of(voice).await.ok().flatten()
    }

    /// The room's call rows (`chat:call:v1`) held here, each opened when
    /// this node holds its key.
    pub async fn call_rows(&self, room: &RoomView) -> Vec<CallRow> {
        let Ok(held) = self.held_in(&room.group, crate::call_routes::CALL_DIMENSION).await else {
            return Vec::new();
        };
        let mut withdrawn: BTreeSet<RowId> = BTreeSet::new();
        for h in &held {
            if h.row.row_type == "withdraws" {
                if let Some(t) = ref_of(&h.row.payload, "target") {
                    withdrawn.insert(t);
                }
            }
        }
        let mut out = Vec::new();
        for h in held.iter().filter(|h| h.row.row_type == "scores") {
            let dim = text_of(&h.row.payload, ciris_persist::federation::envelope::paths::DIMENSION);
            if dim.as_deref() != Some(crate::call_routes::CALL_DIMENSION) {
                continue;
            }
            let inner = self.open(room, h).await.ok().and_then(|o| o.0);
            let inner = inner.filter(|v| text_of(v, "t").as_deref() == Some("call"));
            out.push(CallRow {
                row: row_hex(&h.row.row_id),
                author: h.row.author.clone().unwrap_or_default(),
                at_ms: h.row.asserted_at_ms,
                call_id: inner
                    .as_ref()
                    .and_then(|v| bytes_of(v, "call_id"))
                    .and_then(|b| b.try_into().ok()),
                video: inner
                    .as_ref()
                    .is_some_and(|v| matches!(v.get_text("video"), Some(Value::Bool(true)))),
                alert: inner.as_ref().and_then(|v| text_of(v, "alert")),
                withdrawn: withdrawn.contains(&h.row.row_id),
            });
        }
        out
    }
    /// What the mail reader did with each envelope (acted on, refused and
    /// why), newest last: the diagnostics a caller cannot see in a log.
    #[must_use]
    pub fn notes(&self) -> Vec<String> {
        self.notes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn note(&self, s: String) {
        tracing::info!("rooms: {s}");
        let mut n = self.notes.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        n.push(s);
        let len = n.len();
        if len > 64 {
            n.drain(..len - 64);
        }
    }

    /// A host over `engine`, with this process's mesh (if one runs) and its
    /// inbox. `data_dir` holds the sealed voices file.
    #[must_use]
    pub fn new(
        engine: Arc<Engine>,
        data_dir: std::path::PathBuf,
        mesh: Option<Arc<crate::mesh_runtime::MeshRuntime>>,
        inbox: Arc<Inbox>,
    ) -> Self {
        Self {
            engine,
            mesh,
            inbox,
            data_dir,
            voices: Arc::new(tokio::sync::OnceCell::new()),
            recipients: Arc::new(Mutex::new(BTreeSet::new())),
            notes: Arc::new(Mutex::new(Vec::new())),
            calls: Arc::new(std::sync::OnceLock::new()),
        }
    }

    fn mesh(&self) -> Option<Arc<crate::mesh_runtime::MeshRuntime>> {
        self.mesh.clone().or_else(crate::mesh_runtime::current)
    }

    async fn voices(&self) -> Result<&Voices, Refusal> {
        self.voices
            .get_or_try_init(|| Voices::open(&self.engine, &self.data_dir))
            .await
            .map_err(store)
    }

    /// The mesh's handle, held for reading while the room-key store is used.
    async fn keys(&self) -> Result<KeysGuard, Refusal> {
        let Some(m) = self.mesh() else {
            return Err(Refusal::new(
                503,
                "chat.room_keys_unavailable",
                "no mesh runs on this node, so it holds no room keys",
            ));
        };
        let g = m.handle().await;
        if g.as_ref().and_then(|h| h.rooms()).is_none() {
            return Err(Refusal::new(
                503,
                "chat.room_keys_unavailable",
                "the mesh has no rooms wire (its sealed room-key store did not open)",
            ));
        }
        Ok(KeysGuard(g))
    }

    /// Tell the mailbox which identity ids this node answers for: the
    /// person's, and every room key it holds. Replaces the set when it grew.
    async fn answer_for(&self, person: &str) -> Result<(), Refusal> {
        let mut ids: BTreeSet<[u8; 32]> = BTreeSet::new();
        if let Some(p) = identity_ref_thumbprint(person) {
            ids.insert(p);
        }
        for v in self.voices().await?.all().await.map_err(store)? {
            if let Ok(w) = v.writer().await {
                ids.insert(w.pen.kid);
            }
        }
        let changed = {
            let mut cur = self
                .recipients
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if *cur == ids {
                false
            } else {
                cur.clone_from(&ids);
                true
            }
        };
        if changed {
            if let Some(m) = self.mesh() {
                let g = m.handle().await;
                if let Some(h) = g.as_ref() {
                    let _ = h.set_identity_recipients(ids.into_iter().collect());
                }
            }
        }
        Ok(())
    }

    async fn put(&self, st: &[u8], what: &str) -> Result<RowId, Refusal> {
        let out = self
            .engine
            .put_edition2_statement(st, None)
            .await
            .map_err(|e| write_failed(what, e))?;
        tracing::debug!(what, outcome = ?out, "rooms: statement put");
        if !matches!(
            out,
            ciris_persist::federation::edition2::ingest::StatementOutcome::Row { .. }
                | ciris_persist::federation::edition2::ingest::StatementOutcome::KeyPlane { .. }
        ) {
            self.note(format!("{what}: the door answered {out:?}"));
        }
        if let Some(m) = self.mesh() {
            let g = m.handle().await;
            if let Some(h) = g.as_ref() {
                h.store_changed();
            }
        }
        RowId::of_statement(st).ok_or_else(|| write_failed(what, "no row id"))
    }

    async fn sign_put(&self, w: &Writer, d: &Draft, what: &str) -> Result<(RowId, Vec<u8>), Refusal> {
        let st = w.sign(d).await.map_err(|e| write_failed(what, e))?;
        let id = self.put(&st, what).await?;
        Ok((id, st))
    }

    // ─── Reads ──────────────────────────────────────────────────────────────

    /// The room as persist's seat lane reads it, or `None` when no founding
    /// row is held.
    pub async fn view(&self, group: &str) -> Result<Option<RoomView>, Refusal> {
        let Some(gid) = seats::group_id32(group) else {
            return Ok(None);
        };
        let dir = self.engine.federation_directory();
        let gv = match seats::group_view(dir.as_ref(), &gid).await {
            Ok(v) => v,
            Err(seats::AskError::NoRoom) => return Ok(None),
            Err(e) => {
                return Err(Refusal::new(
                    503,
                    "community.undecided",
                    format!("persist seats::group_view({group}): {e}"),
                ))
            }
        };
        let founding = first_statement(&self.engine, &gv.room).await?;
        let fpay = founding
            .as_deref()
            .and_then(|b| rows::decode_statement(b).ok())
            .map(|r| r.payload);
        let private = fpay
            .as_ref()
            .and_then(|p| text_of(p, "membership"))
            .as_deref()
            == Some("private");
        let founded_at_ms = fpay
            .as_ref()
            .and_then(|p| p.get_text("founded_at").and_then(Value::as_u64))
            .unwrap_or(0);
        let duty_holders: BTreeMap<String, Vec<String>> = fpay
            .as_ref()
            .and_then(|p| p.get_text("duty_holders"))
            .and_then(Value::as_map)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| {
                        Some((
                            k.as_text()?.to_owned(),
                            v.as_array()?
                                .iter()
                                .filter_map(|x| x.as_text().map(str::to_owned))
                                .collect(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(Some(RoomView {
            group: group.to_owned(),
            founding: gv.room,
            name: gv.name,
            private,
            founders: gv.founders.into_iter().collect(),
            consensus_protocol: gv.consensus_protocol,
            roster: gv.roster.into_iter().collect(),
            founded_at_ms,
            duty_holders,
        }))
    }

    async fn head(&self, group: &str) -> Result<Digest32, Refusal> {
        let gid = seats::group_id32(group)
            .ok_or_else(|| Refusal::new(404, "community.not_found", group.to_owned()))?;
        let dir = self.engine.federation_directory();
        let h = seats::roster_heads(dir.as_ref(), &gid).await.map_err(|e| {
            Refusal::new(
                503,
                "community.undecided",
                format!("persist seats::roster_heads({group}): {e}"),
            )
        })?;
        h.heads
            .first()
            .map(|r| r.0)
            .ok_or_else(|| Refusal::new(503, "community.undecided", "the room has no roster head"))
    }

    /// The key that speaks for `person` in `room`: the person in a public
    /// room, the person's room key (a voice held here) in a private one.
    pub async fn speaker(&self, room: &RoomView, person: &str) -> Result<Option<String>, Refusal> {
        if !room.private {
            return Ok(Some(person.to_owned()));
        }
        match self
            .voices()
            .await?
            .get(&room.group)
            .await
            .map_err(store)?
            .filter(|v| v.person == person)
        {
            Some(v) => Ok(Some(v.writer().await.map_err(store)?.pen.iss)),
            None => Ok(None),
        }
    }

    /// The rooms `person` is seated in, by persist (public: the person;
    /// private: the person's room keys held here).
    pub async fn rooms_of(&self, person: &str) -> Result<Vec<RoomView>, Refusal> {
        let dir = self.engine.federation_directory();
        let mut groups: BTreeSet<String> = BTreeSet::new();
        match seats::rooms_of(dir.as_ref(), &person.to_owned()).await {
            Ok(r) => groups.extend(r.rooms.iter().map(|x| seats::group_text(&x.group))),
            Err(e) => tracing::debug!(error = %e, "rooms: rooms_of(person) undecided"),
        }
        for v in self.voices().await?.all().await.map_err(store)? {
            if v.person == person {
                groups.insert(v.group.clone());
            }
        }
        let mut out = Vec::new();
        for g in groups {
            if let Some(view) = self.view(&g).await? {
                let me = self.speaker(&view, person).await?;
                if me.is_some_and(|k| view.roster.contains(&k)) {
                    out.push(view);
                }
            }
        }
        Ok(out)
    }

    // ─── Found ──────────────────────────────────────────────────────────────

    /// Found a room. `person` is the caller's pen. A private room's founder is
    /// a fresh room key of the person's.
    pub async fn found(&self, person: &Writer, name: &str, private: bool) -> Result<RoomView, Refusal> {
        let at = now_ms();
        let nonce = rand32().map_err(store)?;
        let group = if private {
            let (voice, w) = self.new_voice_for(person.iss(), None, at, &nonce).await?;
            let head = voice.head().map_err(store)?;
            let founders = [Founder {
                key: w.iss().to_owned(),
                role: Some("founder".into()),
            }];
            let holders: [&str; 1] = [w.iss()];
            let duties: [(&str, &[&str]); 1] = [(FOUNDING_DUTY, &holders)];
            let f = pr::found_room(
                &w.pen,
                &Founding {
                    kind: GroupKind::Community,
                    name,
                    founders: &founders,
                    duty_holders: &duties,
                    consensus_protocol: CONSENSUS,
                    founded_at_ms: at,
                    nonce: &nonce,
                    membership: Some("private"),
                    cites: &[head],
                    voice: Some(&head),
                },
            )
            .map_err(|e| write_failed("found_room", e))?;
            if f.group != voice.group {
                return Err(write_failed(
                    "found_room",
                    format!("the group derived ({}) is not the one the room key names ({})", f.group, voice.group),
                ));
            }
            self.sign_put(&w, &f.draft, "found_room (private)").await?;
            f.group
        } else {
            let founders = [Founder {
                key: person.iss().to_owned(),
                role: Some("founder".into()),
            }];
            let holders: [&str; 1] = [person.iss()];
            let duties: [(&str, &[&str]); 1] = [(FOUNDING_DUTY, &holders)];
            let f = pr::found_room(
                &person.pen,
                &Founding {
                    kind: GroupKind::Community,
                    name,
                    founders: &founders,
                    duty_holders: &duties,
                    consensus_protocol: CONSENSUS,
                    founded_at_ms: at,
                    nonce: &nonce,
                    membership: Some("public"),
                    cites: &[],
                    voice: None,
                },
            )
            .map_err(|e| write_failed("found_room", e))?;
            self.sign_put(person, &f.draft, "found_room (public)").await?;
            f.group
        };
        self.answer_for(person.iss()).await?;
        self.view(&group)
            .await?
            .ok_or_else(|| store(format!("the room {group} was written and is not read back")))
    }

    /// Mint a room key for `person` in a room: its record (`key:record` with
    /// `room`, `kem_xwing_pubkey`, the seat commitment) is signed by the key
    /// and put. For a FOUNDER the room is not known until the key is: `group`
    /// `None` derives it from the key, `at` and `nonce` as the founding will.
    async fn new_voice_for(
        &self,
        person: &str,
        group: Option<&str>,
        at: u64,
        nonce: &[u8; 32],
    ) -> Result<(Voice, Writer), Refusal> {
        let (ed, pqc, xw, seat_nonce) = (
            rand32().map_err(store)?,
            rand32().map_err(store)?,
            rand32().map_err(store)?,
            rand32().map_err(store)?,
        );
        let mut v = Voice {
            group: String::new(),
            person: person.to_owned(),
            ed_seed: hex::encode(ed),
            pqc_seed: hex::encode(pqc),
            xwing_seed: hex::encode(xw),
            nonce: hex::encode(seat_nonce),
            record_row: String::new(),
            record_statement: String::new(),
        };
        let w = v.writer().await.map_err(store)?;
        let group = match group {
            Some(g) => g.to_owned(),
            None => ciris_persist::federation::edition2::group_id::derive_group_id(
                "community",
                &[w.iss()],
                at,
                nonce,
            ),
        };
        v.group = group.clone();
        let commitment = ciris_verify_core::edition2::room::seat_commitment(
            &group,
            &w.pen.kid,
            person,
            &seat_nonce,
        )
        .map_err(|e| write_failed("seat_commitment", format!("{e:?}")))?;
        let vs = v.signer().map_err(store)?;
        let key = ciris_persist::federation::edition2::produce::composite_public_key(&vs)
            .await
            .map_err(|e| store(format!("room key: {e}")))?;
        let kem = v.kem_pub().map_err(store)?;
        let d = pr::key_record(&KeyRecord {
            key: &key,
            identity_types: &["user"],
            asserted_at_ms: at,
            valid_until_ms: None,
            evidence: None,
            room: Some(RoomKeyFacts {
                room: &group,
                kem_xwing_pubkey: &kem,
                seat_commitment: &commitment,
                voice: None,
            }),
        })
        .map_err(|e| write_failed("key_record (room key)", e))?;
        let (row, st) = self.sign_put(&w, &d, "key_record (room key)").await?;
        v.record_row = row_hex(&row);
        v.record_statement = hex::encode(&st);
        self.voices().await?.put(&v).await.map_err(store)?;
        Ok((v, w))
    }

    // ─── Content ────────────────────────────────────────────────────────────

    /// The writer of `person` in `room`: the person (public) or their voice
    /// (private), and the room voice.
    async fn writer_in<'a>(
        &self,
        room: &RoomView,
        person: &'a Writer,
    ) -> Result<(Writer, Option<Voice>), Refusal> {
        if !room.private {
            if !room.roster.contains(&person.pen.iss) {
                return Err(not_a_member(&room.group));
            }
            return Ok((person.clone(), None));
        }
        let v = self
            .voices()
            .await?
            .get(&room.group)
            .await
            .map_err(store)?
            .filter(|v| v.person == person.pen.iss)
            .ok_or_else(|| not_a_member(&room.group))?;
        let w = v.writer().await.map_err(store)?;
        if !room.roster.contains(&w.pen.iss) {
            return Err(not_a_member(&room.group));
        }
        Ok((w, Some(v)))
    }

    /// Mint before the first sealed write (or after a removal) and grant the
    /// new key to every other key of the wrap set. Returns the recipients
    /// excluded (no `kem_xwing_pubkey` held for them).
    async fn ensure_mint(&self, room: &RoomView, w: &Writer, voice: &Voice) -> Result<Vec<String>, Refusal> {
        let rid = RoomId(room.group.clone());
        let minter = w.iss().to_owned();
        let current = {
            let g = self.keys().await?;
            g.k().ensure_loaded(&rid).await.map_err(keys_err)?;
            g.k().current_key(&rid, &minter)
        };
        if current.is_some() {
            return Ok(Vec::new());
        }
        let wrap: Vec<String> = self
            .wrap_set(&room.group)
            .await?
            .into_iter()
            .filter(|k| *k != minter)
            .collect();
        let at = now_ms();
        let (name, handle) = {
            let g = self.keys().await?;
            let e = g.k().next_epoch(&rid, &minter);
            g.k().mint(&rid, &minter, e, at).await.map_err(keys_err)?
        };
        tracing::info!(room = %room.group, epoch = name.epoch, recipients = wrap.len(), "rooms: minted an epoch key");
        self.grant(room, w, voice, &name, handle, &wrap).await
    }

    /// Grant the key under `handle` to `recipients` (room keys), one
    /// `key_grant:epoch:v1` row each.
    async fn grant(
        &self,
        room: &RoomView,
        w: &Writer,
        voice: &Voice,
        name: &KeyName,
        handle: ciris_edge::rooms::keys::KeyHandle,
        recipients: &[String],
    ) -> Result<Vec<String>, Refusal> {
        let head = self.head(&room.group).await?;
        let vhead = voice.head().map_err(store)?;
        let mut excluded = Vec::new();
        for r in recipients {
            let Some(kem) = self.kem_of(r).await? else {
                excluded.push(r.clone());
                continue;
            };
            let Ok(kem): Result<[u8; 1216], _> = kem.try_into() else {
                excluded.push(r.clone());
                continue;
            };
            let g = {
                let kg = self.keys().await?;
                kg.k().grant_to_room_key(&handle, &kem).await.map_err(keys_err)?
            };
            let d = pr::key_grant(
                &w.pen,
                r,
                &GrantAxis::Epoch {
                    community: &room.group,
                    minter: &name.minter,
                    epoch: name.epoch,
                },
                &GrantAt::PrivateRoom {
                    kind: GroupKind::Community,
                    id: &room.group,
                    head: &head,
                    voice: &vhead,
                },
                g.algorithm,
                &g.wrapped_dek,
                now_ms(),
            )
            .map_err(|e| write_failed("key_grant", e))?;
            self.sign_put(w, &d, "key_grant").await?;
        }
        Ok(excluded)
    }

    /// The wrap set: persist's `seats::wrap_set`.
    async fn wrap_set(&self, group: &str) -> Result<Vec<String>, Refusal> {
        let gid = seats::group_id32(group)
            .ok_or_else(|| Refusal::new(404, "community.not_found", group.to_owned()))?;
        let dir = self.engine.federation_directory();
        seats::wrap_set(dir.as_ref(), &gid).await.map_err(|e| {
            Refusal::new(503, "community.undecided", format!("persist seats::wrap_set({group}): {e}"))
        })
    }

    /// A room key's `kem_xwing_pubkey`, from its held `key:record`.
    async fn kem_of(&self, key: &str) -> Result<Option<Vec<u8>>, Refusal> {
        let dir = self.engine.federation_directory();
        let held = dir
            .edition2_statements_about("key:record", key)
            .await
            .map_err(store)?;
        Ok(held.iter().find_map(|st| {
            let r = rows::decode_statement(st).ok()?;
            bytes_of(&r.payload, "kem_xwing_pubkey")
        }))
    }

    /// Send a content row (text, reply, reaction, small inline file).
    pub async fn send(
        &self,
        room: &RoomView,
        person: &Writer,
        inner: &Value,
        answers: Option<RowId>,
    ) -> Result<Sent, Refusal> {
        self.send_dimension(room, person, CHAT_DIMENSION, inner, answers).await
    }

    /// Send a content row of `dimension` (a `chat:*` row: a message, or a
    /// call row `chat:call:v1`), its inner map sealed in a private room.
    pub async fn send_dimension(
        &self,
        room: &RoomView,
        person: &Writer,
        dimension: &str,
        inner: &Value,
        answers: Option<RowId>,
    ) -> Result<Sent, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        let head = self.head(&room.group).await?;
        let at = now_ms();
        let (body, vhead, excluded) = self.body_for(room, &w, voice.as_ref(), dimension, inner).await?;
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &room.group,
            head: &head,
            prev: None,
            further_prev: &[],
            answers: answers.as_ref().map(|r| &r.0),
            voice: vhead.as_ref().map_or(RoomVoice::Public, RoomVoice::Private),
            asserted_at_ms: at,
        };
        let d = pr::content_row(&w.pen, dimension, &body, &facts)
            .map_err(|e| write_failed("content_row", e))?;
        let (id, _) = self.sign_put(&w, &d, "content_row").await?;
        Ok(Sent { id, excluded })
    }

    /// The body of a content row: the inner map in clear (public), or
    /// `{epoch, minter, sealed}` (private) under the writer's own mint.
    async fn body_for(
        &self,
        room: &RoomView,
        w: &Writer,
        voice: Option<&Voice>,
        dimension: &str,
        inner: &Value,
    ) -> Result<(Value, Option<Digest32>, Vec<String>), Refusal> {
        let Some(voice) = voice else {
            return Ok((inner.clone(), None, Vec::new()));
        };
        let vhead = voice.head().map_err(store)?;
        let excluded = self.ensure_mint(room, w, voice).await?;
        let family = family_of_dimension(dimension)
            .ok_or_else(|| write_failed("family", dimension.to_owned()))?;
        let rid = RoomId(room.group.clone());
        let author = w.iss().to_owned();
        let kid = w.pen.kid;
        let pt = cde::encode(inner);
        let sealed = {
            let g = self.keys().await?;
            let k = g.k();
            let (name, handle) = k
                .current_key(&rid, &author)
                .ok_or_else(|| keys_err(RoomsError::KeyNotHeld))?;
            let aad = chat_aad(&rid, &author, &name.minter, name.epoch, &family);
            match k.seal(&handle, &author, &kid, &pt, &aad) {
                Err(RoomsError::NoWrapTarget) => k.seal_alone(&handle, &author, &kid, &pt, &aad),
                other => other,
            }
            .map_err(keys_err)?
        };
        let body = map(vec![
            ("epoch", Value::Uint(sealed.epoch)),
            ("minter", t(&sealed.minter)),
            ("sealed", Value::Bytes(sealed.sealed)),
        ]);
        Ok((body, Some(vhead), excluded))
    }

    /// Edit an own content row: a `supersedes` with a new body.
    pub async fn edit(&self, room: &RoomView, person: &Writer, target: &RowId, inner: &Value) -> Result<RowId, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        let tst = first_statement(&self.engine, target)
            .await?
            .ok_or_else(|| Refusal::new(404, "chat.message_not_found", row_hex(target)))?;
        let tr = rows::decode_statement(&tst).map_err(|e| store(e))?;
        let dimension = text_of(&tr.payload, ciris_persist::federation::envelope::paths::DIMENSION).unwrap_or_else(|| CHAT_DIMENSION.into());
        let head = self.head(&room.group).await?;
        let (body, vhead, _) = self.body_for(room, &w, voice.as_ref(), &dimension, inner).await?;
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &room.group,
            head: &head,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: vhead.as_ref().map_or(RoomVoice::Public, RoomVoice::Private),
            asserted_at_ms: now_ms(),
        };
        let d = pr::content_edit(&w.pen, &dimension, &tst, &body, &facts)
            .map_err(|e| Refusal::new(403, "chat.not_the_author", e.to_string()))?;
        Ok(self.sign_put(&w, &d, "content_edit").await?.0)
    }

    /// Withdraw (`recant` false) or recant an own content row.
    pub async fn retract(&self, room: &RoomView, person: &Writer, target: &RowId, recant: bool) -> Result<RowId, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        let tst = first_statement(&self.engine, target)
            .await?
            .ok_or_else(|| Refusal::new(404, "chat.message_not_found", row_hex(target)))?;
        let head = self.head(&room.group).await?;
        let vhead = voice.as_ref().map(Voice::head).transpose().map_err(store)?;
        let r = Retraction {
            target_statement: &tst,
            head: &head,
            voice: vhead.as_ref().map_or(RoomVoice::Public, RoomVoice::Private),
            asserted_at_ms: now_ms(),
        };
        let d = if recant {
            pr::content_recant(&w.pen, &r)
        } else {
            pr::content_withdraw(&w.pen, &r)
        }
        .map_err(|e| Refusal::new(403, "chat.not_the_author", e.to_string()))?;
        Ok(self.sign_put(&w, &d, if recant { "content_recant" } else { "content_withdraw" }).await?.0)
    }

    /// Install every held grant addressed to `person`'s voice in the room.
    async fn install_grants(&self, room: &RoomView, voice: &Voice) -> Result<(), Refusal> {
        let w = voice.writer().await.map_err(store)?;
        let fam = family_of_dimension(KEY_GRANT_DIMENSION)
            .ok_or_else(|| store("no key_grant family"))?;
        let dir = self.engine.federation_directory();
        let ids = rows::rows_about_in_family(dir.as_ref(), &fam, w.iss())
            .await
            .map_err(store)?;
        let sk = voice.xwing().map_err(store)?;
        for id in ids {
            let Some(st) = first_statement(&self.engine, &id).await? else {
                continue;
            };
            let Ok(r) = rows::decode_statement(&st) else {
                continue;
            };
            let p = &r.payload;
            if text_of(p, "community").as_deref() != Some(room.group.as_str()) {
                continue;
            }
            let (Some(minter), Some(epoch), Some(wrapped)) = (
                text_of(p, "minter"),
                p.get_text("epoch").and_then(Value::as_u64),
                bytes_of(p, "wrapped_dek"),
            ) else {
                continue;
            };
            let name = KeyName {
                room: RoomId(room.group.clone()),
                minter,
                epoch,
            };
            let out = {
                let g = self.keys().await?;
                g.k().install_room_grant(&name, &wrapped, &sk, now_ms())
                    .await
                    .map_err(keys_err)
            };
            if let Err(e) = out {
                tracing::debug!(error = %e, "rooms: a grant did not install");
            }
        }
        Ok(())
    }

    /// The room's content as the client reads it, oldest first.
    pub async fn messages(&self, room: &RoomView, person: &str) -> Result<Vec<Message>, Refusal> {
        let my_voice = if room.private {
            let v = self
                .voices()
                .await?
                .get(&room.group)
                .await
                .map_err(store)?
                .filter(|v| v.person == person);
            if let Some(v) = &v {
                self.install_grants(room, v).await?;
            }
            v
        } else {
            None
        };
        let me = match &my_voice {
            Some(v) => v.writer().await.map_err(store)?.pen.iss,
            None => person.to_owned(),
        };
        let mut all: Vec<Held> = Vec::new();
        for dim in [CHAT_DIMENSION, FILE_DIMENSION] {
            all.extend(self.held_in(&room.group, dim).await?);
        }
        all.sort_by_key(|h| (h.row.asserted_at_ms, h.row.row_id));
        // Composers (supersedes / withdraws / recants) by their target, from
        // the target's own author only.
        let by_id: BTreeMap<RowId, &Held> = all.iter().map(|h| (h.row.row_id, h)).collect();
        let mut edited_by: BTreeMap<RowId, &Held> = BTreeMap::new();
        let mut retracted: BTreeMap<RowId, (&'static str, RowId)> = BTreeMap::new();
        for h in &all {
            let Some(target) = ref_of(&h.row.payload, "target") else {
                continue;
            };
            let Some(tgt) = by_id.get(&target) else {
                continue;
            };
            if tgt.row.author != h.row.author {
                continue;
            }
            match h.row.row_type.as_str() {
                "supersedes" => {
                    edited_by.insert(target, h);
                }
                "withdraws" => {
                    retracted.insert(target, ("withdrawn", h.row.row_id));
                }
                "recants" => {
                    retracted.insert(target, ("recanted", h.row.row_id));
                }
                _ => {}
            }
        }
        let mut out = Vec::new();
        for h in all.iter().filter(|h| h.row.row_type == "scores") {
            // Walk the author's edit chain to its head.
            let mut cur: &Held = h;
            let mut prev: Option<RowId> = None;
            let mut seen = BTreeSet::new();
            while let Some(next) = edited_by.get(&cur.row.row_id) {
                if !seen.insert(next.row.row_id) {
                    break;
                }
                prev = Some(cur.row.row_id);
                cur = next;
            }
            let (status, status_row) = std::iter::once(h.row.row_id)
                .chain(seen.iter().copied())
                .find_map(|id| retracted.get(&id).copied())
                .map_or(("live", None), |(s, r)| (s, Some(r)));
            let opened = self.open(room, cur).await?;
            out.push(Message {
                id: cur.row.row_id,
                original: h.row.row_id,
                edits: prev,
                author: cur.row.author.clone().unwrap_or_default(),
                mine: cur.row.author.as_deref() == Some(me.as_str()),
                asserted_at_ms: cur.row.asserted_at_ms,
                answers: ref_of(&h.row.payload, "answers"),
                dimension: text_of(&cur.row.payload, ciris_persist::federation::envelope::paths::DIMENSION).unwrap_or_default(),
                status,
                status_row,
                inner: opened.0,
                unopened: opened.1,
                clear: if room.private { None } else { cur.row.payload.get_text("body").cloned() },
            });
        }
        Ok(out)
    }

    async fn held_in(&self, group: &str, dimension: &str) -> Result<Vec<Held>, Refusal> {
        let Some(fam) = family_of_dimension(dimension) else {
            return Ok(Vec::new());
        };
        let dir = self.engine.federation_directory();
        let ids = rows::rows_by_family(dir.as_ref(), &fam).await.map_err(store)?;
        let mut out = Vec::new();
        for id in ids {
            let Some(st) = first_statement(&self.engine, &id).await? else {
                continue;
            };
            let Ok(row) = rows::decode_statement(&st) else {
                continue;
            };
            if text_of(&row.payload, "community_id").as_deref() == Some(group) {
                out.push(Held { row });
            }
        }
        Ok(out)
    }

    /// Open a row's body: in clear in a public room; under the named
    /// `(minter, epoch)` key in a private one.
    async fn open(&self, room: &RoomView, h: &Held) -> Result<(Option<Value>, Option<&'static str>), Refusal> {
        let Some(body) = h.row.payload.get_text("body") else {
            return Ok((None, if h.row.row_type == "scores" || h.row.row_type == "supersedes" {
                Some("no_body")
            } else {
                None
            }));
        };
        if !room.private {
            return Ok((Some(body.clone()), None));
        }
        let (Some(minter), Some(epoch), Some(sealed)) = (
            text_of(body, "minter"),
            body.get_text("epoch").and_then(Value::as_u64),
            bytes_of(body, "sealed"),
        ) else {
            return Ok((None, Some("malformed_body")));
        };
        let author = h.row.author.clone().unwrap_or_default();
        let aad = chat_aad(&RoomId(room.group.clone()), &author, &minter, epoch, &h.row.family);
        let kid = h.row.kid;
        let rid = RoomId(room.group.clone());
        let opened = {
            let g = self.keys().await?;
            let name = KeyName {
                room: rid,
                minter,
                epoch,
            };
            g.k().open_loaded(&name, &author, &kid, &sealed, &aad)
                .await
                .map_err(keys_err)
        };
        Ok(match opened {
            Ok(OpenOutcome::Plain { bytes, .. }) => match cde::decode(&bytes) {
                Ok(v) => (Some(v), None),
                Err(_) => (None, Some("malformed_body")),
            },
            Ok(OpenOutcome::Wait) => (None, Some("key_not_held")),
            Err(_) => (None, Some("open_failed")),
        })
    }

    // ─── Membership ─────────────────────────────────────────────────────────

    /// This node's person's room-binding X-Wing public key (the key an
    /// invitation to them is sealed to).
    pub async fn binding_key(&self, person: &str) -> Result<Vec<u8>, Refusal> {
        let sk = self.voices().await?.binding(person).await.map_err(store)?;
        self.answer_for(person).await?;
        Ok(sk.public_key().as_bytes().to_vec())
    }

    /// Invite `invitee` (a person's identity reference) into `room`: a sealed
    /// envelope to the invitee's identity thumbprint, sealed to their
    /// room-binding key. `binding_key` is the key when the caller has it (a
    /// contact code carries it); else persist's `devices_of(invitee)` is
    /// asked for a device's `room_binding_xwing_pubkey`.
    pub async fn invite(
        &self,
        room: &RoomView,
        person: &Writer,
        invitee: &str,
        binding_key: Option<Vec<u8>>,
    ) -> Result<String, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        let rcpt = identity_ref_thumbprint(invitee).ok_or_else(|| {
            Refusal::new(400, "membership.invitee_malformed", "the invitee is not an identity reference")
        })?;
        let kem = match binding_key {
            Some(k) => k,
            None => {
                let dir = self.engine.federation_directory();
                let devs = seats::devices_of(dir.as_ref(), &invitee.to_owned(), false)
                    .await
                    .map_err(|e| Refusal::new(503, "membership.undecided", format!("persist seats::devices_of: {e}")))?;
                devs.into_iter()
                    .find_map(|d| d.room_binding_xwing_pubkey)
                    .ok_or_else(|| {
                        Refusal::new(
                            409,
                            "membership.invitee_has_no_binding_key",
                            "no device of the invitee states a room_binding_xwing_pubkey (persist's \
                             occurrence producer writes none), and the request carried none",
                        )
                    })?
            }
        };
        let my_kem = match &voice {
            Some(v) => v.kem_pub().map_err(store)?,
            None => self.binding_key(person.iss()).await?,
        };
        let founding = first_statement(&self.engine, &room.founding)
            .await?
            .unwrap_or_default();
        let pt = cde::encode(&map(vec![
            ("t", t("invite")),
            ("room", t(&room.group)),
            ("name", t(room.name.as_deref().unwrap_or(""))),
            ("private", Value::Bool(room.private)),
            ("inviter", t(w.iss())),
            ("inviter_kem", Value::Bytes(my_kem)),
            ("founding", Value::Bytes(founding)),
        ]));
        self.send_envelope(rcpt, &kem, &pt).await
    }

    async fn send_envelope(&self, rcpt: [u8; 32], kem: &[u8], pt: &[u8]) -> Result<String, Refusal> {
        let rk = RecipientKey::from_bytes(kem)
            .map_err(|e| Refusal::new(400, "membership.binding_key_malformed", e.to_string()))?;
        let sealed = Rooms::seal_to(&rk, INVITATION_INFO.as_bytes(), pt)
            .map_err(|e| write_failed("seal_to", e))?;
        let mut id = [0u8; 16];
        id.copy_from_slice(&rand32().map_err(store)?[..16]);
        let m = self.mesh().ok_or_else(|| {
            Refusal::new(503, "membership.no_mesh", "no mesh runs on this node, so no envelope can leave it")
        })?;
        let g = m.handle().await;
        let h = g
            .as_ref()
            .ok_or_else(|| Refusal::new(503, "membership.no_mesh", "the mesh stopped"))?;
        h.send_sealed(id, rcpt, INVITE_TTL_S, SealedScope::Stranger, Arc::from(sealed))
            .map_err(|e| Refusal::new(503, "membership.mailbox_unavailable", e.to_string()))?;
        Ok(hex::encode(id))
    }

    /// Read every delivered envelope: invitations go to the person's inbox,
    /// answers to a room this node invited from are acted on (the joiner is
    /// admitted and granted the current key). `person` is this node's owner.
    pub async fn read_mail(&self, person: &Writer) -> Result<(), Refusal> {
        self.answer_for(person.iss()).await?;
        let mail = self.inbox.take();
        if mail.is_empty() {
            return Ok(());
        }
        let voices = self.voices().await?;
        let mine = identity_ref_thumbprint(person.iss());
        let all = voices.all().await.map_err(store)?;
        for (rcpt, bytes) in mail {
            let sk = if Some(rcpt) == mine {
                voices.binding(person.iss()).await.map_err(store)?
            } else {
                let mut found = None;
                for v in &all {
                    if v.writer().await.map_err(store)?.pen.kid == rcpt {
                        found = Some(v.xwing().map_err(store)?);
                    }
                }
                let Some(sk) = found else {
                    tracing::info!("rooms: an envelope for a key this node no longer holds");
                    continue;
                };
                sk
            };
            let Ok(pt) = Rooms::open_sealed(&sk, INVITATION_INFO.as_bytes(), &bytes) else {
                tracing::info!("rooms: an envelope did not open");
                continue;
            };
            let Ok(v) = cde::decode(&pt) else { continue };
            match text_of(&v, "t").as_deref() {
                Some("invite") => {
                    let founding = bytes_of(&v, "founding").unwrap_or_default();
                    // The founding is carried so the invitee can read the
                    // room's name; it is put through the door like any row.
                    if !founding.is_empty() {
                        if let Err(e) = self.engine.put_edition2_statement(&founding, None).await {
                            tracing::info!(error = %e, "rooms: the carried founding was not admitted");
                        }
                    }
                    let inv = Invitation {
                        room: text_of(&v, "room").unwrap_or_default(),
                        name: text_of(&v, "name"),
                        private: matches!(v.get_text("private"), Some(Value::Bool(true))),
                        inviter: text_of(&v, "inviter").unwrap_or_default(),
                        inviter_kem: hex::encode(bytes_of(&v, "inviter_kem").unwrap_or_default()),
                        founding: hex::encode(founding),
                        received_at_ms: now_ms(),
                    };
                    tracing::info!(room = %inv.room, "rooms: an invitation arrived");
                    voices.put_invite(&inv).await.map_err(store)?;
                }
                Some("answer") => match self.on_answer(person, &v).await {
                    Ok(()) => self.note(format!(
                        "answer for {} acted on",
                        text_of(&v, "room").unwrap_or_default()
                    )),
                    Err(e) => self.note(format!("answer not acted on: {e}")),
                },
                _ => {}
            }
        }
        Ok(())
    }

    /// A public room's open door: ask a founder's node to seat `person` (the
    /// answer envelope an accepted invitation sends), sealed to the founder's
    /// room-binding key.
    pub async fn join_public(
        &self,
        room: &RoomView,
        person: &Writer,
        binding_key: Option<Vec<u8>>,
    ) -> Result<String, Refusal> {
        let founder = room
            .founders
            .first()
            .ok_or_else(|| store("the founding names no founder"))?
            .clone();
        let rcpt = identity_ref_thumbprint(&founder)
            .ok_or_else(|| store("the founder is not an identity reference"))?;
        let kem = match binding_key {
            Some(k) => k,
            None => {
                let dir = self.engine.federation_directory();
                seats::devices_of(dir.as_ref(), &founder, false)
                    .await
                    .map_err(|e| Refusal::new(503, "membership.undecided", format!("persist seats::devices_of: {e}")))?
                    .into_iter()
                    .find_map(|d| d.room_binding_xwing_pubkey)
                    .ok_or_else(|| {
                        Refusal::new(
                            409,
                            "membership.invitee_has_no_binding_key",
                            "no device of the founder states a room_binding_xwing_pubkey, and the request carried none",
                        )
                    })?
            }
        };
        let pt = cde::encode(&map(vec![
            ("t", t("answer")),
            ("room", t(&room.group)),
            ("accept", Value::Bool(true)),
            ("joiner", t(person.iss())),
        ]));
        self.answer_for(person.iss()).await?;
        self.send_envelope(rcpt, &kem, &pt).await
    }

    /// The invitations held for the person.
    pub async fn invitations(&self) -> Result<Vec<Invitation>, Refusal> {
        self.voices().await?.invites().await.map_err(store)
    }

    /// Accept (or decline) an invitation. Accepting a private room mints the
    /// person's room key there; the answer envelope carries its record.
    pub async fn answer(&self, person: &Writer, room: &str, accept: bool) -> Result<String, Refusal> {
        let voices = self.voices().await?;
        let inv = voices
            .invites()
            .await
            .map_err(store)?
            .into_iter()
            .find(|i| i.room == room)
            .ok_or_else(|| Refusal::new(404, "membership.invite_not_found", room.to_owned()))?;
        let rcpt = identity_ref_thumbprint(&inv.inviter)
            .ok_or_else(|| store("the inviter is not an identity reference"))?;
        let kem = hex::decode(&inv.inviter_kem).map_err(store)?;
        let mut members = vec![
            ("t", t("answer")),
            ("room", t(room)),
            ("accept", Value::Bool(accept)),
        ];
        if accept {
            if inv.private {
                let existing = voices.get(room).await.map_err(store)?;
                let v = match existing {
                    Some(v) => v,
                    None => self.new_voice_for(person.iss(), Some(room), now_ms(), &[0; 32]).await?.0,
                };
                let w = v.writer().await.map_err(store)?;
                members.push(("joiner", t(w.iss())));
                members.push(("joiner_kem", Value::Bytes(v.kem_pub().map_err(store)?)));
                members.push((
                    "record",
                    Value::Bytes(hex::decode(&v.record_statement).map_err(store)?),
                ));
            } else {
                members.push(("joiner", t(person.iss())));
            }
        }
        let id = self.send_envelope(rcpt, &kem, &cde::encode(&map(members))).await?;
        voices.drop_invite(room).await.map_err(store)?;
        self.answer_for(person.iss()).await?;
        Ok(id)
    }

    /// The inviter's side of an answer: admit the joiner (a counted widening
    /// with this voice's statement) and grant the current key.
    async fn on_answer(&self, person: &Writer, v: &Value) -> Result<(), Refusal> {
        if !matches!(v.get_text("accept"), Some(Value::Bool(true))) {
            return Ok(());
        }
        let room_id = text_of(v, "room").unwrap_or_default();
        let joiner = text_of(v, "joiner").unwrap_or_default();
        let Some(room) = self.view(&room_id).await? else {
            return Err(Refusal::new(404, "community.not_found", room_id));
        };
        // The joiner's room-key record, carried in the answer, goes through
        // the door like any row.
        let record = bytes_of(v, "record").unwrap_or_default();
        let record_row = if record.is_empty() {
            None
        } else {
            self.engine
                .put_edition2_statement(&record, None)
                .await
                .map_err(|e| write_failed("the joiner's room-key record", e))?;
            RowId::of_statement(&record)
        };
        let (w, voice) = self.writer_in(&room, person).await?;
        let head = self.head(&room.group).await?;
        let at = now_ms();
        let vhead = voice.as_ref().map(Voice::head).transpose().map_err(store)?;
        // GAP (FSD rev 6, G2): `counted_widening` cites the joiner's
        // ACCEPTANCE row (`refs.also.cites`), and the seat law pairs the
        // offer with an acceptance row by the joiner; the ruling makes the
        // answer an envelope, so there is no acceptance row. The joiner's
        // own signed row for this room (its room key's record) is cited in
        // its place until persist/CC name what an envelope answer cites.
        let cite = record_row.map(|r| r.0).unwrap_or(room.founding.0);
        let change = Change {
            kind: GroupKind::Community,
            group: &room.group,
            member: &joiner,
            head: &head,
            effective_at_ms: at,
            asserted_at_ms: at,
            voice: vhead.as_ref().map_or(RoomVoice::Public, RoomVoice::Private),
        };
        let d = pr::counted_widening(&w.pen, &change, &cite, None, at)
            .map_err(|e| write_failed("counted_widening", e))?;
        let (wrow, _) = self.sign_put(&w, &d, "counted_widening").await?;
        self.note(format!(
            "widening {} of {joiner} in {} put (cites {})",
            row_hex(&wrow),
            room.group,
            hex::encode(cite)
        ));
        if let Some(voice) = voice {
            // Admission: grant the CURRENT key (no new epoch); mint first if
            // this voice has none.
            let rid = RoomId(room.group.clone());
            let minter = w.iss().to_owned();
            let cur = {
                let g = self.keys().await?;
                g.k().ensure_loaded(&rid).await.map_err(keys_err)?;
                g.k().current_key(&rid, &minter)
            };
            match cur {
                Some((name, handle)) => {
                    let room = self.view(&room.group).await?.unwrap_or(room);
                    self.grant(&room, &w, &voice, &name, handle, &[joiner.clone()]).await?;
                }
                None => {
                    self.ensure_mint(&room, &w, &voice).await?;
                }
            }
        }
        Ok(())
    }

    /// Remove `member` (a key on the roster) by this voice's counted removal;
    /// every key held for the room closes for sealing, so the next write
    /// mints a new epoch the removed key is not granted.
    pub async fn remove(&self, room: &RoomView, person: &Writer, member: &str) -> Result<RowId, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        if !room.roster.iter().any(|k| k == member) {
            return Err(Refusal::new(404, "community.not_a_member", member.to_owned()));
        }
        let head = self.head(&room.group).await?;
        let at = now_ms();
        let vhead = voice.as_ref().map(Voice::head).transpose().map_err(store)?;
        let change = Change {
            kind: GroupKind::Community,
            group: &room.group,
            member,
            head: &head,
            effective_at_ms: at,
            asserted_at_ms: at,
            voice: vhead.as_ref().map_or(RoomVoice::Public, RoomVoice::Private),
        };
        let d = pr::counted_removal(&w.pen, &change, at, &[], None)
            .map_err(|e| write_failed("counted_removal", e))?;
        let (id, _) = self.sign_put(&w, &d, "counted_removal").await?;
        if room.private {
            self.note_removal(&room.group).await?;
        }
        Ok(id)
    }

    /// Resign from a room (the leaver's own act).
    pub async fn leave(&self, room: &RoomView, person: &Writer) -> Result<RowId, Refusal> {
        let (w, voice) = self.writer_in(room, person).await?;
        let head = self.head(&room.group).await?;
        let refs = match &voice {
            Some(v) => {
                let vh = v.head().map_err(store)?;
                let d = pr::resign(
                    &w.pen,
                    GroupKind::Community,
                    &room.group,
                    &ResignRefs::PrivateRoom { head: &head, voice: &vh },
                    now_ms(),
                )
                .map_err(|e| write_failed("resign", e))?;
                return Ok(self.sign_put(&w, &d, "resign").await?.0);
            }
            None => ResignRefs::PublicRoom { head: &head },
        };
        let d = pr::resign(&w.pen, GroupKind::Community, &room.group, &refs, now_ms())
            .map_err(|e| write_failed("resign", e))?;
        Ok(self.sign_put(&w, &d, "resign").await?.0)
    }

    async fn note_removal(&self, group: &str) -> Result<(), Refusal> {
        let rid = RoomId(group.to_owned());
        let g = self.keys().await?;
        g.k().require_fresh_epoch(&rid).await.map_err(keys_err)
    }

    /// The epoch of `person`'s current key in a private room (`None`: none
    /// open; the next write mints).
    pub async fn current_epoch(&self, room: &RoomView, person: &str) -> Result<Option<u64>, Refusal> {
        let Some(v) = self.voices().await?.get(&room.group).await.map_err(store)? else {
            return Ok(None);
        };
        if v.person != person {
            return Ok(None);
        }
        let minter = v.writer().await.map_err(store)?.pen.iss;
        let rid = RoomId(room.group.clone());
        let g = self.keys().await?;
        g.k().ensure_loaded(&rid).await.map_err(keys_err)?;
        Ok(g.k().current_key(&rid, &minter).map(|(n, _)| n.epoch))
    }

    // ─── Files ──────────────────────────────────────────────────────────────

    /// Write a `file:v1` row. Inline only at this pin (see the module docs
    /// and the FSD): the Files plane's `publish` answers `Unavailable` on
    /// persist, so a file past [`MAX_INLINE_FILE_BYTES`] is refused by name.
    pub async fn put_file(
        &self,
        room: &RoomView,
        person: &Writer,
        name: &str,
        format: &str,
        data: &[u8],
    ) -> Result<RowId, Refusal> {
        if data.is_empty() {
            return Err(Refusal::new(400, "files.empty", "a file has at least one byte"));
        }
        if data.len() > MAX_INLINE_FILE_BYTES {
            let why = self.blob_plane_state().await;
            return Err(Refusal::new(
                413,
                "files_blob_plane_unavailable",
                format!(
                    "{} bytes is past the inline ceiling of {MAX_INLINE_FILE_BYTES}, and the Files plane \
                     cannot take it on this node: {why}",
                    data.len()
                ),
            ));
        }
        let (w, voice) = self.writer_in(room, person).await?;
        let head = self.head(&room.group).await?;
        let size = Value::Uint(data.len() as u64);
        let sha = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(data));
        let body = if let Some(voice) = &voice {
            let inner = map(vec![
                ("name", t(name)),
                ("format", t(format)),
                ("sha256", t(&sha)),
                ("data", Value::Bytes(data.to_vec())),
            ]);
            let (sealed_body, _, _) = self.body_for(room, &w, Some(voice), FILE_DIMENSION, &inner).await?;
            let ct = bytes_of(&sealed_body, "sealed").unwrap_or_default();
            let digest = format!("sha256:{}", hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&ct)));
            let mut m: Vec<(&str, Value)> = vec![("digest", t(&digest)), ("size", size)];
            for k in ["epoch", "minter", "sealed"] {
                if let Some(x) = sealed_body.get_text(k) {
                    m.push((k, x.clone()));
                }
            }
            map(m)
        } else {
            map(vec![
                ("digest", t(&format!("sha256:{sha}"))),
                ("size", size),
                ("format", t(format)),
                ("name", t(name)),
                ("data", Value::Bytes(data.to_vec())),
            ])
        };
        let vhead = voice.as_ref().map(Voice::head).transpose().map_err(store)?;
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &room.group,
            head: &head,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: vhead.as_ref().map_or(RoomVoice::Public, RoomVoice::Private),
            asserted_at_ms: now_ms(),
        };
        let d = pr::content_row(&w.pen, FILE_DIMENSION, &body, &facts)
            .map_err(|e| write_failed("content_row (file:v1)", e))?;
        Ok(self.sign_put(&w, &d, "content_row (file:v1)").await?.0)
    }

    /// Why the Files plane cannot take a large file here (a word for the
    /// refusal): no mesh, no plane, or the store's own answer to a probe.
    async fn blob_plane_state(&self) -> String {
        let Some(m) = self.mesh() else {
            return "no mesh runs".into();
        };
        let g = m.handle().await;
        let Some(b) = g.as_ref().and_then(|h| h.blobs()) else {
            return "the mesh has no Files plane".into();
        };
        match b.publish(Vec::new(), 1, &[0u8][..]).await {
            Ok(_) => "the plane took a probe; large files are next".into(),
            Err(e) => format!("Blobs::publish answered {e:?}"),
        }
    }
}

/// The token edge's room keys refuse with.
fn keys_err(e: RoomsError) -> Refusal {
    match e {
        RoomsError::EpochClosed => Refusal::new(409, "chat.epoch_closed", e.to_string()),
        RoomsError::NoWrapTarget => Refusal::new(409, "write_author_has_no_wrap_target", e.to_string()),
        other => Refusal::new(503, "chat.room_keys_unavailable", other.to_string()),
    }
}

fn not_a_member(group: &str) -> Refusal {
    Refusal::new(
        404,
        "community.not_found",
        format!("no room {group:?} that you are a member of on this node"),
    )
}

/// A row's first held statement.
async fn first_statement(engine: &Engine, id: &RowId) -> Result<Option<Vec<u8>>, Refusal> {
    let dir = engine.federation_directory();
    Ok(dir.edition2_voices(id).await.map_err(store)?.into_iter().next())
}

/// A room as the seat lane reads it.
#[derive(Debug, Clone)]
pub struct RoomView {
    /// The group id.
    pub group: String,
    /// The founding row.
    pub founding: RowId,
    /// The founding's name.
    pub name: Option<String>,
    /// `membership: private`.
    pub private: bool,
    /// The founders.
    pub founders: Vec<String>,
    /// The counting rule.
    pub consensus_protocol: Option<String>,
    /// `Seats::roster`: persons (public) or room keys (private).
    pub roster: Vec<String>,
    /// `founded_at`, ms.
    pub founded_at_ms: u64,
    /// The founding's duty holders.
    pub duty_holders: BTreeMap<String, Vec<String>>,
}

/// What a send made.
#[derive(Debug)]
pub struct Sent {
    /// The row.
    pub id: RowId,
    /// Wrap-set keys the new epoch key could not be wrapped to.
    pub excluded: Vec<String>,
}

struct Held {
    row: ciris_persist::federation::edition2::door::AdmittedRow,
}

/// One `chat:call:v1` row as this node reads it.
#[derive(Debug, Clone)]
pub struct CallRow {
    /// The row id, hex.
    pub row: String,
    /// The opener's key (a voice in a private room).
    pub author: String,
    /// When it was asserted, ms.
    pub at_ms: u64,
    /// The sealed map's `call_id`, when this node opened it.
    pub call_id: Option<[u8; 32]>,
    /// The sealed map's `video`.
    pub video: bool,
    /// The sealed map's `alert` (absent or unknown reads `open`).
    pub alert: Option<String>,
    /// A `withdraws` by its author: stop ringing (never "the call ended").
    pub withdrawn: bool,
}

/// One entry of a room's transcript.
#[derive(Debug, Clone)]
pub struct Message {
    /// The head of the edit chain (what is shown).
    pub id: RowId,
    /// The first row of the chain.
    pub original: RowId,
    /// The row this head revises, if it is an edit.
    pub edits: Option<RowId>,
    /// The author (person or room key).
    pub author: String,
    /// The viewer's own.
    pub mine: bool,
    /// `asserted_at`, ms.
    pub asserted_at_ms: u64,
    /// The row this one answers.
    pub answers: Option<RowId>,
    /// `chat:message:v1` or `file:v1`.
    pub dimension: String,
    /// `live`, `withdrawn`, `recanted`.
    pub status: &'static str,
    /// The retraction row, when not live.
    pub status_row: Option<RowId>,
    /// The opened inner map (private) or the clear body (public).
    pub inner: Option<Value>,
    /// Why the body did not open.
    pub unopened: Option<&'static str>,
    /// The clear body of a public row.
    pub clear: Option<Value>,
}

/// The inner map of a text message.
#[must_use]
pub fn text_inner(text: &str) -> Value {
    map(vec![("t", t("text")), ("text", t(text))])
}

/// The inner map of a reaction.
#[must_use]
pub fn reaction_inner(emoji: &str) -> Value {
    map(vec![("t", t("reaction")), ("emoji", t(emoji))])
}

/// The inner map of a small inline file in a chat message.
#[must_use]
pub fn file_inner(name: &str, mime: &str, data: &[u8]) -> Value {
    map(vec![
        ("t", t("file")),
        ("name", t(name)),
        ("mime", t(mime)),
        ("size", Value::Uint(data.len() as u64)),
        (
            "sha256",
            t(&hex::encode(<sha2::Sha256 as sha2::Digest>::digest(data))),
        ),
        ("data", Value::Bytes(data.to_vec())),
    ])
}

/// Hex of a row id.
#[must_use]
pub fn hex_of(r: &RowId) -> String {
    row_hex(r)
}

/// A read hold on the mesh, through which the room-key store is reached.
struct KeysGuard(tokio::sync::OwnedRwLockReadGuard<Option<ciris_edge::mesh::MeshHandle>>);

impl KeysGuard {
    fn k(&self) -> &Rooms {
        self.0
            .as_ref()
            .and_then(|h| h.rooms())
            .map(|r| r.store())
            .expect("checked at KeysGuard construction")
    }
}
