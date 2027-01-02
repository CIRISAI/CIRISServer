//! The door: who may ask what, the halt, the secrets, and the signature.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock, Weak};
use std::time::{Duration, Instant};

use ciris_persist::prelude::Engine;
use ciris_units::{
    reason, Answer, Ask, Asker, Call, Capability, Capture, Digest, Door, Purpose, Refusal, Row, Setting, Status, ToolInfo,
    UnitInfo, Unsigned, Whose, Zeroizing, CALL_ARGUMENT_UNREPRESENTABLE, MODEL_TOOL,
};
use serde_json::Value;

use super::http::{Client, NoReply, Reply, Request};
use super::secrets::{NotOpened, Secrets};
use super::{About, Given, Unit};
use crate::graph_config::{self, ConfigScope, ConfigSnapshot, ConfigValue};
use crate::self_manifest::{SelfCheck, State};

/// The longest a call may take, whatever its asker says.
const MOST_PATIENCE: Duration = Duration::from_secs(900);
/// How long the store is waited for where the node has no fresh reading of the
/// halt. Nothing is sent on a guess.
const HALT_READ_WITHIN: Duration = Duration::from_secs(10);
/// The longest setting, as JSON.
const LONGEST_SETTING: usize = 16 << 10;
/// The longest secret: longer ones go into no header.
const LONGEST_SECRET: usize = 8 << 10;
/// How long an answer waits for its rows. A service's answer is not lost to a
/// store that is slow.
const SIGN_WITHIN: Duration = Duration::from_secs(20);

/// This node's adapters, and everything they may not touch themselves.
pub struct NodeDoor {
    engine: Arc<Engine>,
    units: Vec<Box<dyn Unit>>,
    client: Client,
    secrets: Secrets,
    build: OnceLock<Arc<SelfCheck>>,
}

static CURRENT: RwLock<Option<Weak<NodeDoor>>> = RwLock::new(None);

/// The door of the node this process serves, for a caller that holds no node:
/// the Python module.
#[must_use]
pub fn current() -> Option<Arc<NodeDoor>> {
    CURRENT.read().unwrap_or_else(PoisonError::into_inner).as_ref().and_then(Weak::upgrade)
}

impl NodeDoor {
    /// The door of the node that keeps its data in `data_dir`.
    ///
    /// # Errors
    /// The set-up of the client.
    pub fn open(engine: Arc<Engine>, data_dir: &Path) -> anyhow::Result<Arc<Self>> {
        let door = Arc::new(Self {
            units: super::built_in(),
            client: Client::new()?,
            secrets: Secrets::of(Arc::clone(&engine), data_dir),
            engine,
            build: OnceLock::new(),
        });
        *CURRENT.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::downgrade(&door));
        Ok(door)
    }

    /// `check` is this node's comparison of its own files with their signed
    /// record: what says whether that record names its adapters.
    pub(crate) fn built_as(&self, check: Arc<SelfCheck>) {
        let _ = self.build.set(check);
    }

    /// The engine of the node it belongs to.
    pub(crate) fn engine(&self) -> &Arc<Engine> {
        &self.engine
    }

    fn unit(&self, id: &str) -> Result<&dyn Unit, Refusal> {
        let found = self.units.iter().find(|u| u.about().id == id);
        found.map(AsRef::as_ref).ok_or_else(|| {
            Refusal::new(Whose::Node, super::NO_SUCH_UNIT, "This device has no adapter of that name.").detail(short(id))
        })
    }

    fn tool(&self, call: &Call) -> Result<(&dyn Unit, &ToolInfo), Refusal> {
        let named = |u: &'_ Box<dyn Unit>| u.about().tools.iter().any(|t| t.name == call.tool);
        let found = (call.verb == ciris_units::TOOL).then(|| self.units.iter().find(|u| named(u))).flatten();
        let unit = found.map(AsRef::as_ref);
        let tool = unit.and_then(|u| u.about().tools.iter().find(|t| t.name == call.tool));
        unit.zip(tool).ok_or_else(|| {
            Refusal::new(Whose::Node, super::NO_SUCH_TOOL, "No adapter of this device has a tool of that name.").detail(short(&call.tool))
        })
    }

    async fn settings(&self) -> Result<Arc<ConfigSnapshot>, Refusal> {
        graph_config::snapshot(&self.engine).await.map_err(|e| {
            let text = "This device's settings could not be read, so nothing was asked.";
            Refusal { retry_after_ms: Some(1000), ..Refusal::new(Whose::Node, "units.settings_unreadable", text).detail(format!("{e:#}")) }
        })
    }

    /// Sign for each of `seen` that has an answer, where the owner lets it.
    async fn signed(&self, seen: Vec<Capture>, settings: &ConfigSnapshot) -> Vec<Capture> {
        let until = tokio::time::Instant::now() + SIGN_WITHIN;
        let mut signed = Vec::with_capacity(seen.len());
        for mut capture in seen {
            capture.row = match capture.response {
                None => Row::Unsigned(Unsigned::NothingCameBack),
                Some(_) if !is_on(settings, &format!("units.sign.{}", capture.kind.word())) => Row::Unsigned(Unsigned::SwitchedOff),
                Some(answered) => {
                    let (engine, of) = (Arc::clone(&self.engine), capture.clone());
                    // A task of its own: one that is waited for no longer still
                    // ends what it began.
                    let signing = tokio::spawn(async move { super::observation::sign(&engine, &of, &answered).await });
                    let why = match tokio::time::timeout_at(until, signing).await {
                        Ok(Ok(Ok(id))) => Ok(id),
                        Ok(Ok(Err(e))) => Err(format!("{e:#}")),
                        Ok(Err(e)) => Err(e.to_string()),
                        Err(_) => Err("not in time".to_owned()),
                    };
                    why.map_or_else(
                        |error| {
                            tracing::warn!(kind = capture.kind.word(), error, "units: no row was signed for what a service answered");
                            Row::Unsigned(Unsigned::Refused)
                        },
                        Row::Signed,
                    )
                }
            };
            signed.push(capture);
        }
        if signed.iter().any(|c| matches!(c.row, Row::Signed(_))) {
            // The owner's other devices hold what stands at `self` too.
            crate::mesh_runtime::wake_store().await;
        }
        signed
    }

    async fn info(&self, unit: &dyn Unit, settings: &ConfigSnapshot, recorded: bool) -> Result<UnitInfo, Refusal> {
        let about = unit.about();
        let mut set = Vec::new();
        for (name, value) in of_unit(settings, about.id) {
            let secret_for = self.secrets.place_of(&format!("{}.{name}", about.id)).await.map_err(not_opened)?;
            set.push(Setting { name, value, secret_for });
        }
        Ok(UnitInfo {
            id: about.id.to_owned(),
            what: about.what.to_owned(),
            sends: about.sends.to_owned(),
            kind: about.kind,
            digest: about.digest,
            recorded,
            // A question to a service outside leaves this device, whatever its
            // method. The node signs and writes the row, never the adapter.
            capabilities: vec![Capability::NetSend],
            on: is_on(settings, &format!("units.on.{}", about.id)),
            tools: about.tools.clone(),
            settings: set,
        })
    }

    /// As [`Door::keep`], with `by` for the person who decided it.
    pub(crate) async fn keep_for(&self, by: &str, unit: &str, name: &str, value: Value, secret: Option<Zeroizing<String>>) -> Result<(), Refusal> {
        let place = self.unit(unit)?.setting(name, &value);
        let refused = |why: &str| Refusal::new(Whose::Node, super::SETTING_REFUSED, "This can't be set.").detail(why);
        let (Value::Object(members), place) = (value, place.map_err(|why| refused(&why))?) else {
            return Err(refused("a setting is an object"));
        };
        if serde_json::to_string(&members).map_or(true, |s| s.len() > LONGEST_SETTING) {
            return Err(refused("it is too long"));
        }
        // A key is often pasted with a line end behind it.
        let secret = secret.map(|s| Zeroizing::new(s.trim().to_owned()));
        if secret.as_ref().is_some_and(|s| s.is_empty() || s.len() > LONGEST_SECRET || !s.bytes().all(|b| b.is_ascii_graphic())) {
            return Err(refused("the key is empty, too long, or has a character in it that no key has"));
        }
        let named = format!("{unit}.{name}");
        // The secret first. A setting in force without it would be asked with
        // the secret of before, or with none.
        match (&secret, &place) {
            (Some(s), Some(at)) => {
                let held = self.secrets.open_for(&named, at).await;
                if !held.is_ok_and(|held| held == *s) {
                    self.secrets.keep(&named, at, s).await.map_err(|e| not_opened(NotOpened::Unreadable(e)))?;
                }
            }
            (Some(_), None) => return Err(refused("it names no address its secret could be for")),
            (None, _) => {}
        }
        let key = format!("units.{named}");
        let value = ConfigValue::Dict(members);
        // A brain says at each of its starts what its owner has told it. Only
        // what is new is a new row.
        if self.settings().await?.get(&key).is_some_and(|e| e.value == value) {
            return Ok(());
        }
        let kept = graph_config::set_config(&self.engine, &key, value, by, ConfigScope::Local).await;
        kept.map(|_| ()).map_err(|e| not_kept(&e))
    }

    /// As [`Door::forget`], with `by` for the person who decided it.
    pub(crate) async fn forget_for(&self, by: &str, unit: &str, name: &str) -> Result<(), Refusal> {
        self.unit(unit)?;
        let named = format!("{unit}.{name}");
        self.secrets.forget(&named).await.map_err(|e| not_opened(NotOpened::Unreadable(e)))?;
        let key = format!("units.{named}");
        if self.settings().await?.get(&key).is_none() {
            return Ok(());
        }
        graph_config::delete_config(&self.engine, &key, by).await.map(|_| ()).map_err(|e| not_kept(&e))
    }

    /// The owner, where there is one, else this node: who decides what is set.
    async fn decides(&self) -> Result<String, Refusal> {
        let node = crate::owner_gate::this_node_key(&self.engine).await.map_err(|e| not_kept(&anyhow::anyhow!(e)))?;
        Ok(crate::auth::gate::require_owner_bound(&self.engine, &node).await.unwrap_or(node))
    }
}

#[async_trait::async_trait]
impl Door for NodeDoor {
    async fn ask(&self, ask: Ask) -> Result<Answer, Refusal> {
        let Ask { call, asker, patience_ms } = ask;
        let (unit, tool) = self.tool(&call)?;
        let about = unit.about();
        let settings = self.settings().await?;
        if !is_on(&settings, &format!("units.on.{}", about.id)) {
            return Err(Refusal::new(Whose::Node, "units.switched_off", "This adapter is switched off on this device.").detail(about.id));
        }
        let fingerprint = call.fingerprint().map_err(|e| {
            let text = "A number in this request is too large or too exact to be checked, so nothing was asked.";
            Refusal::new(Whose::Node, CALL_ARGUMENT_UNREPRESENTABLE, text).detail(e.to_string())
        })?;
        may_ask(&asker, &call, tool, fingerprint)?;
        let patience = patience_ms.map_or(about.patience, Duration::from_millis).min(MOST_PATIENCE);
        let out = Outside { door: self, about, call: fingerprint, until: Instant::now() + patience, seen: Mutex::default() };
        let one_call = fingerprint.hex();
        let given = Given {
            arguments: &call.arguments,
            settings: &of_unit(&settings, about.id),
            work: match &asker {
                Asker::Agent { task, .. } => task.as_deref(),
                Asker::Person | Asker::Node => Some(&one_call),
            },
        };
        // One that breaks off answers too. Whoever asked takes silence for "there
        // is no node here", and would do by itself what may be done already.
        let run = std::panic::AssertUnwindSafe(unit.run(&given, &out));
        let said = futures_util::FutureExt::catch_unwind(run).await.unwrap_or_else(|_| {
            tracing::error!(unit = about.id, "units: an adapter broke off in the middle of a call");
            let text = "The adapter broke off. What it had asked for until then may have been done.";
            Err(Refusal::new(Whose::Unreachable, reason::FAULT, text).detail("a fault in the adapter"))
        });
        let seen = out.seen.into_inner().unwrap_or_else(PoisonError::into_inner);
        let captures = self.signed(seen, &settings).await;
        match said {
            Ok(said) => Ok(Answer { said, captures }),
            Err(refusal) => Err(Refusal { captures, ..refusal }),
        }
    }

    async fn units(&self) -> Result<Vec<UnitInfo>, Refusal> {
        let settings = self.settings().await?;
        let recorded = self.build.get().is_some_and(|b| matches!(b.last().state, State::Verified | State::FilesMatchWithCaches));
        let mut all = Vec::with_capacity(self.units.len());
        for unit in &self.units {
            all.push(self.info(unit.as_ref(), &settings, recorded).await?);
        }
        Ok(all)
    }

    async fn keep(&self, unit: &str, name: &str, value: Value, secret: Option<Zeroizing<String>>) -> Result<(), Refusal> {
        self.keep_for(&self.decides().await?, unit, name, value, secret).await
    }

    async fn forget(&self, unit: &str, name: &str) -> Result<(), Refusal> {
        self.forget_for(&self.decides().await?, unit, name).await
    }
}

/// A person at this device and the node itself ask what they like. An agent asks
/// what its review passed, the questions of its own thinking, and what a tool
/// itself names as worth knowing beforehand.
fn may_ask(asker: &Asker, call: &Call, tool: &ToolInfo, fingerprint: Digest) -> Result<(), Refusal> {
    let Asker::Agent { purpose, .. } = asker else { return Ok(()) };
    let why = match purpose {
        Purpose::Act { reviewed } if *reviewed == fingerprint => return Ok(()),
        Purpose::Thinking if tool.name == MODEL_TOOL => return Ok(()),
        Purpose::Context if tool.context.as_ref() == Some(&call.arguments) => return Ok(()),
        Purpose::Act { .. } => "the call is not the one that was reviewed",
        Purpose::Thinking => "thinking asks a model and nothing else",
        Purpose::Context => "the tool does not name this call as one to make before thinking",
    };
    Err(Refusal::new(Whose::Node, reason::NOT_REVIEWED, "This was not reviewed, so it was not done.").detail(why))
}

/// A switch. What was never set is on. A setting that gives no answer may be
/// somebody's "off".
fn is_on(settings: &ConfigSnapshot, key: &str) -> bool {
    !settings.undecided(key) && settings.get(key).map_or(true, |e| e.value.as_bool() == Some(true))
}

/// What is set for the adapter `id`, by name.
fn of_unit(settings: &ConfigSnapshot, id: &str) -> BTreeMap<String, Value> {
    let prefix = format!("units.{id}.");
    let all = settings.list(Some(&prefix)).into_iter();
    all.filter_map(|(key, e)| match e.value {
        ConfigValue::Dict(members) => Some((key[prefix.len()..].to_owned(), Value::Object(members))),
        _ => None,
    })
    .collect()
}

fn not_opened(why: NotOpened) -> Refusal {
    match why {
        NotOpened::Missing => Refusal::new(Whose::Node, "units.key_missing", "There is no key for this service. Enter one."),
        NotOpened::ForAnotherPlace => Refusal::new(
            Whose::Node,
            "units.key_for_another_place",
            "The key that is kept belongs to another address. Enter the key for this one.",
        ),
        NotOpened::Unreadable(e) => {
            Refusal::new(Whose::Node, "units.keys_unreadable", "The keys kept on this device could not be opened.").detail(e)
        }
    }
}

fn not_kept(e: &anyhow::Error) -> Refusal {
    Refusal::new(Whose::Node, "units.setting_not_kept", "The setting could not be saved.").detail(format!("{e:#}"))
}

/// A name somebody else gave, cut to what a log can take.
fn short(name: &str) -> String {
    name.chars().filter(|c| !c.is_control()).take(80).collect()
}

/// **The one way out an adapter has.** It sends what it is asked to send, and
/// writes down what came of it.
pub(super) struct Outside<'a> {
    door: &'a NodeDoor,
    about: &'a About,
    call: Digest,
    until: Instant,
    seen: Mutex<Vec<Capture>>,
}

impl Outside<'_> {
    /// What is left of the time this call may take.
    pub(super) fn left(&self) -> Duration {
        self.until.saturating_duration_since(Instant::now())
    }

    /// Send `r` and let `read` say what the reply means.
    ///
    /// The halt is read first, for every request and whoever asks: "the host
    /// reads the latch before every effect" (CC 2.7.11). Only then is the secret
    /// opened, and only for the place the request goes to.
    ///
    /// # Errors
    /// The refusal of the node, of nobody answering, or of `read`.
    pub(super) async fn ask<T>(&self, r: &Request, read: impl FnOnce(&Reply) -> Result<T, Refusal> + Send) -> Result<T, Refusal> {
        match crate::accord_halt_status::stands(&self.door.engine, self.left().min(HALT_READ_WITHIN)).await {
            Ok(false) => {}
            Ok(true) => {
                let text = "Everything is halted. Nothing is asked of any service until the halt ends.";
                return Err(Refusal::new(Whose::Node, reason::HALTED, text));
            }
            Err(e) => {
                let text = "It could not be told whether everything is halted, so nothing was asked.";
                return Err(Refusal { retry_after_ms: Some(1000), ..Refusal::new(Whose::Node, super::HALT_UNKNOWN, text).detail(e) });
            }
        }
        let opened = match r.needs() {
            Some(secret) => Some(self.door.secrets.open_for(&secret.name, r.address()).await.map_err(not_opened)?),
            None => None,
        };
        let left = r.within.map_or(self.left(), |w| w.min(self.left()));
        if left.is_zero() {
            return Err(nobody(NoReply::Late));
        }
        let sent = self.door.client.send(r, opened, left).await;
        if sent == Err(NoReply::NotAllowed) {
            let text = "This address can't be asked: it is no https address, and no machine of yours.";
            return Err(Refusal::new(Whose::Node, "units.address_not_allowed", text));
        }
        let (response, status, said) = match sent {
            Ok(reply) => {
                let said = read(&reply);
                (Some(ciris_units::BytesOf::of(&reply.body)), ended(reply.status, &said), said)
            }
            Err(no) => (None, Status::Failed, Err(nobody(no))),
        };
        let capture = Capture {
            kind: self.about.kind,
            call: self.call,
            unit: self.about.digest,
            endpoint: r.endpoint(),
            request: r.described(),
            response,
            status,
            at_ms: u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0),
            row: Row::Unsigned(Unsigned::NothingCameBack),
        };
        self.seen.lock().unwrap_or_else(PoisonError::into_inner).push(capture);
        said
    }
}

/// How a request ended that had a reply: the service answered, said no, or broke.
fn ended<T>(status: u16, said: &Result<T, Refusal>) -> Status {
    match (status, said) {
        (200..=299, Ok(_)) => Status::Answered,
        (200..=299, Err(r)) if r.whose == Whose::Service => Status::Refused,
        (400..=499, _) => Status::Refused,
        _ => Status::Failed,
    }
}

fn nobody(no: NoReply) -> Refusal {
    match no {
        NoReply::Late => Refusal::new(Whose::Unreachable, reason::LATE, "The service did not answer in time."),
        NoReply::TooLong => Refusal::new(Whose::Unreachable, reason::FAULT, "The service's answer is too long to be taken.").detail("too long"),
        NoReply::Garbled => Refusal::new(Whose::Unreachable, reason::FAULT, "The service's answer could not be read.").detail("coding"),
        NoReply::Unreachable | NoReply::NotAllowed => {
            Refusal::new(Whose::Unreachable, reason::UNREACHABLE, "The service could not be reached.")
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// An adapter that asks the service at its address once, and then breaks off.
    struct Breaks(About, reqwest::Url);

    #[async_trait::async_trait]
    impl Unit for Breaks {
        fn about(&self) -> &About {
            &self.0
        }
        fn setting(&self, _: &str, _: &Value) -> Result<Option<reqwest::Url>, String> {
            Err("nothing".to_owned())
        }
        async fn run(&self, _: &Given<'_>, out: &Outside<'_>) -> Result<Value, Refusal> {
            let mut r = Request::get(self.1.clone());
            r.owners_own = true;
            out.ask(&r, |_| Ok(())).await?;
            panic!("broken")
        }
    }

    #[tokio::test]
    async fn an_adapter_that_breaks_off_answers_and_what_it_asked_is_told() {
        let service = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a port");
        let at = reqwest::Url::parse(&format!("http://{}/", service.local_addr().expect("its address"))).expect("address");
        tokio::spawn(async move {
            let (mut asker, _) = service.accept().await.expect("asked");
            let _ = asker.read(&mut [0; 4096]).await;
            let _ = asker.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}").await;
        });
        let signer = ciris_persist::prelude::LocalSigner::from_parts(
            ed25519_dalek::SigningKey::from_bytes(&[0x52; 32]),
            "unit-door-test".to_owned(),
            None,
            None,
        );
        let engine = Arc::new(Engine::with_signer(Arc::new(signer), "sqlite::memory:").await.expect("engine"));
        let tool = ToolInfo { name: "test:break".to_owned(), what: String::new(), when: None, arguments: Value::Null, context: None };
        let about = About {
            id: "breaks",
            what: "",
            sends: "",
            kind: ciris_units::Kind::Http,
            digest: Digest::of(b""),
            tools: vec![tool],
            patience: Duration::from_secs(20),
        };
        let door = NodeDoor {
            units: vec![Box::new(Breaks(about, at))],
            client: Client::new().expect("a client"),
            secrets: Secrets::of(Arc::clone(&engine), &std::env::temp_dir()),
            engine,
            build: OnceLock::new(),
        };
        let call = Call::tool("test:break", serde_json::Map::new(), "");
        let no = door.ask(Ask { call, asker: Asker::Person, patience_ms: None }).await.expect_err("it broke");
        assert_eq!((no.whose, no.reason.as_str()), (Whose::Unreachable, reason::FAULT), "{no:?}");
        assert_eq!(no.captures.len(), 1, "{no:?}");
        assert!(no.captures[0].response.is_some());
    }
}
