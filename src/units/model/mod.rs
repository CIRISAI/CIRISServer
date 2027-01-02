//! **The adapter that asks a language model.**
//!
//! Whoever asks says what is said to the model, which form its answer must have
//! and its limits ([`ModelAsk`]). Here stands the rest: which of the owner's
//! models is asked, in what form its service wants to be asked, and what its
//! answer means. An answer is given as the model wrote it, with the object in it
//! where a form was asked for. Whether the object has the form is for the asker
//! to check, who can also say what was wrong with it and ask again.
//!
//! The owner's models are asked in their order until one answers, each once. One
//! that did not answer is asked last for a while, so that a service that is down
//! does not cost every question its time. Nothing is asked of the same model
//! twice: an asker knows better what its time is worth.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use ciris_units::{
    reason, Content, Digest, Kind, ModelAnswer, ModelAsk, OwnersModel, Part, Refusal, Speaks, ToolInfo, Whose, MODEL_TOOL,
};
use reqwest::Url;
use serde_json::{json, Value};

use super::door::Outside;
use super::http::{allowed, below, near, Request, Secret};
use super::{About, Given, Unit};

mod anthropic;
mod json;
mod openai;
mod refused;
#[cfg(test)]
#[path = "../model_tests.rs"]
mod tests;

/// The manifest of this folder (`python3 tools/gen_units.py`).
const MANIFEST: &[u8] = include_bytes!("../../../python/ciris_server/units/model.cbor");

/// How long a model that did not answer is asked last, where its service does
/// not say itself.
const REST: Duration = Duration::from_secs(60);

/// The adapter.
pub(super) struct Model {
    about: About,
    past: Mutex<Past>,
}

/// What earlier questions taught, until the node starts again.
#[derive(Default)]
struct Past {
    /// Until when each of the owner's models is asked last.
    resting: HashMap<String, Instant>,
    /// The models that cannot do without reasoning.
    must_reason: HashSet<String>,
}

/// How long a service may take.
#[derive(Clone, Copy)]
struct Limits {
    /// To send anything at all.
    silence: Duration,
    /// In all, where that is less than what the call has left.
    within: Option<Duration>,
}

/// One question to one of the owner's models.
struct Asked<'a> {
    /// The owner's name for the model.
    name: &'a str,
    ask: &'a ModelAsk,
    /// What names the piece of work, for a service that bills by it.
    work: Option<&'a str>,
}

impl Model {
    pub(super) fn new() -> Self {
        let tool = ToolInfo {
            name: MODEL_TOOL.to_owned(),
            what: "Ask one of the owner's language models.".to_owned(),
            when: None,
            arguments: arguments(),
            context: None,
        };
        let about = About {
            id: "model",
            what: "Asks a language model.",
            sends: "The question, with what was said and thought around it, goes to the service of the model you chose.",
            kind: Kind::Llm,
            digest: Digest::of(MANIFEST),
            tools: vec![tool],
            patience: Duration::from_secs(240),
        };
        Self { about, past: Mutex::default() }
    }

    fn past(&self) -> std::sync::MutexGuard<'_, Past> {
        self.past.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The models to ask, the first first.
    fn to_ask(&self, given: &Given<'_>, wanted: Option<&str>) -> Vec<(String, OwnersModel, Url)> {
        let mut all = Vec::new();
        for (name, value) in given.settings.iter().filter(|(name, _)| wanted.is_none_or(|w| w == name.as_str())) {
            match read(value) {
                Ok((m, address)) => all.push((name.clone(), m, address)),
                Err(why) => tracing::warn!(model = %name, why, "units: the setting of a model does not read, so it is not asked"),
            }
        }
        let past = self.past();
        let now = Instant::now();
        all.sort_by_key(|(name, m, _)| (past.resting.get(name).is_some_and(|until| *until > now), m.rank, name.clone()));
        all
    }

    /// Ask one model once.
    async fn ask_one(&self, m: &OwnersModel, address: &Url, a: &Asked<'_>, limits: Limits, out: &Outside<'_>) -> Result<ModelAnswer, Refusal> {
        let secret = |header, before| m.wants_key.then(|| Secret { header, before, name: format!("{}.{}", self.about.id, a.name) });
        let request = |path: &str, body: &json::Json, secret: Option<Secret>| {
            let mut r = Request::post_json(below(address, path), body.to_string());
            (r.within, r.silence, r.owners_own) = (limits.within, Some(limits.silence), true);
            match secret {
                Some(s) => r.secret(s),
                None => r,
            }
        };
        if m.speaks == Speaks::Anthropic {
            let (body, sent) = anthropic::body(m, a);
            let r = request("messages", &body, secret("x-api-key", "")).header("anthropic-version", anthropic::VERSION);
            return out.ask(&r, |reply| anthropic::said(reply, a, m, sent)).await;
        }
        if a.work.is_none() && openai::bills_by_work(address) {
            let text = "This service bills by the task, and the request names none.";
            return Err(Refusal::new(Whose::Node, "units.no_task", text));
        }
        let learned = m.model.to_lowercase();
        let known = self.past().must_reason.contains(&learned);
        let (mut must_reason, mut must) = (known, false);
        loop {
            let (body, sent) = openai::body(m, address, a, must_reason);
            let r = request("chat/completions", &body, secret("authorization", "Bearer "));
            let said = out
                .ask(&r, |reply| {
                    must = openai::must_reason(reply);
                    openai::said(reply, a, m, sent)
                })
                .await;
            if said.is_ok() || !must || must_reason {
                return said;
            }
            // It was not asked what it was asked: the service wants another word
            // for the same. So it is asked once more, and told that from now on.
            self.past().must_reason.insert(learned.clone());
            must_reason = true;
        }
    }

    /// Write down that the model `name` answered, or why not.
    fn note(&self, name: &str, said: &Result<ModelAnswer, Refusal>) {
        let mut past = self.past();
        match said {
            Ok(_) => {
                past.resting.remove(name);
            }
            // That was about the question. The next one may be another.
            Err(r) if [reason::TOO_LONG, reason::FILTERED].contains(&r.reason.as_str()) => {}
            Err(r) => {
                let rest = r.retry_after_ms.map_or(REST, Duration::from_millis).min(10 * REST);
                past.resting.insert(name.to_owned(), Instant::now() + rest);
            }
        }
    }
}

#[async_trait::async_trait]
impl Unit for Model {
    fn about(&self) -> &About {
        &self.about
    }

    fn setting(&self, name: &str, value: &Value) -> Result<Option<Url>, String> {
        let fits = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-';
        if !(1..=40).contains(&name.len()) || !name.bytes().all(fits) {
            return Err("the name of a model is 1 to 40 of a-z, 0-9, - and _".to_owned());
        }
        read(value).map(|(_, address)| Some(address)).map_err(str::to_owned)
    }

    async fn run(&self, given: &Given<'_>, out: &Outside<'_>) -> Result<Value, Refusal> {
        let ask: ModelAsk = serde_json::from_value(Value::Object(given.arguments.clone())).map_err(|e| {
            // An error of serde's can quote what it did not expect.
            let e = e.to_string();
            unreadable(if e.starts_with("missing field") { &e } else { "a member has another type" })
        })?;
        if !ask.messages.iter().all(pictures_are_here) {
            return Err(unreadable("a picture is no `data:image/…;base64,…`"));
        }
        let models = self.to_ask(given, ask.model.as_deref());
        let mut told: Option<Refusal> = None;
        for (i, (name, m, address)) in models.iter().enumerate() {
            let another = i + 1 < models.len();
            let silence = m.silence_s.map_or_else(|| patience_with(address), Duration::from_secs);
            // Where another can be asked after it, one may not use up the time.
            let limits = Limits { silence, within: another.then_some(silence) };
            let asked = Asked { name, ask: &ask, work: given.work };
            let said = match self.ask_one(m, address, &asked, limits, out).await {
                // Nor does one help that has nothing to say. Of the last, its
                // asker learns it, and can ask once more in other words.
                Ok(answer) if another && answer.text.trim().is_empty() => Err(broken("an empty answer")),
                said => said,
            };
            // Under a halt nothing was asked, and nothing else may be.
            if matches!(&said, Err(r) if [reason::HALTED, super::HALT_UNKNOWN].contains(&r.reason.as_str())) {
                return said.map(|_| Value::Null);
            }
            self.note(name, &said);
            match said {
                Ok(answer) => return serde_json::to_value(answer).map_err(|e| broken(&e.to_string())),
                Err(r) => {
                    tracing::info!(model = %name, reason = %r.reason, detail = r.detail.as_deref(), "units: a model did not answer");
                    // What can change by itself is told first: then to ask again
                    // later is worth something.
                    if told.as_ref().is_none_or(|t| t.whose != Whose::Unreachable && r.whose == Whose::Unreachable) {
                        told = Some(r);
                    }
                }
            }
        }
        Err(told.unwrap_or_else(|| {
            let text = if ask.model.is_some() { "There is no model of that name on this device." } else { "No model is chosen on this device yet." };
            Refusal::new(Whose::Node, "units.no_model", text)
        }))
    }
}

/// How long a service may say nothing: what the Python agent found it needs.
fn patience_with(address: &Url) -> Duration {
    Duration::from_secs(match () {
        () if near(address) => 240,
        () if openai::is_at(address, "deepinfra.com") => 90,
        () => 45,
    })
}

/// One of the owner's models, and its address.
fn read(setting: &Value) -> Result<(OwnersModel, Url), &'static str> {
    let m: OwnersModel = serde_json::from_value(setting.clone()).map_err(|_| "a model has an `address` and the service's name for it, `model`")?;
    let address = Url::parse(&m.address).ok().filter(|a| allowed(a, true) && a.query().is_none() && a.fragment().is_none());
    let address = address.ok_or("the address is no https address, and no http address of this device or the network it is in")?;
    if m.model.trim().is_empty() || m.model.len() > 200 || m.model.chars().any(char::is_control) {
        return Err("the service's name for the model is missing or is none");
    }
    if m.silence_s == Some(0) {
        return Err("`silence_s` is at least one second");
    }
    if m.names_work && m.speaks == Speaks::Anthropic {
        return Err("`names_work` is for a service in OpenAI's form");
    }
    // An answer in pieces would not be read.
    if ["messages", "stream"].iter().any(|member| m.more.contains_key(*member)) {
        return Err("`more` cannot set `messages` or `stream`");
    }
    Ok((m, address))
}

/// Whether each picture of `m` comes with its bytes. An address would have the
/// service fetch it, which nobody has reviewed.
fn pictures_are_here(m: &ciris_units::Message) -> bool {
    let here = |data: &str| data.strip_prefix("data:image/").is_some_and(|d| d.contains(";base64,"));
    match &m.content {
        Content::Text(_) => true,
        Content::Parts(parts) => parts.iter().all(|p| !matches!(p, Part::Picture { data } if !here(data))),
    }
}

fn unreadable(why: &str) -> Refusal {
    Refusal::new(Whose::Node, super::ARGUMENTS_UNREADABLE, "The request does not read.").detail(why)
}

/// An answer came that is none.
fn broken(what: &str) -> Refusal {
    Refusal::new(Whose::Unreachable, reason::FAULT, "The service's answer could not be used.").detail(what)
}

/// JSON Schema of [`ModelAsk`].
fn arguments() -> Value {
    let text = json!({ "type": "object", "properties": { "part": { "const": "text" }, "text": { "type": "string" } }, "required": ["part", "text"] });
    let picture = json!({
        "type": "object",
        "properties": { "part": { "const": "picture" }, "data": { "type": "string", "description": "Its bytes: data:image/png;base64,…" } },
        "required": ["part", "data"],
    });
    let object = json!({
        "type": "object",
        "properties": { "object": {
            "type": "object",
            "properties": { "name": { "type": "string" }, "schema": { "type": "string", "description": "JSON Schema, as text" } },
            "required": ["name", "schema"],
        } },
        "required": ["object"],
    });
    json!({
        "type": "object",
        "properties": {
            "model": { "type": "string", "description": "One of the owner's models, by their name for it. Left out: theirs, in their order." },
            "messages": { "type": "array", "items": {
                "type": "object",
                "properties": {
                    "role": { "enum": ["system", "user", "assistant"] },
                    "content": { "anyOf": [{ "type": "string" }, { "type": "array", "items": { "anyOf": [text, picture] } }] },
                },
                "required": ["role", "content"],
            } },
            "form": { "anyOf": [{ "const": "text" }, object], "default": "text", "description": "The form of the answer: words, or an object." },
            "most_tokens": { "type": "integer", "minimum": 1 },
            "temperature": { "type": "number", "minimum": 0 },
            "seed": { "type": "integer" },
        },
        "required": ["messages", "most_tokens", "temperature"],
    })
}
