//! The core: on demand, once, held, and honest about its age.
//!
//! [`Environment::read`] answers from what is held and has no way to ask the
//! outside world. [`Environment::refresh`] may ask it, and only through
//! [`Flight`]s: one per call, so identical asks at the same time share one
//! request and one outcome.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use chrono::{DateTime, Utc};
use futures_util::future::{BoxFuture, FutureExt as _, Shared};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::area::{Area, AreaError};
use super::capture::{Call, Capture, Descriptor, Unsigned};
use super::host::{FetchError, Host, Request, Response};
use super::source::{About, Needs, Question, Sends, Source};

/// A rest after a 403 or a 429 that names no time.
const REST_AFTER_REFUSAL: Duration = Duration::from_secs(900);
/// A rest after a fault of the source, or the second silence in a row.
const REST_AFTER_FAULT: Duration = Duration::from_secs(60);
/// The longest rest a source can ask for.
const LONGEST_REST: Duration = Duration::from_secs(86_400);
/// Bytes held for areas, and how many calls are remembered. A data set counts
/// toward neither: there is one of each.
const MOST_HELD: u64 = 32 * 1024 * 1024;
const MOST_CAPTURES: usize = 300;
/// A clock may be this far behind the one that wrote a capture.
const CLOCK_SLACK: i64 = 300;
/// The most results of a search by name.
pub const MOST_RESULTS: usize = 20;

/// The members a tool is asked with, on both surfaces. An unknown member
/// (`lat`) is refused and never ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Params {
    /// An H3 cell.
    #[serde(default)]
    pub area: Option<String>,
    /// A town's name.
    #[serde(default)]
    pub name: Option<String>,
    /// The most results.
    #[serde(default)]
    pub limit: Option<u16>,
}

/// Why there is no answer. It never repeats what was asked: refusals are logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No such tool.
    UnknownTool,
    /// The members could not be read.
    BadRequest,
    /// The tool is asked with an area.
    AreaMissing,
    /// Not an H3 cell.
    NotACell,
    /// A cell too fine to be taken.
    AreaTooFine,
    /// The tool is asked with a name.
    NameMissing,
    /// Every source of the tool is switched off, or its address is unusable.
    SourceOff,
    /// The settings could not be read.
    SettingsUnreadable,
    /// The source asked for quiet, or has a fault, and was not asked; seconds left.
    Resting(u64),
    /// The source was asked and turned this device away, with this status;
    /// seconds until it is asked again.
    TurnedAway(u16, u64),
    /// The day's requests are used up; seconds left.
    DailyCap(u64),
    /// Nobody answered.
    Unreachable,
    /// No source of the tool can answer for this area; nobody was asked.
    NotCovered,
    /// The source answered no to this question, with this status.
    Declined(u16),
    /// The answer was too long or not one of this source's.
    Unreadable,
    /// This device could not keep the answer.
    NotKept,
}

/// A refusal in words: status, id, sentence.
struct Said(u16, &'static str, &'static str);

fn said(status: u16, id: &'static str, text: &'static str) -> Said {
    Said(status, id, text)
}

impl Refusal {
    fn said(self) -> Said {
        match self {
            Self::UnknownTool => said(404, "environment.unknown_tool", "This device has no tool of that name."),
            Self::BadRequest => said(400, "environment.bad_request", "The question could not be read."),
            Self::AreaMissing => said(400, "environment.area_missing", "Choose an area first."),
            Self::NotACell => said(400, "environment.area_not_a_cell", "That is not an area this device knows."),
            Self::AreaTooFine => said(400, "environment.area_too_fine", "That area is too small. This device only takes rough areas, so that nobody learns where you are."),
            Self::NameMissing => said(400, "environment.name_missing", "Type the name of a place first."),
            Self::SourceOff => said(409, "environment.source_off", "This is switched off on this device."),
            Self::SettingsUnreadable => said(503, "environment.settings_unreadable", "This device couldn't read its settings, so it asked nobody."),
            Self::NotCovered => said(422, "environment.not_covered", "This device knows no service that can tell this for that area, so it asked nobody."),
            Self::Resting(_) => said(503, "environment.source_resting", "The service that answers this wants no questions right now. Try again later."),
            Self::TurnedAway(..) => said(502, "environment.source_turned_away", "The service that answers this turned the question away. This device leaves it alone for a while."),
            Self::DailyCap(_) => said(429, "environment.daily_cap", "This device has asked this service as often as it may today."),
            Self::Unreachable => said(502, "environment.source_unreachable", "The service that answers this can't be reached."),
            Self::Declined(_) => said(502, "environment.source_declined", "The service that answers this didn't take the question. It may not know this area."),
            Self::Unreadable => said(502, "environment.source_unreadable", "The service answered something this device can't read."),
            Self::NotKept => said(500, "environment.not_kept", "This device couldn't keep the answer."),
        }
    }

    /// The HTTP status.
    #[must_use]
    pub fn status(self) -> u16 {
        self.said().0
    }

    /// The stable id.
    #[must_use]
    pub fn reason_id(self) -> &'static str {
        self.said().1
    }

    /// `{error, reason_id, retry_after_secs?, source_status?}`.
    #[must_use]
    pub fn body(self) -> Value {
        let Said(_, id, text) = self.said();
        let mut body = json!({ "error": text, "reason_id": id });
        match self {
            Self::Resting(s) | Self::DailyCap(s) => body["retry_after_secs"] = json!(s),
            Self::Declined(s) => body["source_status"] = json!(s),
            Self::TurnedAway(status, s) => {
                body["source_status"] = json!(status);
                body["retry_after_secs"] = json!(s);
            }
            _ => {}
        }
        body
    }
}

/// How an ask ended well.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asked {
    /// Nobody was asked: what is held is fresh.
    StillFresh,
    /// The source says that what is held is its answer.
    Unchanged,
    /// A new capture.
    New,
}

type Outcome = Result<Asked, Refusal>;
/// One ask that is under way, for everybody who wants the same.
type Flight = Shared<BoxFuture<'static, Outcome>>;

/// What is kept about a source between asks.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SourceState {
    /// The UTC day `asked` counts, `YYYY-MM-DD`.
    #[serde(default)]
    day: String,
    #[serde(default)]
    asked: u32,
    #[serde(default)]
    silent: u32,
    #[serde(default)]
    rest_until: Option<DateTime<Utc>>,
    #[serde(default)]
    last_asked: Option<DateTime<Utc>>,
}

/// The list of captures: the latest of each call, by fingerprint.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Index {
    captures: BTreeMap<String, Capture>,
    sources: BTreeMap<String, SourceState>,
}

/// How usable a held capture is, best first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Standing {
    Fresh,
    Stale,
    /// Past its limit: not served.
    Expired,
    /// Its bytes are gone.
    Evicted,
}

impl Standing {
    fn word(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Stale => "stale",
            Self::Expired => "expired",
            Self::Evicted => "evicted",
        }
    }
}

struct Inner {
    host: Arc<dyn Host>,
    sources: Vec<Arc<dyn Source>>,
    index: tokio::sync::OnceCell<Mutex<Index>>,
    saving: tokio::sync::Mutex<()>,
    flights: Mutex<HashMap<String, Flight>>,
    /// One request at a time to each source.
    turns: BTreeMap<&'static str, tokio::sync::Mutex<()>>,
}

/// The module. Cheap to clone; every clone is the same one.
#[derive(Clone)]
pub struct Environment(Arc<Inner>);

fn chrono_of(d: Duration) -> chrono::Duration {
    chrono::Duration::from_std(d).unwrap_or(chrono::Duration::MAX)
}

fn locked<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Takes a flight off the list however its task ends.
struct Landing(Arc<Inner>, String);

impl Drop for Landing {
    fn drop(&mut self) {
        locked(&self.0.flights).remove(&self.1);
    }
}

impl Environment {
    /// Over `host`, with `sources` in the order they are asked.
    #[must_use]
    pub fn new(host: Arc<dyn Host>, sources: Vec<Arc<dyn Source>>) -> Self {
        let turns = sources.iter().map(|s| (s.about().id, tokio::sync::Mutex::new(()))).collect();
        Self(Arc::new(Inner {
            host,
            sources,
            index: tokio::sync::OnceCell::new(),
            saving: tokio::sync::Mutex::new(()),
            flights: Mutex::default(),
            turns,
        }))
    }

    /// The tools, each once, in the assistant's shape
    /// (`GET /v1/setup/free-tools` there): `{id, default_on, asks, sends}`.
    /// `asks` names who would be asked now, so an unread setting names nobody.
    pub async fn free_tools(&self) -> Value {
        let mut tools: Vec<Value> = Vec::new();
        for tool in self.tools() {
            let (mut asks, mut sends, mut default_on) = (Vec::new(), Sends::Nothing, false);
            for s in self.of_tool(tool) {
                let a = s.about();
                default_on |= a.default_on;
                if a.sends != Sends::Nothing {
                    sends = a.sends;
                }
                if matches!(self.0.address(s.as_ref()).await, Ok(Some(_))) {
                    asks.push(a.title);
                }
            }
            tools.push(json!({ "id": tool, "default_on": default_on, "asks": asks, "sends": sends.word() }));
        }
        json!({ "free_tools": tools })
    }

    /// Every source, with its terms and how often it was asked today.
    pub async fn sources(&self) -> Value {
        let today = day(self.0.host.now());
        let mut out = Vec::new();
        for s in &self.0.sources {
            let a = s.about();
            let address = self.0.address(s.as_ref()).await;
            let state = locked(self.0.index().await).sources.get(a.id).cloned().unwrap_or_default();
            out.push(json!({
                "id": a.id,
                "tool": a.tool,
                "title": a.title,
                "on": matches!(address, Ok(Some(_))),
                "default_on": a.default_on,
                "address": address.ok().flatten(),
                "sends": a.sends.word(),
                "sends_resolution": match a.sends { Sends::RoughArea(r) => Some(r), Sends::Nothing => None },
                "licence": a.licence,
                "attribution": a.attribution,
                "terms": a.terms,
                "asked_today": if state.day == today { state.asked } else { 0 },
                "daily_cap": a.daily_cap,
                "resting_until": state.rest_until.filter(|t| *t > self.0.host.now()),
                "settings": { "on": setting(a.id, "on"), "address": setting(a.id, "address"), "keep_secs": setting(a.id, "keep_secs") },
                // This node asks it directly, so it sees where that comes from.
                "sees_network_address": true,
            }));
        }
        json!({ "sources": out })
    }

    /// What is held about `p`. Asks nobody.
    ///
    /// # Errors
    /// [`Refusal`].
    pub async fn read(&self, tool: &str, p: &Params) -> Result<Value, Refusal> {
        let q = self.question(tool, p)?;
        let on = self.on(tool).await?;
        Ok(self.answer(tool, &on, &q, None).await)
    }

    /// Ask about `p`, unless what is held is fresh. Where nobody answers now
    /// and an earlier answer may still be served, that one comes, and `ask`
    /// says what happened.
    ///
    /// # Errors
    /// [`Refusal`]: nothing can be served.
    pub async fn refresh(&self, tool: &str, p: &Params) -> Result<Value, Refusal> {
        let q = self.question(tool, p)?;
        let on = self.on(tool).await?;
        let mut first: Option<(&'static str, Refusal)> = None;
        for (s, address) in &on {
            let id = s.about().id;
            match self.0.clone().shared_ask(s, address, q.area).await {
                Ok(asked) => {
                    let word = match asked {
                        Asked::StillFresh => "still_fresh",
                        Asked::Unchanged => "unchanged",
                        Asked::New => "answered",
                    };
                    let ask = json!({ "asked": asked != Asked::StillFresh, "source": id, "outcome": word });
                    return Ok(self.answer(tool, &on, &q, Some(ask)).await);
                }
                // What a source that was asked says tells more than that
                // another one was not.
                Err(r) => first = first.filter(|(_, f)| *f != Refusal::NotCovered).or(Some((id, r))),
            }
        }
        let Some((id, refusal)) = first else { return Err(Refusal::SourceOff) };
        let mut ask = refusal.body();
        ask["asked"] = json!(!matches!(refusal, Refusal::Resting(_) | Refusal::DailyCap(_) | Refusal::NotCovered | Refusal::SettingsUnreadable));
        ask["source"] = json!(id);
        ask["outcome"] = json!("failed");
        let answer = self.answer(tool, &on, &q, Some(ask)).await;
        if answer["reading"].is_null() { Err(refusal) } else { Ok(answer) }
    }

    fn tools(&self) -> Vec<&'static str> {
        let mut tools = Vec::new();
        for s in &self.0.sources {
            if !tools.contains(&s.about().tool) {
                tools.push(s.about().tool);
            }
        }
        tools
    }

    fn of_tool<'a>(&'a self, tool: &'a str) -> impl Iterator<Item = &'a Arc<dyn Source>> + 'a {
        self.0.sources.iter().filter(move |s| s.about().tool == tool)
    }

    /// The members of `p`, checked against what the tool needs.
    fn question(&self, tool: &str, p: &Params) -> Result<Question, Refusal> {
        let needs = self.of_tool(tool).next().ok_or(Refusal::UnknownTool)?.about().needs;
        let area = match p.area.as_deref() {
            None => None,
            Some(cell) => Some(Area::parse(cell).map_err(|e| match e {
                AreaError::NotACell => Refusal::NotACell,
                AreaError::TooFine => Refusal::AreaTooFine,
            })?),
        };
        let name = p.name.as_deref().map(str::trim).filter(|n| !n.is_empty() && n.len() <= 200).map(str::to_owned);
        match needs {
            Needs::Area if area.is_none() => return Err(Refusal::AreaMissing),
            Needs::Name if name.is_none() => return Err(Refusal::NameMissing),
            _ => {}
        }
        let limit = usize::from(p.limit.unwrap_or(10)).clamp(1, MOST_RESULTS);
        Ok(Question { area, name, limit, now: self.0.host.now() })
    }

    /// The tool's sources that are on, each with its address.
    async fn on(&self, tool: &str) -> Result<Vec<(Arc<dyn Source>, String)>, Refusal> {
        let mut on = Vec::new();
        for s in self.of_tool(tool) {
            if let Some(address) = self.0.address(s.as_ref()).await? {
                on.push((Arc::clone(s), address));
            }
        }
        if on.is_empty() { Err(Refusal::SourceOff) } else { Ok(on) }
    }

    /// The answer, from the best capture that is held:
    ///
    /// ```text
    /// { tool, state: fresh|stale|expired|evicted|not_held, reading: {…}|null,
    ///   area: {cell, resolution, asked}|null,
    ///   source: {id, title, endpoint, licence, attribution, terms}|null,
    ///   answered_at, confirmed_at, age_secs, fresh_until, served_until,   // each null when nothing is held
    ///   trust: "untrusted_source",
    ///   capture: {kind, call: {verb, tool, arguments, channel, fingerprint},
    ///             request: {digest, size}, response: {digest, size},
    ///             row_id: str|null, row_reason: "no_producer"|"refused"|null, row_note: str|null}|null,
    ///   ask: null | {asked, source, outcome: answered|unchanged|still_fresh|failed,
    ///                error?, reason_id?, retry_after_secs?, source_status?} }
    /// ```
    async fn answer(&self, tool: &str, on: &[(Arc<dyn Source>, String)], q: &Question, ask: Option<Value>) -> Value {
        let mut best: Option<(Standing, Arc<dyn Source>, Capture, Value)> = None;
        for (s, _) in on {
            let Some((standing, capture, reading)) = self.0.held(s, q).await else { continue };
            if best.as_ref().is_none_or(|(b, ..)| standing < *b) {
                best = Some((standing, Arc::clone(s), capture, reading));
            }
        }
        let mut out = json!({
            "tool": tool, "state": "not_held", "reading": null, "area": null, "source": null,
            "answered_at": null, "confirmed_at": null, "age_secs": null, "fresh_until": null, "served_until": null,
            "trust": "untrusted_source", "capture": null, "ask": ask,
        });
        let Some((standing, s, c, reading)) = best else { return out };
        let a = s.about();
        out["state"] = json!(standing.word());
        out["reading"] = reading;
        out["area"] = match (c.call.arguments.area.as_deref().and_then(|c| Area::parse(c).ok()), q.area) {
            (Some(used), Some(asked)) => json!({ "cell": used.to_string(), "resolution": used.resolution(), "asked": asked.to_string() }),
            (None, Some(asked)) => json!({ "cell": asked.to_string(), "resolution": asked.resolution(), "asked": asked.to_string() }),
            _ => Value::Null,
        };
        out["source"] = json!({
            "id": a.id, "title": a.title, "endpoint": c.endpoint,
            "licence": a.licence, "attribution": a.attribution, "terms": a.terms,
        });
        out["answered_at"] = json!(c.answered_at);
        out["confirmed_at"] = json!(c.confirmed_at);
        out["age_secs"] = json!((q.now - c.confirmed_at).num_seconds().max(0));
        out["fresh_until"] = json!(c.fresh_until);
        out["served_until"] = json!(c.confirmed_at + chrono_of(a.limit));
        let (row_id, why) = match &c.row {
            Ok(id) => (Some(id.clone()), None),
            Err(u) => (None, Some(*u)),
        };
        out["capture"] = json!({
            "kind": "http", "call": c.call, "request": c.request, "response": c.response,
            "row_id": row_id, "row_reason": why, "row_note": why.map(Unsigned::note),
        });
        out
    }
}

fn day(now: DateTime<Utc>) -> String {
    now.format("%Y-%m-%d").to_string()
}

fn setting(source: &str, leaf: &str) -> String {
    format!("environment.{source}.{leaf}")
}

/// An address a source may be asked at: `https`, a host, no user, no query.
fn usable(address: &str) -> Option<String> {
    let u = reqwest::Url::parse(address).ok()?;
    let plain = u.scheme() == "https"
        && u.has_host()
        && u.username().is_empty()
        && u.password().is_none()
        && u.query().is_none()
        && u.fragment().is_none();
    plain.then(|| u.as_str().trim_end_matches('/').to_owned())
}

/// Host and path of an address: what a capture calls the endpoint.
fn label(url: &str) -> String {
    url.trim_start_matches("https://").split('?').next().unwrap_or_default().to_owned()
}

fn seconds_until(then: DateTime<Utc>, now: DateTime<Utc>) -> u64 {
    u64::try_from((then - now).num_seconds()).unwrap_or(0).max(1)
}

impl Inner {
    async fn index(&self) -> &Mutex<Index> {
        self.index
            .get_or_init(|| async {
                let read = self.host.load_index().await.map(|b| serde_json::from_slice(&b));
                Mutex::new(match read {
                    Some(Ok(index)) => index,
                    Some(Err(e)) => {
                        tracing::warn!(error = %e, "environment: the list of captures could not be read; it starts empty");
                        Index::default()
                    }
                    None => Index::default(),
                })
            })
            .await
    }

    /// Save the list as it is now. One at a time, so the last one written is
    /// the latest.
    async fn save(&self) -> Result<(), String> {
        let _one = self.saving.lock().await;
        let bytes = serde_json::to_vec(&*locked(self.index().await)).map_err(|e| e.to_string())?;
        self.host.save_index(&bytes).await
    }

    /// Where the source is asked; `None` when it is off. A setting that
    /// cannot be read, or is of another kind, asks nobody.
    async fn address(&self, s: &dyn Source) -> Result<Option<String>, Refusal> {
        let a = s.about();
        let unread = |e: String| {
            tracing::warn!(source = a.id, error = %e, "environment: a setting could not be read; the source is not asked");
            Refusal::SettingsUnreadable
        };
        let on = match self.host.setting(&setting(a.id, "on")).await.map_err(unread)? {
            None => a.default_on,
            Some(Value::Bool(b)) => b,
            Some(_) => return Err(unread("not true or false".to_owned())),
        };
        if !on {
            return Ok(None);
        }
        match self.host.setting(&setting(a.id, "address")).await.map_err(unread)? {
            None => Ok(Some(a.address.to_owned())),
            Some(Value::String(t)) if t.trim().is_empty() => Ok(None),
            Some(Value::String(t)) => usable(t.trim()).map(Some).ok_or_else(|| unread("not a plain https address".to_owned())),
            Some(_) => Err(unread("not an address".to_owned())),
        }
    }

    /// The least time an answer of this source is good for. What the source's
    /// own headers say can lengthen it and never shorten it. A changed
    /// setting counts from the next answer on.
    async fn keep_for(&self, a: &About) -> Result<Duration, Refusal> {
        let unread = |e: String| {
            tracing::warn!(source = a.id, error = %e, "environment: a setting could not be read; the source is not asked");
            Refusal::SettingsUnreadable
        };
        match self.host.setting(&setting(a.id, "keep_secs")).await.map_err(unread)? {
            None => Ok(a.keep),
            Some(v) => v.as_u64().map(Duration::from_secs).ok_or_else(|| unread("not a number of seconds".to_owned())),
        }
    }

    /// The area a source is asked about: the asked one, coarsened to what the
    /// source may be told. **The only way an area gets into a request.**
    fn told(s: &dyn Source, area: Option<Area>) -> Option<Area> {
        match s.about().sends {
            Sends::Nothing => None,
            Sends::RoughArea(resolution) => area.map(|a| a.no_finer_than(resolution)),
        }
    }

    /// The capture for `q`, how it stands, and its reading.
    async fn held(&self, s: &Arc<dyn Source>, q: &Question) -> Option<(Standing, Capture, Value)> {
        let call = Call::new(s.about(), Self::told(s.as_ref(), q.area));
        // Twice: a newer answer may replace the bytes between the two reads.
        for last in [false, true] {
            let c = locked(self.index().await).captures.get(&call.fingerprint).cloned()?;
            let age = q.now - c.confirmed_at;
            if age > chrono_of(s.about().limit) {
                return Some((Standing::Expired, c, Value::Null));
            }
            if let Some(bytes) = self.bytes_of(&c).await {
                let (s2, q2) = (Arc::clone(s), q.clone());
                // A data set is a few megabytes to walk through.
                let read = tokio::task::spawn_blocking(move || s2.reading(&q2, &bytes)).await;
                match read {
                    Ok(Ok(reading)) => {
                        let standing = if Self::fresh(&c, q.now) { Standing::Fresh } else { Standing::Stale };
                        return Some((standing, c, reading));
                    }
                    other => {
                        tracing::warn!(source = s.about().id, error = ?other, "environment: a held answer could not be read");
                        return Some((Standing::Evicted, c, Value::Null));
                    }
                }
            }
            if last {
                return Some((Standing::Evicted, c, Value::Null));
            }
        }
        None
    }

    fn fresh(c: &Capture, now: DateTime<Utc>) -> bool {
        now < c.fresh_until && now + chrono::Duration::seconds(CLOCK_SLACK) >= c.confirmed_at
    }

    /// The capture's bytes, where they are held and are the ones it names.
    async fn bytes_of(&self, c: &Capture) -> Option<Vec<u8>> {
        let bytes = self.host.held(&c.response.digest).await?;
        (Descriptor::of(&bytes) == c.response).then_some(bytes)
    }

    /// Join the ask for this call that is under way, or begin it.
    async fn shared_ask(self: Arc<Self>, s: &Arc<dyn Source>, address: &str, area: Option<Area>) -> Outcome {
        let area = Self::told(s.as_ref(), area);
        if area.is_some_and(|a| !s.covers(a)) {
            return Err(Refusal::NotCovered);
        }
        let call = Call::new(s.about(), area);
        let flight = {
            let mut flights = locked(&self.flights);
            match flights.get(&call.fingerprint) {
                Some(f) => f.clone(),
                None => {
                    let landing = Landing(Arc::clone(&self), call.fingerprint.clone());
                    let (me, s, address, key) = (Arc::clone(&self), Arc::clone(s), address.to_owned(), call.fingerprint.clone());
                    // Its own task: the answer is kept even if whoever asked first hangs up.
                    let task = tokio::spawn(async move {
                        let _landing = landing;
                        me.ask(s, &address, call, area).await
                    });
                    let f = task.map(|r| r.unwrap_or(Err(Refusal::NotKept))).boxed().shared();
                    flights.insert(key, f.clone());
                    f
                }
            }
        };
        flight.await
    }

    async fn ask(&self, s: Arc<dyn Source>, address: &str, call: Call, area: Option<Area>) -> Outcome {
        let a = s.about();
        let centre = area.map(Area::centre);
        let url = format!("{address}{}", s.path(centre.as_ref()));
        let endpoint = label(&url);

        let before = locked(self.index().await).captures.get(&call.fingerprint).cloned();
        // Nothing to compare with, and no validators to send, once the bytes
        // are gone or the address is another one.
        let before = match before {
            Some(c) if c.endpoint == endpoint && self.bytes_of(&c).await.is_some() => Some(c),
            _ => None,
        };
        if before.as_ref().is_some_and(|c| Self::fresh(c, self.host.now())) {
            return Ok(Asked::StillFresh);
        }

        let keep = self.keep_for(a).await?;
        let turn = match self.turns.get(a.id) {
            Some(t) => Some(t.lock().await),
            None => None,
        };
        self.count_one(&s).await?;
        let request = Request {
            accept: a.accept,
            etag: before.as_ref().and_then(|c| c.etag.clone()),
            last_modified: before.as_ref().and_then(|c| c.last_modified.clone()),
            max_bytes: a.max_bytes,
            url,
        };
        let sent = Descriptor::of(format!("GET {}", request.url).as_bytes());
        let answered = self.host.fetch(request).await;
        self.note_health(a.id, &answered).await;
        drop(turn);

        let r = answered.map_err(|e| match e {
            FetchError::Unreachable => Refusal::Unreachable,
            FetchError::TooLarge | FetchError::Garbled => Refusal::Unreadable,
        })?;
        let now = self.host.now();
        let fresh_until = now + chrono_of(r.fresh_for.unwrap_or_default().max(keep).min(a.limit));
        match (r.status, before) {
            // 203 is api.met.no's word for a product that will end.
            (200 | 203, before) => self.keep(&s, call, endpoint, sent, r, before, now, fresh_until).await,
            (304, Some(c)) => self.confirm(c, r, now, fresh_until).await,
            (304, None) => Err(Refusal::Unreadable),
            (status @ (403 | 429 | 500..), _) => Err(Refusal::TurnedAway(status, self.rest_left(a.id).await)),
            (status, _) => Err(Refusal::Declined(status)),
        }
    }

    /// Whether the source may be asked now; waits out its pause and counts
    /// the request before it is sent, so a crash loop is counted too.
    async fn count_one(&self, s: &Arc<dyn Source>) -> Result<(), Refusal> {
        let a = s.about();
        let now = self.host.now();
        let state = locked(self.index().await).sources.get(a.id).cloned().unwrap_or_default();
        if let Some(t) = state.rest_until.filter(|t| *t > now) {
            return Err(Refusal::Resting(seconds_until(t, now)));
        }
        if state.day == day(now) && state.asked >= a.daily_cap {
            let tomorrow = (now + chrono::Duration::days(1)).date_naive().and_time(chrono::NaiveTime::MIN).and_utc();
            tracing::warn!(source = a.id, cap = a.daily_cap, "environment: the day's requests are used up; the source is not asked");
            return Err(Refusal::DailyCap(seconds_until(tomorrow, now)));
        }
        if let Some(last) = state.last_asked {
            let wait = (last + chrono_of(a.pause) - now).to_std().unwrap_or_default().min(a.pause);
            if !wait.is_zero() {
                self.host.sleep(wait).await;
            }
        }
        {
            let now = self.host.now();
            let mut index = locked(self.index().await);
            let state = index.sources.entry(a.id.to_owned()).or_default();
            if state.day != day(now) {
                state.day = day(now);
                state.asked = 0;
            }
            state.asked += 1;
            state.last_asked = Some(now);
        }
        // What cannot be counted is not sent.
        self.save().await.map_err(|e| self.not_kept(&e))
    }

    /// Remember whether the source wants quiet.
    async fn note_health(&self, id: &str, answered: &Result<Response, FetchError>) {
        let now = self.host.now();
        let mut index = locked(self.index().await);
        let state = index.sources.entry(id.to_owned()).or_default();
        let rest = match answered {
            Ok(r) if matches!(r.status, 403 | 429) => Some(r.retry_after.unwrap_or(REST_AFTER_REFUSAL)),
            Ok(r) if r.status >= 500 => Some(r.retry_after.unwrap_or(REST_AFTER_FAULT)),
            Err(FetchError::Unreachable) if state.silent >= 1 => Some(REST_AFTER_FAULT),
            _ => None,
        };
        state.silent = if matches!(answered, Err(FetchError::Unreachable)) { state.silent + 1 } else { 0 };
        state.rest_until = rest.map(|d| now + chrono_of(d.clamp(Duration::from_secs(1), LONGEST_REST)));
    }

    async fn rest_left(&self, id: &str) -> u64 {
        // Kept across a restart: a refusal is not forgotten with the process.
        if let Err(e) = self.save().await {
            tracing::warn!(error = %e, "environment: the list of captures could not be saved");
        }
        let until = locked(self.index().await).sources.get(id).and_then(|s| s.rest_until);
        until.map_or(1, |t| seconds_until(t, self.host.now()))
    }

    fn not_kept(&self, e: &str) -> Refusal {
        tracing::warn!(error = %e, "environment: this device could not keep an answer");
        Refusal::NotKept
    }

    /// The source says that what is held is still its answer: fresh again, and
    /// nothing new.
    async fn confirm(&self, mut c: Capture, r: Response, now: DateTime<Utc>, fresh_until: DateTime<Utc>) -> Outcome {
        c.confirmed_at = now;
        c.fresh_until = fresh_until;
        c.etag = r.etag.or(c.etag);
        c.last_modified = r.last_modified.or(c.last_modified);
        locked(self.index().await).captures.insert(c.call.fingerprint.clone(), c);
        self.save().await.map_err(|e| self.not_kept(&e))?;
        Ok(Asked::Unchanged)
    }

    /// Take an answer: the same bytes are a confirmation, other bytes a new
    /// capture.
    #[allow(clippy::too_many_arguments)]
    async fn keep(
        &self,
        s: &Arc<dyn Source>,
        call: Call,
        endpoint: String,
        request: Descriptor,
        r: Response,
        before: Option<Capture>,
        now: DateTime<Utc>,
        fresh_until: DateTime<Utc>,
    ) -> Outcome {
        let response = Descriptor::of(&r.body);
        let (etag, last_modified) = (r.etag.clone(), r.last_modified.clone());
        if let Some(c) = before.filter(|c| c.response == response) {
            return self.confirm(c, r, now, fresh_until).await;
        }
        let (s2, body) = (Arc::clone(s), r.body);
        let (body, fits) = tokio::task::spawn_blocking(move || {
            let fits = s2.check(&body);
            (body, fits)
        })
        .await
        .map_err(|e| self.not_kept(&e.to_string()))?;
        if let Err(e) = fits {
            tracing::warn!(source = s.about().id, error = %e, "environment: an answer could not be read; what was held stays");
            return Err(Refusal::Unreadable);
        }
        self.host.hold(&response.digest, &body).await.map_err(|e| self.not_kept(&e))?;
        // Bytes that were let go and came back the same are the capture that
        // was made of them then.
        let known = locked(self.index().await).captures.get(&call.fingerprint).cloned();
        if let Some(c) = known.filter(|c| c.response == response && c.endpoint == endpoint) {
            return self.confirm(c, Response { etag, last_modified, ..Response::default() }, now, fresh_until).await;
        }
        let mut c = Capture {
            call,
            endpoint,
            request,
            response,
            answered_at: now,
            confirmed_at: now,
            fresh_until,
            etag,
            last_modified,
            row: Err(Unsigned::NoProducer),
        };
        c.row = self.host.sign(&c).await;
        let gone = {
            let mut index = locked(self.index().await);
            let old = index.captures.insert(c.call.fingerprint.clone(), c);
            let mut gone: Vec<String> = old.map(|o| o.response.digest).into_iter().collect();
            gone.extend(self.let_go(&mut index, now));
            let served = |c: &Capture| {
                let limit = self.sources.iter().find(|s| s.about().id == c.call.arguments.source).map(|s| s.about().limit);
                limit.is_some_and(|l| now - c.confirmed_at <= chrono_of(l))
            };
            gone.retain(|d| !index.captures.values().any(|c| c.response.digest == *d && served(c)));
            gone
        };
        self.save().await.map_err(|e| self.not_kept(&e))?;
        for digest in gone {
            self.host.drop_held(&digest).await;
        }
        Ok(Asked::New)
    }

    /// The bytes to let go of. A capture past its limit loses its bytes and
    /// keeps its entry, so the answer can still say how old it is; then the
    /// oldest entries go, until neither limit is passed.
    fn let_go(&self, index: &mut Index, now: DateTime<Utc>) -> Vec<String> {
        let limit_of = |id: &str| self.sources.iter().find(|s| s.about().id == id).map(|s| s.about().limit);
        let mut areas: Vec<(DateTime<Utc>, String, u64)> = Vec::new();
        let mut gone = Vec::new();
        for (key, c) in index.captures.iter().filter(|(_, c)| c.call.arguments.area.is_some()) {
            let over = limit_of(&c.call.arguments.source).is_none_or(|l| now - c.confirmed_at > chrono_of(l));
            if over {
                gone.push(c.response.digest.clone());
            }
            areas.push((c.confirmed_at, key.clone(), if over { 0 } else { c.response.size }));
        }
        areas.sort();
        let (mut count, mut held) = (areas.len(), areas.iter().map(|a| a.2).sum::<u64>());
        for (_, key, size) in areas {
            if count <= MOST_CAPTURES && held <= MOST_HELD {
                break;
            }
            count -= 1;
            held -= size;
            gone.extend(index.captures.remove(&key).map(|c| c.response.digest));
        }
        gone
    }
}
