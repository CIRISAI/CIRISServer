//! What comes back: an answer with its captures, or a refusal.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::call::Digest;

/// What the service gave back, as the adapter read it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Answer {
    /// What was said. Prose that another party wrote stands as
    /// `{"untrusted_text": "…"}`, wherever it is.
    pub said: Value,
    /// One for each time a service was asked.
    #[serde(default)]
    pub captures: Vec<Capture>,
}

/// `{kind}` of `observation:result:{kind}` (CC 3.1.9.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A model.
    Llm,
    /// A search service.
    Search,
    /// Anything else that is asked over HTTP.
    Http,
}

impl Kind {
    /// The word on the wire.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Llm => "llm",
            Self::Search => "search",
            Self::Http => "http",
        }
    }
}

/// How a call ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The service answered.
    Answered,
    /// The service said no.
    Refused,
    /// It broke, or what came back was no answer.
    Failed,
}

impl Status {
    /// The word on the wire.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Answered => "answered",
            Self::Refused => "refused",
            Self::Failed => "failed",
        }
    }
}

/// `{digest, size}` of some bytes (CC 5.3.2.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BytesOf {
    /// Their SHA-256.
    pub digest: Digest,
    /// How many.
    pub size: u64,
}

impl BytesOf {
    /// Of `bytes`.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self { digest: Digest::of(bytes), size: bytes.len() as u64 }
    }
}

/// What a service was asked and what it answered: the facts of the signed row
/// `observation:result:{kind}`, and the row's id where there is one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capture {
    /// The kind of service.
    pub kind: Kind,
    /// The fingerprint of the call.
    pub call: Digest,
    /// The digest of the adapter that made it.
    pub unit: Digest,
    /// Whom it asked: host and path, never the query.
    pub endpoint: String,
    /// What it asked, each secret still a reference.
    pub request: BytesOf,
    /// What came back, its codings undone and its headers left out. Nothing
    /// where nothing did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<BytesOf>,
    /// How it ended.
    pub status: Status,
    /// The instant of the answer, or of giving up, POSIX milliseconds.
    pub at_ms: u64,
    /// The signed row.
    pub row: Row,
}

/// The node's signed word for a [`Capture`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Row {
    /// Signed with the node's key, put and read back: the row's id (hex).
    Signed(String),
    /// There is none.
    Unsigned(Unsigned),
}

/// Why a capture has no signed row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unsigned {
    /// The owner's setting for this kind says not to sign.
    SwitchedOff,
    /// No whole answer came back, so there are no bytes to describe, and the
    /// node's store has no form for a row that says so.
    NothingCameBack,
    /// The store refused the row, or it did not read back, or not in time.
    Refused,
}

/// Who would not, or could not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Whose {
    /// The node: nothing was asked. Asking again changes nothing until what it
    /// names has changed.
    Node,
    /// The service said no to this call. The same call gets the same no.
    Service,
    /// Nobody answered, or not in time, or the service has a fault or wants
    /// quiet. Later it may.
    Unreachable,
}

/// The reasons an asker acts on. Any other is told and not branched on.
pub mod reason {
    /// The call is not the one that was reviewed, or nothing was (CC 2.7.11).
    pub const NOT_REVIEWED: &str = "action_not_reviewed";
    /// A halt stands: no adapter sends anything, whoever asks (CC 2.7.11).
    pub const HALTED: &str = "admission_halted";
    /// The service asks to be left alone for a while.
    pub const RATE_LIMITED: &str = "units.rate_limited";
    /// What is under way uses up what may be spent at once. It frees itself.
    pub const IN_FLIGHT_BUDGET: &str = "units.in_flight_budget";
    /// The account or the key has nothing left to spend.
    pub const SPENDING_LIMIT: &str = "units.spending_limit";
    /// The service does not take the key.
    pub const KEY_REFUSED: &str = "units.key_refused";
    /// The service has no such model.
    pub const NO_SUCH_MODEL: &str = "units.no_such_model";
    /// The service could ask only those its owner's rules for it leave out.
    pub const POLICY_BLOCKED: &str = "units.policy_blocked";
    /// The question, or the answer asked for, is longer than the model takes.
    pub const TOO_LONG: &str = "units.too_long";
    /// The service will not answer a question like this one.
    pub const FILTERED: &str = "units.filtered";
    /// The service refused, for another reason.
    pub const REFUSED: &str = "units.refused";
    /// The service has a fault.
    pub const FAULT: &str = "units.fault";
    /// Nobody answered.
    pub const UNREACHABLE: &str = "units.unreachable";
    /// Nobody answered in time.
    pub const LATE: &str = "units.late";
}

/// No answer, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    /// Who would not.
    pub whose: Whose,
    /// The reason's id ([`reason`]): the Constitution's token where it names
    /// one, else the node's.
    pub reason: String,
    /// For a person.
    pub text: String,
    /// For a log. It repeats neither the question nor a secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// When it may be asked again, where that is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
    /// One for each time a service was asked. A refusal by a service is a
    /// signed row too.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub captures: Vec<Capture>,
}

impl Refusal {
    /// With nothing beyond who, why and the words for a person.
    #[must_use]
    pub fn new(whose: Whose, reason: impl Into<String>, text: impl Into<String>) -> Self {
        Self { whose, reason: reason.into(), text: text.into(), detail: None, retry_after_ms: None, captures: Vec::new() }
    }

    /// With `detail` for a log.
    #[must_use]
    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.reason, self.text)?;
        match &self.detail {
            Some(d) => write!(f, " ({d})"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for Refusal {}
