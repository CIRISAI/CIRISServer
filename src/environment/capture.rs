//! A call, its fingerprint, and the capture of what answered it.

use chrono::{DateTime, Utc};
use ciris_verify_core::cde::{ceg_digest, Value as Cde};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::area::Area;
use super::source::About;

/// `{digest, size}` of some bytes (CC 5.3.2.11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Descriptor {
    /// SHA-256, lowercase hex.
    pub digest: String,
    /// Bytes.
    pub size: u64,
}

impl Descriptor {
    /// Of `bytes`.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self { digest: hex::encode(Sha256::digest(bytes)), size: bytes.len() as u64 }
    }
}

/// The arguments of a call: a cell and names. No number here is a coordinate,
/// and no type here could hold one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Arguments {
    /// The coarsened cell; left out where nothing about a place is sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub area: Option<String>,
    /// The source's product.
    pub product: String,
    /// The source's id.
    pub source: String,
}

/// One call to a source, as CC 2.7.11 fingerprints it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Call {
    /// Always `tool`.
    pub verb: String,
    /// `environment.<tool>`.
    pub tool: String,
    /// See [`Arguments`].
    pub arguments: Arguments,
    /// Empty: no channel asked.
    pub channel: String,
    /// `SHA-256(CDE(["CEG-call/2", verb, tool, arguments, channel]))`, hex.
    pub fingerprint: String,
}

impl Call {
    /// The call `about` makes for `area` (already coarsened).
    #[must_use]
    pub fn new(about: &About, area: Option<Area>) -> Self {
        let arguments =
            Arguments { area: area.map(|a| a.to_string()), product: about.product.to_owned(), source: about.id.to_owned() };
        let t = |s: &str| Cde::Text(s.to_owned());
        let mut members = vec![(t("product"), t(&arguments.product)), (t("source"), t(&arguments.source))];
        if let Some(a) = &arguments.area {
            members.push((t("area"), t(a)));
        }
        let (verb, tool, channel) = ("tool".to_owned(), format!("environment.{}", about.tool), String::new());
        let fingerprint = hex::encode(ceg_digest("CEG-call/2", &[t(&verb), t(&tool), Cde::Map(members), t(&channel)]));
        Self { verb, tool, arguments, channel, fingerprint }
    }
}

/// Why a capture has no signed row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unsigned {
    /// The store admits no `observation:result` row, or has no producer of one.
    NoProducer,
    /// The producer or the store refused this one.
    Refused,
}

impl Unsigned {
    /// For a person.
    #[must_use]
    pub fn note(self) -> &'static str {
        match self {
            Self::NoProducer => "This capture is held on this device and is not signed: this version can't sign what a source answered yet.",
            Self::Refused => "This capture is held on this device and is not signed: the store refused its row.",
        }
    }
}

/// What a source answered to one call: the facts a signed row will state.
///
/// Kept only for the latest answer to each call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capture {
    /// The call.
    pub call: Call,
    /// The label of what was asked: host and path, without the query.
    pub endpoint: String,
    /// The request as sent: `GET <address>`.
    pub request: Descriptor,
    /// The response's body with its `Content-Encoding` undone, so that two
    /// nodes given the same answer name the same bytes, compressed or not.
    pub response: Descriptor,
    /// When these bytes first came.
    pub answered_at: DateTime<Utc>,
    /// When the source last said they are its answer (a 304, or the same
    /// bytes again). Ages are counted from here.
    pub confirmed_at: DateTime<Utc>,
    /// Until then nobody asks again.
    pub fresh_until: DateTime<Utc>,
    /// The source's validators, for a conditional request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    /// See [`Self::etag`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_modified: Option<String>,
    /// The signed row's id, or why there is none.
    pub row: Result<String, Unsigned>,
}
