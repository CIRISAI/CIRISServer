//! What this module needs of the node, and nothing else.

use std::time::Duration;

use chrono::{DateTime, Utc};

use super::capture::{Capture, Unsigned};

/// One `GET`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The whole address, `https` always.
    pub url: String,
    /// The `Accept` header.
    pub accept: &'static str,
    /// Validators of the answer that is held.
    pub etag: Option<String>,
    /// See [`Self::etag`].
    pub last_modified: Option<String>,
    /// A longer body is an error.
    pub max_bytes: usize,
}

/// What came back.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Response {
    /// The HTTP status.
    pub status: u16,
    /// The body; empty for any status but 200 and 203.
    pub body: Vec<u8>,
    /// How long the source says the answer is good.
    pub fresh_for: Option<Duration>,
    /// The `Retry-After`.
    pub retry_after: Option<Duration>,
    /// `ETag`.
    pub etag: Option<String>,
    /// `Last-Modified`.
    pub last_modified: Option<String>,
}

/// No answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchError {
    /// Nobody answered, or not in time.
    Unreachable,
    /// More than [`Request::max_bytes`].
    TooLarge,
    /// Its `Content-Encoding` could not be undone.
    Garbled,
}

/// The node, as this module sees it.
#[async_trait::async_trait]
pub trait Host: Send + Sync + 'static {
    /// **The one seam to a signed row**: sign `capture` as
    /// `observation:result:http:v1` at `self`, and answer the row's id.
    async fn sign(&self, capture: &Capture) -> Result<String, Unsigned>;

    /// Hold `bytes` under their SHA-256 (hex).
    async fn hold(&self, digest: &str, bytes: &[u8]) -> Result<(), String>;
    /// The bytes under `digest`, if they are still held.
    async fn held(&self, digest: &str) -> Option<Vec<u8>>;
    /// Let go of the bytes under `digest`.
    async fn drop_held(&self, digest: &str);

    /// The list of captures, as last saved.
    async fn load_index(&self) -> Option<Vec<u8>>;
    /// Replace the list of captures.
    async fn save_index(&self, bytes: &[u8]) -> Result<(), String>;

    /// A setting of the node's configuration; `None` where it was never set.
    async fn setting(&self, key: &str) -> Result<Option<serde_json::Value>, String>;

    /// Now.
    fn now(&self) -> DateTime<Utc>;
    /// Wait.
    async fn sleep(&self, d: Duration);
    /// Ask the outside world.
    async fn fetch(&self, request: Request) -> Result<Response, FetchError>;
}
