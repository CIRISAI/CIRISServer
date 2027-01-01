//! **`config set` and `config get` beside a running node** (CIRISServer#1163).
//!
//! The store is held by one process. So the command asks the node that runs on the
//! home, and opens the store itself only where none does.
//!
//! Whoever can read the home's files is its operator: that is what the command
//! rested on when it opened the store. The running node writes a key of this run
//! into its serve marker (`<data>/serving.json`, readable by its own user alone),
//! and the route takes that key, from this machine alone and not through a proxy.
//! No session, as before: a headless node is set up this way before it has an owner.

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;

use crate::config::ServerConfig;
use crate::gone::persist::prelude::Engine;
use crate::graph_config::{self, ConfigEntry, ConfigScope, ConfigValue};
use crate::serve_marker::{self, Previous};

/// The route.
pub const ROUTE: &str = "/v1/system/console/config";
/// The header the key goes in.
const HEADER: &str = "x-ciris-console";

/// The key of this run. It is in no log: its `Debug` says only whether there is one.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ConsoleKey(String);

impl std::fmt::Debug for ConsoleKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_empty() { "none" } else { "set" })
    }
}

impl ConsoleKey {
    /// The one of this process, made at the first use.
    #[must_use]
    pub fn of_this_run() -> Self {
        static KEY: OnceLock<ConsoleKey> = OnceLock::new();
        KEY.get_or_init(|| {
            use ring::rand::SecureRandom as _;
            let mut b = [0u8; 32];
            ring::rand::SystemRandom::new().fill(&mut b).expect("the system random source");
            Self(hex::encode(b))
        })
        .clone()
    }

    fn is(&self, said: &str) -> bool {
        !self.0.is_empty() && bool::from(self.0.as_bytes().ct_eq(said.as_bytes()))
    }
}

#[derive(Clone)]
struct Door {
    engine: Arc<Engine>,
    reconcile: Arc<tokio::sync::Notify>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Set {
    key: String,
    value: ConfigValue,
    reason: String,
}

#[derive(Debug, Deserialize)]
struct Of {
    key: String,
}

/// The routes, for the read API.
pub fn router(engine: Arc<Engine>, reconcile: Arc<tokio::sync::Notify>) -> Router {
    Router::new()
        .route(ROUTE, axum::routing::get(get).post(set))
        .with_state(Door { engine, reconcile })
        .layer(axum::middleware::from_fn(crate::diag::require_direct))
        .layer(axum::middleware::from_fn(crate::auth::loopback::require_loopback))
}

fn refused() -> Response {
    crate::auth::refusal::refuse(StatusCode::FORBIDDEN, "system.console_key_required", "Only a command run on this device by its own user can do that.")
}

fn may(headers: &HeaderMap) -> bool {
    headers.get(HEADER).and_then(|v| v.to_str().ok()).is_some_and(|said| ConsoleKey::of_this_run().is(said))
}

fn failed(e: impl std::fmt::Display) -> Response {
    (StatusCode::UNPROCESSABLE_ENTITY, Json(serde_json::json!({ "error": e.to_string() }))).into_response()
}

async fn set(State(d): State<Door>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    // Who asks comes before what: a stranger is told nothing about the form of it.
    if !may(&headers) {
        return refused();
    }
    let ask: Set = match serde_json::from_slice(&body) {
        Ok(a) => a,
        Err(e) => return failed(e),
    };
    match graph_config::set_config(&d.engine, &ask.key, ask.value, &ask.reason, ConfigScope::default()).await {
        Ok(entry) => {
            d.reconcile.notify_one();
            tracing::info!(key = %ask.key, by = %ask.reason, "config set, asked for by the command on this device");
            Json(entry).into_response()
        }
        Err(e) => failed(format!("{e:#}")),
    }
}

async fn get(State(d): State<Door>, headers: HeaderMap, of: Result<Query<Of>, axum::extract::rejection::QueryRejection>) -> Response {
    if !may(&headers) {
        return refused();
    }
    let of = match of {
        Ok(Query(of)) => of,
        Err(e) => return failed(e),
    };
    match graph_config::get_config(&d.engine, &of.key).await {
        Ok(entry) => Json(entry).into_response(),
        Err(e) => failed(format!("{e:#}")),
    }
}

/// The node that runs on a home, as its marker names it.
pub struct Running {
    base: String,
    key: ConsoleKey,
}

/// The node that serves `cfg`'s home now. `None`: none does, or one from before
/// 0.7.14, which has no such door.
#[must_use]
pub fn running(cfg: &ServerConfig) -> Option<Running> {
    let Previous::Unclean { marker, pid_alive } = serve_marker::inspect(&cfg.data_dir) else { return None };
    if pid_alive == Some(false) || marker.console_key == ConsoleKey::default() {
        return None;
    }
    let at: SocketAddr = marker.listen_addr.parse().ok()?;
    // It listens on every address, or on this one.
    let host = if at.ip().is_unspecified() { "127.0.0.1".to_owned() } else { at.ip().to_string() };
    let host = if host.contains(':') { format!("[{host}]") } else { host };
    Some(Running { base: format!("http://{host}:{}{ROUTE}", at.port()), key: marker.console_key })
}

impl Running {
    /// What it answers. `None`: nobody answers there, so nothing runs.
    async fn ask<T: serde::de::DeserializeOwned>(&self, set: Option<&Set>, get: Option<&str>) -> anyhow::Result<Option<T>> {
        let http = reqwest::Client::builder().no_proxy().timeout(std::time::Duration::from_secs(60)).build()?;
        let ask = match (set, get) {
            (Some(s), _) => http.post(&self.base).json(s),
            (None, key) => http.get(&self.base).query(&[("key", key.unwrap_or_default())]),
        };
        let said = match ask.header(HEADER, &self.key.0).send().await {
            Ok(r) => r,
            Err(e) if e.is_connect() => return Ok(None),
            Err(e) => anyhow::bail!("the node that runs on this home did not answer: {e}"),
        };
        let status = said.status();
        if !status.is_success() {
            let why = said.json::<serde_json::Value>().await.ok().and_then(|v| v["error"].as_str().map(str::to_owned));
            anyhow::bail!("the node that runs on this home refused ({status}): {}", why.unwrap_or_default());
        }
        Ok(Some(said.json().await?))
    }

    /// Have it set `key`. `None`: nobody answers.
    ///
    /// # Errors
    /// It refused, or its answer does not read.
    pub async fn set(&self, key: &str, value: ConfigValue, reason: &str) -> anyhow::Result<Option<ConfigEntry>> {
        self.ask(Some(&Set { key: key.to_owned(), value, reason: reason.to_owned() }), None).await
    }

    /// Have it read `key`. The outer `None`: nobody answers.
    ///
    /// # Errors
    /// As [`Self::set`].
    pub async fn get(&self, key: &str) -> anyhow::Result<Option<Option<ConfigEntry>>> {
        self.ask(None, Some(key)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_is_one_for_a_run_and_in_no_log() {
        let k = ConsoleKey::of_this_run();
        assert_eq!(k, ConsoleKey::of_this_run());
        assert!(k.is(&k.0) && !k.is("") && !k.is(&k.0[1..]) && !ConsoleKey::default().is(""));
        assert_eq!((format!("{k:?}"), format!("{:?}", ConsoleKey::default())), ("set".into(), "none".into()));
    }
}
