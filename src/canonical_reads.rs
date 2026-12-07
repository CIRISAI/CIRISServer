//! **The canonicals this node can name a read URL for** — the roster first
//! contact and the allegiance carry ask. Moved out of the trace-receipt module
//! (deleted at 0.6 rev1: the trace plane is not day one) unchanged.

use std::sync::Arc;

use serde::Serialize;

use crate::gone::persist::prelude::Engine;

/// The read API's port when a hint names none.
pub const READ_API_PORT: u16 = 4243;

/// Where the producer will ask, whose signature it will accept, and how it
/// decided.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CanonicalRead {
    /// The canonical's federation `key_id`. The receipt's signer MUST be this
    /// key — any other registered key signing "as the canonical" is a forgery,
    /// not a receipt — which is why there is no way to name a URL without one.
    pub key_id: String,
    /// Base URL of the canonical's read API, no trailing slash.
    pub url: String,
    pub url_source: UrlSource,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UrlSource {
    /// From `federation.canonical_read_urls` (`key_id=url`).
    Config,
    /// From the baked record's `ip` hint, host kept, port replaced by
    /// [`READ_API_PORT`].
    DerivedFromIpHint,
    /// From a baked `http`/`https` hint, used as-is.
    HttpHint,
}

/// The canonicals this node will ask, and the config entries it would not.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct CanonicalRoster {
    pub reads: Vec<CanonicalRead>,
    /// Config entries refused, each with why — a bare URL with no key, most
    /// likely. Reported, never silently dropped.
    pub refused: Vec<String>,
}

/// One `federation.canonical_read_urls` entry: `key_id=url`.
pub fn parse_config_entry(entry: &str) -> Result<CanonicalRead, String> {
    let e = entry.trim();
    let Some((key, url)) = e.split_once('=') else {
        return Err(format!(
            "`{e}`: no key id — entries are `key_id=url`, because a URL alone says nothing \
             about whose signature to accept"
        ));
    };
    let key = key.trim();
    let url = url.trim().trim_end_matches('/');
    if key.is_empty() || url.is_empty() {
        return Err(format!("`{e}`: empty key id or url"));
    }
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(format!("`{e}`: url must start with http:// or https://"));
    }
    Ok(CanonicalRead {
        key_id: key.to_string(),
        url: url.to_string(),
        url_source: UrlSource::Config,
    })
}

/// The canonicals this node will ask. Config first (`key_id=url` entries),
/// else the baked record's hints. `Err` when the directory could not be read
/// — which is not "no canonical", and the receipt keeps the two apart.
pub async fn canonical_reads(engine: &Arc<Engine>) -> Result<CanonicalRoster, String> {
    let mut roster = CanonicalRoster::default();
    match crate::graph_config::get_str_list(
        engine,
        crate::config_reconcile::KEY_CANONICAL_READ_URLS,
    )
    .await
    {
        Ok(Some(entries)) => {
            for e in entries.iter().filter(|e| !e.trim().is_empty()) {
                match parse_config_entry(e) {
                    // One read per canonical KEY: two URLs for one key would be
                    // two "canonicals" whose disagreement fails the verdict.
                    Ok(r) if roster.reads.iter().any(|x| x.key_id == r.key_id) => {
                        roster.refused.push(format!(
                            "`{}`: a second url for canonical `{}` — one read per canonical; the \
                             first entry wins",
                            e.trim(),
                            r.key_id
                        ))
                    }
                    Ok(r) => roster.reads.push(r),
                    Err(why) => roster.refused.push(why),
                }
            }
            if !roster.reads.is_empty() || !roster.refused.is_empty() {
                return Ok(roster);
            }
        }
        Ok(None) => {}
        Err(e) => {
            return Err(format!(
                "read config `federation.canonical_read_urls`: {e:#}"
            ))
        }
    }
    let hints = engine
        .canonical_bootstrap_hints()
        .await
        .map_err(|e| format!("read the baked canonical records: {e}"))?;
    roster.reads = roster_from_hints(hints);
    Ok(roster)
}

/// One read per canonical KEY from its transport hints: an explicit
/// `http`/`https` hint wins over a URL derived from an `ip` hint, and a second
/// usable hint for the same key is not a second canonical. A canonical that
/// advertises a stale endpoint beside a current one must not be able to fail
/// its own verdict by disagreeing with itself.
pub fn roster_from_hints(
    hints: Vec<(String, crate::gone::verify::edition2::fedcode::Hint)>,
) -> Vec<CanonicalRead> {
    use crate::gone::verify::edition2::fedcode::Hint;
    let mut out: Vec<CanonicalRead> = Vec::new();
    for (key_id, hint) in hints {
        let read = match hint {
            Hint::Http { url } => CanonicalRead {
                key_id,
                url: url.trim_end_matches('/').to_string(),
                url_source: UrlSource::HttpHint,
            },
            // 0.6: the bundle's hints are edition-2 `Hint`s; a TCP listener's read
            // API sits one port above it, as the v61 `ip` hint's did.
            Hint::Tcp { host, port } => CanonicalRead {
                key_id,
                url: format!(
                    "http://{}:{}",
                    host,
                    port.checked_add(1).unwrap_or(READ_API_PORT)
                ),
                url_source: UrlSource::DerivedFromIpHint,
            },
            _ => continue,
        };
        match out.iter_mut().find(|r| r.key_id == read.key_id) {
            None => out.push(read),
            Some(existing) => {
                if existing.url_source == UrlSource::DerivedFromIpHint
                    && read.url_source == UrlSource::HttpHint
                {
                    *existing = read;
                }
            }
        }
    }
    out
}

