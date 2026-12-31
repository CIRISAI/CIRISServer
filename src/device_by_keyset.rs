//! **This device becomes one of the person's, by their portable keyset**
//! (0.7.13; the owner, 2026-12-31: "adding an identity occurrence").
//!
//! A person whose own key lies on a removable medium has no device that could
//! approve another one by code ([`crate::add_device`]): the approving side needs
//! the person's key in its home. Here the keyset itself approves. It is read in
//! place by a command, for the one signature, and neither the node nor any file
//! gets to hold it.
//!
//! ```text
//! ciris-server claim --owner-key-dir <dir> …            the node is the person's
//! ciris-server identity add-device --owner-key-dir <dir> --target-url <url>
//! ```
//!
//! The second command signs in to the node with the keyset and asks for the
//! terms (`POST /v1/self/this-device/terms`): the node makes its device key,
//! where it has none, and answers the key's own record, its room-binding key and
//! what the list of the person's devices is to name. The command draws up the
//! `identity:occurrence` itself, over those parts
//! ([`crate::rooms::device_occurrence_draft`]), and signs what it drew up: a
//! node can't have the keyset sign anything else. The node takes the signed row
//! (`POST /v1/self/this-device/seat`), adds the device key's own voice, and
//! answers that the key reads as a live device of the person. The rows are the
//! ones add-device by code writes, so every node since 0.7 reads them.
//!
//! **Under hardware, or not at all.** The seeds of a device key lie in the node's
//! sealed store, whose root is sealed by the device's hardware (a TPM, a
//! keystore) or is a software root, as it was when the home was first started.
//! Unless the caller asks for a software key by name, a store under a software
//! root is refused before a key is made. The answer is persist's reading of the
//! store that is open, not a marker beside it.
//!
//! **Only for a device its person sits at** (the owner, 2026-12-18): a server is
//! claimed with the same keyset and gets no key of the person's. The classes a
//! caller can name here are `laptop` and `phone`. Both routes answer this device
//! alone (loopback), with the owner's own session.

use std::sync::{Arc, Mutex};

use anyhow::{anyhow, Context as _, Result};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::{json, Value};

use crate::auth::refusal::{refuse, refuse_detail};
use crate::contacts_chat::{require_owner, ChatState};
use crate::rooms::{device_occurrence_draft, Refusal, Writer};

/// The classes of device a person sits at.
const CLASSES: [&str; 2] = ["laptop", "phone"];

/// What was handed out to be signed, until it comes back.
#[derive(Clone)]
struct Asked {
    person: String,
    device: String,
    /// The record that was handed out: the one the signed row is over.
    record: Vec<u8>,
    binding: Vec<u8>,
}

#[derive(Clone)]
struct Routes {
    chat: ChatState,
    asked: Arc<Mutex<Option<Asked>>>,
}

/// The two routes, for this device alone.
pub(crate) fn router(chat: ChatState) -> Router {
    Router::new()
        .route("/v1/self/this-device/terms", axum::routing::post(terms))
        .route("/v1/self/this-device/seat", axum::routing::post(seat))
        .layer(axum::middleware::from_fn(crate::auth::loopback::require_loopback))
        .with_state(Routes { chat, asked: Arc::default() })
}

fn answer(r: Refusal) -> Response {
    by_id(StatusCode::from_u16(r.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), r.reason, r.detail)
}

/// An id of [`crate::add_device::TEXTS`], with its sentence.
fn by_id(code: StatusCode, id: &'static str, detail: impl std::fmt::Display) -> Response {
    let detail = detail.to_string();
    tracing::info!(reason = id, detail = %detail, "this device by keyset: refused");
    (code, Json(json!({ "error": crate::add_device::text(id), "reason_id": id, "detail": detail }))).into_response()
}

/// The person whose session asks: the node's owner themselves.
async fn person(st: &Routes, headers: &HeaderMap) -> Result<String, Response> {
    let owner = require_owner(&st.chat, headers).await?;
    if owner.caller.actor.is_some() {
        return Err(refuse(
            StatusCode::FORBIDDEN,
            "add_device.delegated_session",
            crate::add_device::text("add_device.delegated_session"),
        ));
    }
    Ok(owner.key_id)
}

/// `POST /v1/self/this-device/terms` `{device_class?, software_key?}`: what the
/// person signs to make this device theirs. `state` is `to_sign`, or `already`
/// where its key is a live device of theirs. Asked again it hands out the same
/// key.
async fn terms(State(st): State<Routes>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let person = match person(&st, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(ask) = (if body.is_empty() { Ok(json!({})) } else { serde_json::from_slice::<Value>(&body) }) else {
        return by_id(StatusCode::BAD_REQUEST, "add_device.malformed_body", format!("{} bytes that are no JSON", body.len()));
    };
    let class = ask["device_class"].as_str().unwrap_or(CLASSES[0]).to_owned();
    if !CLASSES.contains(&class.as_str()) {
        return by_id(StatusCode::BAD_REQUEST, "add_device.device_class_unknown", format!("{class:?} is not one of {CLASSES:?}"));
    }
    let rooms = &st.chat.rooms;
    let (hardware, key_store) = match rooms.device_key_store().await {
        Ok(s) => s,
        Err(r) => return answer(r),
    };
    match rooms.own_device_key(&person).await {
        Ok(Some(device)) if rooms.device_seated(&person, &device).await.unwrap_or(false) => {
            return Json(json!({
                "state": "already", "person": person, "device": device, "hardware": hardware, "key_store": key_store,
            }))
            .into_response()
        }
        Ok(_) => {}
        Err(r) => return answer(r),
    }
    if !hardware && ask["software_key"] != json!(true) {
        return refuse_detail(
            StatusCode::CONFLICT,
            "this_device.no_hardware_store",
            "This device's keys are kept in software here, not under its security chip, so no key was made.",
            format!(
                "{key_store}. A home gets a root under the chip or one in software at its first start, and keeps it. \
                 Take a new home, and start its node from the first time on with access to the chip and with \
                 CIRIS_DATA_DIR=<home>/data set"
            ),
        );
    }
    let offer = match rooms.device_join_offer(&person).await {
        Ok(o) => o,
        Err(r) => return answer(r),
    };
    let (head, further) = match rooms.list_heads(&person).await {
        Ok(h) => h,
        Err(r) => return answer(r),
    };
    let said = json!({
        "state": "to_sign",
        "person": person,
        "device": offer.device,
        "device_class": class,
        "hardware": hardware,
        "key_store": key_store,
        "record_hex": hex::encode(&offer.record),
        "binding_hex": hex::encode(&offer.binding),
        "head_hex": hex::encode(head),
        "further_heads_hex": further.iter().map(hex::encode).collect::<Vec<_>>(),
    });
    *st.asked.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
        Some(Asked { person, device: offer.device, record: offer.record, binding: offer.binding });
    Json(said).into_response()
}

/// `POST /v1/self/this-device/seat` `{statement_hex}`: the row the person signed
/// over the terms. Answers once this device's key is a live device of theirs.
async fn seat(State(st): State<Routes>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let person = match person(&st, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let statement = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|v| hex::decode(v["statement_hex"].as_str()?).ok());
    let Some(statement) = statement else {
        return by_id(StatusCode::BAD_REQUEST, "add_device.malformed_body", format!("no statement_hex in {} bytes", body.len()));
    };
    let asked = st.asked.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
    let Some(asked) = asked.filter(|a| a.person == person) else {
        return refuse(
            StatusCode::CONFLICT,
            "this_device.not_asked",
            "No key of this device is waiting for your signature. Start again.",
        );
    };
    if let Err(why) = is_what_was_asked(&asked, &statement) {
        return refuse_detail(
            StatusCode::CONFLICT,
            "this_device.not_what_was_asked",
            "What was signed isn't about this device's key, so nothing was added.",
            why,
        );
    }
    let rooms = &st.chat.rooms;
    let landed = async {
        let voice = rooms.device_voice(&person, &statement).await?;
        let row = rooms.accept_seat(&[], &asked.record, &statement, &voice).await?;
        Ok::<_, Refusal>((row, rooms.device_seated(&person, &asked.device).await?))
    };
    match landed.await {
        Ok((row, true)) => {
            *st.asked.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            tracing::info!(person = %person, device = %asked.device, row = %row.hex(),
                "this device is the person's, by their portable keyset");
            // This device's key signs as the person from now on, so the mailbox
            // is told whose mail to take, as after a join by code.
            crate::room_mail::poke();
            Json(json!({ "state": "seated", "person": person, "device": asked.device, "row": row.hex(), "live": true })).into_response()
        }
        Ok((row, false)) => by_id(
            StatusCode::CONFLICT,
            "add_device.seat_failed",
            format!("row {} is here, and this node does not read the key as a live device of the person", row.hex()),
        ),
        Err(r) => answer(r),
    }
}

/// Is `statement` the person's word that the key handed out is a device of
/// theirs? Whose signature it carries is the door's to check.
fn is_what_was_asked(asked: &Asked, statement: &[u8]) -> Result<(), String> {
    use ciris_persist::federation::edition2::occurrence::OCCURRENCE_FAMILY;
    use ciris_verify_core::cde::Value as Cde;
    let r = ciris_persist::ask::rows::decode_statement(statement).map_err(|e| format!("it does not decode: {e}"))?;
    let text = |k: &str| r.payload.get_text(k).and_then(Cde::as_text);
    if r.family != OCCURRENCE_FAMILY || r.iss != asked.person || text("identity_key_id") != Some(asked.person.as_str()) {
        return Err(format!("a {} row of {}", r.family, r.iss));
    }
    if text("occurrence_key_id") != Some(asked.device.as_str()) {
        return Err(format!("it names key {:?}, not {}", text("occurrence_key_id"), asked.device));
    }
    if r.payload.get_text("room_binding_xwing_pubkey").and_then(Cde::as_bytes) != Some(asked.binding.as_slice()) {
        return Err("it carries another room-binding key".into());
    }
    Ok(())
}

// ─── The command ────────────────────────────────────────────────────────────

/// What `ciris-server identity add-device --help` prints.
pub const USAGE: &str = "\
usage: ciris-server identity add-device --owner-key-dir <dir> [--owner-key-alias <alias>]
                          --target-url <http://127.0.0.1:port> [--device-class laptop|phone]
                          [--software-key] [--yes]

Makes the device you sit at one of yours, signed by your portable keyset. The
node must be yours first: ciris-server claim --owner-key-dir <dir> …
The node makes a key of its own; the keyset is read in place for one signature
and nothing of it is written or sent. The node's key lies in its sealed store,
under this device's security chip (TPM, keystore). A home that keeps its keys in
software is refused before a key is made, unless you pass --software-key. Which
of the two a home has is decided at its first start. For one under the chip start
the node of a new home, the first time and every time after, with access to the
chip and with CIRIS_DATA_DIR=<home>/data in its environment.
Not for a server: that one is claimed and holds no key of yours.
Shows what will be signed and asks, unless you pass --yes.";

/// `ciris-server identity add-device …`
pub(crate) async fn run_cli(mut args: impl Iterator<Item = String>) -> Result<()> {
    let (mut dir, mut alias, mut url) = (None, None, None);
    let mut class = CLASSES[0].to_owned();
    let (mut software_key, mut yes) = (false, false);
    while let Some(arg) = args.next() {
        let mut need = |what: &str| args.next().ok_or_else(|| anyhow!("{what} needs a value"));
        match arg.as_str() {
            "--owner-key-dir" => dir = Some(std::path::PathBuf::from(need("--owner-key-dir")?)),
            "--owner-key-alias" => alias = Some(need("--owner-key-alias")?),
            "--target-url" => url = Some(need("--target-url")?),
            "--device-class" => class = need("--device-class")?,
            "--software-key" => software_key = true,
            "--yes" => yes = true,
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            other => return Err(anyhow!("unknown identity add-device arg: {other} (see `ciris-server identity add-device --help`)")),
        }
    }
    let dir = dir.ok_or_else(|| anyhow!("--owner-key-dir required (the folder of your portable keyset)"))?;
    let url = url.ok_or_else(|| anyhow!("--target-url required (this device's node, e.g. http://127.0.0.1:4243)"))?;
    let alias = match alias {
        Some(a) => a,
        None => crate::identity::find_portable_alias(&dir)?,
    };
    eprintln!("signing with the portable keyset {alias} in {} (read in place, nothing kept)", dir.display());
    let signer = Arc::new(crate::identity::portable_owner_local_signer(&dir, &alias).await?);
    let out = add(&url, signer, &class, software_key, |said| {
        eprintln!("your identity:   {}", said["person"].as_str().unwrap_or_default());
        eprintln!("this device:     {} ({class})", said["device"].as_str().unwrap_or_default());
        eprintln!("its key lies in: {}", said["key_store"].as_str().unwrap_or_default());
        if yes {
            return Ok(true);
        }
        eprint!("make this device one of yours? type yes: ");
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        Ok(line.trim() == "yes")
    })
    .await?;
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

/// Ask the node at `url` for the terms, draw up the row, show them to `agree`,
/// sign with `signer` and hand the signed row back. The node's answer.
///
/// # Errors
/// The node refuses, by its own words; `agree` says no.
pub async fn add(
    url: &str,
    signer: Arc<crate::gone::persist::prelude::LocalSigner>,
    class: &str,
    software_key: bool,
    agree: impl FnOnce(&Value) -> Result<bool>,
) -> Result<Value> {
    let url = url.trim_end_matches('/');
    let http = reqwest::Client::builder().timeout(std::time::Duration::from_secs(60)).build()?;
    let me = Writer::of(Arc::clone(&signer)).await?;
    let session = crate::auth::owner_login::login_remote(&http, url, &signer, me.iss())
        .await
        .context("this node did not let your key in; it has to be yours first (ciris-server claim --owner-key-dir …)")?;
    let token = session["access_token"].as_str().ok_or_else(|| anyhow!("the node's sign-in answered no session"))?;
    let post = |path: &'static str, body: Value| {
        let ask = http.post(format!("{url}{path}")).bearer_auth(token).json(&body);
        async move {
            let r = ask.send().await?;
            let st = r.status();
            let v: Value = r.json().await.unwrap_or_default();
            if st.is_success() {
                return Ok(v);
            }
            Err(anyhow!(
                "{} ({}{})",
                v["error"].as_str().unwrap_or("the node refused"),
                v["reason_id"].as_str().map_or_else(|| st.to_string(), str::to_owned),
                v["detail"].as_str().map(|d| format!(": {d}")).unwrap_or_default()
            ))
        }
    };
    let said = post("/v1/self/this-device/terms", json!({ "device_class": class, "software_key": software_key })).await?;
    if said["state"] == "already" {
        return Ok(said);
    }
    let bytes = |k: &str| -> Result<Vec<u8>> {
        hex::decode(said[k].as_str().ok_or_else(|| anyhow!("the node's terms lack {k}"))?).with_context(|| k.to_owned())
    };
    let id = |h: &str| -> Result<[u8; 32]> { hex::decode(h)?.try_into().map_err(|_| anyhow!("a head of the list is no row id")) };
    let further = said["further_heads_hex"].as_array().map(Vec::as_slice).unwrap_or_default();
    let further = further.iter().map(|h| id(h.as_str().unwrap_or_default())).collect::<Result<Vec<_>>>()?;
    // Drawn up here, from the parts, as the person the keyset is: a node that
    // answers something else gets no signature over it.
    let (device, draft) = device_occurrence_draft(
        &me.pen,
        &bytes("record_hex")?,
        &bytes("binding_hex")?,
        class,
        &id(said["head_hex"].as_str().unwrap_or_default())?,
        &further,
        crate::rooms::now_ms(),
    )
    .map_err(|r| anyhow!("{} ({}: {})", crate::add_device::text(r.reason), r.reason, r.detail))?;
    if said["person"] != json!(me.iss()) || said["device"] != json!(device) {
        return Err(anyhow!("the node's terms are for {} and key {}, not for you and the key they carry", said["person"], said["device"]));
    }
    if !agree(&said)? {
        return Err(anyhow!("not signed; nothing was added"));
    }
    let statement = me.sign(&draft).await?;
    post("/v1/self/this-device/seat", json!({ "statement_hex": hex::encode(statement) })).await
}
