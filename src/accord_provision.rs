//! The holder's hardware (the YubiKey probe and its signers) and the canonical
//! server list.
//!
//! * `GET /v1/accord/yubikey-status`: is the inserted token ready to sign?
//! * [`open_holder_signers`] / [`open_holder_ed25519`]: the holder's YubiKey
//!   key (and the USB-wrapped ML-DSA-65 key) as signers, for
//!   `POST /v1/accord/sign-bytes` and the halt's holder-device signing.
//! * `GET /v1/accord/canonical/{servers,withdrawals}`: the canonical servers
//!   the genesis in force seats, and the withdrawn ones.
//!
//! The 0.5 ceremonies that were driven from here (provisioning a holder, the
//! family co-sign, and the co-scrub that gave a node or a CI key its roles)
//! built 0.5 rows persist refuses since 62; the code behind them left Verify 24
//! and persist 63. Their paths answer a named 501, so a client gets a sentence
//! and not a bare 404.
//!
//! Loopback-only: a holder-device act runs on the holder's own machine.

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde::Deserialize;

use crate::gone::persist::prelude::Engine;

/// PKCS#11 / PIV knobs for opening the holder's already-provisioned YubiKey. All
/// optional — the defaults match `identity.rs` (`libykcs11.so`, slot `9c`).
///
/// The fields are consumed only on the `pkcs11` path; without the feature the
/// request still parses (so the endpoint can return a clear NotSupported), but
/// the values go unread — hence the conditional `allow(dead_code)`.
#[derive(Debug, Default, Deserialize)]
#[cfg_attr(not(feature = "pkcs11"), allow(dead_code))]
pub(crate) struct ProvisionPkcs11 {
    /// The PIV user PIN. When omitted the token may prompt out of band (or the
    /// open fails with a plain-language "PIN required" error the UI surfaces).
    #[serde(default)]
    pub(crate) user_pin: Option<String>,
    /// The PIV slot the Ed25519 key lives in (default `9c`).
    #[serde(default)]
    pub(crate) piv_slot: Option<String>,
    /// Path to the token's PKCS#11 module (default `libykcs11.so`).
    #[serde(default)]
    pub(crate) module_path: Option<String>,
}

#[derive(Clone)]
struct ProvisionState {
    engine: Arc<Engine>,
}

fn err(code: StatusCode, error: &str) -> Response {
    (code, Json(serde_json::json!({ "error": error }))).into_response()
}

// ─── GET /v1/accord/yubikey-status — the "is this token ready?" probe ──────────

/// `GET /v1/accord/yubikey-status` — report the inserted YubiKey's readiness for
/// accord provisioning so the ceremony UI can show a clear banner ("YUBI DETECTED —
/// FIPS COMPLIANT — 9C PROVISIONED — READY") + the PIN/PUK tries remaining. Shells
/// `ykman piv info` (read-only; no cryptoki, so it works on any build); a missing
/// token / `ykman` returns `{detected:false,…}` with a hint rather than an error.
/// Loopback-only (same guard as the other accord-setup routes).
async fn yubikey_status(State(_st): State<ProvisionState>) -> Response {
    (StatusCode::OK, Json(probe_yubikey_status())).into_response()
}

/// Run `ykman piv info` and parse it into the readiness fields the UI shows. Never
/// errors out — a missing token / `ykman` is reported as `detected:false`.
fn probe_yubikey_status() -> serde_json::Value {
    use serde_json::json;
    let out = match std::process::Command::new("ykman")
        .args(["piv", "info"])
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            return json!({
                "detected": false,
                "ready": false,
                "hint": format!("could not run `ykman` (is yubikey-manager installed?): {e}"),
            })
        }
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return json!({
            "detected": false,
            "ready": false,
            "hint": format!("no YubiKey PIV detected: {}", stderr.trim()),
        });
    }
    let text = String::from_utf8_lossy(&out.stdout);

    let line_after = |label: &str| -> Option<String> {
        text.lines()
            .find(|l| l.trim_start().starts_with(label))
            .and_then(|l| l.split_once(':'))
            .map(|(_, v)| v.trim().to_string())
    };
    let fips = line_after("FIPS approved:")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let pin_tries = line_after("PIN tries remaining:");
    let puk_tries = line_after("PUK tries remaining:");
    let piv_version = line_after("PIV version:");

    // The Slot 9C block: a "Private key type" line ⇒ key present; any cert line
    // (Subject/Issuer/Fingerprint/Not before/Not after) ⇒ certificate present. The
    // certificate is what ykcs11 needs to ENUMERATE the key.
    let mut in_9c = false;
    let mut key_type: Option<String> = None;
    let mut has_cert = false;
    for line in text.lines() {
        let t = line.trim_start();
        if t.starts_with("Slot 9C") || t.starts_with("Slot 9c") {
            in_9c = true;
            continue;
        }
        // Indented lines belong to the current slot; a non-indented line ends it.
        if in_9c && !line.starts_with(' ') && !line.starts_with('\t') && !t.is_empty() {
            in_9c = false;
        }
        if in_9c {
            if let Some((_, v)) = t.split_once("Private key type:") {
                key_type = Some(v.trim().to_string());
            }
            if t.starts_with("Subject")
                || t.starts_with("Issuer")
                || t.starts_with("Fingerprint")
                || t.starts_with("Not before")
                || t.starts_with("Not after")
            {
                has_cert = true;
            }
        }
    }
    let key_present = key_type.is_some();
    let is_ed25519 = key_type
        .as_deref()
        .map(|t| t.to_ascii_uppercase().contains("ED25519"))
        .unwrap_or(false);

    // CRITICAL: `ykman piv info` reads the key via libykpiv, which sees an Ed25519
    // slot key fine — but the SIGNING path goes through pkcs11 (ykcs11), and ykcs11
    // < 2.5.0 (Ubuntu 24.04 ships 2.2.0) CANNOT expose an Ed25519 PIV private key as
    // a PKCS#11 object. So a slot can look perfect to ykman yet be unusable for
    // signing. Probe pkcs11 DIRECTLY so we don't report a false "ready".
    let pkcs11_ed25519_ok: Option<bool> = if key_present && has_cert && is_ed25519 {
        probe_pkcs11_surfaces_slot9c()
    } else {
        None
    };

    // ready iff: FIPS + key + cert AND (pkcs11 confirmed surfacing, or we couldn't
    // check — never block on an unknown, but DO block on a confirmed incompatibility).
    let ready = fips && key_present && has_cert && pkcs11_ed25519_ok != Some(false);

    json!({
        "detected": true,
        "piv_version": piv_version,
        "fips_approved": fips,
        "pin_tries_remaining": pin_tries,
        "puk_tries_remaining": puk_tries,
        "slot_9c_key": key_present,
        "slot_9c_key_type": key_type,
        "slot_9c_cert": has_cert,
        // Some(true)=pkcs11 surfaces the Ed25519 signing key; Some(false)=host ykcs11
        // too old (UPGRADE needed); null=couldn't verify (pkcs11-tool absent).
        "pkcs11_ed25519_ok": pkcs11_ed25519_ok,
        "ready": ready,
        // The slot needs a CERTIFICATE for ykcs11 to enumerate the key — surface the
        // exact next step when the key is there but the cert isn't.
        "hint": if pkcs11_ed25519_ok == Some(false) {
            Some("slot 9C is perfect (Ed25519 key + cert + FIPS), but this HOST's PKCS#11 module \
                  (ykcs11/yubico-piv-tool) is too old to expose an Ed25519 key — UPGRADE to \
                  yubico-piv-tool ≥ 2.5.0 (Ubuntu 24.04 ships 2.2.0: `add-apt-repository \
                  ppa:yubico/stable && apt update && apt install ykcs11`). The YubiKey is fine.".to_string())
        } else if key_present && !has_cert {
            Some("slot 9C has a key but NO certificate — ykcs11 can't see it; generate a self-signed cert in 9C".to_string())
        } else if !key_present {
            Some("slot 9C has no key — provision an Ed25519 key in slot 9C".to_string())
        } else if !fips {
            Some("YubiKey is not FIPS-approved".to_string())
        } else {
            None
        },
    })
}

/// Best-effort: does the host's ykcs11 actually expose the slot-9c **private key**
/// as a PKCS#11 object? `ykman piv info` uses libykpiv (sees Ed25519 fine), but the
/// signing path uses ykcs11 — and ykcs11 < 2.5.0 silently omits the Ed25519 private
/// key object, yielding the cryptic "Key not found: Private key for Digital
/// Signature" at sign time. We enumerate via `pkcs11-tool -O` (no login needed for
/// object presence) and look for a Private Key Object. Returns `None` if we can't
/// check (pkcs11-tool not installed) — callers must NOT treat unknown as failure.
fn probe_pkcs11_surfaces_slot9c() -> Option<bool> {
    let module = crate::identity::default_ykcs11_module();
    let module = module.to_string_lossy();
    let out = std::process::Command::new("pkcs11-tool")
        .args(["--module", &module, "-O"])
        .output()
        .ok()?;
    // pkcs11-tool emits warnings on stderr for the Ed25519 key it can't parse; the
    // object list is on stdout. If the binary ran at all, trust the enumeration.
    if !out.status.success() && out.stdout.is_empty() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    // A capable ykcs11 (≥ 2.5.0) renders the slot-9c Ed25519 key as an EDWARDS key
    // ("Public Key Object; EC_EDWARDS …"); the too-old 2.2.0 cannot represent it and
    // garbles it to a nonsensical "RSA 256 bits", so EDWARDS is absent. (The private
    // key object itself is login-gated and NOT listed pre-login, so we key off the
    // public-key TYPE, which lists without login.) Caller only invokes this when the
    // slot is known to hold an Ed25519 key, so EDWARDS present ⇒ usable.
    let ed25519_representable = text.contains("EC_EDWARDS") || text.contains("EDWARDS");
    Some(ed25519_representable)
}

// ─── the holder's signers ─────────────────────────────────────────────────────

/// How many PIN attempts the inserted PIV token has left, read WITHOUT a PIN.
///
/// `ykman piv info` prints `PIN tries remaining:      2/3` and needs no
/// authentication to say so. Returns None when there is no token, no `ykman`,
/// or the line is not where we expect it — this informs messages, it never
/// gates on its own.
fn piv_pin_tries_remaining() -> Option<(u32, u32)> {
    let out = std::process::Command::new("ykman")
        .args(["piv", "info"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let raw = text
        .lines()
        .find(|l| l.to_ascii_lowercase().contains("pin tries remaining"))?
        .rsplit(':')
        .next()?
        .trim()
        .to_string();
    let (a, b) = raw.split_once('/')?;
    Some((a.trim().parse().ok()?, b.trim().parse().ok()?))
}


/// **Do not spend a PIN attempt discovering the wrong key is inserted.**
///
/// A PIV PIN locks after three wrong tries and then needs the PUK. On
/// 2026-08-14 an operator had B1's YubiKey in the slot with the card set to A1,
/// typed A1's PIN, and burned one of B1's three attempts to find out — the only
/// signal being a `C_Login` failure the card never displayed.
///
/// Both facts needed to prevent that are readable with NO PIN: the slot's public
/// key, and the tries remaining.
///
/// **This refuses only on POSITIVE identification** — the inserted key parsed
/// cleanly AND matches a DIFFERENT holder in the roster. Anything else (no
/// `ykman`, no token, an unreadable slot, a key matching nobody) returns Ok and
/// lets the normal path run. A guard on the ceremony's critical path must fail
/// open: refusing a legitimate holder because a subprocess printed something
/// unexpected would be worse than the hazard it prevents.
///
/// 0.6: the roster compared against is the 11-21 genesis holders' Ed25519
/// halves ([`GENESIS_HOLDER_ED25519`]), public, from the bundle's holder
/// records. A label not in the table (a test holder) is never refused.
fn piv_preflight_matches_holder(expected_key_id: &str, piv_slot: &str) -> Result<(), String> {
    let Some(inserted) = piv_slot_pubkey_b64(piv_slot) else {
        return Ok(());
    };
    match GENESIS_HOLDER_ED25519.iter().find(|(_, k)| *k == inserted) {
        Some((label, _)) if *label != expected_key_id => Err(format!(
            "the YubiKey inserted holds {label}'s key, not {expected_key_id}'s: swap tokens before \
             entering a PIN (no PIN attempt was spent)"
        )),
        _ => Ok(()),
    }
}

/// The 11-21 genesis accord holders' Ed25519 halves (base64), by label, read
/// from CIRISConstitution `genesis/humanity-accord-v1/package/holder-record-{0,1,2}.cose`
/// (the last 32 bytes of each 1984-byte composite key). Public keys only.
pub const GENESIS_HOLDER_ED25519: [(&str, &str); 3] = [
    ("A1", "HMxA7KlgwUn5oWQlufB4aeFouTmFGsTILNphe0E3KlM="),
    ("B1", "PyQ8he9WTXrhRTjPzP7kpRBKr+hBK3Pe0+qvaSkfPg4="),
    ("C1", "Lj9+kYThGYBTj/iJ6CKE1mweMIDuoeW3VrrpmRQ1kfQ="),
];

/// The slot's Ed25519 public key (base64), read with no PIN through `ykman`;
/// `None` on any failure (the preflight fails open).
fn piv_slot_pubkey_b64(slot: &str) -> Option<String> {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;

    let out = std::process::Command::new("ykman")
        .args(["piv", "keys", "export", slot, "-"])
        .output()
        .ok()?;
    let pem = String::from_utf8_lossy(&out.stdout);
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect::<Vec<_>>().concat();
    let der = B64.decode(body.trim()).ok()?;
    if der.len() < 32 {
        return None;
    }
    Some(B64.encode(&der[der.len() - 32..]))
}

/// The holder's two hardware signers — the YubiKey's Ed25519 key and the
/// USB-wrapped ML-DSA-65 key it unwraps — before they are composed into an
/// identity. The final genesis reads a spare key's PUBLIC halves through this
/// (its recovery key, CC 4.2.6) without signing anything.
#[cfg(feature = "pkcs11")]
pub(crate) async fn open_holder_signers(
    key_id: &str,
    usb_path: &str,
    pkcs11: &ProvisionPkcs11,
) -> Result<
    (
        std::sync::Arc<dyn ciris_keyring::HardwareSigner>,
        std::sync::Arc<dyn ciris_keyring::PqcSigner>,
    ),
    (StatusCode, String),
> {
    use std::path::PathBuf;
    use std::sync::Arc;

    use ciris_keyring::usb_wrapped_mldsa65::UsbWrappedMlDsa65Signer;
    use ciris_keyring::PqcSigner;

    let usb_dir = PathBuf::from(usb_path);
    if !usb_dir.is_dir() {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "the ML-DSA USB path is not a directory: {} — insert the SAME USB key you \
                 provisioned this holder with",
                usb_dir.display()
            ),
        ));
    }
    let yubikey_ed = open_holder_ed25519(key_id, pkcs11)?;
    let mldsa =
        match UsbWrappedMlDsa65Signer::open(yubikey_ed.as_ref(), key_id, usb_dir.clone()).await {
            Ok(m) => m,
            Err(e) => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!(
                    "couldn't re-open the USB-wrapped ML-DSA key for '{key_id}' at {}: {e} — is \
                     this the SAME USB + YubiKey pair you provisioned this holder with?",
                    usb_dir.display()
                ),
                ))
            }
        };
    Ok((yubikey_ed, Arc::new(mldsa) as Arc<dyn PqcSigner>))
}

/// The holder's Ed25519 half: its YubiKey's PIV key, after the preflight that
/// refuses a token positively identified as another holder (no PIN spent).
/// The 11-21 genesis holders pair this half with a plain ML-DSA-65 seed file
/// (`GENESIS-2026-11-21/{label}-mldsa65.seed`), not a USB-wrapped one.
#[cfg(feature = "pkcs11")]
pub(crate) fn open_holder_ed25519(
    key_id: &str,
    pkcs11: &ProvisionPkcs11,
) -> Result<std::sync::Arc<dyn ciris_keyring::HardwareSigner>, (StatusCode, String)> {
    use std::path::PathBuf;
    use std::sync::Arc;

    use crate::identity::{default_ykcs11_module, Pkcs11Options, DEFAULT_PIV_SLOT};

    let piv_slot = pkcs11
        .piv_slot
        .clone()
        .unwrap_or_else(|| DEFAULT_PIV_SLOT.to_string());
    let opts = Pkcs11Options {
        module_path: pkcs11
            .module_path
            .clone()
            .map(PathBuf::from)
            .unwrap_or_else(default_ykcs11_module),
        user_pin: pkcs11.user_pin.clone(),
        piv_slot: piv_slot.clone(),
        provision: false,
        ..Pkcs11Options::default()
    };
    // BEFORE the PIN is spent: is this even the right token? See
    // `piv_preflight_matches_holder` — refuses only on positive identification.
    if let Err(msg) = piv_preflight_matches_holder(key_id, &piv_slot) {
        return Err((StatusCode::BAD_REQUEST, msg));
    }

    let yubikey_ed = match crate::identity::open_yubikey_ed25519_signer(opts) {
        Ok(s) => Arc::<dyn ciris_keyring::HardwareSigner>::from(s),
        Err(e) => {
            // A wrong PIN costs one of three attempts and the operator cannot
            // see the counter. Say what it is now, while there is still a
            // decision to make — "2 left" and "1 left before lockout" call for
            // very different next moves.
            let tries = match piv_pin_tries_remaining() {
                Some((0, _)) => " This token's PIN is now LOCKED — unlock it with the PUK \
                                  (`ykman piv access unblock-pin`) before retrying."
                    .to_string(),
                Some((1, m)) => format!(
                    " WARNING: 1 of {m} PIN attempts left — one more wrong PIN LOCKS this \
                     token and it will need the PUK."
                ),
                Some((n, m)) => format!(" {n} of {m} PIN attempts remain."),
                None => String::new(),
            };
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "couldn't open your YubiKey's slot-{piv_slot} key: {e} — is the YubiKey \
                     inserted and the PIN correct?{tries}"
                ),
            ));
        }
    };
    Ok(yubikey_ed)
}

// ─── the canonical servers ────────────────────────────────────────────────────

/// `GET /v1/accord/canonical/servers` — the canonical servers: the serve
/// seats in force for this node (`Engine::seats_in_force_for_node`), each
/// with its key record's public halves and the dial hints the bundle signs
/// for it. Backs the Trust Root card's "Canonical servers" list. Read-only.
///
/// The bundle in force decides what a canonical server is, so it is the
/// source here, read once for the seats, their end dates and their hints.
/// Persist 63's `Engine::list_canonical_servers` reads the same seats (before
/// 63 it walked every node key record held: over 20 s on canonical-1).
async fn list_canonical_servers(State(st): State<ProvisionState>) -> Response {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    // 0.7.2: the seats in force for THIS node's reader (persist 63.1
    // `Engine::seats_in_force_for_node`: a seat a later bundle drops reads
    // gone once this node acknowledges that bundle).
    let seats = match st.engine.seats_in_force_for_node().await {
        Ok(s) => s,
        Err(e) => {
            return err(
                StatusCode::SERVICE_UNAVAILABLE,
                &format!("read the seats in force: {e}"),
            )
        }
    };
    let dir = st.engine.federation_directory();
    let mut servers = Vec::new();
    for seat in &seats {
        let held = crate::held_key::held(dir.as_ref(), &seat.identity_ref).await.ok().flatten();
        let hints: Vec<serde_json::Value> = seat
            .dial_hints
            .iter()
            .filter(|h| !matches!(h, ciris_verify_core::edition2::fedcode::Hint::Unknown { .. }))
            .map(hint_json)
            .collect();
        servers.push(serde_json::json!({
            "key_id": seat.identity_ref,
            "identity_type": held.as_ref().map(|h| h.identity_type.join(",")),
            "pubkey_ed25519_base64": B64.encode(seat.key.ed25519_half()),
            "pubkey_ml_dsa_65_base64": B64.encode(seat.key.mldsa65_half()),
            "valid_until": seat.valid_until,
            "transport_hints": if hints.is_empty() { serde_json::Value::Null } else { serde_json::Value::Array(hints) },
        }));
    }
    (StatusCode::OK, Json(serde_json::json!({ "servers": servers }))).into_response()
}

/// One edition-2 dial hint as the `{kind, dest}` object the canonical-servers
/// list answers: a TCP listener is `ip` (the name the 0.5 hint used), a UDP
/// interface `udp`; any other kind is named and carries no `dest`.
fn hint_json(h: &ciris_verify_core::edition2::fedcode::Hint) -> serde_json::Value {
    use ciris_verify_core::edition2::fedcode::Hint;
    let at = |host: &str, port: u16| {
        if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        }
    };
    match h {
        Hint::Tcp { host, port } => serde_json::json!({ "kind": "ip", "dest": at(host, *port) }),
        Hint::Udp { host, port } => serde_json::json!({ "kind": "udp", "dest": at(host, *port) }),
        _ => serde_json::json!({ "kind": "other" }),
    }
}

/// `GET /v1/accord/canonical/withdrawals` — the canonical-role withdrawal tombstones
/// (the withdrawn-history view alongside the live `canonical/servers` list). A
/// `superseded_by` marks a rotation; `None` a plain withdrawal.
async fn list_canonical_withdrawals(State(st): State<ProvisionState>) -> Response {
    match st.engine.list_canonical_withdrawals().await {
        Ok(rows) => {
            let withdrawals: Vec<serde_json::Value> = rows
                .into_iter()
                .map(|w| {
                    serde_json::json!({
                        "key_id": w.key_id,
                        "withdrawn_at": w.withdrawn_at,
                        "superseded_by": w.superseded_by,
                        "authority_proposal_digest": w.authority_decision_digest,
                    })
                })
                .collect();
            (
                StatusCode::OK,
                Json(serde_json::json!({ "withdrawals": withdrawals })),
            )
                .into_response()
        }
        Err(e) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("list_canonical_withdrawals: {e}"),
        ),
    }
}

/// `POST /v1/accord/genesis/{propose,cosign}` — the retired 2-of-3 re-mint
/// answers 410 and says the genesis is signed (0.6 rev 17: moved here when
/// `/v1/accord/final-genesis/*` was retired).
async fn remint_superseded() -> axum::response::Response {
    // 0.6 rev 18: its own id. The bundle's `accord.genesis_superseded`
    // English names the 0.5 `/v1/accord/final-genesis` routes, retired in rev 17.
    crate::auth::refusal::refuse(
        axum::http::StatusCode::GONE,
        "accord.remint_retired",
        "Re-minting by propose and co-sign is retired; the genesis is already signed.",
    )
}

/// `GET /v1/accord/canonical/pending`: the co-signs waiting for a holder. The
/// co-scrub that filled this list is gone, so it is always empty; the client's
/// card still reads it.
async fn list_pending() -> Response {
    (StatusCode::OK, Json(serde_json::json!({ "pending": [] }))).into_response()
}

/// `POST /v1/accord/provision-holder`: retired. It made a 0.5 holder record and
/// custody attestation that no node admits; holders are seated by the genesis
/// ceremony (`tools/genesis-ceremony`).
async fn provision_holder_retired() -> Response {
    crate::auth::refusal::refuse(
        StatusCode::GONE,
        "accord.provision_holder_retired",
        "Provisioning an accord holder from a node is retired; holders are seated by the genesis ceremony.",
    )
}

/// The accord's holder-device and canonical-list routes. Mount behind the
/// loopback guard.
pub fn router(engine: Arc<Engine>) -> Router {
    use crate::not_in_0_6;
    use axum::routing::{get, post};
    Router::new()
        .route("/v1/accord/canonical/servers", get(list_canonical_servers))
        .route("/v1/accord/canonical/withdrawals", get(list_canonical_withdrawals))
        .route("/v1/accord/canonical/pending", get(list_pending))
        .route("/v1/accord/yubikey-status", get(yubikey_status))
        .route("/v1/accord/provision-holder", post(provision_holder_retired))
        .route("/v1/accord/genesis/propose", post(remint_superseded))
        .route("/v1/accord/genesis/cosign", post(remint_superseded))
        .with_state(ProvisionState { engine })
        .merge(not_in_0_6::router(
            &[("/v1/accord/family/cosign", "post")],
            "accord.family_cosign_awaits_persist",
            "Co-signing for a household isn't available on this device yet.",
        ))
        .merge(not_in_0_6::router(
            &[
                ("/v1/accord/admit-node", "post"),
                ("/v1/accord/canonical/add", "post"),
                ("/v1/accord/canonical/propose", "post"),
                ("/v1/accord/canonical/cosign", "post"),
                ("/v1/accord/ci-key/propose", "post"),
                ("/v1/accord/ci-key/cosign", "post"),
            ],
            "accord.coscrub_awaits_persist",
            "Co-signing a key upgrade isn't available on this device yet.",
        ))
        .merge(not_in_0_6::router(
            &[("/v1/accord/canonical/withdraw", "post")],
            "accord.canonical_withdraw_awaits_persist",
            "Leaving a seat isn't available on this device yet. A seat leaves through the genesis ceremony's amendment.",
        ))
        .merge(not_in_0_6::router(
            &[("/v1/accord/canonical/supersede", "post")],
            "accord.canonical_supersede_awaits_persist",
            "Changing a seat isn't available on this device yet. A seat changes through the genesis ceremony's amendment.",
        ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gone::persist::prelude::LocalSigner;
    use axum::body::Body;
    use axum::http::Request;
    use ed25519_dalek::SigningKey;
    use tower::ServiceExt;

    async fn app() -> Router {
        engine_and_app().await.1
    }

    async fn engine_and_app() -> (Arc<Engine>, Router) {
        crate::assert_test_anchor_disarmed("accord_provision::app");
        let signer = Arc::new(LocalSigner::from_parts(
            SigningKey::from_bytes(&[0x7E; 32]),
            "accord-provision-test".to_string(),
            None,
            None,
        ));
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("Engine::with_signer (sqlite::memory:)");
        let engine = Arc::new(engine);
        (engine.clone(), super::router(engine))
    }

    async fn call(app: &Router, method: &str, uri: &str) -> (StatusCode, serde_json::Value) {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(Body::from(if method == "POST" { "{}" } else { "" }))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
    }

    #[tokio::test]
    async fn list_canonical_servers_lists_the_seats_of_the_genesis_in_force() {
        // The genesis in force decides what a canonical server is, so a fresh
        // node lists exactly its serve seats (before 0.7 the list was read from
        // conferrals held, and a fresh node answered none).
        let (engine, app) = engine_and_app().await;
        let (status, v) = call(&app, "GET", "/v1/accord/canonical/servers").await;
        assert_eq!(status, StatusCode::OK);
        let listed: Vec<&str> = v["servers"]
            .as_array()
            .expect("servers array")
            .iter()
            .map(|s| s["key_id"].as_str().expect("key_id"))
            .collect();
        let in_force = engine.seats_in_force_for_node().await.expect("seats in force");
        let seats: Vec<&str> = in_force.iter().map(|s| s.identity_ref.as_str()).collect();
        assert!(!seats.is_empty(), "the baked genesis seats servers");
        assert_eq!(listed, seats, "{v}");
        assert!(v["servers"][0]["pubkey_ed25519_base64"].is_string(), "the seat's own key: {v}");
        // Persist's `Engine::list_canonical_servers` reads the same seats but
        // lists only a seat whose key record is stored in `federation_keys`;
        // a fresh node stores none, so it answers empty here.
        assert!(engine.list_canonical_servers().await.expect("persist's list").is_empty());
    }

    #[tokio::test]
    async fn the_withdrawal_and_pending_lists_are_empty_on_a_fresh_node() {
        let app = app().await;
        let (status, v) = call(&app, "GET", "/v1/accord/canonical/withdrawals").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(v["withdrawals"].as_array().map(Vec::len), Some(0), "{v}");
        let (status, v) = call(&app, "GET", "/v1/accord/canonical/pending").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(v["pending"].as_array().map(Vec::len), Some(0), "{v}");
    }

    /// The retired ceremonies answer a named refusal, never a bare 404 a client
    /// would read as "wrong node".
    #[tokio::test]
    async fn the_retired_ceremonies_answer_a_named_501() {
        let app = app().await;
        for path in [
            "family/cosign",
            "admit-node",
            "canonical/add",
            "canonical/propose",
            "canonical/cosign",
            "canonical/withdraw",
            "canonical/supersede",
            "ci-key/propose",
            "ci-key/cosign",
        ] {
            let (status, v) = call(&app, "POST", &format!("/v1/accord/{path}")).await;
            assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{path}: {v}");
            assert!(v.to_string().contains("_awaits_persist"), "{path} names its reason: {v}");
        }
        let (status, v) = call(&app, "POST", "/v1/accord/provision-holder").await;
        assert_eq!(status, StatusCode::GONE);
        assert_eq!(v["reason_id"], "accord.provision_holder_retired", "{v}");
        let (status, _) = call(&app, "POST", "/v1/accord/genesis/propose").await;
        assert_eq!(status, StatusCode::GONE);
    }
}
