//! **The owner's emergency shutdown command verifies as the agent verifies
//! it**: one composite under `ciris.emergency_shutdown.v1`, checked by
//! directory against the signer's live key over the seven-member bytes
//! rebuilt from the returned command. A changed member does not verify.

mod rooms_support;

use base64::Engine as _;
use ciris_persist::federation::edition2::composite_verify::now_ms;
use ciris_persist::federation::edition2::signing_domain::{verify_domain_composite_via_directory, SigningDomain};
use ciris_server::emergency_compose::{compose, Command, RESUME, SHUTDOWN_NOW};

fn rebuilt(v: &serde_json::Value) -> Command {
    let s = |k: &str| v[k].as_str().map(str::to_owned);
    Command {
        command_id: s("command_id").unwrap(),
        command_type: s("command_type").unwrap(),
        expires_at: s("expires_at"),
        issued_at: s("issued_at").unwrap(),
        reason: s("reason").unwrap(),
        signer_key_id: s("signer_key_id").unwrap(),
        target_agent_id: s("target_agent_id"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_composed_command_verifies_by_directory_and_a_changed_one_does_not() {
    let a = rooms_support::node("emcompose", 0x77, None).await;
    let dir = a.engine.federation_directory();
    let now = chrono::Utc::now();
    let later = (now + chrono::Duration::minutes(10)).to_rfc3339();

    for (kind, target, expires) in [(SHUTDOWN_NOW, None, None), (RESUME, Some("agent-1"), Some(later.as_str()))] {
        let v = compose(&a.pen, kind, "a test command", target, expires, now).await.expect("compose");
        assert_eq!(v["command_type"], kind);
        assert_eq!(v["signer_key_id"], a.pen.iss());
        assert_eq!(v["expires_at"].is_null(), expires.is_none());
        if let Some(e) = v["expires_at"].as_str() {
            assert!(e.ends_with('Z') && !e.contains('.'), "whole seconds, Z: {e}");
        }
        let sig = base64::engine::general_purpose::STANDARD.decode(v["signature"].as_str().unwrap()).unwrap();
        assert_eq!(sig.len(), 3373);
        let cmd = rebuilt(&v);
        verify_domain_composite_via_directory(dir.as_ref(), SigningDomain::EmergencyShutdown, &cmd.signed_bytes(), a.pen.iss(), &sig, now_ms())
            .await
            .expect("the command verifies under the owner's live key");
        // A stop's signature is not a resume's, and the reverse.
        let mut flipped = cmd.clone();
        flipped.command_type = if kind == RESUME { SHUTDOWN_NOW } else { RESUME }.into();
        assert!(
            verify_domain_composite_via_directory(dir.as_ref(), SigningDomain::EmergencyShutdown, &flipped.signed_bytes(), a.pen.iss(), &sig, now_ms())
                .await
                .is_err(),
            "the other command type does not verify under this signature"
        );
        let mut other = cmd.clone();
        other.reason = "another reason".into();
        assert!(
            verify_domain_composite_via_directory(dir.as_ref(), SigningDomain::EmergencyShutdown, &other.signed_bytes(), a.pen.iss(), &sig, now_ms())
                .await
                .is_err(),
            "a changed reason does not verify"
        );
    }

    // A stop with no reason takes the default, and no two commands composed
    // here carry the same second (CC 7.5.5: accepted only if issued later).
    let one = compose(&a.pen, SHUTDOWN_NOW, "  ", None, None, now).await.expect("a stop needs no reason");
    assert_eq!(one["reason"], "owner stops the agent");
    let two = compose(&a.pen, RESUME, "", Some("urn:x"), None, now).await.expect("resume");
    assert!(two["issued_at"].as_str() > one["issued_at"].as_str(), "{one} then {two}");
    let e = compose(&a.pen, "OTHER", " ", None, None, now).await.expect_err("no reason");
    assert_eq!(e.0, "emergency.compose.reason_required");
    let e = compose(&a.pen, RESUME, "r", None, Some("2020-01-01T00:00:00Z"), now).await.expect_err("past");
    assert_eq!(e.0, "emergency.compose.bad_expires_at");
    let _ = std::fs::remove_dir_all(&a.home);
}
