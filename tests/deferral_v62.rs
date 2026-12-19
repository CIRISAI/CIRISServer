//! 0.6 rev 10: an agent's deferral on persist 62's drafts, one node.
//!
//! The agent (this engine's key) writes `deferral:request:v1`; the Wise
//! Authority (the node's owner, their own key) answers
//! `deferral:response:approved:v1` with an `amendment_digest`; the agent writes
//! `identity_amendment:v1` citing it, then a second link naming the first under
//! `refs.prev`. Each row is read back with persist's `ask::reads::deferrals_of`
//! and its members with `agent_deferral::deferral_rows`. No authorisation
//! verdict is asked of the server (the kernel's).
//!
//! `cargo test --test deferral_v62 -- --nocapture --test-threads=1`

mod rooms_support;

use ciris_server::agent_deferral as d;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_approved_response_amendment_read_back() {
    let a = rooms_support::node("defer", 0x5d, None).await;
    a.claimed.as_ref().expect("the node is claimed");
    let reason = "11".repeat(32);
    let amendment = "ab".repeat(32);

    let req = d::emit_deferral_request(&a.engine, "deferral-1", &reason, None)
        .await
        .unwrap_or_else(|e| panic!("request: {e}"));
    println!("request {req}");
    let resp = d::sign_deferral_response(&a.engine, &a.pen, &req, true, Some(&amendment))
        .await
        .unwrap_or_else(|e| panic!("approved response (the owner's own key): {e}"));
    println!("response {resp}");
    let am1 = d::emit_identity_amendment(&a.engine, &amendment, &resp, None)
        .await
        .unwrap_or_else(|e| panic!("amendment (base link): {e}"));
    let am2 = d::emit_identity_amendment(&a.engine, &amendment, &resp, Some(&am1))
        .await
        .unwrap_or_else(|e| panic!("amendment (second link): {e}"));
    println!("amendments {am1} {am2}");

    // A rejection carries no digest; a digest that is not hex64 is bad input.
    let bad = d::sign_deferral_response(&a.engine, &a.pen, &req, false, Some(&amendment)).await;
    assert!(matches!(bad, Err(d::AgentRowError::BadInput(_))), "{bad:?}");
    let bad = d::emit_deferral_request(&a.engine, "deferral-2", "not-hex", None).await;
    assert!(matches!(bad, Err(d::AgentRowError::BadInput(_))), "{bad:?}");
    // A response to a row that is not a request.
    let bad = d::sign_deferral_response(&a.engine, &a.pen, &resp, true, None).await;
    assert!(matches!(bad, Err(d::AgentRowError::UnknownDeferral(_))), "{bad:?}");

    let of = d::deferrals_of(&a.engine, None).await.expect("deferrals_of");
    println!("deferrals_of: {of}");
    assert_eq!(of["requests"], serde_json::json!([req]), "{of}");
    assert_eq!(of["responses"], serde_json::json!([resp]), "{of}");
    let ams: Vec<String> = serde_json::from_value(of["amendments"].clone()).unwrap();
    assert_eq!(ams.len(), 2, "{of}");
    assert!(ams.contains(&am1) && ams.contains(&am2), "{of}");

    let rows = d::deferral_rows(&a.engine, &[req.clone(), resp.clone(), am1.clone(), am2.clone(), "00".repeat(32)])
        .await
        .expect("deferral_rows");
    for r in &rows {
        println!("{r}");
    }
    let agent = of["agent"].as_str().unwrap();
    assert_eq!(rows[0]["dimension"], d::DEFERRAL_REQUEST);
    assert_eq!(rows[0]["sub"], agent);
    assert_eq!(rows[0]["deferral_id"], "deferral-1");
    assert_eq!(rows[0]["reason_digest"], reason);
    assert_eq!(rows[1]["dimension"], d::DEFERRAL_APPROVED);
    assert_eq!(rows[1]["sub"], agent, "the response is about the agent");
    assert_eq!(rows[1]["iss"], a.pen.iss(), "the response is the owner's own row");
    assert_eq!(rows[1]["answers"], req.as_str());
    assert_eq!(rows[1]["amendment_digest"], amendment, "byte for byte");
    assert_eq!(rows[2]["dimension"], d::IDENTITY_AMENDMENT);
    assert_eq!(rows[2]["cites"], serde_json::json!([resp]));
    assert_eq!(rows[2]["prev"], serde_json::Value::Null, "the base link names no prev");
    assert_eq!(rows[2]["amendment_digest"], amendment);
    assert_eq!(rows[3]["prev"], am1.as_str());
    assert_eq!(rows[4], serde_json::Value::Null);
    let _ = std::fs::remove_dir_all(&a.home);
}

/// `amendment_digest` takes bare lowercase hex SHA-256, exactly as
/// `reason_digest` does: a `sha256:` prefix, upper case, a short string and an
/// empty one are bad input, on the response and on the amendment. (`None` is a
/// rejection's shape on the response, and a Python `None` for the amendment's
/// required `amendment_digest` is refused by the binding before Rust; the
/// smoke checks that.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn amendment_digest_is_bare_lowercase_hex_like_reason_digest() {
    let a = rooms_support::node("defhex", 0x5e, None).await;
    a.claimed.as_ref().expect("the node is claimed");
    let good = "cd".repeat(32);
    let bads = [
        format!("sha256:{good}"),
        format!("SHA256:{good}"),
        good.to_uppercase(),
        good[..62].to_owned(),
        String::new(),
    ];
    for bad in &bads {
        let r = d::emit_deferral_request(&a.engine, "deferral-hex", bad, None).await;
        assert!(matches!(r, Err(d::AgentRowError::BadInput(_))), "reason_digest {bad:?}: {r:?}");
    }
    let req = d::emit_deferral_request(&a.engine, "deferral-hex", &good, None).await.expect("request");
    for bad in &bads {
        let r = d::sign_deferral_response(&a.engine, &a.pen, &req, true, Some(bad)).await;
        assert!(matches!(r, Err(d::AgentRowError::BadInput(_))), "response amendment_digest {bad:?}: {r:?}");
    }
    let resp = d::sign_deferral_response(&a.engine, &a.pen, &req, true, Some(&good)).await.expect("response");
    for bad in &bads {
        let r = d::emit_identity_amendment(&a.engine, bad, &resp, None).await;
        assert!(matches!(r, Err(d::AgentRowError::BadInput(_))), "amendment_digest {bad:?}: {r:?}");
    }
    // A template base is not a row (RATCHET 12-05, run 47555131980): the
    // first amendment over a template names the base LINK row as prev (CC
    // 2.7.11); `template:<sha>` is refused, well formed or not, because a
    // prev-less row would read as a base link.
    let whole = format!("template:{}", "2f94475dc68346a74b5619dd6b6aef2209dc53c66f4861f2d4e426646a47e0fc");
    for bad in ["template:", "template:xyz", whole.as_str()] {
        let r = d::emit_identity_amendment(&a.engine, &good, &resp, Some(bad)).await;
        assert!(matches!(r, Err(d::AgentRowError::BadInput(_))), "prev {bad:?}: {r:?}");
    }
    // The base link, then an amendment that follows it.
    let base = d::emit_identity_amendment(&a.engine, &good, &resp, None).await.expect("the base link");
    d::emit_identity_amendment(&a.engine, &good, &resp, Some(&base)).await.expect("an amendment follows the base link");
    let _ = std::fs::remove_dir_all(&a.home);
}
