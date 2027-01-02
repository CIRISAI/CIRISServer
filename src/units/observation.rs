//! The node's signed word for what a service answered:
//! `observation:result:{kind}:v1` (CC 3.1.9.4).
//!
//! An adapter holds no key, so the NODE signs: on a home that also keeps an
//! agent, the node's own key and never the agent's. The row states digests and
//! sizes, no question and no answer, and it is placed at `self`: to place it
//! wider is the owner's act, and nothing here does it.

use anyhow::{anyhow, bail, ensure, Result};
use ciris_persist::ask::produce::{result_observation, BindingScope, BytesDescriptor, ResultObservation};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::ingest::StatementOutcome;
use ciris_persist::prelude::Engine;
use ciris_units::{BytesOf, Capture};
use ciris_verify_core::cde::digest_value;

use crate::graph_config::{node_pen, plane_engine};

/// Sign what `seen` says came back, put the row and read it back. Answers its id.
///
/// # Errors
/// The signer, the producer or the store would not, or the row does not read
/// back: a row that was kept and does not read is not one to name.
pub(super) async fn sign(engine: &Engine, seen: &Capture, answered: &BytesOf) -> Result<String> {
    // Persist's later lines refuse what this refuses.
    let named = (1..=2048).contains(&seen.endpoint.len()) && !seen.endpoint.contains('?');
    ensure!(named, "the endpoint is no name of one");
    let node = plane_engine(engine)?;
    let pen = node_pen(&node).await?;
    let owner = node.trace_owner_heads(&pen.iss).await.map_err(|e| anyhow!("this node's owner binding: {e}"))?;
    let of = |b: &BytesOf| (b.digest.0, b.size);
    let ((asked, asked_size), (answered, answered_size)) = (of(&seen.request), of(answered));
    let draft = result_observation(
        &pen,
        &ResultObservation {
            kind: seen.kind.word(),
            call: &seen.call.0,
            unit: &seen.unit.0,
            endpoint: &seen.endpoint,
            request: BytesDescriptor { digest: &asked, size: asked_size },
            response: BytesDescriptor { digest: &answered, size: answered_size },
            status: seen.status.word(),
            further_evidence: &[],
            asserted_at_ms: seen.at_ms,
            at: BindingScope::SelfScope,
            head: owner.head.as_ref().map(|h| &h.0),
            replaces: None,
        },
    )
    .map_err(|e| anyhow!("draft: {e}"))?;
    let statement = node.sign_draft(&draft).await.map_err(|e| anyhow!("sign: {e}"))?;
    let kept = node.put_edition2_statement(&statement, None).await.map_err(|e| anyhow!("put: {e}"))?;
    let StatementOutcome::Row { row_id, .. } = kept else { bail!("the store kept it as no row of its own: {kept:?}") };
    let held = engine.federation_directory().edition2_voices(&row_id).await.map_err(|e| anyhow!("read back: {e}"))?;
    let call = digest_value(&seen.call.0);
    let reads = held
        .iter()
        .filter_map(|s| decode_statement(s).ok())
        .any(|r| r.iss == pen.iss && r.payload.get_text("call") == Some(&call));
    ensure!(reads, "row {} does not read back", row_id.hex());
    Ok(row_id.hex())
}
