//! **The ceremony's plan** (0.7.7, CIRISServer#1045, #1051): the small file
//! the holders and the owner agree before a sitting, and the check of every
//! pipeline-grant draft against it.
//!
//! On 2026-12-20 the grant-draft route drafted whatever it was asked for,
//! always with the bare `infra:attest` scope, and what each draft had to say
//! lived in a runbook. Now the route takes the plan beside the request: the
//! pipeline must be one the plan names, the project and the scope are the
//! plan's for that pipeline (a request that states another is refused), the
//! scope must be a pipeline scope (persist's `PIPELINE_GRANT_SCOPES`, CC
//! 3.1.2.1), and where the plan names the bundle the grants name or the node
//! that keeps the rows, they must be this node's. The draft that comes back is
//! read again and compared with the plan member by member, and the answer
//! shows the plan's value beside the draft's, so a holder signs only what was
//! agreed.
//!
//! ```json
//! {
//!   "name": "pipelines-2027-01",
//!   "scope": "infra:attest",
//!   "bundle": "<object id, hex>",
//!   "keeper": "<identity reference of the node that keeps the rows>",
//!   "pipelines": [
//!     { "pipeline": "<identity reference>", "project": "ciris-verify",
//!       "scope": "infra:attest:provenance:build_manifest" }
//!   ]
//! }
//! ```
//!
//! `scope` on a pipeline overrides the plan's; one of the two is required.
//! `name`, `bundle` and `keeper` are optional. The plan's digest (SHA-256 of
//! its members in key order, compact JSON) is answered with every draft, so
//! each signer can compare it with the digest agreed out of band.

use std::collections::BTreeMap;

use ciris_persist::ask::produce::PIPELINE_GRANT_SCOPES;
use ciris_persist::federation::edition2::emit::Draft;
use ciris_persist::federation::edition2::names::{names_of, single};
use ciris_verify_core::cde::{self, Value};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

/// One pipeline the plan approves.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedPipeline {
    /// The pipeline key's identity reference.
    pub pipeline: String,
    /// The one project it builds.
    pub project: String,
    /// Its scope, where it differs from the plan's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

/// The agreed plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    /// A name for people; not checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The scope every pipeline is granted unless it names its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// The bundle the grants name (`refs.head`), hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<String>,
    /// The node that keeps the rows (its identity reference).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keeper: Option<String>,
    /// The pipelines.
    pub pipelines: Vec<PlannedPipeline>,
}

/// Why a request or a draft does not match the plan. Each maps to one
/// refusal id in [`crate::ceremony_pipeline`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanRefusal {
    /// The plan itself does not read (`ceremony.plan_invalid`).
    Invalid(String),
    /// The request asks for something the plan does not say
    /// (`ceremony.not_in_plan`).
    NotInPlan(String),
    /// A scope that is no pipeline scope (`ceremony.scope_not_pipeline`).
    ScopeNotPipeline(String),
    /// The plan names another bundle or keeper than this node's
    /// (`ceremony.plan_not_this_node`).
    NotThisNode(String),
    /// The draft built does not say what the plan says
    /// (`ceremony.draft_off_plan`); a defect, never a holder's error.
    DraftOffPlan(String),
}

impl std::fmt::Display for PlanRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(m) | Self::NotInPlan(m) | Self::ScopeNotPipeline(m) | Self::NotThisNode(m) | Self::DraftOffPlan(m) => {
                f.write_str(m)
            },
        }
    }
}

/// What one grant draft must say, taken from the plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantTerms {
    /// The pipeline key.
    pub pipeline: String,
    /// Its project.
    pub project: String,
    /// Its scope (a pipeline scope).
    pub scope: String,
}

/// Is `scope` one of the scopes a pipeline's grant may hold?
#[must_use]
pub fn is_pipeline_scope(scope: &str) -> bool {
    PIPELINE_GRANT_SCOPES.contains(&scope)
}

impl Plan {
    /// Read a plan and check it stands on its own: at least one pipeline,
    /// no pipeline twice, every scope a pipeline scope, a bundle of 32 bytes.
    ///
    /// # Errors
    /// [`PlanRefusal::Invalid`] or [`PlanRefusal::ScopeNotPipeline`].
    pub fn read(v: &serde_json::Value) -> Result<Self, PlanRefusal> {
        let p: Self = serde_json::from_value(v.clone()).map_err(|e| PlanRefusal::Invalid(format!("the plan: {e}")))?;
        if p.pipelines.is_empty() {
            return Err(PlanRefusal::Invalid("the plan names no pipeline".into()));
        }
        let mut seen = std::collections::BTreeSet::new();
        for (i, x) in p.pipelines.iter().enumerate() {
            if x.pipeline.trim().is_empty() || x.project.trim().is_empty() {
                return Err(PlanRefusal::Invalid(format!("pipelines[{i}]: a pipeline and a project")));
            }
            if !seen.insert(x.pipeline.trim()) {
                return Err(PlanRefusal::Invalid(format!("pipelines[{i}]: {} is named twice", x.pipeline.trim())));
            }
            let scope = x.scope.as_deref().or(p.scope.as_deref()).ok_or_else(|| {
                PlanRefusal::Invalid(format!("pipelines[{i}]: no scope, and the plan names none"))
            })?;
            if !is_pipeline_scope(scope.trim()) {
                return Err(PlanRefusal::ScopeNotPipeline(format!(
                    "pipelines[{i}]: {scope:?} is no pipeline scope ({PIPELINE_GRANT_SCOPES:?})"
                )));
            }
        }
        if let Some(b) = &p.bundle {
            if hex::decode(b.trim()).map_or(true, |d| d.len() != 32) {
                return Err(PlanRefusal::Invalid("bundle: 32 bytes of hex".into()));
            }
        }
        Ok(p)
    }

    /// The plan's digest: SHA-256 over its members in key order, compact
    /// JSON, hex. Two machines that read the same plan answer the same.
    #[must_use]
    pub fn digest(&self) -> String {
        let v = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        hex::encode(Sha256::digest(canonical(&v).as_bytes()))
    }

    /// The terms of the grant for `pipeline`, where the request may restate
    /// the project and the scope but never change them.
    ///
    /// # Errors
    /// [`PlanRefusal::NotInPlan`] for a pipeline the plan does not name, or a
    /// project or scope other than the plan's; [`PlanRefusal::ScopeNotPipeline`].
    pub fn grant_terms(&self, pipeline: &str, project: Option<&str>, scope: Option<&str>) -> Result<GrantTerms, PlanRefusal> {
        let pipeline = pipeline.trim();
        let x = self
            .pipelines
            .iter()
            .find(|x| x.pipeline.trim() == pipeline)
            .ok_or_else(|| PlanRefusal::NotInPlan(format!("the plan names no pipeline {pipeline}")))?;
        let plan_scope = x.scope.as_deref().or(self.scope.as_deref()).unwrap_or_default().trim().to_owned();
        if let Some(p) = project.map(str::trim).filter(|p| !p.is_empty()) {
            if p != x.project.trim() {
                return Err(PlanRefusal::NotInPlan(format!(
                    "project {p:?}: the plan grants {pipeline} for {:?} only",
                    x.project.trim()
                )));
            }
        }
        if let Some(s) = scope.map(str::trim).filter(|s| !s.is_empty()) {
            if !is_pipeline_scope(s) {
                return Err(PlanRefusal::ScopeNotPipeline(format!("{s:?} is no pipeline scope ({PIPELINE_GRANT_SCOPES:?})")));
            }
            if s != plan_scope {
                return Err(PlanRefusal::NotInPlan(format!("scope {s:?}: the plan grants {pipeline} {plan_scope:?}")));
            }
        }
        if !is_pipeline_scope(&plan_scope) {
            return Err(PlanRefusal::ScopeNotPipeline(format!("{plan_scope:?} is no pipeline scope")));
        }
        Ok(GrantTerms { pipeline: pipeline.to_owned(), project: x.project.trim().to_owned(), scope: plan_scope })
    }

    /// Where the plan names the bundle or the keeper, they must be this
    /// node's: the bundle in force for its reader, its own identity.
    ///
    /// # Errors
    /// [`PlanRefusal::NotThisNode`].
    pub fn check_node(&self, bundle_in_force: Option<&[u8; 32]>, this_node: Option<&str>) -> Result<(), PlanRefusal> {
        if let Some(b) = &self.bundle {
            let want = b.trim().to_ascii_lowercase();
            match bundle_in_force {
                Some(have) if hex::encode(have) == want => {},
                Some(have) => {
                    return Err(PlanRefusal::NotThisNode(format!(
                        "the plan names bundle {want}; the bundle in force on this node is {}",
                        hex::encode(have)
                    )))
                },
                None => return Err(PlanRefusal::NotThisNode("the plan names a bundle and this node has none in force".into())),
            }
        }
        if let (Some(k), Some(node)) = (&self.keeper, this_node) {
            if k.trim() != node {
                return Err(PlanRefusal::NotThisNode(format!("the plan's rows are kept on {}, not on this node ({node})", k.trim())));
            }
        }
        Ok(())
    }
}

/// What a pipeline grant draft says, read back from its bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftedGrant {
    /// The row's `sub`: the pipeline key.
    pub pipeline: String,
    /// The signer (`iss`).
    pub holder: String,
    /// `scope`.
    pub scope: Vec<String>,
    /// `projects`.
    pub projects: Vec<String>,
    /// `refs.head`, hex.
    pub bundle: Option<String>,
}

/// Read a grant draft's members from its protected header and payload.
///
/// # Errors
/// A header or payload that does not decode.
pub fn read_grant_draft(d: &Draft) -> Result<DraftedGrant, String> {
    let h = cde::decode(&d.protected).map_err(|e| format!("the draft's header: {e:?}"))?;
    let p = cde::decode(&d.payload).map_err(|e| format!("the draft's payload: {e:?}"))?;
    let cwt = h.get_int(15).ok_or("the draft's header has no CWT claims")?;
    let text = |v: Option<&Value>| v.and_then(Value::as_text).map(str::to_owned).unwrap_or_default();
    let texts = |k: &str| -> Vec<String> {
        p.get_text(k)
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_text).map(str::to_owned).collect())
            .unwrap_or_default()
    };
    let bundle = names_of(&p).ok().and_then(|n| single(&n, "head")).map(|r| hex::encode(r.0));
    Ok(DraftedGrant {
        pipeline: text(cwt.get_int(2)),
        holder: text(cwt.get_int(1)),
        scope: texts("scope"),
        projects: texts("projects"),
        bundle,
    })
}

/// Compare a built grant draft with the plan's terms, member by member. The
/// answer lists the plan's value beside the draft's for every member; any
/// difference is a refusal (the draft is never shown as agreed).
///
/// # Errors
/// [`PlanRefusal::DraftOffPlan`] naming the first member that differs.
pub fn compare_grant(plan: &Plan, terms: &GrantTerms, d: &Draft) -> Result<serde_json::Value, PlanRefusal> {
    let got = read_grant_draft(d).map_err(PlanRefusal::DraftOffPlan)?;
    let mut rows = Vec::new();
    let mut off = None;
    let mut row = |member: &str, planned: serde_json::Value, drafted: serde_json::Value| {
        let same = planned.is_null() || planned == drafted;
        if !same && off.is_none() {
            off = Some(format!("{member}: the plan says {planned}, the draft says {drafted}"));
        }
        rows.push(json!({ "member": member, "plan": planned, "draft": drafted, "same": same }));
    };
    row("pipeline", json!(terms.pipeline), json!(got.pipeline));
    row("project", json!([terms.project]), json!(got.projects));
    row("scope", json!([terms.scope]), json!(got.scope));
    row(
        "bundle",
        plan.bundle.as_ref().map_or(serde_json::Value::Null, |b| json!(b.trim().to_ascii_lowercase())),
        json!(got.bundle),
    );
    match off {
        Some(m) => Err(PlanRefusal::DraftOffPlan(m)),
        None => Ok(serde_json::Value::Array(rows)),
    }
}

/// A JSON value with every object's members in key order, compact.
fn canonical(v: &serde_json::Value) -> String {
    fn sort(v: &serde_json::Value) -> serde_json::Value {
        match v {
            serde_json::Value::Object(m) => {
                let sorted: BTreeMap<&String, serde_json::Value> = m.iter().map(|(k, x)| (k, sort(x))).collect();
                serde_json::to_value(sorted).unwrap_or(serde_json::Value::Null)
            },
            serde_json::Value::Array(a) => serde_json::Value::Array(a.iter().map(sort).collect()),
            other => other.clone(),
        }
    }
    sort(v).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIPE: &str = "urn:ietf:params:oauth:ckt:sha-256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn plan() -> Plan {
        Plan::read(&json!({
            "scope": "infra:attest",
            "pipelines": [
                { "pipeline": PIPE, "project": "ciris-verify" },
                { "pipeline": "other", "project": "ciris-agent", "scope": "infra:attest:provenance:build_manifest" },
            ],
        }))
        .unwrap()
    }

    #[test]
    fn a_plan_names_the_terms_of_each_grant() {
        let p = plan();
        assert_eq!(
            p.grant_terms(PIPE, None, None).unwrap(),
            GrantTerms { pipeline: PIPE.into(), project: "ciris-verify".into(), scope: "infra:attest".into() }
        );
        // A pipeline's own scope overrides the plan's.
        assert_eq!(p.grant_terms("other", Some("ciris-agent"), None).unwrap().scope, "infra:attest:provenance:build_manifest");
    }

    #[test]
    fn anything_the_plan_does_not_say_is_refused() {
        let p = plan();
        assert!(matches!(p.grant_terms("stranger", None, None), Err(PlanRefusal::NotInPlan(_))));
        assert!(matches!(p.grant_terms(PIPE, Some("ciris-agent"), None), Err(PlanRefusal::NotInPlan(_))));
        assert!(matches!(
            p.grant_terms(PIPE, None, Some("infra:attest:provenance:build_manifest")),
            Err(PlanRefusal::NotInPlan(_))
        ));
        assert!(matches!(p.grant_terms(PIPE, None, Some("infra:*")), Err(PlanRefusal::ScopeNotPipeline(_))));
    }

    #[test]
    fn a_plan_with_a_scope_outside_the_pipeline_scopes_does_not_read() {
        let bad = json!({ "scope": "infra:*", "pipelines": [{ "pipeline": PIPE, "project": "x" }] });
        assert!(matches!(Plan::read(&bad), Err(PlanRefusal::ScopeNotPipeline(_))));
        let none = json!({ "pipelines": [{ "pipeline": PIPE, "project": "x" }] });
        assert!(matches!(Plan::read(&none), Err(PlanRefusal::Invalid(_))));
        let twice = json!({ "scope": "infra:attest", "pipelines": [{ "pipeline": PIPE, "project": "x" }, { "pipeline": PIPE, "project": "y" }] });
        assert!(matches!(Plan::read(&twice), Err(PlanRefusal::Invalid(_))));
        assert!(matches!(Plan::read(&json!({ "pipelines": [] })), Err(PlanRefusal::Invalid(_))));
    }

    #[test]
    fn the_digest_does_not_depend_on_member_order() {
        let a = Plan::read(&json!({ "scope": "infra:attest", "pipelines": [{ "pipeline": PIPE, "project": "x" }] })).unwrap();
        let b = Plan::read(&json!({ "pipelines": [{ "project": "x", "pipeline": PIPE }], "scope": "infra:attest" })).unwrap();
        assert_eq!(a.digest(), b.digest());
        assert_eq!(a.digest().len(), 64);
    }

    #[test]
    fn a_plan_names_this_nodes_bundle_and_keeper_or_is_refused() {
        let mut p = plan();
        p.bundle = Some(hex::encode([7u8; 32]));
        p.keeper = Some("node-a".into());
        assert!(p.check_node(Some(&[7u8; 32]), Some("node-a")).is_ok());
        assert!(matches!(p.check_node(Some(&[8u8; 32]), Some("node-a")), Err(PlanRefusal::NotThisNode(_))));
        assert!(matches!(p.check_node(None, Some("node-a")), Err(PlanRefusal::NotThisNode(_))));
        assert!(matches!(p.check_node(Some(&[7u8; 32]), Some("node-b")), Err(PlanRefusal::NotThisNode(_))));
    }

    #[test]
    fn a_grant_draft_is_read_back_and_compared_with_the_plan() {
        use ciris_persist::ask::produce::{pipeline_grant, Pen};
        let holder = Pen { kid: [1u8; 32], iss: ciris_verify_core::edition2::identity_ref(&[1u8; 32]) };
        let p = plan();
        let terms = p.grant_terms(PIPE, None, None).unwrap();
        let d = pipeline_grant(&holder, PIPE, &["infra:attest"], &["ciris-verify"], &[9u8; 32], 1_000).unwrap();
        let rows = compare_grant(&p, &terms, &d).unwrap();
        assert_eq!(rows.as_array().map(Vec::len), Some(4), "{rows}");
        assert!(rows.as_array().unwrap().iter().all(|r| r["same"] == true), "{rows}");
        // A draft for another project is never shown as agreed.
        let off = pipeline_grant(&holder, PIPE, &["infra:attest"], &["ciris-agent"], &[9u8; 32], 1_000).unwrap();
        assert!(matches!(compare_grant(&p, &terms, &off), Err(PlanRefusal::DraftOffPlan(_))));
        // Nor one naming another bundle than the plan's.
        let mut with_bundle = p.clone();
        with_bundle.bundle = Some(hex::encode([8u8; 32]));
        assert!(matches!(compare_grant(&with_bundle, &terms, &d), Err(PlanRefusal::DraftOffPlan(_))));
    }
}
