//! **The adapters this node runs, and the one door to them** (CC 3.1.9.4,
//! CC 2.7.11).
//!
//! An adapter asks a service outside the mesh: a model, a search service, a web
//! site. The Constitution makes it a unit the NODE runs, which "holds no key, and
//! the node's key signs for it". So whoever wants something asked (an agent's
//! brain, the app, the node itself) comes to [`NodeDoor`], and the door
//!
//! 1. finds the adapter and reads whether its owner has it switched on;
//! 2. compares the call with the one the agent's review passed;
//! 3. lets the adapter ask, through [`Outside`] alone: the halt is read before
//!    each request, and a secret is opened only after that;
//! 4. signs, with the node's key, one row for each answer that came.
//!
//! The question and the answer are kept nowhere. The row holds their digests.
//!
//! What the owner sets, each a row of the config plane ([`crate::graph_config`]):
//!
//! | key | says | where nothing is set |
//! |---|---|---|
//! | `units.on.{unit}` | whether the adapter runs | it does |
//! | `units.sign.{kind}` | whether answers of this kind (`llm`, `search`, `http`) get a row | they do |
//! | `units.{unit}.{name}` | what is set for the adapter itself: a model, a service of one's own | |
//!
//! **A new adapter** is a folder `src/units/{id}/` with a [`Unit`] in it, a line
//! in [`built_in`], and its manifest (`python3 tools/gen_units.py`). The digest
//! that names it in every row is that of its folder, so tests and fixtures stand
//! outside it: another test makes no other adapter.
//!
//! An adapter that is NOT of this build is code from outside. This node runs
//! none; the agent does, where the owner let it in ([`admission`]).

use std::collections::BTreeMap;
use std::time::Duration;

use ciris_units::{Digest, Kind, Refusal, ToolInfo};
use reqwest::Url;
use serde_json::{Map, Value};

mod admission;
mod door;
mod http;
mod log;
mod model;
mod observation;
mod routes;
mod search;
mod secrets;

pub use admission::{admissions, admitted_rows, AdmittedRow};
pub use door::{current, NodeDoor};
pub use routes::router;

use door::Outside;

/// This node runs adapters itself and answers under `/v1/units`
/// (`GET /v1/node/capabilities`, `features`).
pub const FEATURE: &str = "node:units";

/// The reason of a refusal because nobody could say whether a halt stands.
const HALT_UNKNOWN: &str = "units.halt_unknown";
/// The reason of a refusal because the arguments of a call do not read.
const ARGUMENTS_UNREADABLE: &str = "units.arguments_unreadable";
/// The reasons of a refusal because nothing here has the name that was asked for.
const NO_SUCH_UNIT: &str = "units.no_such_unit";
const NO_SUCH_TOOL: &str = "units.no_such_tool";
/// The reason of a refusal because a setting is not one.
const SETTING_REFUSED: &str = "units.setting_refused";

/// What an adapter is.
struct About {
    id: &'static str,
    /// For a person: what it does, and what leaves this device when it is used.
    what: &'static str,
    sends: &'static str,
    kind: Kind,
    /// The digest of its manifest, which names it in every row.
    digest: Digest,
    tools: Vec<ToolInfo>,
    /// The time a call may take where its asker names none.
    patience: Duration,
}

/// One adapter of this build.
#[async_trait::async_trait]
trait Unit: Send + Sync {
    /// What it is.
    fn about(&self) -> &About;

    /// Whether the owner can set `value` under `name`, and the address the
    /// secret kept beside it is for.
    ///
    /// # Errors
    /// Why not, for a person.
    fn setting(&self, name: &str, value: &Value) -> Result<Option<Url>, String>;

    /// Answer one call.
    ///
    /// # Errors
    /// The refusal. What was asked until then is signed for all the same.
    async fn run(&self, given: &Given<'_>, out: &Outside<'_>) -> Result<Value, Refusal>;
}

/// What an adapter is given for one call.
struct Given<'a> {
    arguments: &'a Map<String, Value>,
    /// What the owner has set for it, by name.
    settings: &'a BTreeMap<String, Value>,
    /// What names the piece of work this is part of, for a service that bills by
    /// it: the task of an agent, or the one call of a person. An agent that
    /// names no task has none.
    work: Option<&'a str>,
}

/// The adapters of this build.
fn built_in() -> Vec<Box<dyn Unit>> {
    vec![Box::new(model::Model::new()), Box::new(search::Search::new())]
}
