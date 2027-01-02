//! **What a caller and the node say to each other about a call to a service
//! outside the mesh** (CC 3.1.9.4, CC 2.7.11).
//!
//! An adapter is a unit the NODE runs to ask such a service: a model, a search
//! service, a web site. It holds no key. The node checks the call, opens the
//! secrets at the moment of sending, makes the call, and signs with its own key
//! what came back. Whoever wants something asked (an agent's brain in the
//! node's process, the Python agent, the app) says so through [`Door::ask`] and
//! gets a [`Answer`] or a [`Refusal`].
//!
//! Who does what:
//!
//! | | the caller | the node |
//! |---|---|---|
//! | the call and its arguments | writes them | reads them, each secret still a reference |
//! | the fingerprint ([`Call::fingerprint`]) | names the one its review passed | computes it again and compares |
//! | the review of the four faculties, the decision to dispatch | an agent's own | asks for its fingerprint, never for its content |
//! | the halt, the switch, the capabilities | | reads them before every request |
//! | a secret's value | never sees it | opens it at the send |
//! | the row that says what was answered | gets its id | drafts, signs, puts it, reads it back |
//!
//! Plain data and one trait. No node is in this crate, so a brain can be built
//! and tested against a stand-in.

mod answer;
mod call;
mod model;
mod unit;

pub use answer::{reason, Answer, BytesOf, Capture, Kind, Refusal, Row, Status, Unsigned, Whose};
pub use call::{manifest, Ask, Asker, Call, Digest, Purpose, Unrepresentable, CALL_ARGUMENT_UNREPRESENTABLE, TOOL};
pub use model::{form_in_words, Content, Form, Message, ModelAnswer, ModelAsk, Part, Role, Sent, Usage, MODEL_TOOL};
pub use unit::{Capability, ToolInfo, UnitInfo};

/// The node's door for calls to services outside the mesh.
#[async_trait::async_trait]
pub trait Door: Send + Sync {
    /// Make one call. It returns when the service has answered, when the time
    /// the ask names is over, or at once with a refusal.
    async fn ask(&self, ask: Ask) -> Result<Answer, Refusal>;

    /// The adapters this node runs, and the tools they offer.
    async fn units(&self) -> Vec<UnitInfo>;

    /// Ask a model ([`MODEL_TOOL`]) and read its answer.
    async fn model(&self, ask: &ModelAsk, asker: Asker, patience_ms: u64) -> Result<(ModelAnswer, Vec<Capture>), Refusal> {
        let answer = self.ask(Ask { call: ask.call(), asker, patience_ms: Some(patience_ms) }).await?;
        let said = serde_json::from_value(answer.said).map_err(|e| Refusal {
            whose: Whose::Service,
            reason: "units.model_answer_unreadable".to_owned(),
            text: "The model's answer could not be read.".to_owned(),
            detail: Some(e.to_string()),
            retry_after_ms: None,
            captures: answer.captures.clone(),
        })?;
        Ok((said, answer.captures))
    }
}
