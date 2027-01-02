//! What an adapter is, as the node lists it.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::answer::Kind;
use crate::call::Digest;

/// What a unit may do (CC 2.7.11). The set is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// Compute.
    Compute,
    /// Read what the node holds.
    Read,
    /// Send something out.
    NetSend,
    /// Hand a unit to another host.
    Submit,
    /// Have something signed.
    Sign,
    /// Write to the store.
    StoreWrite,
    /// Move something in the world.
    Actuate,
}

impl Capability {
    /// An effect: what a halt stops, and what one person's word admits on that
    /// person's own host alone.
    #[must_use]
    pub fn is_effect(self) -> bool {
        !matches!(self, Self::Compute | Self::Read)
    }
}

/// One adapter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitInfo {
    /// Its name.
    pub id: String,
    /// What it does, for a person.
    pub what: String,
    /// What leaves this device when it is used, for a person.
    pub sends: String,
    /// The kind of service it asks.
    pub kind: Kind,
    /// The digest that names it: SHA-256 over its manifest ([`crate::manifest`]).
    pub digest: Digest,
    /// Whether a signed record of this node's build names it, as far as the
    /// node has checked its own files. Phones and builds made by hand have no
    /// record.
    pub recorded: bool,
    /// What it may do.
    pub capabilities: Vec<Capability>,
    /// Whether it is switched on.
    pub on: bool,
    /// The tools it offers.
    pub tools: Vec<ToolInfo>,
    /// What the owner has set for it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub settings: Vec<Setting>,
}

/// Something the owner has set for an adapter: one of their models, their own
/// search service.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Setting {
    /// Its name.
    pub name: String,
    /// What was set.
    pub value: Value,
    /// The one place the secret kept with it may go (scheme, host and port),
    /// where there is a secret. Its value is never told.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_for: Option<String>,
}

/// A tool, as whoever chooses among them reads it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolInfo {
    /// The name it is called by.
    pub name: String,
    /// What it does.
    pub what: String,
    /// When to use it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<String>,
    /// JSON Schema of its arguments.
    pub arguments: Value,
    /// The arguments with which an agent asks it before it thinks, where it may
    /// be asked so ([`crate::Purpose::Context`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<Map<String, Value>>,
}
