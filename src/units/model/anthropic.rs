//! `POST {address}/messages`, which Claude takes.
//!
//! Asked over plain HTTPS and not through a library of Anthropic's: the node has
//! to describe, and sign for, the very bytes that go out by its one way out.

use std::collections::{BTreeMap, BTreeSet};

use ciris_units::{Content, Form, ModelAnswer, OwnersModel, Part, Refusal, Role, Sent, Usage};
use serde_json::{json, Value};

use super::json::{object_in, Json};
use super::{broken, refused, Asked};
use crate::units::http::Reply;

/// The version of the API. Within one, what is sent here keeps its meaning.
pub(super) const VERSION: &str = "2023-06-01";

/// How a model is kept from reasoning at length before it answers, since an
/// agent reasons in steps of its own.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Quiet {
    /// It always reasons. It can be told to spend little on it.
    LowEffort,
    /// It can be told to do so between tools alone, and it is given none.
    BetweenTools,
    /// It can be told not to.
    Disabled,
    /// It does not unless it is asked to.
    Already,
}

/// Claude's models: how each is kept quiet, whether it can be made to use a
/// tool, and whether its answer can be held to a schema. To tell a model what it
/// does not take makes every call a 400.
const MODELS: [(&str, Quiet, bool, bool); 23] = [
    ("claude-opus-5-6", Quiet::LowEffort, false, true),
    ("claude-sonnet-5-6", Quiet::LowEffort, false, true),
    ("claude-opus-5-5", Quiet::LowEffort, false, true),
    ("claude-fable-5-2", Quiet::LowEffort, false, true),
    ("claude-fable-5-1", Quiet::LowEffort, false, true),
    ("claude-fable-5", Quiet::LowEffort, false, true),
    ("claude-mythos-5-2", Quiet::LowEffort, false, true),
    ("claude-mythos-5-1", Quiet::LowEffort, false, true),
    ("claude-mythos-5", Quiet::LowEffort, false, true),
    ("claude-sonnet-5-5", Quiet::BetweenTools, false, true),
    ("claude-haiku-5-5", Quiet::Disabled, true, true),
    ("claude-opus-5", Quiet::Disabled, true, true),
    ("claude-sonnet-5", Quiet::Disabled, true, true),
    ("claude-opus-4-8", Quiet::Disabled, true, true),
    ("claude-opus-4-7", Quiet::Disabled, true, true),
    ("claude-opus-4-6", Quiet::Already, true, true),
    ("claude-sonnet-4-6", Quiet::Already, true, true),
    ("claude-opus-4-5", Quiet::Already, true, true),
    ("claude-sonnet-4-5", Quiet::Already, true, true),
    ("claude-haiku-4-5", Quiet::Already, true, true),
    ("claude-opus-4-1", Quiet::Already, true, false),
    ("claude-opus-4", Quiet::Already, true, false),
    ("claude-sonnet-4", Quiet::Already, true, false),
];

/// Whether `model` is `family`, as it stands or with a date behind it. A longer
/// number is another model: `claude-opus-5-6` is no `claude-opus-5`.
fn is(model: &str, family: &str) -> bool {
    let dated = |rest: &str| ["-20", "-latest", "-0", "@"].iter().any(|d| rest.starts_with(d));
    model.strip_prefix(family).is_some_and(|rest| rest.is_empty() || dated(rest))
}

/// What [`MODELS`] says of `model`. Of one that does not stand there it is taken
/// that it is later than all of them.
fn about(model: &str) -> (Quiet, bool, bool) {
    let model = model.to_lowercase();
    if ["claude-2", "claude-3"].iter().any(|f| model.starts_with(f)) {
        return (Quiet::Already, true, false);
    }
    let known = MODELS.iter().find(|(family, ..)| is(&model, family));
    known.map_or((Quiet::Already, false, true), |&(_, quiet, forced, held)| (quiet, forced, held))
}

/// The body of the request. Claude is told no temperature and no seed: its
/// models take none.
pub(super) fn body(m: &OwnersModel, a: &Asked<'_>) -> (Json, Sent) {
    let ask = a.ask;
    let mut system = Vec::new();
    let mut said = Vec::new();
    for message in &ask.messages {
        let role = match message.role {
            Role::System => {
                system.push(message.text());
                continue;
            }
            Role::User => "user",
            Role::Assistant => "assistant",
        };
        let content = match &message.content {
            Content::Text(text) => Json::of(text),
            Content::Parts(parts) => Json::List(parts.iter().map(part).collect()),
        };
        said.push(Json::object([("role", Json::of(&role)), ("content", content)]));
    }
    system.retain(|s| !s.is_empty());
    let mut body = Json::object([
        ("model", Json::of(&m.model)),
        ("max_tokens", Json::of(&ask.most_tokens)),
        ("messages", Json::List(said)),
    ]);
    if !system.is_empty() {
        body.put("system", Json::of(&system.join("\n\n")));
    }
    let (quiet, forced, can_be_held) = about(&m.model);
    let mut config = Json::object([]);
    match quiet {
        Quiet::LowEffort => config.put("effort", Json::of(&"low")),
        Quiet::BetweenTools => body.put("thinking", Json::of(&json!({ "type": "between_tools" }))),
        Quiet::Disabled => body.put("thinking", Json::of(&json!({ "type": "disabled" }))),
        Quiet::Already => {}
    }
    let mut with_a_tool = Json::object([]);
    if let Form::Object { name, schema } = &ask.form {
        let schema = Json::read(schema).unwrap_or_else(|| Json::object([]));
        match can_be_held.then(|| strict(&schema)).flatten() {
            Some(strict) => config.put("format", Json::object([("type", Json::of(&"json_schema")), ("schema", strict)])),
            None => with_a_tool = as_a_tool(name, schema, forced),
        }
    }
    if config != Json::object([]) {
        body.put("output_config", config);
    }
    if let Json::Object(members) = with_a_tool {
        members.into_iter().for_each(|(name, value)| body.put(&name, value));
    }
    body.lay_over(&m.more);
    (body, Sent::default())
}

/// The form as the input of a tool, and that it is to be used.
fn as_a_tool(form: &str, schema: Json, forced: bool) -> Json {
    let name = tool_name(form);
    let mut choice = Json::object([("type", Json::of(&if forced { "tool" } else { "auto" }))]);
    if forced {
        choice.put("name", Json::of(&name));
    }
    let described = schema.get("description").and_then(Json::string).unwrap_or_else(|| name.clone());
    let tool = Json::object([("name", Json::of(&name)), ("description", Json::of(&described)), ("input_schema", schema)]);
    Json::object([("tools", Json::List(vec![tool])), ("tool_choice", choice)])
}

/// A tool's name has 64 characters at most.
fn tool_name(form: &str) -> String {
    form.chars().take(64).collect()
}

fn part(p: &Part) -> Json {
    match p {
        Part::Text { text } => Json::object([("type", Json::of(&"text")), ("text", Json::of(text))]),
        Part::Picture { data } => {
            // `data:image/png;base64,…`, which the adapter has checked.
            let (media, bytes) = data.trim_start_matches("data:").split_once(";base64,").unwrap_or_default();
            let source = [("type", Json::of(&"base64")), ("media_type", Json::of(&media)), ("data", Json::of(&bytes))];
            Json::object([("type", Json::of(&"image")), ("source", Json::object(source))])
        }
    }
}

/// What the API does not take in a schema. Whoever asked checks the answer
/// against the whole of theirs.
const NOT_TAKEN: [&str; 11] = [
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "minLength",
    "maxLength",
    "pattern",
    "maxItems",
    "uniqueItems",
    "discriminator",
];
const FORMATS: [&str; 10] = ["date-time", "time", "date", "duration", "email", "hostname", "uri", "ipv4", "ipv6", "uuid"];

/// `schema` in the form to which the API can hold an answer, where it has one: an
/// object of any members has none, and neither has a form that contains itself.
fn strict(schema: &Json) -> Option<Json> {
    (!contains_itself(schema)).then(|| held(schema)).flatten()
}

fn held(schema: &Json) -> Option<Json> {
    let Json::Object(members) = schema else { return Some(schema.clone()) };
    let each = |of: &Json| match of {
        Json::Object(named) => Some(Json::Object(named.iter().map(|(k, v)| Some((k.clone(), held(v)?))).collect::<Option<_>>()?)),
        other => Some(other.clone()),
    };
    let all = |of: &Json| match of {
        Json::List(l) => Some(Json::List(l.iter().map(held).collect::<Option<_>>()?)),
        other => held(other),
    };
    let mut out = Json::object([]);
    for (name, value) in members {
        let kept = match name.as_str() {
            n if NOT_TAKEN.contains(&n) => continue,
            "format" if !value.string().is_some_and(|f| FORMATS.contains(&f.as_str())) => continue,
            "minItems" if !["0", "1"].contains(&value.to_string().as_str()) => continue,
            "patternProperties" => return None,
            "$ref" if !value.string()?.starts_with("#/") => return None,
            "enum" if matches!(value, Json::List(l) if l.iter().any(|v| !matches!(v, Json::Text(_)))) => return None,
            "allOf" if matches!(value, Json::List(l) if l.iter().any(|v| v.get("$ref").is_some())) => return None,
            // Names of members stand here, and a member may be named `pattern`.
            "properties" | "$defs" | "definitions" => each(value)?,
            // Data, and no schema.
            "default" | "const" | "enum" | "examples" => value.clone(),
            _ => all(value)?,
        };
        out.put(if name == "oneOf" { "anyOf" } else { name }, kept);
    }
    let is_object = out.get("type").and_then(Json::string).as_deref() == Some("object") || out.get("properties").is_some();
    if is_object {
        let more = out.get("additionalProperties").map(ToString::to_string);
        if out.get("properties").is_none() || !matches!(more.as_deref(), None | Some("null" | "false")) {
            return None;
        }
        out.put("additionalProperties", Json::of(&false));
    }
    Some(out)
}

/// Whether one of the schema's definitions leads back to itself.
fn contains_itself(schema: &Json) -> bool {
    let Some(Json::Object(defs)) = schema.get("$defs") else { return false };
    let mut left: BTreeMap<&str, BTreeSet<String>> = defs
        .iter()
        .map(|(name, body)| {
            let mut to = BTreeSet::new();
            refers_to(body, &mut to);
            (name.as_str(), to)
        })
        .collect();
    // Take away what leads to nothing that is left, until nothing changes.
    loop {
        let names: BTreeSet<String> = left.keys().map(|&n| n.to_owned()).collect();
        left.retain(|_, to| !to.is_disjoint(&names));
        if left.len() == names.len() {
            return !names.is_empty();
        }
    }
}

fn refers_to(j: &Json, to: &mut BTreeSet<String>) {
    match j {
        Json::Text(_) => {}
        Json::List(l) => l.iter().for_each(|v| refers_to(v, to)),
        Json::Object(m) => {
            for (name, value) in m {
                match value.string() {
                    Some(r) if name == "$ref" => {
                        to.insert(r.rsplit('/').next().unwrap_or_default().to_owned());
                    }
                    _ => refers_to(value, to),
                }
            }
        }
    }
}

/// What Claude said.
pub(super) fn said(reply: &Reply, a: &Asked<'_>, m: &OwnersModel, sent: Sent) -> Result<ModelAnswer, Refusal> {
    let body: Value = serde_json::from_slice(&reply.body).unwrap_or_default();
    if !(200..=299).contains(&reply.status) || !body["error"].is_null() {
        return Err(refused::refusal(reply));
    }
    let Some(blocks) = body["content"].as_array() else { return Err(broken("no content")) };
    let stopped = body["stop_reason"].as_str();
    match stopped {
        Some("refusal") => {
            let (whose, reason, text) = refused::filtered();
            return Err(Refusal::new(whose, reason, text).detail("refusal"));
        }
        // What was written then does not fit the schema. Asked again, it can.
        Some("schema_enforcement_failed") => return Err(broken("schema_enforcement_failed")),
        _ => {}
    }
    let used = match &a.ask.form {
        Form::Object { name, .. } => {
            let name = tool_name(name);
            blocks.iter().find(|b| b["type"] == "tool_use" && b["name"] == name.as_str()).map(|b| b["input"].to_string())
        }
        Form::Text => None,
    };
    let texts: Vec<&str> = blocks.iter().filter(|b| b["type"] == "text").filter_map(|b| b["text"].as_str()).collect();
    let text = used.clone().unwrap_or_else(|| texts.concat());
    if text.trim().is_empty() {
        return Err(broken("an empty answer"));
    }
    let object = match a.ask.form {
        Form::Text => None,
        // The answer that is held to the schema is the last text.
        Form::Object { .. } => used.or_else(|| object_in(texts.last().copied().unwrap_or_default(), stopped == Some("max_tokens"))),
    };
    let count = |name: &str| body["usage"][name].as_u64().unwrap_or(0);
    let asked = ["input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"].iter().map(|n| count(n)).sum();
    Ok(ModelAnswer {
        text,
        object,
        finish: stopped.map(str::to_owned),
        model: a.name.to_owned(),
        served_as: body["model"].as_str().unwrap_or(&m.model).to_owned(),
        served_by: None,
        usage: Usage { asked, answered: count("output_tokens") },
        sent,
    })
}
