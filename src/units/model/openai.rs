//! `POST {address}/chat/completions`, which most services and every server of
//! one's own take.
//!
//! What is sent is what the Python agent sends (recorded from it in
//! `tests/fixtures/model_requests.json`): its prompts were tried with it.

use ciris_units::{form_in_words, Content, Form, Message, ModelAnswer, ObjectBy, OwnersModel, Part, Refusal, Role, Sent, Usage};
use reqwest::Url;
use serde_json::{json, Map, Value};
use sha2::{Digest as _, Sha256};

use super::json::{object_in, Json};
use super::{broken, refused, Asked};
use crate::units::http::{near, Reply};

/// The sentence that asks for the answer as a block of JSON.
const AS_A_BLOCK: &str = "Return the correct JSON response within a ```json codeblock. not the JSON_SCHEMA";

/// The hosts of CIRIS's own proxy for models, which bills by the task.
const CIRIS: [&str; 4] = ["ciris.ai", "ciris-services-1.ai", "ciris-services-2.ai", "ciris-services-eu-1.com"];

/// Whether `address` is `domain` or a name below it. `openrouter.ai.example.com`
/// is somebody else.
pub(super) fn is_at(address: &Url, domain: &str) -> bool {
    let host = address.host_str().unwrap_or_default().trim_end_matches('.');
    host == domain || host.strip_suffix(domain).is_some_and(|sub| sub.ends_with('.'))
}

/// Whether the service bills by the piece of work, and so has to be told which.
pub(super) fn bills_by_work(address: &Url) -> bool {
    CIRIS.iter().any(|d| is_at(address, d))
}

/// The body of the request, and what it says of the limits.
pub(super) fn body(m: &OwnersModel, address: &Url, a: &Asked<'_>, must_reason: bool) -> (Json, Sent) {
    let ask = a.ask;
    let mut said = Vec::new();
    for message in &ask.messages {
        say(&mut said, message.clone());
    }
    let in_words = match &ask.form {
        Form::Object { schema, .. } if m.object_by != ObjectBy::Function => {
            ask_in_words(&mut said, schema);
            true
        }
        _ => false,
    };
    if in_words && m.object_by == ObjectBy::Words {
        say(&mut said, Message::new(Role::User, AS_A_BLOCK));
    }
    let mut body = Json::object([
        ("messages", messages(&said, in_words)),
        ("model", Json::of(&m.model)),
        ("max_tokens", Json::of(&ask.most_tokens)),
    ]);
    if in_words && m.object_by == ObjectBy::Json {
        body.put("response_format", Json::of(&json!({ "type": "json_object" })));
    }
    if let Some(seed) = ask.seed {
        body.put("seed", Json::of(&seed));
    }
    body.put("temperature", Json::of(&ask.temperature));
    if let (Form::Object { name, schema }, false) = (&ask.form, in_words) {
        let this = Json::object([("name", Json::of(name))]);
        body.put("tool_choice", Json::object([("type", Json::of(&"function")), ("function", this)]));
        body.put("tools", Json::List(vec![as_a_function(name, schema)]));
    }
    body.lay_over(&besides(address, &m.model, must_reason));
    if let Some(work) = a.work.filter(|_| m.names_work || bills_by_work(address)) {
        body.lay_over(&piece_of_work(work));
    }
    body.lay_over(&m.more);
    let told = |name: &str| body.get(name).and_then(|j| serde_json::from_str::<Value>(&j.to_string()).ok());
    let sent = Sent {
        temperature: told("temperature").and_then(|t| t.as_f64()),
        seed: told("seed").and_then(|s| s.as_i64()),
        form_in_words: in_words,
    };
    (body, sent)
}

/// Add a message. Neighbours of one role become one, since some services refuse
/// a second system message: two texts with a blank line between them, and
/// anything else as the parts of both.
fn say(said: &mut Vec<Message>, more: Message) {
    match said.last_mut() {
        Some(last) if last.role == more.role => match (&mut last.content, more.content) {
            (Content::Text(before), Content::Text(text)) => *before = format!("{before}\n\n{text}"),
            (before, more) => {
                let mut all = parts(before);
                all.extend(parts(&more));
                *before = Content::Parts(all);
            }
        },
        _ => said.push(more),
    }
}

fn parts(content: &Content) -> Vec<Part> {
    match content {
        Content::Text(text) => vec![Part::Text { text: text.clone() }],
        Content::Parts(parts) => parts.clone(),
    }
}

/// The form in words, at the end of the first text of a system message that
/// comes first.
fn ask_in_words(said: &mut Vec<Message>, schema: &str) {
    let words = form_in_words(schema);
    let first = said.first_mut().filter(|m| m.role == Role::System);
    let text = first.and_then(|m| match &mut m.content {
        Content::Text(text) => Some(text),
        Content::Parts(parts) => parts.iter_mut().find_map(|p| match p {
            Part::Text { text } => Some(text),
            Part::Picture { .. } => None,
        }),
    });
    match text {
        Some(text) => *text = format!("{text}\n\n{words}"),
        None => said.insert(0, Message::new(Role::System, words)),
    }
}

/// The messages as they are written. `alike`: where one is a list of parts, all
/// are.
fn messages(said: &[Message], alike: bool) -> Json {
    let lists = alike && said.iter().any(|m| matches!(m.content, Content::Parts(_)));
    let part = |p: &Part| match p {
        Part::Text { text } => Json::object([("type", Json::of(&"text")), ("text", Json::of(text))]),
        Part::Picture { data } => {
            let image = Json::object([("url", Json::of(data)), ("detail", Json::of(&"auto"))]);
            Json::object([("type", Json::of(&"image_url")), ("image_url", image)])
        }
    };
    let content = |c: &Content| match c {
        Content::Text(text) if !lists => Json::of(text),
        c => Json::List(parts(c).iter().map(part).collect()),
    };
    Json::List(said.iter().map(|m| Json::object([("role", Json::of(&m.role)), ("content", content(&m.content))])).collect())
}

/// The form as a function. What the schema says of itself as a whole is said of
/// the function.
fn as_a_function(name: &str, schema: &str) -> Json {
    let mut parameters = Json::read(schema).unwrap_or_else(|| Json::object([]));
    parameters.take("title");
    let described = parameters.take("description").and_then(|d| d.string());
    let usual = || format!("Correctly extracted `{name}` with all the required parameters with correct types");
    if let Some(Json::List(required)) = parameters.get("required") {
        let mut names: Vec<_> = required.iter().filter_map(Json::string).collect();
        names.sort_unstable();
        parameters.put("required", Json::of(&names));
    }
    let function = Json::object([
        ("name", Json::of(&name)),
        ("description", Json::of(&described.unwrap_or_else(usual))),
        ("parameters", parameters),
    ]);
    Json::object([("type", Json::of(&"function")), ("function", function)])
}

/// What a service is told besides: not to let the model reason at length first,
/// each in its own words, since an agent reasons in steps of its own. No word is
/// known to all. One that is not known is refused, and OpenRouter takes a second
/// one beside its own for "reason after all". A service that stands nowhere here
/// is told nothing. Each was tried against its service by the Python agent.
fn besides(address: &Url, model: &str, must_reason: bool) -> Map<String, Value> {
    let model = model.to_lowercase();
    let has = |any: &[&str]| any.iter().any(|w| model.contains(w));
    let effort = |word: &str| json!({ "reasoning_effort": word });
    let quiet_template = json!({ "enable_thinking": false });
    let told = if is_at(address, "openrouter.ai") {
        // Some of its models cannot be quiet. Those leave the reasoning out of
        // the answer, or do the least of it.
        let reasoning = if has(&["-r1", ":thinking", "-thinking"]) {
            json!({ "exclude": true })
        } else if must_reason {
            json!({ "effort": "minimal", "exclude": true })
        } else {
            json!({ "enabled": false })
        };
        // And it hands a question to whoever serves the model: only to those
        // that keep nothing of it.
        json!({ "reasoning": reasoning, "provider": { "data_collection": "deny" } })
    } else if is_at(address, "together.xyz") || is_at(address, "together.ai") {
        json!({ "thinking": { "type": "disabled" }, "chat_template_kwargs": quiet_template })
    } else if is_at(address, "deepinfra.com") {
        json!({ "chat_template_kwargs": quiet_template, "reasoning": { "enabled": false } })
    } else if is_at(address, "groq.com") {
        if has(&["qwen"]) {
            effort("none")
        } else if has(&["gpt-oss", "deepseek", "reason"]) {
            effort("low")
        } else {
            json!({})
        }
    } else if is_at(address, "openai.com") {
        // One of its owner's own training is named `ft:gpt-5-mini:…`.
        let family = model.strip_prefix("ft:").unwrap_or(&model);
        // The last takes no temperature and no function unless it is quiet.
        if family.starts_with("gpt-5") || family == "gpt-6-luna" {
            effort("none")
        } else if ["o1", "o3", "o4"].iter().any(|o| family.starts_with(o)) {
            effort("low")
        } else {
            json!({})
        }
    } else if is_at(address, "googleapis.com") {
        if has(&["2.5-pro", "gemini-3"]) {
            json!({})
        } else {
            effort("none")
        }
    } else if near(address) {
        json!({ "chat_template_kwargs": quiet_template })
    } else {
        json!({})
    };
    members(told)
}

/// Which piece of work a question belongs to. A digest of the task, so that all
/// of its questions are one piece on the bill and nobody learns the task's id.
fn piece_of_work(work: &str) -> Map<String, Value> {
    let work = hex::encode(Sha256::digest(work));
    let request = uuid::Uuid::new_v4().simple().to_string();
    members(json!({ "metadata": {
        "interaction_id": work[..32],
        "retry_count": null,
        "previous_error": null,
        "original_request_id": request[..12],
    } }))
}

fn members(of: Value) -> Map<String, Value> {
    match of {
        Value::Object(of) => of,
        _ => Map::new(),
    }
}

/// Whether the service says that this model cannot do without reasoning.
pub(super) fn must_reason(reply: &Reply) -> bool {
    reply.status == 400 && String::from_utf8_lossy(&reply.body).to_lowercase().contains("reasoning is mandatory")
}

/// What the model said.
pub(super) fn said(reply: &Reply, a: &Asked<'_>, m: &OwnersModel, sent: Sent) -> Result<ModelAnswer, Refusal> {
    let body: Value = serde_json::from_slice(&reply.body).unwrap_or_default();
    if !(200..=299).contains(&reply.status) || !body["error"].is_null() {
        return Err(refused::refusal(reply));
    }
    let choice = &body["choices"][0];
    if !choice["error"].is_null() {
        return Err(refused::of(reply.status, choice, reply.retry_after));
    }
    let message = &choice["message"];
    if !message.is_object() {
        return Err(broken("no message"));
    }
    let finish = choice["finish_reason"].as_str();
    if finish == Some("content_filter") || message["refusal"].as_str().is_some_and(|r| !r.is_empty()) {
        let (whose, reason, text) = refused::filtered();
        return Err(Refusal::new(whose, reason, text).detail(finish.unwrap_or("refusal")));
    }
    let called = message["tool_calls"][0]["function"]["arguments"].as_str();
    let text = called.map_or_else(|| words(&message["content"]), str::to_owned);
    let object = match a.ask.form {
        Form::Text => None,
        Form::Object { .. } => object_in(&text, finish == Some("length")),
    };
    let count = |name: &str| body["usage"][name].as_u64().unwrap_or(0);
    Ok(ModelAnswer {
        text,
        object,
        finish: finish.map(str::to_owned),
        model: a.name.to_owned(),
        served_as: body["model"].as_str().unwrap_or(&m.model).to_owned(),
        served_by: body["provider"].as_str().map(str::to_owned),
        usage: Usage { asked: count("prompt_tokens"), answered: count("completion_tokens") },
        sent,
    })
}

/// A content as its words: a text, or the texts of its parts.
fn words(content: &Value) -> String {
    match content {
        Value::String(text) => text.clone(),
        Value::Array(parts) => parts.iter().filter_map(|p| p["text"].as_str()).collect(),
        _ => String::new(),
    }
}
