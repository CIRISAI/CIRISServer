//! A question to a model, and its answer.
//!
//! What is here is what a caller means: the messages, the form the answer must
//! have, the limits. Which service answers, at which address, with which key,
//! and how that service wants a form to be asked for, is the node's.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::call::Call;

/// The tool under which a model is asked.
pub const MODEL_TOOL: &str = "model.ask";

/// The arguments of [`MODEL_TOOL`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelAsk {
    /// Which of the owner's models, by the name they gave it. Left out: theirs
    /// in their order, the next where one does not answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// What is said to it.
    pub messages: Vec<Message>,
    /// The form of its answer.
    #[serde(default)]
    pub form: Form,
    /// The longest answer, in tokens.
    pub most_tokens: u32,
    /// How freely it chooses its words.
    pub temperature: f64,
    /// Where its dice start, for a service that takes such a number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<i64>,
}

impl ModelAsk {
    /// The call this is. Its channel is empty: a model answers the caller and
    /// no channel.
    #[must_use]
    pub fn call(&self) -> Call {
        let arguments = match serde_json::to_value(self) {
            Ok(Value::Object(m)) => m,
            // Strings, a number and the caller's own JSON: it always is one.
            _ => Map::new(),
        };
        Call::tool(MODEL_TOOL, arguments, "")
    }
}

/// Who says a [`Message`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// The standing instructions.
    System,
    /// What is asked.
    User,
    /// The model's own earlier words.
    Assistant,
}

/// One message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    /// Who says it.
    pub role: Role,
    /// What is said.
    pub content: Content,
}

impl Message {
    /// Plain text.
    #[must_use]
    pub fn new(role: Role, text: impl Into<String>) -> Self {
        Self { role, content: Content::Text(text.into()) }
    }

    /// The text of it, pictures left out.
    #[must_use]
    pub fn text(&self) -> String {
        match &self.content {
            Content::Text(t) => t.clone(),
            Content::Parts(parts) => parts
                .iter()
                .filter_map(|p| match p {
                    Part::Text { text } => Some(text.as_str()),
                    Part::Picture { .. } => None,
                })
                .collect::<Vec<_>>()
                .join("\n"),
        }
    }
}

/// What a message holds: a text, or a text and pictures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Content {
    /// A text.
    Text(String),
    /// Several parts.
    Parts(Vec<Part>),
}

/// A part of a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "part", rename_all = "snake_case")]
pub enum Part {
    /// Text.
    Text {
        /// The text.
        text: String,
    },
    /// A picture.
    Picture {
        /// Its bytes as a `data:` address.
        data: String,
    },
}

/// The form an answer must have.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Form {
    /// Words.
    #[default]
    Text,
    /// A JSON object.
    Object {
        /// The name of the form.
        name: String,
        /// Its JSON Schema, as text. A model writes the members in the order in
        /// which it read them, and a form that puts its reasons before its
        /// verdict relies on that, so the order has to survive.
        schema: String,
    },
}

/// The words that ask for an object of the form `schema`, which a service that
/// takes no schema finds at the end of the first system message. They are the
/// Python agent's (instructor 1.18.0), to the last blank: the models were tried
/// with these.
#[must_use]
pub fn form_in_words(schema: &str) -> String {
    format!(
        "\n            As a genius expert, your task is to understand the content and provide\n            \
         the parsed objects in json that match the following json_schema:\n\n\n            {schema}\n\n            \
         Make sure to return an instance of the JSON, not the schema itself\n"
    )
}

/// One of the owner's models: the value of a setting of the adapter `model`,
/// whose name is the owner's name for it. Its key is kept beside it, sealed, and
/// never stands in here.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OwnersModel {
    /// Where it is asked: the base address its service publishes, such as
    /// `https://api.openai.com/v1`.
    pub address: String,
    /// The service's own name for the model.
    pub model: String,
    /// What its requests and answers look like.
    #[serde(default)]
    pub speaks: Speaks,
    /// How it is asked for an object.
    #[serde(default)]
    pub object_by: ObjectBy,
    /// What it is told besides, in its service's own members. They go over what
    /// the node knows of the service.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub more: Map<String, Value>,
    /// Which is asked first where several can answer: the lowest.
    #[serde(default)]
    pub rank: i64,
    /// Whether it wants a key. One on a machine of the owner's may want none.
    #[serde(default = "yes")]
    pub wants_key: bool,
    /// How many seconds its service may send nothing before it is given up. One
    /// that sends a sign of life now and then gets all the time its asker has.
    /// Left out: what the node found services of its kind to need.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub silence_s: Option<u64>,
    /// Whether its service is told which piece of work a question belongs to, as
    /// CIRIS's own always are: a digest of the task, in `metadata.interaction_id`.
    /// For one of the owner's that counts by it. Only in OpenAI's form.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub names_work: bool,
}

fn yes() -> bool {
    true
}

/// The form a service speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Speaks {
    /// `POST {address}/chat/completions`, which most services and every server
    /// of one's own take.
    #[default]
    Openai,
    /// `POST {address}/messages`, which Claude takes.
    Anthropic,
}

/// How a service that speaks OpenAI's form is asked for an object. Claude is
/// asked in the way the model takes, whatever this says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectBy {
    /// In words, and with `response_format`.
    #[default]
    Json,
    /// In words alone, for a service that does not know `response_format`.
    Words,
    /// As the arguments of a function the model must call.
    Function,
}

/// What a model said.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelAnswer {
    /// Its words, as it wrote them. Another party's, always.
    pub text: String,
    /// The JSON object in them, where a form was asked for and they hold one.
    /// Whether it has the form is for the caller to check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
    /// Why it stopped, in the service's word (`stop`, `length`, …).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finish: Option<String>,
    /// The name under which the owner keeps the model that answered.
    pub model: String,
    /// The service's own name for it.
    pub served_as: String,
    /// Who ran it for the service, where the service says so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub served_by: Option<String>,
    /// What it used.
    pub usage: Usage,
    /// What it was really told, where that is not what was asked for.
    pub sent: Sent,
}

/// The limits a model was given. A service that takes no temperature or no seed
/// was told none.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct Sent {
    /// The temperature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f64>,
    /// The seed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<i64>,
    /// Whether [`form_in_words`] was added to what was said to it.
    pub form_in_words: bool,
}

/// Tokens, as the service counted them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Usage {
    /// In what was asked.
    pub asked: u64,
    /// In what was answered.
    pub answered: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ask() -> ModelAsk {
        ModelAsk {
            model: None,
            messages: vec![Message::new(Role::System, "Answer shortly."), Message::new(Role::User, "1+1?")],
            form: Form::Object { name: "Sum".into(), schema: r#"{"why":1,"sum":2}"#.into() },
            most_tokens: 64,
            temperature: 0.0,
            seed: None,
        }
    }

    #[test]
    fn a_question_is_a_call_with_one_fingerprint() {
        let call = ask().call();
        assert_eq!((call.verb.as_str(), call.tool.as_str(), call.channel.as_str()), ("tool", "model.ask", ""));
        assert_eq!(
            Value::Object(call.arguments.clone()),
            json!({
                "messages": [
                    { "role": "system", "content": "Answer shortly." },
                    { "role": "user", "content": "1+1?" },
                ],
                "form": { "object": { "name": "Sum", "schema": "{\"why\":1,\"sum\":2}" } },
                "most_tokens": 64,
                "temperature": 0.0,
            })
        );
        let same = ask().call().fingerprint().expect("a fingerprint");
        assert_eq!(call.fingerprint(), Ok(same));
        let warmer = ModelAsk { temperature: 0.7, ..ask() };
        assert_ne!(warmer.call().fingerprint(), Ok(same));
        // The float of a setting is fingerprinted as the decimal it is written as.
        let written = Call { arguments: serde_json::from_str(&serde_json::to_string(&warmer).unwrap()).unwrap(), ..warmer.call() };
        assert_eq!(written.fingerprint(), warmer.call().fingerprint());
    }

    #[test]
    fn a_question_reads_back_from_its_call() {
        let warm = ModelAsk { temperature: 0.25, ..ask() };
        let back: ModelAsk = serde_json::from_value(Value::Object(warm.call().arguments)).expect("an ask");
        assert_eq!(back, warm);
        let plain: ModelAsk = serde_json::from_value(json!({ "messages": [], "most_tokens": 1, "temperature": 0 })).expect("an ask");
        assert_eq!((plain.form, plain.model), (Form::Text, None));
    }

    #[test]
    fn a_model_is_an_address_and_a_name_and_the_rest_is_usual() {
        let m: OwnersModel = serde_json::from_value(json!({ "address": "https://api.example.com/v1", "model": "m-1" })).expect("a model");
        assert_eq!((m.speaks, m.object_by, m.rank, m.wants_key), (Speaks::Openai, ObjectBy::Json, 0, true));
        let back: OwnersModel = serde_json::from_value(serde_json::to_value(&m).unwrap()).expect("a model");
        assert_eq!(back, m);
    }

    #[test]
    fn pictures_are_parts_and_the_text_is_the_text() {
        let m: Message = serde_json::from_value(json!({
            "role": "user",
            "content": [{ "part": "text", "text": "What is this?" }, { "part": "picture", "data": "data:image/png;base64,AA==" }],
        }))
        .expect("a message");
        assert_eq!(m.text(), "What is this?");
    }
}
