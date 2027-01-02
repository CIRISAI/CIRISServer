//! What is asked of a model and what its answers mean, without a service.
//!
//! The requests are compared with those the Python agent sends, recorded from it
//! with its own libraries (`tests/fixtures/model_requests.json`, `made_from`).
//! They are read in the order in which their members are written, because a model
//! reads them in that order.

use ciris_units::{Form, ObjectBy, Sent, Usage};

use super::json::{object_in, Json};
use super::*;
use crate::units::http::Reply;

const RECORDED: &str = include_str!("../../tests/fixtures/model_requests.json");

fn recorded(what: &str) -> Vec<Value> {
    let all: Value = serde_json::from_str(RECORDED).expect("the recorded requests");
    all[what].as_array().expect(what).clone()
}

fn url(a: &str) -> Url {
    Url::parse(a).expect(a)
}

fn a_model(address: &str, model: &str) -> OwnersModel {
    serde_json::from_value(json!({ "address": address, "model": model })).expect("a model")
}

fn asked<'a>(ask: &'a ModelAsk) -> Asked<'a> {
    Asked { name: "mine", ask, work: Some("task-1") }
}

fn an_ask(form: Form) -> ModelAsk {
    let messages = vec![ciris_units::Message::new(ciris_units::Role::User, "Well?")];
    ModelAsk { model: None, messages, form, most_tokens: 100, temperature: 0.5, seed: None }
}

fn an_object() -> ModelAsk {
    an_ask(Form::Object { name: "Plain".into(), schema: r#"{"type":"object","properties":{"zeta":{"type":"string"}}}"#.into() })
}

#[test]
fn a_service_is_asked_what_the_python_agent_asks_it() {
    let cases = recorded("chat");
    assert_eq!(cases.len(), 8);
    for c in cases {
        let ask: ModelAsk = serde_json::from_value(c["ask"].clone()).expect("an ask");
        let object_by = match c["asks_by"].as_str() {
            Some("json") => ObjectBy::Json,
            Some("md_json") => ObjectBy::Words,
            Some("tools") => ObjectBy::Function,
            other => panic!("{other:?}"),
        };
        let m = OwnersModel { object_by, ..a_model("http://127.0.0.1:9/v1", "some/model") };
        let (body, sent) = openai::body(&m, &url(&m.address), &asked(&ask), false);
        assert_eq!(body.to_string(), c["body"].as_str().expect("a body"), "{}, byte for byte", c["what"]);
        assert_eq!(sent, Sent { temperature: Some(0.0), seed: None, form_in_words: object_by != ObjectBy::Function }, "{}", c["what"]);
    }
}

#[test]
fn each_service_is_told_to_be_quiet_in_its_own_words() {
    let cases = recorded("extras");
    assert_eq!(cases.len(), 24);
    let told = |address: &str, model: &str, must_reason: bool| {
        let (body, _) = openai::body(&a_model(address, model), &url(address), &asked(&an_ask(Form::Text)), must_reason);
        let Json::Object(members) = body else { panic!("an object") };
        let besides = members.into_iter().skip_while(|(name, _)| name != "temperature").skip(1);
        serde_json::from_str::<Value>(&Json::Object(besides.collect()).to_string()).expect("JSON")
    };
    for c in cases {
        let (address, model) = (c["address"].as_str().expect("address"), c["model"].as_str().expect("model"));
        let want = match address {
            // The agent looks for the name anywhere in the address. This one is
            // somebody else's, and is told nothing.
            "https://openrouter.ai.example.com/v1" => json!({}),
            _ => c["more"].clone(),
        };
        let mut got = told(address, model, false);
        // The bill of CIRIS's own proxy is a case of its own, below.
        got.as_object_mut().expect("members").remove("metadata");
        assert_eq!(got, want, "{address} {model}");
    }
    // Models that stand in no recording: two of an owner's own training, and the
    // one that takes no temperature unless it is quiet.
    for (model, want) in [
        ("ft:gpt-5-mini-2025-08-07:me::AbC", json!({ "reasoning_effort": "none" })),
        ("ft:o4-mini-2025-04-16:me::AbC", json!({ "reasoning_effort": "low" })),
        ("ft:gpt-4.1-mini:me::AbC", json!({})),
        ("gpt-6-luna", json!({ "reasoning_effort": "none" })),
    ] {
        assert_eq!(told("https://api.openai.com/v1", model, false), want, "{model}");
    }
    let learned = told("https://openrouter.ai/api/v1", "anthropic/claude-sonnet-5.5", true);
    assert_eq!(learned["reasoning"], json!({ "effort": "minimal", "exclude": true }));
}

#[test]
fn the_bill_names_the_task_by_its_digest_alone() {
    let m = a_model("https://llm01.ciris-services-1.ai/v1", "default");
    let of = || {
        let (body, _) = openai::body(&m, &url(&m.address), &asked(&an_object()), false);
        serde_json::from_str::<Value>(&body.to_string()).expect("JSON")["metadata"].clone()
    };
    let (one, two) = (of(), of());
    // `hashlib.sha256(b"task-1").hexdigest()[:32]`, as the agent names it.
    assert_eq!(one["interaction_id"], "7afaa346b4bf92bf9dc21e9ae8098874");
    assert_eq!(one["interaction_id"], two["interaction_id"], "one task, one bill");
    assert_ne!(one["original_request_id"], two["original_request_id"]);
    assert!(one["retry_count"].is_null() && one["previous_error"].is_null());
    assert!(!openai::bills_by_work(&url("https://ciris.ai.example.com/v1")) && openai::bills_by_work(&url("https://api.ciris.ai/v1")));
}

#[test]
fn a_service_of_the_owners_is_told_the_task_where_it_wants_to_know() {
    let ask = an_object();
    let told = |names_work: bool, work: Option<&'static str>| {
        let mut m = a_model("http://127.0.0.1:9000/v1", "mock");
        m.names_work = names_work;
        let (body, _) = openai::body(&m, &url(&m.address), &Asked { work, ..asked(&ask) }, false);
        serde_json::from_str::<Value>(&body.to_string()).expect("JSON")
    };
    let all = told(true, Some("task-1"));
    assert_eq!(all["metadata"]["interaction_id"], "7afaa346b4bf92bf9dc21e9ae8098874", "as CIRIS's own are");
    assert_eq!(all["chat_template_kwargs"], json!({ "enable_thinking": false }), "beside what it is told anyway");
    assert!(told(false, Some("task-1")).get("metadata").is_none(), "who did not ask for it learns nothing");
    assert!(told(true, None).get("metadata").is_none(), "where there is no task there is none to name");
}

#[test]
fn what_the_owner_says_goes_over_what_the_node_knows() {
    let mut m = a_model("https://openrouter.ai/api/v1", "qwen/qwen3-32b");
    m.more = json!({ "provider": { "data_collection": "allow", "order": ["Groq"] }, "temperature": null, "top_p": 0.9 }).as_object().cloned().expect("members");
    let (body, sent) = openai::body(&m, &url(&m.address), &asked(&an_ask(Form::Text)), false);
    let body: Value = serde_json::from_str(&body.to_string()).expect("JSON");
    assert_eq!(body["provider"], json!({ "data_collection": "allow", "order": ["Groq"] }));
    assert_eq!((body["reasoning"].clone(), body["top_p"].clone()), (json!({ "enabled": false }), json!(0.9)));
    assert!(body.get("temperature").is_none() && sent.temperature.is_none(), "a null takes a member away, and the answer says so");
}

#[test]
fn claude_is_asked_what_the_python_agent_asks_it() {
    let cases = recorded("messages_api");
    assert_eq!(cases.len(), 14);
    let mut as_recorded = 0;
    for c in cases {
        let ask: ModelAsk = serde_json::from_value(c["ask"].clone()).expect("an ask");
        let model = c["model"].as_str().expect("a model");
        let (body, sent) = anthropic::body(&a_model("https://api.anthropic.com/v1", model), &asked(&ask));
        let body = Json::read(&body.to_string()).expect("JSON");
        let mut theirs = Json::read(c["body"].as_str().expect("a body")).expect("JSON");
        if model == "claude-opus-5-6" {
            // The agent takes it for `claude-opus-5` and tells it to think not at
            // all, and to use the tool. The model answers 400 to either.
            assert_eq!(theirs.take("thinking").map(|t| t.to_string()).as_deref(), Some(r#"{"type":"disabled"}"#));
            let now: Value = serde_json::from_str(&body.to_string()).expect("JSON");
            assert!(now.get("thinking").is_none() && now["output_config"]["effort"] == "low", "{now}");
            assert!(now.get("tool_choice").is_none_or(|t| *t == json!({ "type": "auto" })), "{now}");
        } else {
            assert_eq!(body, theirs, "{}", c["what"]);
            as_recorded += 1;
        }
        assert_eq!(sent, Sent::default());
    }
    assert_eq!(as_recorded, 12);
}

#[test]
fn a_model_of_claudes_is_told_only_what_it_takes() {
    let of = |model: &str| {
        let (body, _) = anthropic::body(&a_model("https://api.anthropic.com/v1", model), &asked(&an_object()));
        serde_json::from_str::<Value>(&body.to_string()).expect("JSON")
    };
    for (model, effort, thinking) in [
        ("claude-opus-5-6", json!("low"), json!(null)),
        ("claude-sonnet-5-6", json!("low"), json!(null)),
        ("claude-sonnet-5-5", json!(null), json!({ "type": "between_tools" })),
        ("claude-opus-5-20260401", json!(null), json!({ "type": "disabled" })),
        ("claude-opus-5", json!(null), json!({ "type": "disabled" })),
        ("claude-haiku-4-5-20251001", json!(null), json!(null)),
        // One nobody here has heard of: nothing, and its answer is held to the
        // schema.
        ("claude-opus-7", json!(null), json!(null)),
        ("claude-opus-5-9", json!(null), json!(null)),
    ] {
        let b = of(model);
        assert_eq!((b["output_config"]["effort"].clone(), b["thinking"].clone()), (effort, thinking), "{model}");
        assert_eq!(b["output_config"]["format"]["type"], "json_schema", "{model}");
    }
    for old in ["claude-sonnet-4-20250514", "claude-opus-4-1-20250805", "claude-3-7-sonnet-latest"] {
        let b = of(old);
        assert_eq!((b["tool_choice"]["type"].clone(), b.get("output_config")), (json!("tool"), None), "{old}");
    }
}

#[test]
fn a_member_named_like_a_rule_is_kept_and_a_form_without_an_end_is_no_schema() {
    let with = |schema: Value| {
        let ask = an_ask(Form::Object { name: "F".into(), schema: schema.to_string() });
        let (body, _) = anthropic::body(&a_model("https://api.anthropic.com/v1", "claude-opus-5-6"), &asked(&ask));
        serde_json::from_str::<Value>(&body.to_string()).expect("JSON")["output_config"]["format"]["schema"].clone()
    };
    let kept = with(json!({
        "type": "object",
        "properties": { "pattern": { "type": "string", "pattern": "^a" }, "format": { "type": "string", "format": "date" }, "n": { "oneOf": [{ "type": "integer", "minimum": 3 }] } },
        "required": ["pattern"],
    }));
    assert_eq!(kept, json!({
        "type": "object",
        "properties": { "pattern": { "type": "string" }, "format": { "type": "string", "format": "date" }, "n": { "anyOf": [{ "type": "integer" }] } },
        "required": ["pattern"],
        "additionalProperties": false,
    }));
    let node = json!({ "type": "object", "properties": { "next": { "anyOf": [{ "$ref": "#/$defs/Leaf" }, { "$ref": "#/$defs/Node" }] } } });
    let leaf = json!({ "type": "object", "properties": {} });
    for none in [
        json!({ "type": "object", "properties": { "n": { "$ref": "#/$defs/Node" } }, "$defs": { "Node": node, "Leaf": leaf } }),
        json!({ "type": "object", "properties": { "any": { "type": "object" } } }),
        json!({ "type": "object", "properties": { "any": { "type": "object", "properties": {}, "additionalProperties": true } } }),
        json!({ "type": "object", "properties": { "far": { "$ref": "https://example.com/x" } } }),
    ] {
        assert!(with(none.clone()).is_null(), "{none}");
    }
}

fn reply(status: u16, body: &Value) -> Reply {
    Reply { status, body: body.to_string().into_bytes(), retry_after: None }
}

fn openai_said(body: Value) -> Result<ModelAnswer, Refusal> {
    openai::said(&reply(200, &body), &asked(&an_object()), &a_model("https://x.example/v1", "m"), Sent::default())
}

#[test]
fn an_answer_is_the_models_words_and_the_object_in_them() {
    let said = openai_said(json!({
        "model": "m-2026", "provider": "Groq",
        "choices": [{ "message": { "content": "Here:\n```json\n{\"zeta\":\"ja\"}\n```" }, "finish_reason": "stop" }],
        "usage": { "prompt_tokens": 12, "completion_tokens": 3 },
    }))
    .expect("an answer");
    assert_eq!(said.object.as_deref(), Some(r#"{"zeta":"ja"}"#));
    assert!(said.text.starts_with("Here:"));
    assert_eq!((said.model.as_str(), said.served_as.as_str(), said.served_by.as_deref()), ("mine", "m-2026", Some("Groq")));
    assert_eq!((said.usage, said.finish.as_deref()), (Usage { asked: 12, answered: 3 }, Some("stop")));
    let called = openai_said(json!({ "choices": [{ "message": { "content": null, "tool_calls": [{ "function": { "name": "Plain", "arguments": "{\"zeta\":\"x\"}" } }] } }] }));
    assert_eq!(called.expect("an answer").object.as_deref(), Some(r#"{"zeta":"x"}"#));
    let in_parts = openai_said(json!({ "choices": [{ "message": { "content": [{ "type": "text", "text": "{\"zeta\":" }, { "type": "text", "text": "\"y\"}" }] } }] }));
    assert_eq!(in_parts.expect("an answer").object.as_deref(), Some(r#"{"zeta":"y"}"#));
    // Nothing said is an answer too: its asker can say so and ask again.
    let empty = openai_said(json!({ "choices": [{ "message": { "content": "" }, "finish_reason": "length" }] })).expect("an answer");
    assert_eq!((empty.text.as_str(), empty.object, empty.finish.as_deref()), ("", None, Some("length")));
}

#[test]
fn an_answer_that_is_none_is_a_refusal() {
    let choice = |c: Value| json!({ "choices": [c] });
    for (body, whose, why) in [
        (json!({}), Whose::Unreachable, reason::FAULT),
        (choice(json!({ "finish_reason": "stop" })), Whose::Unreachable, reason::FAULT),
        (choice(json!({ "message": { "content": "a" }, "finish_reason": "content_filter" })), Whose::Service, reason::FILTERED),
        (choice(json!({ "message": { "content": null, "refusal": "No." }, "finish_reason": "stop" })), Whose::Service, reason::FILTERED),
        // An error in an answer of 200, and one in its only choice.
        (json!({ "error": { "code": 429, "message": "slow down" } }), Whose::Unreachable, reason::RATE_LIMITED),
        (choice(json!({ "error": { "code": 502, "message": "upstream" }, "message": { "content": "" } })), Whose::Unreachable, reason::FAULT),
    ] {
        let no = openai_said(body.clone()).expect_err("a refusal");
        assert_eq!((no.whose, no.reason.as_str()), (whose, why), "{body}");
    }
}

#[test]
fn what_claude_says_is_read_by_why_it_stopped() {
    let m = a_model("https://api.anthropic.com/v1", "claude-opus-5-6");
    let said = |body: Value| anthropic::said(&reply(200, &body), &asked(&an_object()), &m, Sent::default());
    let text = |t: &str| json!({ "type": "text", "text": t });
    let usage = json!({ "input_tokens": 5, "cache_read_input_tokens": 7, "output_tokens": 2 });
    let held = said(json!({ "model": "claude-opus-5-6", "stop_reason": "end_turn", "usage": usage,
        "content": [{ "type": "thinking", "thinking": "" }, text("{\"zeta\":\"draft\"}"), text("{\"zeta\":\"ja\"}")] }))
    .expect("an answer");
    assert_eq!((held.object.as_deref(), held.usage), (Some(r#"{"zeta":"ja"}"#), Usage { asked: 12, answered: 2 }));
    let used = said(json!({ "stop_reason": "tool_use", "content": [{ "type": "tool_use", "name": "Plain", "input": { "zeta": "x" } }] }));
    assert_eq!(used.expect("an answer").object.as_deref(), Some(r#"{"zeta":"x"}"#));
    let cut = said(json!({ "stop_reason": "max_tokens", "content": [text("{\"a\":{\"zeta\":\"in\"},\"b\":")] })).expect("words");
    assert_eq!(cut.object, None, "the last whole object of an answer that was cut is a part of it");
    for (stopped, why) in [("refusal", reason::FILTERED), ("schema_enforcement_failed", reason::FAULT)] {
        let no = said(json!({ "stop_reason": stopped, "content": [text("{\"zeta\":\"ja\"}")] })).expect_err("a refusal");
        assert_eq!((no.reason.as_str(), no.detail.as_deref()), (why, Some(stopped)));
    }
}

#[test]
fn a_no_is_told_by_what_helps_against_it_and_never_in_the_services_words() {
    let limit = |source: &str, why: &str| json!({ "error": { "code": 402, "message": "pay", "metadata": { "limit_source": source, "reason": why } } });
    let says = |message: &str| json!({ "error": { "message": message, "type": "invalid_request_error" } });
    let (later, never) = (Whose::Unreachable, Whose::Service);
    for (status, body, whose, why) in [
        (402, limit("openrouter_in_flight_budget", ""), later, reason::IN_FLIGHT_BUDGET),
        (402, limit("openrouter_credits", "weight_exceeds_budget"), never, reason::SPENDING_LIMIT),
        (402, limit("openrouter_credits", ""), never, reason::SPENDING_LIMIT),
        (403, limit("openrouter_key_limit", ""), never, reason::SPENDING_LIMIT),
        (403, limit("openrouter_workspace_budget", ""), never, reason::SPENDING_LIMIT),
        (402, json!({}), never, reason::SPENDING_LIMIT),
        (429, json!({ "error": { "message": "You exceeded your current quota", "code": "insufficient_quota" } }), never, reason::SPENDING_LIMIT),
        (400, says("Your credit balance is too low to access the Anthropic API."), never, reason::SPENDING_LIMIT),
        (401, says("Incorrect API key provided: sk-secret-key-1."), never, reason::KEY_REFUSED),
        (403, json!({ "error": { "code": 403, "metadata": { "reasons": ["violence"], "flagged_input": "what was asked" } } }), never, reason::FILTERED),
        (403, says("no"), never, reason::KEY_REFUSED),
        (408, json!({}), later, reason::LATE),
        (429, says("slow down"), later, reason::RATE_LIMITED),
        (404, json!({ "error": { "message": "The model `m` does not exist", "code": "model_not_found" } }), never, reason::NO_SUCH_MODEL),
        (400, json!({ "error": { "message": "Unable to access model m.", "code": "model_not_available" } }), never, reason::NO_SUCH_MODEL),
        (400, says("gpt-9 is not a valid model ID"), never, reason::NO_SUCH_MODEL),
        (400, says("GenerateContentRequest.model: unexpected model name format"), never, reason::NO_SUCH_MODEL),
        (400, json!([{ "error": { "code": 400, "message": "API key not valid. Please pass a valid API key.", "status": "INVALID_ARGUMENT" } }]), never, reason::KEY_REFUSED),
        (404, says("No endpoints available matching your guardrail restrictions and data policy for this model"), never, reason::POLICY_BLOCKED),
        (404, says("No allowed providers are available for the selected model."), never, reason::POLICY_BLOCKED),
        // Nothing there says "model": the address is wrong, not the model.
        (404, json!({ "detail": "Not Found" }), never, reason::REFUSED),
        (404, json!([{ "error": { "code": 404, "message": "models/x is not found", "status": "NOT_FOUND" } }]), never, reason::NO_SUCH_MODEL),
        (400, json!({ "error": { "message": "This model's maximum context length is 8192 tokens", "code": "context_length_exceeded" } }), never, reason::TOO_LONG),
        (400, says("`max_tokens` must be less than or equal to `8192`"), never, reason::TOO_LONG),
        (413, json!({}), never, reason::TOO_LONG),
        (400, json!({ "error": { "code": "content_filter" } }), never, reason::FILTERED),
        (400, says("Unsupported parameter"), never, reason::REFUSED),
        (500, json!({}), later, reason::FAULT),
        (529, json!({ "error": { "type": "overloaded_error" } }), later, reason::FAULT),
    ] {
        let no = refused::refusal(&reply(status, &body));
        assert_eq!((no.whose, no.reason.as_str()), (whose, why), "{status} {body}");
        let told = serde_json::to_string(&no).expect("JSON");
        for never_told in ["sk-secret", "what was asked", "slow down", "credit balance", "Unsupported"] {
            assert!(!told.contains(never_told), "{told}");
        }
        assert!(no.detail.as_deref().is_some_and(|d| d.starts_with(&format!("HTTP {status}"))), "{no:?}");
    }
    let large = refused::refusal(&reply(402, &limit("openrouter_credits", "weight_exceeds_budget")));
    assert_eq!(large.detail.as_deref(), Some("HTTP 402 openrouter_credits weight_exceeds_budget"));
    // A pause can stand in the sentence alone. A header goes before it.
    for (sentence, pause) in [
        ("Rate limit reached for m. Please try again in 7.66s. Need more?", Some(7660)),
        ("Please try again in 120ms.", Some(120)),
        ("Please try again in 1m2.5s", Some(62_500)),
        ("try again in 20 minutes", Some(1_200_000)),
        ("try again in a while", None),
        ("try again in 2.", None),
        ("slow down", None),
    ] {
        assert_eq!(refused::refusal(&reply(429, &says(sentence))).retry_after_ms, pause, "{sentence}");
    }
    let both = Reply { retry_after: Some(Duration::from_secs(3)), ..reply(429, &says("Please try again in 9s")) };
    assert_eq!(refused::refusal(&both).retry_after_ms, Some(3000));
    assert_eq!(refused::refusal(&reply(500, &says("Please try again in 9s"))).retry_after_ms, None);
    let html = Reply { status: 503, body: b"<html>busy</html>".to_vec(), retry_after: Some(Duration::from_millis(1500)) };
    let no = refused::refusal(&html);
    assert_eq!((no.reason.as_str(), no.retry_after_ms), (reason::FAULT, Some(1500)));
    let keyish = refused::refusal(&reply(400, &json!({ "error": { "code": "sk-abc123", "type": "a sentence with the question" } })));
    assert_eq!(keyish.detail.as_deref(), Some("HTTP 400"));
}

#[test]
fn the_object_is_the_last_whole_one_and_a_lost_opening_is_mended() {
    let object = |words: &str| object_in(words, false);
    assert_eq!(object(" {\"a\":1}\n").as_deref(), Some(r#"{"a":1}"#));
    assert_eq!(object(r#"They said {"a":"quoted"}. So: {"a":"mine"} [1]"#).as_deref(), Some(r#"{"a":"mine"}"#));
    assert_eq!(object(r#""a": 1, "b": {"c": 2}}"#).as_deref(), Some(r#"{"a": 1, "b": {"c": 2}}"#));
    assert_eq!(object(r#"a": 1}"#).as_deref(), Some(r#"{"a": 1}"#));
    assert_eq!(object("{not json} and {\"a\": [1, {\"b\": 2}]} {open").as_deref(), Some("{\"a\": [1, {\"b\": 2}]}"));
    for none in ["", "ja", "[1, 2]", "{", "{]"] {
        assert_eq!(object(none), None, "{none}");
    }
    assert_eq!(object_in(r#"{"a":{"b":1},"#, true), None);
    assert_eq!(object_in(r#"{"a":1}"#, true).as_deref(), Some(r#"{"a":1}"#));
    // Forty links in the prose before it, and an answer made to keep the node busy.
    let links = "See [this](x). ".repeat(40) + r#"{"a":1}"#;
    assert_eq!(object(&links).as_deref(), Some(r#"{"a":1}"#));
    let before = Instant::now();
    assert_eq!(object(&("[".repeat(1 << 20))), None);
    assert!(before.elapsed() < Duration::from_secs(5), "{:?}", before.elapsed());
}

#[test]
fn members_keep_their_order_and_deep_json_is_refused() {
    let text = r#"{"z":1,"a":{"y":[{"x":1.0,"b":"ü\n"}],"c":null}}"#;
    let mut j = Json::read(&format!("  {text} ")).expect("JSON");
    assert_eq!(j.to_string(), text);
    j.put("z", Json::of(&2));
    j.put("new", Json::List(vec![]));
    assert_eq!(j.take("a").map(|a| a.to_string()).as_deref(), Some(r#"{"y":[{"x":1.0,"b":"ü\n"}],"c":null}"#));
    assert_eq!(j.to_string(), r#"{"z":2,"new":[]}"#);
    assert_eq!(Json::read(&("[".repeat(100_000) + &"]".repeat(100_000))), None);
    assert!(Json::read("{\"a\":}").is_none() && Json::read("").is_none());
}

#[test]
fn a_model_is_set_with_an_address_that_may_be_asked() {
    let unit = Model::new();
    let set = |name: &str, more: Value| {
        let mut v = json!({ "address": "https://api.example.com/v1/", "model": "m" });
        v.as_object_mut().expect("members").extend(more.as_object().cloned().expect("members"));
        unit.setting(name, &v)
    };
    assert_eq!(set("main", json!({})), Ok(Some(url("https://api.example.com/v1/"))));
    assert!(set("main", json!({ "address": "http://192.168.1.4:8080/v1" })).is_ok(), "a machine of the owner's");
    for (name, more) in [
        ("main", json!({ "address": "http://api.example.com/v1" })),
        ("main", json!({ "address": "https://api.example.com/v1?key=sk-1" })),
        ("main", json!({ "address": "api.example.com" })),
        ("main", json!({ "model": " " })),
        ("main", json!({ "more": { "stream": true } })),
        ("main", json!({ "rank": "first" })),
        ("main", json!({ "silence_s": 0 })),
        ("main", json!({ "names_work": true, "speaks": "anthropic" })),
        ("Main", json!({})),
        ("a.b", json!({})),
        ("", json!({})),
    ] {
        let no = set(name, more.clone()).expect_err("refused");
        assert!(!no.contains("sk-1"), "{no}");
    }
    assert_eq!(below(&url("https://api.example.com/v1/"), "messages").as_str(), "https://api.example.com/v1/messages");
    assert_eq!(below(&url("https://api.example.com"), "messages").as_str(), "https://api.example.com/messages");
}

#[test]
fn a_model_that_did_not_answer_is_asked_last_for_a_while() {
    let unit = Model::new();
    let settings = [("a", 1), ("b", 2), ("c", 2), ("broken", 0)]
        .map(|(name, rank)| {
            let v = if name == "broken" { json!({ "rank": rank }) } else { json!({ "address": "https://x.example/v1", "model": name, "rank": rank }) };
            (name.to_owned(), v)
        })
        .into();
    let given = Given { arguments: &serde_json::Map::new(), settings: &settings, work: None };
    let order = |wanted: Option<&str>| unit.to_ask(&given, wanted).into_iter().map(|(name, ..)| name).collect::<Vec<_>>().join(" ");
    assert_eq!((order(None).as_str(), order(Some("c")).as_str(), order(Some("no")).as_str()), ("a b c", "c", ""));
    let no = |why: &str| Err(Refusal::new(Whose::Unreachable, why, ""));
    unit.note("a", &no(reason::UNREACHABLE));
    unit.note("b", &no(reason::TOO_LONG));
    assert_eq!(order(None), "b c a", "a question that was too long says nothing of the next one");
    unit.note("a", &openai_said(json!({ "choices": [{ "message": { "content": "ja" } }] })));
    assert_eq!(order(None), "a b c");
    unit.note("a", &Err(Refusal { retry_after_ms: Some(0), ..Refusal::new(Whose::Unreachable, reason::RATE_LIMITED, "") }));
    assert_eq!(order(None), "a b c", "a service says itself how long it wants to be left alone");
}
