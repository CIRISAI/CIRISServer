//! The core, over a fake node and fake sources. No test here needs a network.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use h3o::{LatLng, Resolution};
use serde_json::{json, Value};

use super::area::{Area, AreaError, Centre};
use super::capture::{Call, Capture, Unsigned};
use super::host::{FetchError, Host, Request, Response};
use super::service::{Params, Refusal};
use super::source::{plain, untrusted, About, Needs, Question, Sends, Source};
use super::Environment;

/// A node with a clock that stands still, a script of answers, and a list of
/// what was asked.
struct Fake {
    now: Mutex<DateTime<Utc>>,
    script: Mutex<VecDeque<Result<Response, FetchError>>>,
    asked: Mutex<Vec<Request>>,
    /// How long a source takes to answer, in real time.
    slow: Duration,
    held: Mutex<BTreeMap<String, Vec<u8>>>,
    index: Mutex<Option<Vec<u8>>>,
    settings: Mutex<BTreeMap<String, Value>>,
    settings_broken: Mutex<bool>,
    signs: AtomicUsize,
}

impl Fake {
    fn new() -> Self {
        Self {
            now: Mutex::new("2026-12-29T05:00:00Z".parse().expect("an instant")),
            script: Mutex::default(),
            asked: Mutex::default(),
            slow: Duration::ZERO,
            held: Mutex::default(),
            index: Mutex::default(),
            settings: Mutex::default(),
            settings_broken: Mutex::default(),
            signs: AtomicUsize::new(0),
        }
    }

    fn says(&self, r: Result<Response, FetchError>) {
        self.script.lock().expect("script").push_back(r);
    }

    fn later(&self, secs: i64) {
        *self.now.lock().expect("now") += chrono::Duration::seconds(secs);
    }

    fn set(&self, key: &str, v: Value) {
        self.settings.lock().expect("settings").insert(key.to_owned(), v);
    }

    fn asked(&self) -> usize {
        self.asked.lock().expect("asked").len()
    }

    fn urls(&self) -> Vec<String> {
        self.asked.lock().expect("asked").iter().map(|r| r.url.clone()).collect()
    }
}

#[async_trait::async_trait]
impl Host for Fake {
    async fn sign(&self, _: &Capture) -> Result<String, Unsigned> {
        self.signs.fetch_add(1, Ordering::SeqCst);
        Err(Unsigned::NoProducer)
    }
    async fn hold(&self, digest: &str, bytes: &[u8]) -> Result<(), String> {
        self.held.lock().expect("held").insert(digest.to_owned(), bytes.to_vec());
        Ok(())
    }
    async fn held(&self, digest: &str) -> Option<Vec<u8>> {
        self.held.lock().expect("held").get(digest).cloned()
    }
    async fn drop_held(&self, digest: &str) {
        self.held.lock().expect("held").remove(digest);
    }
    async fn load_index(&self) -> Option<Vec<u8>> {
        self.index.lock().expect("index").clone()
    }
    async fn save_index(&self, bytes: &[u8]) -> Result<(), String> {
        *self.index.lock().expect("index") = Some(bytes.to_vec());
        Ok(())
    }
    async fn setting(&self, key: &str) -> Result<Option<Value>, String> {
        if *self.settings_broken.lock().expect("settings") {
            return Err("broken".into());
        }
        Ok(self.settings.lock().expect("settings").get(key).cloned())
    }
    fn now(&self) -> DateTime<Utc> {
        *self.now.lock().expect("now")
    }
    async fn sleep(&self, d: Duration) {
        self.later(i64::try_from(d.as_secs()).unwrap_or(0));
    }
    async fn fetch(&self, request: Request) -> Result<Response, FetchError> {
        self.asked.lock().expect("asked").push(request);
        tokio::time::sleep(self.slow).await;
        self.script.lock().expect("script").pop_front().unwrap_or_else(|| answer("{\"n\":1}"))
    }
}

const FIRST: About = About {
    id: "first",
    tool: "weather",
    product: "p",
    title: "First",
    address: "https://first.example/api",
    accept: "application/json",
    licence: "CC BY 4.0",
    attribution: "Data from First",
    terms: "https://first.example/terms",
    sends: Sends::RoughArea(5),
    needs: Needs::Area,
    default_on: true,
    pause: Duration::from_secs(1),
    keep: Duration::from_secs(600),
    limit: Duration::from_secs(7200),
    daily_cap: 20,
    max_bytes: 1000,
};
static ONE: About = FIRST;
static TWO: About = About { id: "second", title: "Second", address: "https://second.example", ..FIRST };
static CITIES: About = About { id: "cities", tool: "places", sends: Sends::Nothing, needs: Needs::Name, ..FIRST };

struct Plain(&'static About);

impl Source for Plain {
    fn about(&self) -> &'static About {
        self.0
    }
    fn path(&self, c: Option<&Centre>) -> String {
        c.map_or("/all".to_owned(), |c| format!("/f?lat={}&lon={}", c.lat, c.lon))
    }
    fn check(&self, bytes: &[u8]) -> Result<(), String> {
        serde_json::from_slice::<Value>(bytes).map(|_| ()).map_err(|e| e.to_string())
    }
    fn reading(&self, _: &Question, bytes: &[u8]) -> Result<Value, String> {
        serde_json::from_slice(bytes).map_err(|e| e.to_string())
    }
}

fn answer(body: &str) -> Result<Response, FetchError> {
    Ok(Response { status: 200, body: body.as_bytes().to_vec(), etag: Some("\"v\"".into()), ..Response::default() })
}

fn status(status: u16) -> Result<Response, FetchError> {
    Ok(Response { status, ..Response::default() })
}

fn over(host: &Arc<Fake>, abouts: &[&'static About]) -> Environment {
    let sources = abouts.iter().map(|a| Arc::new(Plain(a)) as Arc<dyn Source>).collect();
    Environment::new(Arc::clone(host) as Arc<dyn Host>, sources)
}

fn cell(lat: f64, lon: f64, r: Resolution) -> String {
    LatLng::new(lat, lon).expect("a point").to_cell(r).to_string()
}

fn here() -> Params {
    Params { area: Some(cell(47.37, 8.54, Resolution::Five)), ..Params::default() }
}

// ── Areas ────────────────────────────────────────────────────────────────────

#[test]
fn an_area_is_a_cell_and_never_a_fine_one() {
    let bound = ciris_persist::federation::location::MAX_LOCATION_PROOF_RESOLUTION;
    for r in 0..=15u8 {
        let c = cell(47.37, 8.54, Resolution::try_from(r).expect("a resolution"));
        assert_eq!(Area::parse(&c).err(), (r > bound).then_some(AreaError::TooFine), "resolution {r}");
    }
    let c = cell(47.37, 8.54, Resolution::Five);
    for bad in ["", "47.37,8.54", "zz", &c.to_uppercase(), &format!("0{c}"), &format!("+{c}")] {
        assert_eq!(Area::parse(bad), Err(AreaError::NotACell), "{bad:?}");
    }
}

/// **The privacy rule**: whatever area is asked with, the request holds the
/// centre of the coarse cell around it, and two people in one coarse cell
/// send the same bytes.
#[tokio::test]
async fn a_request_holds_the_coarse_cells_centre_and_nothing_finer() {
    let coarse = LatLng::new(47.37, 8.54).expect("a point").to_cell(Resolution::Five);
    let fine: Vec<String> = coarse.children(Resolution::Seven).map(|c| c.to_string()).collect();
    assert_eq!(fine.len(), 49);
    let mut sent = std::collections::BTreeSet::new();
    let mut prints = std::collections::BTreeSet::new();
    for c in &fine {
        let host = Arc::new(Fake::new());
        let env = over(&host, &[&ONE]);
        let got = env.refresh("weather", &Params { area: Some(c.clone()), ..Params::default() }).await.expect("an answer");
        sent.extend(host.urls());
        prints.insert(got["capture"]["call"]["fingerprint"].as_str().expect("a fingerprint").to_owned());
        assert_eq!(got["area"], json!({ "cell": coarse.to_string(), "resolution": 5, "asked": c }));
        let index = String::from_utf8(host.index.lock().expect("index").clone().expect("saved")).expect("text");
        assert!(!index.contains(c.as_str()), "the asked cell is not written down");
    }
    let middle = LatLng::from(coarse);
    let url = format!("https://first.example/api/f?lat={:.2}&lon={:.2}", middle.lat(), middle.lng());
    assert_eq!(sent.into_iter().collect::<Vec<_>>(), [url]);
    assert_eq!(prints.len(), 1);
}

#[tokio::test]
async fn a_point_is_refused_and_not_ignored() {
    assert!(serde_json::from_value::<Params>(json!({ "lat": 47.3, "lon": 8.5 })).is_err());
    let host = Arc::new(Fake::new());
    let env = over(&host, &[&ONE, &CITIES]);
    let with = |area: &str| Params { area: Some(area.into()), ..Params::default() };
    let fine = cell(47.37, 8.54, Resolution::Eight);
    let refused = env.refresh("weather", &with(&fine)).await.expect_err("too fine");
    assert_eq!(refused, Refusal::AreaTooFine);
    assert!(!refused.body().to_string().contains(&fine), "a refusal is logged; it does not repeat the cell");
    assert_eq!(env.refresh("weather", &with("47.3")).await, Err(Refusal::NotACell));
    assert_eq!(env.refresh("weather", &Params::default()).await, Err(Refusal::AreaMissing));
    assert_eq!(env.refresh("places", &Params::default()).await, Err(Refusal::NameMissing));
    assert_eq!(env.refresh("secrets", &here()).await, Err(Refusal::UnknownTool));
    assert_eq!(host.asked(), 0);
}

#[tokio::test]
async fn a_name_is_looked_up_here_and_goes_nowhere() {
    let host = Arc::new(Fake::new());
    let env = over(&host, &[&CITIES]);
    let got = env.refresh("places", &Params { name: Some("Atlantis".into()), ..Params::default() }).await.expect("an answer");
    assert_eq!(host.urls(), ["https://first.example/api/all"]);
    assert!(!got["capture"].to_string().contains("Atlantis"));
    env.refresh("places", &Params { name: Some("Paris".into()), ..Params::default() }).await.expect("an answer");
    assert_eq!(host.asked(), 1, "one data set answers every name");
}

// ── Once ─────────────────────────────────────────────────────────────────────

/// **Identical asks at the same time are one request**, and all get its answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identical_asks_at_once_make_one_request() {
    let host = Arc::new(Fake { slow: Duration::from_millis(200), ..Fake::new() });
    // Good for no time at all, so nothing but the sharing can hold back a second.
    static NOW_ONLY: About = About { keep: Duration::ZERO, pause: Duration::ZERO, ..FIRST };
    let env = over(&host, &[&NOW_ONLY]);
    let asks: Vec<_> = (0..20)
        .map(|_| {
            let env = env.clone();
            tokio::spawn(async move { env.refresh("weather", &here()).await })
        })
        .collect();
    for a in asks {
        let got = a.await.expect("no panic").expect("an answer");
        assert_eq!((&got["reading"], &got["ask"]["outcome"]), (&json!({ "n": 1 }), &json!("answered")));
    }
    assert_eq!(host.asked(), 1);
    assert_eq!(host.signs.load(Ordering::SeqCst), 1);
}

/// A failure is shared as well: twenty who wait do not ask twenty times.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failure_is_shared_too() {
    let host = Arc::new(Fake { slow: Duration::from_millis(200), ..Fake::new() });
    host.says(Err(FetchError::Unreachable));
    let env = over(&host, &[&ONE]);
    let asks: Vec<_> = (0..20)
        .map(|_| {
            let env = env.clone();
            tokio::spawn(async move { env.refresh("weather", &here()).await })
        })
        .collect();
    for a in asks {
        assert_eq!(a.await.expect("no panic"), Err(Refusal::Unreachable));
    }
    assert_eq!(host.asked(), 1);
}

#[tokio::test]
async fn an_answer_is_kept_when_whoever_asked_hangs_up() {
    let host = Arc::new(Fake { slow: Duration::from_millis(100), ..Fake::new() });
    let env = over(&host, &[&ONE]);
    let gone = tokio::time::timeout(Duration::from_millis(20), env.refresh("weather", &here())).await;
    assert!(gone.is_err());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(env.read("weather", &here()).await.expect("held")["state"], "fresh");
}

#[tokio::test]
async fn fresh_asks_nobody_unchanged_makes_nothing_and_new_bytes_make_one_capture() {
    let host = Arc::new(Fake::new());
    let env = over(&host, &[&ONE]);
    let first = env.refresh("weather", &here()).await.expect("an answer");
    let again = env.refresh("weather", &here()).await.expect("an answer");
    assert_eq!((host.asked(), &again["ask"]["asked"]), (1, &json!(false)), "still fresh");

    // A 304: fresh again, the same capture.
    host.later(601);
    assert_eq!(env.read("weather", &here()).await.expect("held")["state"], "stale");
    host.says(status(304));
    let same = env.refresh("weather", &here()).await.expect("an answer");
    assert_eq!((&same["state"], &same["ask"]["outcome"]), (&json!("fresh"), &json!("unchanged")));
    assert_eq!(same["capture"], first["capture"]);
    assert_eq!(same["answered_at"], first["answered_at"]);
    assert_ne!(same["confirmed_at"], first["confirmed_at"]);
    assert_eq!(host.asked.lock().expect("asked")[1].etag.as_deref(), Some("\"v\""));

    // A 200 with the same bytes: the same.
    host.later(601);
    assert_eq!(env.refresh("weather", &here()).await.expect("an answer")["capture"], first["capture"]);
    assert_eq!(host.signs.load(Ordering::SeqCst), 1, "no row for a repeat");

    // Other bytes: one new capture, and the old bytes are let go.
    host.later(601);
    host.says(answer("{\"n\":2}"));
    let new = env.refresh("weather", &here()).await.expect("an answer");
    assert_eq!((&new["reading"], &new["ask"]["outcome"]), (&json!({ "n": 2 }), &json!("answered")));
    assert_ne!(new["capture"]["response"], first["capture"]["response"]);
    assert_eq!(new["capture"]["call"], first["capture"]["call"]);
    assert_eq!(host.signs.load(Ordering::SeqCst), 2);
    assert_eq!(host.held.lock().expect("held").len(), 1);
    for _ in 0..50 {
        env.read("weather", &here()).await.expect("held");
    }
    assert_eq!((host.asked(), host.signs.load(Ordering::SeqCst)), (4, 2), "a read makes nothing");
}

#[tokio::test]
async fn the_sources_own_time_is_honoured_up_to_the_limit() {
    for (said, state_after_an_hour) in [(Some(5400), "fresh"), (Some(1), "stale"), (None, "stale")] {
        let host = Arc::new(Fake::new());
        let env = over(&host, &[&ONE]);
        host.says(answer("{}").map(|r| Response { fresh_for: said.map(Duration::from_secs), ..r }));
        env.refresh("weather", &here()).await.expect("an answer");
        host.later(500);
        assert_eq!(env.read("weather", &here()).await.expect("held")["state"], "fresh", "never less than the source's `keep`");
        host.later(3100);
        assert_eq!(env.read("weather", &here()).await.expect("held")["state"], state_after_an_hour, "{said:?}");
    }
}

// ── What is held, and what is said about it ──────────────────────────────────

#[tokio::test]
async fn a_read_never_asks_and_says_how_old_the_answer_is() {
    let host = Arc::new(Fake::new());
    let env = over(&host, &[&ONE]);
    let none = env.read("weather", &here()).await.expect("an answer");
    assert_eq!((&none["state"], &none["reading"], &none["capture"]), (&json!("not_held"), &Value::Null, &Value::Null));
    assert_eq!(host.asked(), 0);

    env.refresh("weather", &here()).await.expect("an answer");
    host.later(3600);
    let stale = env.read("weather", &here()).await.expect("held");
    assert_eq!((&stale["state"], &stale["age_secs"], &stale["reading"]), (&json!("stale"), &json!(3600), &json!({ "n": 1 })));
    assert_eq!(stale["source"]["attribution"], "Data from First");
    assert_eq!(stale["source"]["endpoint"], "first.example/api/f", "a label without the question");
    assert_eq!(stale["trust"], "untrusted_source");

    host.later(3601);
    let over = env.read("weather", &here()).await.expect("an answer");
    assert_eq!((&over["state"], &over["reading"], &over["age_secs"]), (&json!("expired"), &Value::Null, &json!(7201)));
    host.says(Err(FetchError::Unreachable));
    assert_eq!(env.refresh("weather", &here()).await, Err(Refusal::Unreachable), "what is past its limit is no fallback");
}

/// Until the store has a producer for `observation:result:http`, an answer
/// says plainly that its capture is not signed.
#[tokio::test]
async fn a_capture_says_that_it_is_not_signed() {
    let host = Arc::new(Fake::new());
    let got = over(&host, &[&ONE]).refresh("weather", &here()).await.expect("an answer");
    let c = &got["capture"];
    assert_eq!((&c["kind"], &c["row_id"], &c["row_reason"]), (&json!("http"), &Value::Null, &json!("no_producer")));
    assert!(c["row_note"].as_str().expect("a note").contains("is not signed"));
    assert_eq!(c["response"], json!({ "digest": "2bfd14f43d17fc7cea24e0917a8879b4b2f880b8baeec1b9d90fbaad655e71bd", "size": 7 }));
    let url = host.urls().remove(0);
    assert_eq!(c["request"]["size"], json!(url.len() + 4), "GET and the address");
}

/// The call as CC 2.7.11 writes it, checked against Verify's own reading of
/// the same arguments as JSON.
#[test]
fn the_fingerprint_is_the_constitutions() {
    use ciris_verify_core::cde::{ceg_digest, from_json, Value as Cde};
    let area = Area::parse(&cell(47.37, 8.54, Resolution::Five)).expect("an area");
    let call = Call::new(&ONE, Some(area));
    let arguments = from_json(&serde_json::to_string(&call.arguments).expect("json")).expect("arguments");
    let t = |s: &str| Cde::Text(s.into());
    let want = ceg_digest("CEG-call/2", &[t("tool"), t("environment.weather"), arguments, t("")]);
    assert_eq!(call.fingerprint, hex::encode(want));
    assert!(serde_json::to_value(&call.arguments).expect("json").as_object().expect("a map").values().all(Value::is_string));
    let other = Call::new(&TWO, Some(area));
    assert_ne!(call.fingerprint, other.fingerprint);
}

#[tokio::test]
async fn it_is_all_there_after_a_restart_and_evicted_bytes_are_said_and_fetched_again() {
    let host = Arc::new(Fake::new());
    let first = over(&host, &[&ONE]).refresh("weather", &here()).await.expect("an answer");
    let env = over(&host, &[&ONE]);
    assert_eq!(env.read("weather", &here()).await.expect("held")["capture"], first["capture"]);

    for damaged in [None, Some(b"{\"n\":666}".to_vec())] {
        let mut held = host.held.lock().expect("held");
        let digest = held.keys().next().cloned().expect("bytes");
        match damaged {
            None => held.remove(&digest),
            Some(b) => held.insert(digest, b),
        };
        drop(held);
        let gone = env.read("weather", &here()).await.expect("an answer");
        assert_eq!((&gone["state"], &gone["reading"]), (&json!("evicted"), &Value::Null));
        let asked = host.asked();
        let back = env.refresh("weather", &here()).await.expect("an answer");
        assert_eq!((&back["reading"], host.asked()), (&json!({ "n": 1 }), asked + 1), "fresh or not, it is asked for");
        assert_eq!(host.asked.lock().expect("asked")[asked].etag, None, "a 304 would bring no bytes");
        assert_eq!(back["capture"], first["capture"], "the same bytes are the same capture");
    }
    assert_eq!(host.signs.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn what_is_held_stays_bounded() {
    static EASY: About = About { daily_cap: 10_000, pause: Duration::ZERO, ..FIRST };
    let host = Arc::new(Fake::new());
    let env = over(&host, &[&EASY]);
    let cells = LatLng::new(47.0, 8.0).expect("a point").to_cell(Resolution::Two).children(Resolution::Five).take(320);
    for (i, c) in cells.enumerate() {
        host.says(answer(&format!("{{\"n\":{i}}}")));
        env.refresh("weather", &Params { area: Some(c.to_string()), ..Params::default() }).await.expect("an answer");
        host.later(1);
    }
    assert_eq!(host.held.lock().expect("held").len(), 300);
}

// ── Manners ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_source_that_refuses_is_left_alone_even_after_a_restart() {
    for code in [403, 429, 503] {
        let host = Arc::new(Fake::new());
        let env = over(&host, &[&ONE]);
        env.refresh("weather", &here()).await.expect("an answer");
        host.later(601);
        host.says(status(code).map(|r| Response { retry_after: Some(Duration::from_secs(1000)), ..r }));
        let kept = env.refresh("weather", &here()).await.expect("the earlier answer");
        assert_eq!((&kept["state"], &kept["reading"]), (&json!("stale"), &json!({ "n": 1 })));
        assert_eq!(kept["ask"]["reason_id"], "environment.source_turned_away");
        assert_eq!(kept["ask"]["source_status"], json!(code));
        let elsewhere = Params { area: Some(cell(0.0, 0.0, Resolution::Five)), ..Params::default() };
        let env = over(&host, &[&ONE]);
        host.later(900);
        assert!(matches!(env.refresh("weather", &elsewhere).await, Err(Refusal::Resting(s)) if s <= 100), "{code}");
        assert_eq!(host.asked(), 2);
        host.later(101);
        env.refresh("weather", &elsewhere).await.expect("asked again");
    }
}

#[tokio::test]
async fn silence_twice_is_a_rest_and_a_no_is_not_an_empty_answer() {
    let host = Arc::new(Fake::new());
    let env = over(&host, &[&ONE]);
    for _ in 0..2 {
        host.says(Err(FetchError::Unreachable));
        assert_eq!(env.refresh("weather", &here()).await, Err(Refusal::Unreachable));
    }
    assert!(matches!(env.refresh("weather", &here()).await, Err(Refusal::Resting(_))));
    host.later(61);
    host.says(status(404));
    assert_eq!(env.refresh("weather", &here()).await, Err(Refusal::Declined(404)));
    host.says(answer("<html>Sign in to the hotel</html>"));
    assert_eq!(env.refresh("weather", &here()).await, Err(Refusal::Unreadable));
    host.says(status(307));
    assert_eq!(env.refresh("weather", &here()).await, Err(Refusal::Declined(307)));
    assert!(host.held.lock().expect("held").is_empty());
    assert_eq!(host.signs.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_day_has_its_cap_and_says_so() {
    let host = Arc::new(Fake::new());
    let env = over(&host, &[&ONE]);
    for n in 0..20 {
        host.says(answer(&format!("{{\"n\":{n}}}")));
        env.refresh("weather", &here()).await.expect("an answer");
        host.later(601);
    }
    let env = over(&host, &[&ONE]);
    let kept = env.refresh("weather", &here()).await.expect("the earlier answer");
    assert_eq!((&kept["ask"]["reason_id"], &kept["ask"]["asked"]), (&json!("environment.daily_cap"), &json!(false)));
    assert_eq!(host.asked(), 20);
    assert_eq!(env.sources().await["sources"][0]["asked_today"], 20);
    host.later(86_400);
    env.refresh("weather", &here()).await.expect("another day");
    assert_eq!(host.asked(), 21);
}

#[tokio::test]
async fn the_second_source_is_asked_when_the_first_does_not_answer() {
    let host = Arc::new(Fake::new());
    let env = over(&host, &[&ONE, &TWO]);
    host.says(Err(FetchError::Unreachable));
    let got = env.refresh("weather", &here()).await.expect("an answer");
    assert_eq!((&got["source"]["id"], &got["state"]), (&json!("second"), &json!("fresh")));
    assert!(host.urls()[1].starts_with("https://second.example/f?"));
    assert_eq!(env.read("weather", &here()).await.expect("held")["source"]["id"], "second");
}

// ── Settings ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn settings_switch_and_move_a_source() {
    let host = Arc::new(Fake::new());
    let env = over(&host, &[&ONE]);
    env.refresh("weather", &here()).await.expect("an answer");
    host.set("environment.first.address", json!("https://mine.example/met/"));
    let moved = env.refresh("weather", &here()).await.expect("an answer");
    assert!(host.urls()[1].starts_with("https://mine.example/met/f?"), "another address is asked, fresh or not");
    assert_eq!(host.asked.lock().expect("asked")[1].etag, None);
    assert_eq!(moved["source"]["endpoint"], "mine.example/met/f");

    host.set("environment.first.on", json!(false));
    assert_eq!(env.read("weather", &here()).await, Err(Refusal::SourceOff));
    assert_eq!(env.refresh("weather", &here()).await, Err(Refusal::SourceOff));
    assert_eq!(env.free_tools().await, json!({ "free_tools": [{ "id": "weather", "default_on": true, "asks": [], "sends": "place_rough" }] }));

    host.set("environment.first.on", json!(true));
    for bad in ["http://mine.example", "https://me:pw@mine.example", "https://mine.example/?q=1", "file:///etc/passwd", "mine.example"] {
        host.set("environment.first.address", json!(bad));
        assert_eq!(env.refresh("weather", &here()).await, Err(Refusal::SettingsUnreadable), "{bad}");
    }
    host.set("environment.first.address", json!("https://mine.example"));
    *host.settings_broken.lock().expect("settings") = true;
    assert_eq!(env.refresh("weather", &here()).await, Err(Refusal::SettingsUnreadable), "an unread switch is not an on switch");
    assert_eq!(host.asked(), 2);
}

#[test]
fn outside_prose_is_wrapped_and_plain() {
    let v = json!("a\u{0}b\n\n c\u{202e}\u{200b}d\u{e0041}");
    assert_eq!(untrusted(Some(&v), 50), json!({ "untrusted_text": "a b cd" }));
    assert_eq!(plain(&"é".repeat(10), 4), "ééé…");
    assert_eq!(untrusted(Some(&json!(5)), 50), Value::Null);
}

// ── The real sources and the routes ──────────────────────────────────────────

#[tokio::test]
async fn every_real_source_states_its_terms_and_a_usable_address() {
    let mut ids = std::collections::BTreeSet::new();
    for s in super::sources::all() {
        let a = s.about();
        assert!(ids.insert(a.id), "{} twice", a.id);
        for t in [a.licence, a.attribution, a.title, a.terms] {
            assert!(!t.is_empty(), "{}", a.id);
        }
        assert!(a.address.starts_with("https://") && !a.address.ends_with('/'), "{}", a.id);
        assert!(a.keep <= a.limit && a.daily_cap > 0 && a.pause >= Duration::from_secs(1), "{}", a.id);
        for leaf in ["on", "address", "keep_secs"] {
            crate::graph_config::config_key_is_a_leaf(&format!("environment.{}.{leaf}", a.id)).expect("a settings key");
        }
        if let Sends::RoughArea(r) = a.sends {
            assert!(r <= super::source::DEFAULT_RESOLUTION, "{}", a.id);
            // api.met.no answers 403 to five decimals; no address holds more than two.
            let centre = Area::parse(&cell(-33.8688, 151.2093, Resolution::Five)).expect("an area").centre();
            let path = s.path(Some(&centre));
            let digits = |t: &str| t.bytes().take_while(u8::is_ascii_digit).count();
            assert_eq!(path.split('.').filter(|t| digits(t) == 2).count(), 2, "{path}");
            assert!(path.split('.').all(|t| digits(t) <= 2), "{path}");
        }
    }
    let host = Arc::new(Fake::new());
    let env = Environment::new(host, super::sources::all());
    assert_eq!(env.free_tools().await["free_tools"], json!([
        { "id": "places", "default_on": true, "asks": ["GeoNames"], "sends": "nothing" },
        { "id": "weather", "default_on": true, "asks": ["MET Norway"], "sends": "place_rough" },
        { "id": "alerts", "default_on": true, "asks": ["US National Weather Service"], "sends": "place_rough" },
        { "id": "earthquakes", "default_on": true, "asks": ["US Geological Survey"], "sends": "nothing" },
    ]));
}

async fn call(env: &Environment, method: &str, path: &str, body: Option<(&str, String)>) -> (u16, Value) {
    use tower::ServiceExt as _;
    let mut r = axum::http::Request::builder().method(method).uri(path);
    if let Some((kind, _)) = &body {
        r = r.header("content-type", *kind);
    }
    let r = r.body(axum::body::Body::from(body.map(|b| b.1).unwrap_or_default())).expect("a request");
    let r = super::routes::ungated(env.clone()).oneshot(r).await.expect("an answer");
    let status = r.status().as_u16();
    let bytes = axum::body::to_bytes(r.into_body(), 1 << 20).await.expect("a body");
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn no_get_asks_the_outside_world() {
    let host = Arc::new(Fake::new());
    let env = Environment::new(Arc::clone(&host) as Arc<dyn Host>, super::sources::all());
    let area = here().area.expect("an area");
    for p in ["weather", "alerts", "earthquakes"] {
        let (code, got) = call(&env, "GET", &format!("/v1/environment/{p}?area={area}"), None).await;
        assert_eq!((code, &got["data"]["state"]), (200, &json!("not_held")), "{p}");
    }
    assert_eq!(call(&env, "GET", "/v1/environment/places?name=Paris&limit=3", None).await.0, 200);
    assert_eq!(call(&env, "GET", "/v1/environment/free-tools", None).await.0, 200);
    assert_eq!(call(&env, "GET", "/v1/environment/sources", None).await.1["data"]["sources"].as_array().map(Vec::len), Some(4));
    let (code, got) = call(&env, "GET", "/v1/environment/weather?lat=47.3&lon=8.5", None).await;
    assert_eq!((code, &got["reason_id"]), (400, &json!("environment.bad_request")));
    assert_eq!(host.asked(), 0);

    let body = json!({ "area": area }).to_string();
    assert_eq!(call(&env, "POST", "/v1/environment/weather/refresh", Some(("text/plain", body.clone()))).await.0, 400, "a form of another site");
    assert_eq!(host.asked(), 0);
    host.says(answer(super::sources::met_forecast()));
    let (code, got) = call(&env, "POST", "/v1/environment/weather/refresh", Some(("application/json", body))).await;
    assert_eq!((code, &got["data"]["state"]), (200, &json!("fresh")));
    assert_eq!(got["data"]["reading"]["steps"][0]["temperature_c"], json!(-3.4));
    let url = host.urls().remove(0);
    assert!(url.starts_with("https://api.met.no/weatherapi/locationforecast/2.0/complete?lat=47."), "{url}");
}

#[tokio::test]
async fn how_long_an_answer_is_fresh_is_a_setting_and_never_less_than_the_source_says() {
    let host = Arc::new(Fake::new());
    let env = over(&host, &[&ONE]);
    let outcome = async || env.refresh("weather", &here()).await.map(|a| a["ask"]["outcome"].clone());
    host.set("environment.first.keep_secs", json!(3600));
    assert_eq!(outcome().await, Ok(json!("answered")));
    host.later(3590);
    assert_eq!(outcome().await, Ok(json!("still_fresh")));
    host.set("environment.first.keep_secs", json!(0));
    host.says(answer("{\"n\":2}").map(|r| Response { fresh_for: Some(Duration::from_secs(500)), ..r }));
    host.later(20);
    assert_eq!(outcome().await, Ok(json!("answered")));
    host.later(490);
    assert_eq!(outcome().await, Ok(json!("still_fresh")), "its own Expires counts");
    host.later(20);
    host.set("environment.first.keep_secs", json!("soon"));
    let asked = host.asked();
    let held = env.refresh("weather", &here()).await.expect("what is held");
    assert_eq!(held["ask"]["reason_id"], "environment.settings_unreadable");
    assert_eq!(held["ask"]["asked"], false);
    assert_eq!(host.asked(), asked, "a setting that cannot be read asks nobody");
}

/// A source that covers nothing.
struct Nowhere(&'static About);

impl Source for Nowhere {
    fn about(&self) -> &'static About {
        self.0
    }
    fn path(&self, c: Option<&Centre>) -> String {
        Plain(self.0).path(c)
    }
    fn covers(&self, _: Area) -> bool {
        false
    }
    fn check(&self, _: &[u8]) -> Result<(), String> {
        Ok(())
    }
    fn reading(&self, _: &Question, _: &[u8]) -> Result<Value, String> {
        Ok(json!({}))
    }
}

#[tokio::test]
async fn an_area_a_source_does_not_cover_is_never_sent_to_it() {
    let host = Arc::new(Fake::new());
    let env = Environment::new(Arc::clone(&host) as Arc<dyn Host>, vec![Arc::new(Nowhere(&ONE))]);
    let refused = env.refresh("weather", &here()).await.expect_err("nobody covers it");
    assert_eq!((refused, refused.status()), (Refusal::NotCovered, 422));
    assert_eq!(refused.body()["reason_id"], "environment.not_covered");
    assert_eq!(host.asked(), 0);
    assert_eq!(env.sources().await["sources"][0]["asked_today"], 0, "and it does not count");

    // The next source of the tool is asked, and what became of that is said.
    let env = Environment::new(Arc::clone(&host) as Arc<dyn Host>, vec![Arc::new(Nowhere(&ONE)), Arc::new(Plain(&TWO))]);
    host.says(Err(FetchError::Unreachable));
    assert_eq!(env.refresh("weather", &here()).await, Err(Refusal::Unreachable));
    assert_eq!(env.refresh("weather", &here()).await.expect("an answer")["source"]["id"], "second");
    assert!(host.urls().iter().all(|u| u.starts_with("https://second.example/")));

    // The real ones: alerts for Zurich ask nobody.
    let host = Arc::new(Fake::new());
    let env = Environment::new(Arc::clone(&host) as Arc<dyn Host>, super::sources::all());
    assert_eq!(env.refresh("alerts", &here()).await, Err(Refusal::NotCovered));
    assert_eq!(host.asked(), 0);
}
