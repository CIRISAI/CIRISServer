//! What the search adapter asks each service, and what it makes of the answers.
//! Who is asked after whom, and who is left alone, is tested on a node
//! (`tests/units.rs`).

use super::*;

fn q(language: &str) -> Question {
    Question { words: "maize & rust".to_owned(), language: language.to_owned() }
}

/// What `service` is asked at `base`.
fn asked(service: &Service, base: &str, q: &Question) -> String {
    let (path, query) = (service.asks)(q);
    let mut address = below(&its_address(base, &q.language).expect(base), path);
    address.query_pairs_mut().extend_pairs(query);
    address.to_string()
}

/// Title, address and text of each of `found`.
fn told(found: &[Found]) -> Vec<(String, String, String)> {
    let part = |v: &Value, name: &str| v[name]["untrusted_text"].as_str().unwrap_or_default().to_owned();
    let told = found.iter().map(Found::told);
    told.map(|f| (part(&f, "title"), f["url"].as_str().unwrap().to_owned(), part(&f, "text"))).collect()
}

fn page(title: &str, url: &str, text: &str) -> (String, String, String) {
    (title.to_owned(), url.to_owned(), text.to_owned())
}

#[test]
fn each_service_is_asked_in_its_own_words() {
    let [searxng, yacy, mwmbl] = &ENGINES;
    assert_eq!(
        asked(searxng, "http://192.168.1.4:8080/", &q("sw")),
        "http://192.168.1.4:8080/search?q=maize+%26+rust&format=json&language=sw"
    );
    assert_eq!(
        asked(yacy, "http://localhost:8090", &q("de")),
        "http://localhost:8090/yacysearch.json?query=maize+%26+rust&resource=global&maximumRecords=10&lr=lang_de"
    );
    assert_eq!(asked(mwmbl, mwmbl.address, &q("de")), "https://api.mwmbl.org/api/v2/search/?q=maize+%26+rust");
    assert_eq!(
        asked(&ENCYCLOPAEDIA, ENCYCLOPAEDIA.address, &q("sw")),
        "https://sw.wikipedia.org/w/api.php?action=query&format=json&formatversion=2&generator=search&gsrlimit=3\
         &prop=extracts%7Cinfo&exintro=1&explaintext=1&exlimit=3&exsentences=3&inprop=url&gsrsearch=maize+%26+rust"
    );
}

#[test]
fn a_hidden_key_is_called_what_it_is_and_its_id_stays_here() {
    let id = "0b6e7a52-7d6c-4f2e-9a55-3f0c2b1d4e5f";
    for (said, told) in [
        (format!("who takes {{SECRET:{id}:an API key}} now"), "who takes [an API key, hidden] now"),
        (format!("{{SECRET:{id}}} and {{SECRET:{id}: }}"), "[key, hidden] and [key, hidden]"),
        (format!("cut off {{SECRET:{id}:an A"), "cut off [an A, hidden]"),
        (format!("cut off {{SECRET:{}", &id[..8]), "cut off [key, hidden]"),
        ("{SECRET} {secret:x} }{".to_owned(), "{SECRET} {secret:x} }{"),
    ] {
        assert_eq!(without_ids(&said), told);
    }
}

#[test]
fn a_page_is_told_once_and_only_if_it_is_one() {
    let long = "word ".repeat(80);
    let said = json!({ "results": [
        { "title": "  Maize\n rust ", "url": "http://www.example.org/a/", "content": "one" },
        { "title": "the same", "url": "https://example.org/a", "content": "two" },
        { "title": "another port", "url": "https://example.org:8443/a", "content": "" },
        { "title": "no page", "url": "javascript:alert(1)", "content": "x" },
        { "title": null, "url": "https://example.org/b?x=1", "content": long },
        "no object",
    ]});
    let found = (ENGINES[0].reads)(&said);
    let mut cut = "word ".repeat(63);
    cut.replace_range(314.., "…");
    assert_eq!(
        told(&found),
        [
            page("Maize rust", "https://example.org/a", "one"),
            page("another port", "https://example.org:8443/a", ""),
            page("https://example.org/b?x=1", "https://example.org/b?x=1", &cut),
        ]
    );
    assert!(found[1].told().get("text").is_none(), "nothing is said of a page that says nothing");
    for none in [json!({}), json!({ "results": null }), json!({ "results": "no" })] {
        assert!((ENGINES[0].reads)(&none).is_empty());
    }
}

#[test]
fn yacy_writes_its_json_as_if_it_were_xml() {
    let item = json!({ "title": "T", "link": "https://example.org/?a=1&amp;b=2", "description": "a <b>bold</b> word, 1 < 2" });
    let found = (ENGINES[1].reads)(&json!({ "channels": [{ "items": [item] }] }));
    assert_eq!(told(&found), [page("T", "https://example.org/?a=1&b=2", "a bold word, 1 < 2")]);
    assert!((ENGINES[1].reads)(&json!({ "channels": [] })).is_empty());
}

#[test]
fn the_article_that_fits_best_comes_first() {
    let article = |index: i64, title: &str| json!({ "index": index, "title": title, "fullurl": format!("https://en.wikipedia.org/wiki/{title}"), "extract": "It is." });
    let found = (ENCYCLOPAEDIA.reads)(&json!({ "query": { "pages": [article(2, "Rust"), article(1, "Maize")] } }));
    let titles: Vec<_> = told(&found).into_iter().map(|(title, ..)| title).collect();
    assert_eq!(titles, ["Maize", "Rust"]);
    assert!((ENCYCLOPAEDIA.reads)(&json!({ "batchcomplete": true })).is_empty(), "nothing found is an answer");
}

#[test]
fn what_is_told_names_its_sources_and_who_did_not_answer() {
    let found = |urls: &[&str]| (ENGINES[0].reads)(&json!({ "results": urls.iter().map(|u| json!({ "title": "t", "url": u })).collect::<Vec<_>>() }));
    let answered = |found: Vec<Found>, credit: &'static str| Told { credits: if found.is_empty() { vec![] } else { vec![credit] }, found, answered: true, refusals: vec![] };
    let silent = || Told { refusals: vec![says(&ENGINES[2], Whose::Unreachable, reason::UNREACHABLE, "can't be reached")], ..Told::default() };

    // The article stands once, with the encyclopaedia.
    let many: Vec<String> = (0..12).map(|i| format!("https://example.org/{i}")).collect();
    let many: Vec<&str> = ["https://en.wikipedia.org/wiki/Maize"].into_iter().chain(many.iter().map(String::as_str)).collect();
    let all = said(&q("en"), answered(found(&many), "A"), answered(found(&many[..1]), "B")).unwrap();
    assert_eq!((all["results"].as_array().unwrap().len(), &all["results"][0]["url"]), (MOST, &json!("https://example.org/0")));
    assert_eq!((&all["encyclopedia"][0]["url"], &all["source"]), (&json!(many[0]), &json!("A; B")));
    assert_eq!((&all["searched_for"], &all["note"], all.get("left_out")), (&json!("maize & rust"), &json!(THEIR_WORDS), None));

    // One that did not answer is named, and "nothing was found" is not said for it.
    let half = said(&q("en"), silent(), answered(vec![], "B")).unwrap();
    assert_eq!(half["left_out"], json!(["Mwmbl, an open, non-profit search engine can't be reached"]));
    assert_eq!((&half["result"], half.get("results")), (&json!("Nothing was found. Other words may find something."), None));

    // Nobody answered: that is no "nothing found".
    let none = said(&q("en"), silent(), Told::default()).unwrap_err();
    assert_eq!((none.whose, none.reason.as_str()), (Whose::Unreachable, reason::UNREACHABLE));
    assert_eq!(none.text, "Nobody could be asked: Mwmbl, an open, non-profit search engine can't be reached.");
    let off = said(&q("en"), Told::default(), Told::default()).unwrap_err();
    assert_eq!((off.whose, off.reason.as_str()), (Whose::Node, "units.no_service"));
}

#[test]
fn a_service_that_says_no_says_how_long() {
    let no = |status: u16, after: Option<u64>| {
        let r = read(&ENGINES[2], &Reply { status, body: b"{}".to_vec(), retry_after: after.map(Duration::from_secs) }).unwrap_err();
        (r.whose, r.reason, r.retry_after_ms)
    };
    let of = |whose, reason: &str, ms| (whose, reason.to_owned(), ms);
    assert_eq!(no(429, None), of(Whose::Unreachable, reason::RATE_LIMITED, Some(900_000)));
    assert_eq!(no(403, Some(5)), of(Whose::Unreachable, reason::RATE_LIMITED, Some(5_000)));
    assert_eq!(no(503, None), of(Whose::Unreachable, reason::FAULT, Some(60_000)));
    assert_eq!(no(400, None), of(Whose::Service, reason::REFUSED, None));
    let page = read(&ENGINES[2], &Reply { status: 200, body: b"<html>".to_vec(), retry_after: None }).unwrap_err();
    assert_eq!((page.whose, page.reason.as_str()), (Whose::Unreachable, reason::FAULT));
    assert!(!page.to_string().contains("html"), "what came instead is not repeated");
}

#[test]
fn what_the_owner_can_set() {
    let unit = Search::new();
    let set = |name: &str, value: Value| unit.setting(name, &value);
    for (name, value) in [
        ("searxng", json!({ "address": "http://192.168.1.4:8080" })),
        ("wikipedia", json!({ "address": "https://{language}.wiki.example.org/" })),
        ("mwmbl", json!({ "address": "" })),
        ("language", json!({ "code": "de" })),
    ] {
        assert_eq!(set(name, value), Ok(None), "{name}");
    }
    for (name, value) in [
        ("searxng", json!({ "address": "http://search.example.org" })),
        ("searxng", json!({ "address": "https://search.example.org/?key=1" })),
        ("searxng", json!({})),
        ("google", json!({ "address": "https://example.org" })),
        ("language", json!({ "code": "1" })),
    ] {
        assert!(set(name, value).is_err(), "{name}");
    }
    assert_eq!([two_letters("DE"), two_letters("de-AT"), two_letters("d/"), two_letters("")], [Some("de".into()), Some("de".into()), None, None]);
}
