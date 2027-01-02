//! The services: where each is, how it is asked, and what it answers.

use std::time::Duration;

use reqwest::Url;
use serde_json::{json, Map, Value};

use super::folded;

/// What is looked for.
pub(super) struct Question {
    pub words: String,
    /// Two letters.
    pub language: String,
}

/// A page that was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Found {
    title: String,
    pub url: Url,
    text: String,
}

/// A service, and what it asks of those who use it.
pub(super) struct Service {
    /// Its setting.
    pub name: &'static str,
    /// Who runs it, for a person.
    pub title: &'static str,
    /// Where it is. Empty for one that somebody has to run themselves.
    pub address: &'static str,
    /// What has to stand beside what it finds.
    pub credit: &'static str,
    /// The time between two questions.
    pub pause: Duration,
    pub within: Duration,
    /// The path below its address, and the query.
    pub asks: fn(&Question) -> (&'static str, Vec<(&'static str, String)>),
    pub reads: fn(&Value) -> Vec<Found>,
}

/// Those that know the web, the owner's own first.
pub(super) static ENGINES: [Service; 3] = [
    Service {
        name: "searxng",
        title: "your own SearXNG",
        address: "",
        credit: "Search by your own SearXNG",
        pause: Duration::ZERO,
        within: Duration::from_secs(15),
        asks: |q| ("search", vec![("q", q.words.clone()), ("format", "json".into()), ("language", q.language.clone())]),
        reads: |said| one_each(list(said, "results").map(|r| found(text(r, "title"), text(r, "url"), text(r, "content")))),
    },
    Service {
        name: "yacy",
        title: "your own YaCy, peer to peer",
        address: "",
        credit: "Search by the YaCy peer network",
        pause: Duration::ZERO,
        within: Duration::from_secs(25),
        asks: |q| {
            let language = format!("lang_{}", q.language);
            let most = ("maximumRecords", "10".into());
            ("yacysearch.json", vec![("query", q.words.clone()), ("resource", "global".into()), most, ("lr", language)])
        },
        reads: |said| {
            let items = said.get("channels").and_then(|c| c.get(0)).map(|first| list(first, "items"));
            // Its addresses are written as for XML, in JSON too, and its texts
            // with tags in them.
            let read = |i: &Value| found(text(i, "title"), &unescaped(text(i, "link")), &without_tags(text(i, "description")));
            items.map_or_else(Vec::new, |items| one_each(items.map(read)))
        },
    },
    Service {
        name: "mwmbl",
        title: "Mwmbl, an open, non-profit search engine",
        address: "https://api.mwmbl.org",
        credit: "Search by mwmbl.org",
        // Of its terms: no faster than one in a second, 1,000 in a month.
        pause: Duration::from_millis(1100),
        within: Duration::from_secs(15),
        asks: |q| ("api/v2/search/", vec![("q", q.words.clone())]),
        reads: |said| one_each(list(said, "results").map(|r| found(text(r, "title"), text(r, "url"), text(r, "content")))),
    },
];

/// The articles that fit best, each with its first sentences.
pub(super) static ENCYCLOPAEDIA: Service = Service {
    name: "wikipedia",
    title: "Wikipedia",
    address: "https://{language}.wikipedia.org",
    credit: "Text from Wikipedia, CC BY-SA 4.0",
    pause: Duration::from_millis(200),
    within: Duration::from_secs(15),
    asks: |q| {
        let fixed = [
            ("action", "query"),
            ("format", "json"),
            ("formatversion", "2"),
            ("generator", "search"),
            ("gsrlimit", "3"),
            ("prop", "extracts|info"),
            ("exintro", "1"),
            ("explaintext", "1"),
            ("exlimit", "3"),
            ("exsentences", "3"),
            ("inprop", "url"),
        ];
        let mut query: Vec<_> = fixed.map(|(k, v)| (k, v.to_owned())).into();
        query.push(("gsrsearch", q.words.clone()));
        ("w/api.php", query)
    },
    reads: |said| {
        let mut pages: Vec<&Value> = said.get("query").map(|q| list(q, "pages").collect()).unwrap_or_default();
        pages.sort_by_key(|p| p.get("index").and_then(Value::as_i64).unwrap_or(99));
        one_each(pages.into_iter().map(|p| found(text(p, "title"), text(p, "fullurl"), text(p, "extract"))))
    },
};

impl Found {
    /// As it is told. What the page says of itself is marked as somebody's words.
    pub(super) fn told(&self) -> Value {
        let theirs = |text: &str| json!({ "untrusted_text": text });
        let mut told = Map::new();
        told.insert("title".into(), theirs(&self.title));
        told.insert("url".into(), json!(self.url.as_str()));
        if !self.text.is_empty() {
            told.insert("text".into(), theirs(&self.text));
        }
        Value::Object(told)
    }
}

fn found(title: &str, url: &str, text: &str) -> Option<Found> {
    let url = Url::parse(url.trim()).ok().filter(|u| ["http", "https"].contains(&u.scheme()) && u.as_str().len() <= 2000)?;
    let title = Some(short(title, 160)).filter(|t| !t.is_empty()).unwrap_or_else(|| url.to_string());
    Some(Found { title, url, text: short(text, 320) })
}

/// Each page once: engines list it with and without `www`, with `http` and with
/// `https`.
fn one_each(found: impl Iterator<Item = Option<Found>>) -> Vec<Found> {
    let page = |u: &Url| {
        let host = u.host_str().unwrap_or_default();
        let host = host.strip_prefix("www.").or_else(|| host.strip_prefix("m.")).unwrap_or(host);
        format!("{host}:{:?}{}?{}", u.port(), u.path().trim_end_matches('/'), u.query().unwrap_or_default())
    };
    let mut kept: Vec<Found> = Vec::new();
    for f in found.flatten() {
        match kept.iter_mut().find(|k| page(&k.url) == page(&f.url)) {
            Some(k) if k.url.scheme() == "http" => k.url = f.url,
            Some(_) => {}
            None => kept.push(f),
        }
    }
    kept
}

fn list<'a>(of: &'a Value, name: &str) -> impl Iterator<Item = &'a Value> {
    of.get(name).and_then(Value::as_array).into_iter().flatten().filter(|v| v.is_object())
}

fn text<'a>(of: &'a Value, name: &str) -> &'a str {
    of.get(name).and_then(Value::as_str).unwrap_or_default()
}

/// At most `most` characters, cut after a word.
fn short(text: &str, most: usize) -> String {
    let text = folded(text);
    if text.chars().count() <= most {
        return text;
    }
    let cut: String = text.chars().take(most - 1).collect();
    let whole = cut.rsplit_once(' ').map_or(cut.as_str(), |(words, _)| words);
    format!("{whole}…")
}

fn unescaped(text: &str) -> String {
    let signs = [("&lt;", "<"), ("&gt;", ">"), ("&quot;", "\""), ("&#39;", "'"), ("&amp;", "&")];
    signs.iter().fold(text.to_owned(), |t, (written, sign)| t.replace(written, sign))
}

fn without_tags(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, tag)) = rest.split_once('<') {
        out.push_str(before);
        match tag.split_once('>') {
            Some((_, after)) => rest = after,
            None => {
                // No tag, only the sign.
                out.push('<');
                rest = tag;
            }
        }
    }
    out.push_str(rest);
    out
}
