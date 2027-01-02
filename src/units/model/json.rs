//! JSON whose members keep their order, and the object in a model's words.
//!
//! A model writes the members of an object in the order in which it read them,
//! and a form that puts its reasons before its verdict relies on that.
//! `serde_json`'s own map sorts them.

use std::fmt;

use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{Map, Value};

/// How deep JSON may be nested.
const DEEPEST: u8 = 64;
/// The longest answer in which an object is looked for among other words.
const LONGEST: usize = 1 << 20;

/// A JSON value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Json {
    /// Any value, as its text. Nobody looks into it.
    Text(String),
    List(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    /// What `value` is written as.
    pub(super) fn of(value: &impl Serialize) -> Self {
        // Plain data, whose keys are strings: it always has a text.
        Self::Text(serde_json::to_string(value).unwrap_or_else(|_| "null".to_owned()))
    }

    /// An object of these members, in this order.
    pub(super) fn object<const N: usize>(members: [(&str, Self); N]) -> Self {
        Self::Object(members.map(|(k, v)| (k.to_owned(), v)).into())
    }

    /// Read `text`, every object in the order in which it is written.
    pub(super) fn read(text: &str) -> Option<Self> {
        Self::at(text.trim(), DEEPEST)
    }

    fn at(text: &str, deeper: u8) -> Option<Self> {
        let deeper = deeper.checked_sub(1)?;
        Some(match text.as_bytes().first()? {
            b'{' => {
                let Members(m) = serde_json::from_str(text).ok()?;
                Self::Object(m.into_iter().map(|(k, v)| Some((k, Self::at(v.get(), deeper)?))).collect::<Option<_>>()?)
            }
            b'[' => {
                let l: Vec<&RawValue> = serde_json::from_str(text).ok()?;
                Self::List(l.into_iter().map(|v| Self::at(v.get(), deeper)).collect::<Option<_>>()?)
            }
            _ => Self::Text(serde_json::from_str::<Value>(text).ok()?.to_string()),
        })
    }

    /// The member `name`.
    pub(super) fn get(&self, name: &str) -> Option<&Self> {
        match self {
            Self::Object(m) => m.iter().find(|(k, _)| k == name).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Set the member `name`, in its old place where it had one.
    pub(super) fn put(&mut self, name: &str, value: Self) {
        if let Self::Object(m) = self {
            match m.iter_mut().find(|(k, _)| k == name) {
                Some((_, v)) => *v = value,
                None => m.push((name.to_owned(), value)),
            }
        }
    }

    /// Take the member `name` away.
    pub(super) fn take(&mut self, name: &str) -> Option<Self> {
        let Self::Object(m) = self else { return None };
        let at = m.iter().position(|(k, _)| k == name)?;
        Some(m.remove(at).1)
    }

    /// Lay `other` over this (RFC 7386): a null takes a member away, an object
    /// goes over the object that is there, and anything else replaces.
    pub(super) fn lay_over(&mut self, other: &Map<String, Value>) {
        for (name, value) in other {
            match value {
                Value::Null => {
                    self.take(name);
                }
                Value::Object(inner) => {
                    let mut there = self.get(name).and_then(|j| Self::read(&j.to_string())).unwrap_or_else(|| Self::object([]));
                    if !matches!(there, Self::Object(_)) {
                        there = Self::object([]);
                    }
                    there.lay_over(inner);
                    self.put(name, there);
                }
                _ => self.put(name, Self::of(value)),
            }
        }
    }

    /// The string it is, where it is one.
    pub(super) fn string(&self) -> Option<String> {
        match self {
            Self::Text(t) => serde_json::from_str(t).ok(),
            _ => None,
        }
    }
}

impl fmt::Display for Json {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(t) => f.write_str(t),
            Self::List(l) => {
                f.write_str("[")?;
                for (i, v) in l.iter().enumerate() {
                    write!(f, "{}{v}", if i == 0 { "" } else { "," })?;
                }
                f.write_str("]")
            }
            Self::Object(m) => {
                f.write_str("{")?;
                for (i, (k, v)) in m.iter().enumerate() {
                    write!(f, "{}{}:{v}", if i == 0 { "" } else { "," }, Value::from(k.as_str()))?;
                }
                f.write_str("}")
            }
        }
    }
}

/// The members of an object as they are written.
struct Members<'a>(Vec<(String, &'a RawValue)>);

impl<'de: 'a, 'a> Deserialize<'de> for Members<'a> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct InOrder;
        impl<'de> Visitor<'de> for InOrder {
            type Value = Vec<(String, &'de RawValue)>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Self::Value, A::Error> {
                let mut all = Vec::new();
                while let Some(member) = m.next_entry()? {
                    all.push(member);
                }
                Ok(all)
            }
        }
        d.deserialize_map(InOrder).map(Members)
    }
}

/// The JSON object in a model's words. `cut`: they end before the model did.
pub(super) fn object_in(words: &str, cut: bool) -> Option<String> {
    let words = words.trim();
    if is_object(words) {
        return Some(words.to_owned());
    }
    // In words that were cut off, the last whole object is a part of the one
    // that was meant.
    if cut {
        return None;
    }
    // Some models lose the opening of an answer in JSON: the brace, or the brace
    // and the first quote (14 of 17 bad answers of one Llama in the agent's
    // tries).
    ["{", "{\""].iter().map(|lost| format!("{lost}{words}")).find(|w| is_object(w)).or_else(|| last_object(words))
}

fn is_object(text: &str) -> bool {
    serde_json::from_str::<Map<String, Value>>(text).is_ok()
}

/// The last whole object among other words. What comes last is the model's own;
/// one that comes earlier can be a quote from what it was asked.
fn last_object(words: &str) -> Option<String> {
    if words.len() > LONGEST {
        return None;
    }
    let (mut at, mut last) = (0, None);
    // Each opening that opens nothing may be read to the end of the words.
    let mut work = 16 * words.len();
    while let Some(next) = words[at..].find(['{', '[']) {
        at += next;
        let rest = &words[at..];
        let mut values = serde_json::Deserializer::from_str(rest).into_iter::<IgnoredAny>();
        let read = match values.next()? {
            Ok(_) => {
                let end = values.byte_offset();
                if rest.starts_with('{') {
                    last = Some(&rest[..end]);
                }
                at += end;
                end
            }
            Err(e) => {
                at += 1;
                let lines_before: usize = rest.split_inclusive('\n').take(e.line().saturating_sub(1)).map(str::len).sum();
                lines_before + e.column()
            }
        };
        work = work.checked_sub(read)?;
    }
    last.filter(|o| is_object(o)).map(str::to_owned)
}
