//! A call and its fingerprint (CC 2.7.11).

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use ciris_verify_core::cde::{self, Value as Cde};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use sha2::{Digest as _, Sha256};

/// The verb of a tool call.
pub const TOOL: &str = "tool";
/// The refusal of an argument the fingerprint cannot write (CC 2.7.11).
pub const CALL_ARGUMENT_UNREPRESENTABLE: &str = "call_argument_unrepresentable";

/// A SHA-256 digest. Its text is `-16:` and the lowercase hex, as the agent
/// writes it; on the wire it is `[-16, bytes]`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    /// Of `bytes`.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    /// The lowercase hex alone.
    #[must_use]
    pub fn hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "-16:{}", self.hex())
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for Digest {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = s.strip_prefix("-16:").and_then(|h| hex::decode(h).ok()).and_then(|b| b.try_into().ok());
        bytes.map(Self).ok_or_else(|| "not a `-16:<64 hex>` digest".to_owned())
    }
}

impl Serialize for Digest {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?.parse().map_err(serde::de::Error::custom)
    }
}

/// One call, as it is fingerprinted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Call {
    /// What is done: [`TOOL`] for a tool.
    pub verb: String,
    /// The tool that runs, any alias already resolved.
    pub tool: String,
    /// The arguments as they were reviewed: a secret stands as its reference
    /// and never as its value.
    #[serde(default)]
    pub arguments: Map<String, Value>,
    /// The channel, empty where the call has none.
    #[serde(default)]
    pub channel: String,
}

/// An argument that has no exact form: a number outside CBOR's integer range,
/// or a decimal whose digits are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unrepresentable(pub String);

impl fmt::Display for Unrepresentable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{CALL_ARGUMENT_UNREPRESENTABLE}: {}", self.0)
    }
}

impl std::error::Error for Unrepresentable {}

impl Call {
    /// A call of the tool `tool`.
    #[must_use]
    pub fn tool(tool: impl Into<String>, arguments: Map<String, Value>, channel: impl Into<String>) -> Self {
        Self { verb: TOOL.to_owned(), tool: tool.into(), arguments, channel: channel.into() }
    }

    /// `SHA-256(CDE(["CEG-call/2", verb, tool, arguments, channel]))`.
    ///
    /// A number goes by its exact decimal value: an integral one is an integer,
    /// any other a normalised decimal fraction (tag 4). No float is written and
    /// nothing is rounded.
    ///
    /// # Errors
    /// [`Unrepresentable`].
    pub fn fingerprint(&self) -> Result<Digest, Unrepresentable> {
        let t = |s: &str| Cde::Text(s.to_owned());
        let arguments = map(&self.arguments)?;
        Ok(Digest(cde::ceg_digest("CEG-call/2", &[t(&self.verb), t(&self.tool), arguments, t(&self.channel)])))
    }
}

/// The manifest of a unit: the encoding of the map from each of its files' paths
/// to the file's digest. SHA-256 over it is the digest that names the unit, so
/// the order in which the files are read does not matter.
#[must_use]
pub fn manifest<'a>(files: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> Vec<u8> {
    // A map, so that a path named twice is one member, the last.
    let files: BTreeMap<&str, Digest> = files.into_iter().map(|(path, bytes)| (path, Digest::of(bytes))).collect();
    let members = files.into_iter().map(|(path, d)| (Cde::Text(path.to_owned()), cde::digest_value(&d.0))).collect();
    cde::encode(&Cde::Map(members))
}

fn map(m: &Map<String, Value>) -> Result<Cde, Unrepresentable> {
    Ok(Cde::Map(m.iter().map(|(k, v)| Ok((Cde::Text(k.clone()), value(v)?))).collect::<Result<_, _>>()?))
}

fn value(v: &Value) -> Result<Cde, Unrepresentable> {
    Ok(match v {
        Value::Null => Cde::Null,
        Value::Bool(b) => Cde::Bool(*b),
        Value::Number(n) => number(n)?,
        Value::String(s) => Cde::Text(s.clone()),
        Value::Array(a) => Cde::Array(a.iter().map(value).collect::<Result<_, _>>()?),
        Value::Object(o) => map(o)?,
    })
}

/// No integer of more than twenty digits fits CBOR (2^64 has twenty).
const MOST_DIGITS: i64 = 20;

fn number(n: &Number) -> Result<Cde, Unrepresentable> {
    let text = n.to_string();
    let no = || Unrepresentable(format!("the number {}", text.chars().take(40).collect::<String>()));
    let (negative, rest) = text.strip_prefix('-').map_or((false, text.as_str()), |r| (true, r));
    let (mantissa, exponent) = match rest.split_once(['e', 'E']) {
        Some((m, e)) => (m, Some(e)),
        None => (rest, None),
    };
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{whole}{fraction}");
    let digits = digits.trim_start_matches('0');
    let significant = digits.trim_end_matches('0');
    if significant.is_empty() {
        return Ok(Cde::Uint(0)); // 0, -0.0 and 0e999 are the integer 0.
    }
    // An exponent too long for an i64 is out of range whichever way it points.
    let written: i64 = exponent.map_or(Ok(0), str::parse).map_err(|_| no())?;
    let length = |s: &str| i64::try_from(s.len()).unwrap_or(i64::MAX);
    let power = written
        .checked_sub(length(fraction))
        .and_then(|p| p.checked_add(length(digits) - length(significant)))
        .ok_or_else(no)?;
    if length(significant).saturating_add(power.max(0)) > MOST_DIGITS {
        return Err(no());
    }
    let digits: u128 = significant.parse().map_err(|_| no())?;
    let signed = |magnitude: u128| -> Result<Cde, Unrepresentable> {
        if negative {
            u64::try_from(magnitude - 1).map(Cde::Nint).map_err(|_| no())
        } else {
            u64::try_from(magnitude).map(Cde::Uint).map_err(|_| no())
        }
    };
    if power >= 0 {
        // Twenty digits at most, so this is far below 2^128.
        return signed(digits * 10u128.pow(u32::try_from(power).map_err(|_| no())?));
    }
    let exponent = Cde::Nint(u64::try_from(-(power + 1)).map_err(|_| no())?);
    Ok(Cde::Tag(cde::TAG_DECIMAL, Box::new(Cde::Array(vec![exponent, signed(digits)?]))))
}

/// For whom the node makes a call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "who", rename_all = "snake_case")]
pub enum Asker {
    /// An agent.
    Agent {
        /// The thought the call is made for.
        thought: String,
        /// The task the thought belongs to. A service that bills by the task is
        /// told a digest of it and never the id.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        task: Option<String>,
        /// Why it asks.
        #[serde(flatten)]
        purpose: Purpose,
    },
    /// A person at this device. No agent is in the loop.
    Person,
    /// The node's own work.
    Node,
}

/// Why an agent asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "for", rename_all = "snake_case")]
pub enum Purpose {
    /// An act it decided on.
    Act {
        /// The fingerprint its review passed. The call that is made must have it.
        reviewed: Digest,
    },
    /// What it looks up before it thinks: a call the tool itself names for that
    /// ([`crate::ToolInfo::context`]), which no thought has chosen.
    Context,
    /// The thinking itself: a question to a model.
    Thinking,
}

/// A call, and for whom.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ask {
    /// The call.
    pub call: Call,
    /// For whom.
    pub asker: Asker,
    /// The most time it may take; the adapter's own limit where it is left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patience_ms: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_constitutions_known_answers() {
        let known: Value = serde_json::from_str(include_str!("../tests/rc21_digest_vectors.json")).expect("the vectors");
        let calls = known["call"].as_array().expect("call vectors");
        assert_eq!(calls.len(), 18);
        let (mut answered, mut refused) = (0, 0);
        for c in calls {
            let text = |m: &str| c[m].as_str().unwrap_or_default().to_owned();
            let what = text("what");
            let call = Call {
                verb: text("verb"),
                tool: text("tool"),
                arguments: serde_json::from_str(&text("arguments_json")).expect("arguments"),
                channel: text("channel"),
            };
            match (call.fingerprint(), c["digest"][1].as_str()) {
                (Ok(got), Some(want)) => {
                    assert_eq!(got.hex(), want, "{what}");
                    answered += 1;
                }
                (Err(e), None) => {
                    assert!(e.to_string().starts_with(&text("refused")), "{what}: {e}");
                    refused += 1;
                }
                (got, want) => panic!("{what}: {got:?} where {want:?} was expected"),
            }
        }
        assert_eq!((answered, refused), (14, 4));
    }

    #[test]
    fn a_number_goes_by_its_value_and_never_by_how_it_was_written() {
        let of = |x: &str| {
            let arguments = serde_json::from_str(&format!("{{\"x\":{x}}}")).expect(x);
            Call::tool("n", arguments, "c1").fingerprint()
        };
        for (a, b) in [("100", "1e2"), ("100", "10.0E+1"), ("0", "-0.0"), ("0", "0e999999999999999999999"), ("0.1", "0.10"), ("0.1", "1e-1"), ("-2.5", "-25e-1")] {
            assert_eq!(of(a), of(b), "{a} and {b}");
        }
        assert_ne!(of("0.1"), of("0.10000000000000001"), "not rounded to the nearest float");
        for no in ["1e20", "18446744073709551616", "-18446744073709551617", "1e99999999999999999999", "1e-99999999999999999999", "0.184467440737095516161"] {
            assert!(of(no).is_err(), "{no}");
        }
        assert!(of("1e19").is_ok() && of("-18446744073709551616").is_ok() && of("1e-400").is_ok());
    }

    #[test]
    fn a_digest_is_written_as_the_agent_writes_it() {
        let d = Digest::of(b"a");
        assert!(d.to_string().starts_with("-16:ca978112"));
        assert_eq!(d.to_string().parse(), Ok(d));
        assert_eq!(serde_json::from_value::<Digest>(serde_json::to_value(d).unwrap()).unwrap(), d);
        for no in ["", "-16:", "-16:00", "sha256:ca97", &d.hex()] {
            assert!(no.parse::<Digest>().is_err(), "{no}");
        }
    }

    #[test]
    fn a_unit_of_several_files_has_one_digest_whatever_the_order() {
        let (a, b): ((&str, &[u8]), (&str, &[u8])) = (("a.rs", b"1"), ("bb.rs", b"2"));
        assert_eq!(manifest([a, b]), manifest([b, a]));
        assert_ne!(manifest([a, b]), manifest([a]));
        assert_ne!(manifest([a, b]), manifest([("a.rs", b.1), ("bb.rs", a.1)]), "which file holds what is in it");
        // Computed with the Python agent's own encoder, which names an imported
        // skill by the same rule (`unit_admission.py`).
        assert_eq!(manifest([a, b]).len(), 84);
        assert_eq!(Digest::of(&manifest([a, b])).hex(), "7b01dbe34b457330f62b4c981a96152f19ae9496515deb5ca4e5877f9b36c457");
        let agents: [(&str, &[u8]); 2] = [("a.py", b"one"), ("b/c.py", b"two")];
        assert_eq!(Digest::of(&manifest(agents)).hex(), "e84164468e3e052acc53f417ba64d7ddab5d762cc0d6c6551d6c3084e88a68b5");
    }

    #[test]
    fn who_asks_reads_as_plain_json() {
        let a: Ask = serde_json::from_value(serde_json::json!({
            "call": { "verb": "tool", "tool": "weather", "arguments": { "days": 3 }, "channel": "c" },
            "asker": { "who": "agent", "thought": "th-1", "for": "thinking" },
        }))
        .expect("an ask");
        assert_eq!(a.asker, Asker::Agent { thought: "th-1".into(), task: None, purpose: Purpose::Thinking });
        assert_eq!(a.patience_ms, None);
        let act = Asker::Agent { thought: "th-1".into(), task: Some("t".into()), purpose: Purpose::Act { reviewed: Digest::of(b"a") } };
        let text = serde_json::to_string(&act).unwrap();
        assert_eq!(text, format!(r#"{{"who":"agent","thought":"th-1","task":"t","for":"act","reviewed":"{}"}}"#, Digest::of(b"a")));
        assert_eq!(serde_json::from_str::<Asker>(&text).unwrap(), act);
        for unsaid in [r#"{"who":"agent","thought":"t"}"#, r#"{"who":"agent","thought":"t","for":"act"}"#] {
            assert!(serde_json::from_str::<Asker>(unsaid).is_err(), "an act names what was reviewed: {unsaid}");
        }
        assert_eq!(serde_json::to_value(Asker::Person).unwrap(), serde_json::json!({ "who": "person" }));
    }
}
