//! What a source is. One file under `sources/` implements [`Source`].

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::{json, Value};

use super::area::{Area, Centre};

/// The resolution weather is asked at: cells some 17 km across.
pub const DEFAULT_RESOLUTION: u8 = 5;

/// What a source is told, in the words of the assistant's free-tools list.
/// A source that is told a question needs a word here and a reviewer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sends {
    /// Nothing about the person: a whole data set is fetched.
    Nothing,
    /// The centre of a cell no finer than this resolution.
    RoughArea(u8),
}

impl Sends {
    /// `nothing` or `place_rough`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Nothing => "nothing",
            Self::RoughArea(_) => "place_rough",
        }
    }
}

/// What a tool must be asked with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Needs {
    /// `area`.
    Area,
    /// `name`.
    Name,
}

/// A source's facts.
#[derive(Debug)]
pub struct About {
    /// Its id: in settings, in a call's arguments, in answers.
    pub id: &'static str,
    /// The tool it answers. Several sources of one tool are asked in the
    /// order of [`super::sources::all`] until one answers.
    pub tool: &'static str,
    /// What is asked of it, in a call's arguments.
    pub product: &'static str,
    /// Who runs it, for a person.
    pub title: &'static str,
    /// Where it is, unless a setting names another place.
    pub address: &'static str,
    /// The `Accept` header.
    pub accept: &'static str,
    /// The licence of its data.
    pub licence: &'static str,
    /// The exact words that stand beside its data.
    pub attribution: &'static str,
    /// Its conditions.
    pub terms: &'static str,
    /// What it is told.
    pub sends: Sends,
    /// What the tool must be asked with.
    pub needs: Needs,
    /// Whether it is on before anybody decides.
    pub default_on: bool,
    /// The least time between two requests.
    pub pause: Duration,
    /// An answer is good for at least this long, whatever its headers say,
    /// unless a setting names another time.
    pub keep: Duration,
    /// An answer older than this is not served.
    pub limit: Duration,
    /// Requests a day (UTC); then it refuses and says so.
    pub daily_cap: u32,
    /// The longest answer that is read.
    pub max_bytes: usize,
}

/// What a reading is computed for. It stays on this device.
#[derive(Debug, Clone)]
pub struct Question {
    /// The area as it was asked for.
    pub area: Option<Area>,
    /// The name as it was typed.
    pub name: Option<String>,
    /// The most results wanted.
    pub limit: usize,
    /// Now.
    pub now: DateTime<Utc>,
}

/// An open source of data about the outside world.
pub trait Source: Send + Sync + 'static {
    /// Its facts.
    fn about(&self) -> &'static About;
    /// Path and query of the request, below the address. `centre` is given
    /// only to a source that [`Sends::RoughArea`], and is the coarsened cell's.
    fn path(&self, centre: Option<&Centre>) -> String;
    /// Whether it can answer for the centre of `area`, the coarsened cell.
    /// Where it cannot, nothing is sent.
    fn covers(&self, _area: Area) -> bool {
        true
    }
    /// Whether these bytes are an answer of this source at all. What fails
    /// here (a sign-in page of a hotel's network) never replaces an answer.
    ///
    /// # Errors
    /// Why not.
    fn check(&self, bytes: &[u8]) -> Result<(), String>;
    /// Read the held bytes for `q`: SI units, °C, UTC.
    ///
    /// # Errors
    /// Why they could not be read.
    fn reading(&self, q: &Question, bytes: &[u8]) -> Result<Value, String>;
}

/// Prose from outside, wrapped so that nobody reads it as the node's words.
#[must_use]
pub fn untrusted(text: Option<&Value>, most: usize) -> Value {
    match text.and_then(Value::as_str) {
        Some(t) => json!({ "untrusted_text": plain(t, most) }),
        None => Value::Null,
    }
}

/// `text` without control and direction characters, white space folded, at
/// most `most` characters.
#[must_use]
pub fn plain(text: &str, most: usize) -> String {
    let hidden = |c: char| {
        matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
    };
    let mut out = String::new();
    for word in text.split(|c: char| c.is_whitespace() || c.is_control()) {
        let word: String = word.chars().filter(|c| !hidden(*c)).collect();
        if !word.is_empty() {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&word);
        }
    }
    if out.chars().count() > most {
        out = out.chars().take(most.saturating_sub(1)).collect();
        out.push('…');
    }
    out
}

/// A short word of a source's own vocabulary (`Severe`, `lightrain`): letters,
/// digits, `_`, `-` and spaces, or nothing.
#[must_use]
pub fn word(text: Option<&Value>) -> Option<&str> {
    text.and_then(Value::as_str).filter(|t| {
        !t.is_empty() && t.len() <= 60 && t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ' '))
    })
}

/// An instant of a source, in UTC.
#[must_use]
pub fn instant(text: Option<&Value>) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text?.as_str()?).ok().map(|t| t.with_timezone(&Utc))
}
