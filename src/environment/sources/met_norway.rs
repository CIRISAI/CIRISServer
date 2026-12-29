//! The weather for an area: MET Norway's Locationforecast 2.0, worldwide.
//!
//! Its terms (<https://api.met.no/doc/TermsOfService>): a `User-Agent` that
//! names the program and a way to its makers, at most four decimals in a
//! coordinate, no second request before `Expires`, `If-Modified-Since` after
//! it, and under 20 requests a second from all of an application together.

use std::time::Duration;

use chrono::SecondsFormat;
use serde_json::{json, Map, Value};

use crate::environment::area::Centre;
use crate::environment::source::{instant, word, About, Needs, Question, Sends, Source, DEFAULT_RESOLUTION};

static ABOUT: About = About {
    id: "met_norway",
    tool: "weather",
    product: "locationforecast-2.0-complete",
    title: "MET Norway",
    address: "https://api.met.no/weatherapi",
    accept: "application/json",
    licence: "NLOD 2.0 and CC BY 4.0",
    attribution: "Data from MET Norway",
    terms: "https://api.met.no/doc/TermsOfService",
    sends: Sends::RoughArea(DEFAULT_RESOLUTION),
    needs: Needs::Area,
    default_on: true,
    pause: Duration::from_secs(1),
    // Three hours, on the careful side: their terms may ask for that outside
    // the Nordic countries, which could not be confirmed. A setting changes it.
    keep: Duration::from_secs(3 * 3600),
    limit: Duration::from_secs(12 * 3600),
    daily_cap: 200,
    max_bytes: 2 * 1024 * 1024,
};

/// See the file's own words.
pub struct MetNorway;

/// Theirs, the unit it must be in, ours.
const NOW: [(&str, &str, &str); 7] = [
    ("air_temperature", "celsius", "temperature_c"),
    ("wind_speed", "m/s", "wind_m_s"),
    ("wind_speed_of_gust", "m/s", "gust_m_s"),
    ("wind_from_direction", "degrees", "wind_from_deg"),
    ("relative_humidity", "%", "humidity_percent"),
    ("air_pressure_at_sea_level", "hPa", "pressure_hpa"),
    ("cloud_area_fraction", "%", "cloud_percent"),
];
const AHEAD: [(&str, &str, &str); 4] = [
    ("air_temperature_min", "celsius", "low_c"),
    ("air_temperature_max", "celsius", "high_c"),
    ("precipitation_amount", "mm", "precipitation_mm"),
    ("probability_of_precipitation", "%", "precipitation_chance_percent"),
];

fn told(bytes: &[u8]) -> Result<Value, String> {
    let mut v: Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let told = v["properties"].take();
    if told["timeseries"].as_array().is_none_or(Vec::is_empty) {
        return Err("no forecast in it".to_owned());
    }
    // A unit that is named and is another one would make every number wrong.
    for (theirs, unit, _) in NOW.iter().chain(&AHEAD) {
        if told["meta"]["units"][theirs].as_str().is_some_and(|u| u != *unit) {
            return Err(format!("{theirs} is not in {unit}"));
        }
    }
    Ok(told)
}

fn copy(from: &Value, what: &[(&str, &str, &str)], to: &mut Map<String, Value>) {
    for (theirs, _, ours) in what {
        if let Some(n) = from[theirs].as_f64() {
            to.insert((*ours).to_owned(), json!(n));
        }
    }
}

impl Source for MetNorway {
    fn about(&self) -> &'static About {
        &ABOUT
    }

    fn path(&self, centre: Option<&Centre>) -> String {
        let (lat, lon) = centre.map_or(("0", "0"), |c| (c.lat.as_str(), c.lon.as_str()));
        format!("/locationforecast/2.0/complete?lat={lat}&lon={lon}")
    }

    fn check(&self, bytes: &[u8]) -> Result<(), String> {
        told(bytes).map(|_| ())
    }

    /// `{made_at, steps: [{at, hours, temperature_c, low_c, high_c, wind_m_s,
    /// gust_m_s, wind_from_deg, humidity_percent, pressure_hpa, cloud_percent,
    /// precipitation_mm, precipitation_chance_percent, sky}]}`. A step holds
    /// for `hours` (1, 6 or 12) from `at`; steps that are over are left out,
    /// and so is a member the source did not state. `sky` is the source's own
    /// symbol word without its day or night (`lightrainshowers`).
    fn reading(&self, q: &Question, bytes: &[u8]) -> Result<Value, String> {
        let told = told(bytes)?;
        let mut steps = Vec::new();
        let mut covered = None;
        for entry in told["timeseries"].as_array().into_iter().flatten() {
            let Some(at) = instant(entry.get("time")) else { continue };
            // Hourly entries go on inside a six-hour step that was told already.
            if covered.is_some_and(|until| at < until) {
                continue;
            }
            let data = &entry["data"];
            let Some(hours) = [1, 6, 12].into_iter().find(|h| data[format!("next_{h}_hours")].is_object()) else { continue };
            let until = at + chrono::Duration::hours(hours);
            covered = Some(until);
            if until <= q.now {
                continue;
            }
            let ahead = &data[format!("next_{hours}_hours")];
            let mut step = Map::new();
            step.insert("at".to_owned(), json!(at.to_rfc3339_opts(SecondsFormat::Secs, true)));
            step.insert("hours".to_owned(), json!(hours));
            copy(&data["instant"]["details"], &NOW, &mut step);
            copy(&ahead["details"], &AHEAD, &mut step);
            if let Some(w) = word(ahead["summary"].get("symbol_code")).and_then(|w| w.split('_').next()) {
                step.insert("sky".to_owned(), json!(w));
            }
            steps.push(Value::Object(step));
        }
        Ok(json!({ "made_at": instant(told["meta"].get("updated_at")), "steps": steps }))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::environment::area::Area;

    /// HAND-WRITTEN in the documented shape of Locationforecast 2.0, as the
    /// assistant's own tests write it; not a capture.
    pub(crate) const FORECAST: &str = r#"{"type":"Feature","geometry":{"type":"Point","coordinates":[8.52,47.36,420]},
      "properties":{"meta":{"updated_at":"2026-12-29T01:15:40Z","units":{"air_temperature":"celsius","wind_speed":"m/s","precipitation_amount":"mm"}},
      "timeseries":[
       {"time":"2026-12-29T04:00:00Z","data":{"instant":{"details":{"air_temperature":1.0}},"next_1_hours":{"summary":{"symbol_code":"fog"},"details":{"precipitation_amount":0.0}}}},
       {"time":"2026-12-29T05:00:00Z","data":{"instant":{"details":{"air_temperature":-3.4,"wind_speed":5.0,"wind_from_direction":225.0,"relative_humidity":81.4}},
         "next_1_hours":{"summary":{"symbol_code":"lightrainshowers_day"},"details":{"precipitation_amount":0.4}},"next_6_hours":{"summary":{"symbol_code":"rain"},"details":{}}}},
       {"time":"2026-12-29T06:00:00Z","data":{"instant":{"details":{"air_temperature":2.0}},"next_6_hours":{"summary":{"symbol_code":"<script>"},"details":{"air_temperature_min":1.0,"air_temperature_max":4.0,"precipitation_amount":2.1}}}},
       {"time":"2026-12-29T07:00:00Z","data":{"instant":{"details":{"air_temperature":9.0}},"next_6_hours":{"summary":{"symbol_code":"rain"},"details":{}}}},
       {"time":"2027-01-08T00:00:00Z","data":{"instant":{"details":{"air_temperature":0.0}}}}]}}"#;

    #[test]
    fn a_forecast_in_steps_that_do_not_overlap() {
        let now = instant(Some(&json!("2026-12-29T05:20:00Z"))).expect("an instant");
        let q = Question { area: None, name: None, limit: 1, now };
        assert_eq!(MetNorway.check(FORECAST.as_bytes()), Ok(()));
        let r = MetNorway.reading(&q, FORECAST.as_bytes()).expect("a reading");
        assert_eq!(r, json!({ "made_at": "2026-12-29T01:15:40Z", "steps": [
            { "at": "2026-12-29T05:00:00Z", "hours": 1, "temperature_c": -3.4, "wind_m_s": 5.0, "wind_from_deg": 225.0,
              "humidity_percent": 81.4, "precipitation_mm": 0.4, "sky": "lightrainshowers" },
            { "at": "2026-12-29T06:00:00Z", "hours": 6, "temperature_c": 2.0, "low_c": 1.0, "high_c": 4.0, "precipitation_mm": 2.1 },
        ]}));
        let miles = FORECAST.replace("\"m/s\"", "\"mph\"");
        assert!(MetNorway.check(miles.as_bytes()).is_err(), "another unit is refused and not relabelled");
        assert!(MetNorway.check(b"<html>Please sign in</html>").is_err());
    }

    #[tokio::test]
    #[ignore = "asks api.met.no; run by hand"]
    async fn live_met_norway() {
        let area = Area::of_published_place(47.37, 8.54, DEFAULT_RESOLUTION).expect("an area");
        let bytes = crate::environment::sources::live(&MetNorway, Some(area)).await;
        let q = Question { area: Some(area), name: None, limit: 1, now: chrono::Utc::now() };
        let r = MetNorway.reading(&q, &bytes).expect("a reading");
        println!("{} steps, first {:#}", r["steps"].as_array().map_or(0, Vec::len), r["steps"][0]);
    }
}
