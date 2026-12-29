//! Recent earthquakes around an area: the US Geological Survey's feed of the
//! whole world's last seven days (magnitude 2.5 and more). The feed is the
//! same for everybody and is searched here, so no area leaves this device.

use std::time::Duration;

use chrono::DateTime;
use serde_json::{json, Value};

use crate::environment::area::Centre;
use crate::environment::source::{untrusted, About, Needs, Question, Sends, Source};

/// An earthquake is felt far outside a cell of weather.
const WITHIN_KM: f64 = 500.0;

static ABOUT: About = About {
    id: "usgs",
    tool: "earthquakes",
    product: "summary-2.5-week",
    title: "US Geological Survey",
    address: "https://earthquake.usgs.gov",
    accept: "application/json",
    licence: "Public domain (US Government)",
    attribution: "Earthquake data from the U.S. Geological Survey",
    terms: "https://www.usgs.gov/information-policies-and-instructions/copyrights-and-credits",
    sends: Sends::Nothing,
    needs: Needs::Area,
    default_on: true,
    pause: Duration::from_secs(1),
    keep: Duration::from_secs(300),
    limit: Duration::from_secs(24 * 3600),
    daily_cap: 100,
    max_bytes: 4 * 1024 * 1024,
};

/// See the file's own words.
pub struct Usgs;

fn features(bytes: &[u8]) -> Result<Vec<Value>, String> {
    let mut v: Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    match v["features"].take() {
        Value::Array(f) => Ok(f),
        _ => Err("no list of earthquakes in it".to_owned()),
    }
}

impl Source for Usgs {
    fn about(&self) -> &'static About {
        &ABOUT
    }

    fn path(&self, _: Option<&Centre>) -> String {
        "/earthquakes/feed/v1.0/summary/2.5_week.geojson".to_owned()
    }

    fn check(&self, bytes: &[u8]) -> Result<(), String> {
        features(bytes).map(|_| ())
    }

    /// `{within_km, days, least_magnitude, earthquakes: <GeoJSON
    /// FeatureCollection>}`, the newest first. A feature's properties are
    /// `magnitude`, `at`, `depth_km`, `distance_km` (from the area's centre)
    /// and `place` as `{untrusted_text}`.
    fn reading(&self, q: &Question, bytes: &[u8]) -> Result<Value, String> {
        let area = q.area.ok_or("no area")?;
        let mut near = Vec::new();
        for f in features(bytes)? {
            let (p, at) = (&f["properties"], &f["geometry"]["coordinates"]);
            let (Some(lon), Some(lat)) = (at[0].as_f64(), at[1].as_f64()) else { continue };
            let Some(when) = p["time"].as_i64().and_then(DateTime::from_timestamp_millis) else { continue };
            let Some(km) = area.distance_km(lat, lon).filter(|km| *km <= WITHIN_KM) else { continue };
            // The feed also has quarry blasts.
            if p["type"].as_str().is_some_and(|t| t != "earthquake") {
                continue;
            }
            near.push((when, json!({
                "type": "Feature",
                "geometry": { "type": "Point", "coordinates": [lon, lat] },
                "properties": {
                    "magnitude": p["mag"].as_f64(),
                    "at": when,
                    "depth_km": at[2].as_f64(),
                    "distance_km": km.round(),
                    "place": untrusted(p.get("place"), 200),
                },
            })));
        }
        near.sort_by_key(|n| std::cmp::Reverse(n.0));
        let features: Vec<Value> = near.into_iter().map(|n| n.1).collect();
        Ok(json!({
            "within_km": WITHIN_KM, "days": 7, "least_magnitude": 2.5,
            "earthquakes": { "type": "FeatureCollection", "features": features },
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::environment::area::Area;

    /// HAND-WRITTEN in the shape of USGS' GeoJSON summary format; not a capture.
    const FEED: &str = r#"{"type":"FeatureCollection","metadata":{"count":4},"features":[
      {"type":"Feature","properties":{"mag":4.1,"place":"10 km N of Here","time":1798434000000,"type":"earthquake"},"geometry":{"type":"Point","coordinates":[8.6,47.4,7.5]}},
      {"type":"Feature","properties":{"mag":2.6,"place":"Near","time":1798520400000,"type":"earthquake"},"geometry":{"type":"Point","coordinates":[9.0,47.0,1.0]}},
      {"type":"Feature","properties":{"mag":6.0,"place":"Far","time":1798520400000,"type":"earthquake"},"geometry":{"type":"Point","coordinates":[140.0,35.0,30.0]}},
      {"type":"Feature","properties":{"mag":2.7,"place":"Pit","time":1798520400000,"type":"quarry blast"},"geometry":{"type":"Point","coordinates":[8.6,47.4,0.0]}}]}"#;

    #[test]
    fn those_nearby_the_newest_first() {
        let area = Area::of_published_place(47.37, 8.54, 5);
        let q = Question { area, name: None, limit: 1, now: chrono::Utc::now() };
        let r = Usgs.reading(&q, FEED.as_bytes()).expect("a reading");
        let mags: Vec<_> = r["earthquakes"]["features"].as_array().expect("features").iter().map(|f| f["properties"]["magnitude"].clone()).collect();
        assert_eq!(mags, [json!(2.6), json!(4.1)]);
        assert!(Usgs.check(b"{}").is_err());
    }

    #[tokio::test]
    #[ignore = "asks earthquake.usgs.gov; run by hand"]
    async fn live_usgs() {
        let area = Area::of_published_place(35.68, 139.69, 5);
        let bytes = crate::environment::sources::live(&Usgs, None).await;
        let q = Question { area, name: None, limit: 1, now: chrono::Utc::now() };
        println!("{:#}", Usgs.reading(&q, &bytes).expect("a reading"));
    }
}
