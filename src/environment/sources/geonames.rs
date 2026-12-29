//! Towns by name: GeoNames `cities15000`, fetched whole and searched here, so
//! no name leaves this device.
//!
//! The table (<https://download.geonames.org/export/dump/readme.txt>): one
//! line a town, 19 columns between tabs, UTF-8, no header.

use std::io::Read as _;
use std::time::Duration;

use serde_json::{json, Value};

use crate::environment::area::{Area, Centre};
use crate::environment::source::{plain, About, Needs, Question, Sends, Source, DEFAULT_RESOLUTION};

const FILE: &[u8] = b"cities15000.txt";
/// The table is some 8 MB; an archive that unfolds to more is no such table.
const MOST_UNPACKED: u64 = 64 * 1024 * 1024;

static ABOUT: About = About {
    id: "geonames",
    tool: "places",
    product: "cities15000",
    title: "GeoNames",
    address: "https://download.geonames.org",
    accept: "application/zip",
    licence: "CC BY 4.0",
    attribution: "Place names from GeoNames (geonames.org), CC BY 4.0",
    terms: "https://www.geonames.org/export/",
    sends: Sends::Nothing,
    needs: Needs::Name,
    default_on: true,
    pause: Duration::from_secs(1),
    keep: Duration::from_secs(30 * 86_400),
    limit: Duration::from_secs(400 * 86_400),
    daily_cap: 4,
    max_bytes: 16 * 1024 * 1024,
};

/// See the file's own words.
pub struct GeoNames;

/// One file out of a zip archive, by its central directory.
fn unzip(zip: &[u8], name: &[u8]) -> Option<Vec<u8>> {
    let u16_at = |i: usize| Some(usize::from(u16::from_le_bytes(zip.get(i..i.checked_add(2)?)?.try_into().ok()?)));
    let u32_at = |i: usize| usize::try_from(u32::from_le_bytes(zip.get(i..i.checked_add(4)?)?.try_into().ok()?)).ok();
    let end = zip.windows(4).rposition(|w| w == b"PK\x05\x06")?;
    zip.get(end..end.checked_add(22)?)?;
    let mut at = u32_at(end + 16)?;
    for _ in 0..u16_at(end + 10)? {
        if zip.get(at..at.checked_add(4)?)? != b"PK\x01\x02" {
            return None;
        }
        let (method, size) = (u16_at(at + 10)?, u32_at(at + 20)?);
        let (n, extra, note, local) = (u16_at(at + 28)?, u16_at(at + 30)?, u16_at(at + 32)?, u32_at(at + 42)?);
        if zip.get(at + 46..at + 46 + n)? == name {
            let from = local.checked_add(30)?.checked_add(u16_at(local + 26)?)?.checked_add(u16_at(local + 28)?)?;
            let packed = zip.get(from..from.checked_add(size)?)?;
            let mut out = Vec::new();
            match method {
                0 => out.extend_from_slice(packed),
                8 => {
                    flate2::read::DeflateDecoder::new(packed).take(MOST_UNPACKED + 1).read_to_end(&mut out).ok()?;
                }
                _ => return None,
            }
            return (out.len() as u64 <= MOST_UNPACKED).then_some(out);
        }
        at += 46 + n + extra + note;
    }
    None
}

struct Town<'a> {
    id: u64,
    name: &'a str,
    ascii: &'a str,
    others: &'a str,
    lat: f64,
    lon: f64,
    country: &'a str,
    region: &'a str,
    population: u64,
    time_zone: &'a str,
}

fn town(line: &str) -> Option<Town<'_>> {
    let c: Vec<&str> = line.split('\t').collect();
    if c.len() < 18 {
        return None;
    }
    Some(Town {
        id: c[0].parse().ok()?,
        name: c[1],
        ascii: c[2],
        others: c[3],
        lat: c[4].parse().ok()?,
        lon: c[5].parse().ok()?,
        country: c[8],
        region: c[10],
        population: c[14].parse().unwrap_or(0),
        time_zone: c[17],
    })
}

/// How well a town answers to `wanted` (lower case); less is better.
fn rank(t: &Town<'_>, wanted: &str) -> Option<u8> {
    let name = t.name.to_lowercase();
    let ascii = t.ascii.to_lowercase();
    if name == wanted || ascii == wanted {
        Some(0)
    } else if t.others.split(',').any(|o| o.to_lowercase() == wanted) {
        Some(1)
    } else if name.starts_with(wanted) || ascii.starts_with(wanted) {
        Some(2)
    } else {
        None
    }
}

impl Source for GeoNames {
    fn about(&self) -> &'static About {
        &ABOUT
    }

    fn path(&self, _: Option<&Centre>) -> String {
        "/export/dump/cities15000.zip".to_owned()
    }

    fn check(&self, bytes: &[u8]) -> Result<(), String> {
        let table = unzip(bytes, FILE).ok_or("not an archive with the table")?;
        let table = String::from_utf8(table).map_err(|_| "the table is not UTF-8")?;
        table.lines().next().and_then(town).map(|_| ()).ok_or_else(|| "the table has other columns".to_owned())
    }

    /// `{places: [{geoname_id, name, country_code, region_code, population, time_zone, area}]}`,
    /// the best match first, and the larger town of two that match as well.
    /// `area` is the cell to ask the other tools with. `region_code` is
    /// GeoNames' first-level division (`NY`; a number in most countries).
    fn reading(&self, q: &Question, bytes: &[u8]) -> Result<Value, String> {
        let wanted = q.name.as_deref().unwrap_or_default().to_lowercase();
        let table = String::from_utf8(unzip(bytes, FILE).ok_or("no table")?).map_err(|e| e.to_string())?;
        let mut found: Vec<(u8, std::cmp::Reverse<u64>, Town<'_>)> = table
            .lines()
            .filter_map(town)
            .filter_map(|t| Some((rank(&t, &wanted)?, std::cmp::Reverse(t.population), t)))
            .collect();
        found.sort_by_key(|(rank, population, t)| (*rank, *population, t.id));
        let places: Vec<Value> = found
            .iter()
            .filter_map(|(_, _, t)| {
                let area = Area::of_published_place(t.lat, t.lon, DEFAULT_RESOLUTION)?;
                Some(json!({
                    "geoname_id": t.id,
                    "name": plain(t.name, 120),
                    "country_code": plain(t.country, 2),
                    "region_code": plain(t.region, 20),
                    "population": t.population,
                    "time_zone": plain(t.time_zone, 40),
                    "area": area.to_string(),
                }))
            })
            .take(q.limit)
            .collect();
        Ok(json!({ "places": places }))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write as _;

    /// HAND-WRITTEN from the columns of GeoNames' readme, and not a capture:
    /// the container this was written in could not reach the source.
    const TABLE: &str = "2657896\tZürich\tZurich\tTsuerich,Zuerich,Zurigo,チューリッヒ\t47.36667\t8.55\tP\tPPLA\tCH\t\tZH\t112\t261\t\t341730\t\t429\tEurope/Zurich\t2023-10-14
2988507\tParis\tParis\tLutetia,Parigi,巴黎\t48.85341\t2.3488\tP\tPPLC\tFR\t\t11\t75\t751\t75056\t2138551\t\t42\tEurope/Paris\t2024-09-19
4717560\tParis\tParis\tPRX\t33.66094\t-95.55551\tP\tPPLA2\tUS\t\tTX\t277\t\t\t24839\t183\t185\tAmerica/Chicago\t2022-10-12
1000001\tParis\u{202e}ville\tParisville\t\t10.0\t10.0\tP\tPPL\tXX\t\t\t\t\t\t99000\t\t\tAfrica/Lagos\t2022-10-12
";

    /// `text` as the source packs it.
    pub(crate) fn zip_of(name: &[u8], text: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(text).expect("deflate");
        let packed = e.finish().expect("deflate");
        let n = u16::try_from(name.len()).expect("a short name");
        let size = u32::try_from(packed.len()).expect("a short file");
        let common = |out: &mut Vec<u8>| {
            out.extend_from_slice(&[20, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&[0; 4]);
            out.extend_from_slice(&n.to_le_bytes());
            out.extend_from_slice(&[0; 2]);
        };
        let mut out = b"PK\x03\x04".to_vec();
        common(&mut out);
        out.extend_from_slice(name);
        out.extend_from_slice(&packed);
        let directory = u32::try_from(out.len()).expect("short");
        out.extend_from_slice(b"PK\x01\x02\x14\x00");
        common(&mut out);
        out.extend_from_slice(&[0; 14]);
        out.extend_from_slice(name);
        out.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\0\x01\0\0\0\0\0");
        out.extend_from_slice(&directory.to_le_bytes());
        out.extend_from_slice(&[0; 2]);
        out
    }

    fn towns() -> Vec<u8> {
        zip_of(FILE, TABLE.as_bytes())
    }

    fn names(name: &str, limit: usize) -> Vec<(u64, String)> {
        let q = Question { area: None, name: Some(name.to_owned()), limit, now: chrono::Utc::now() };
        let r = GeoNames.reading(&q, &towns()).expect("a reading");
        let one = |p: &Value| (p["geoname_id"].as_u64().unwrap_or(0), p["area"].as_str().unwrap_or("").to_owned());
        r["places"].as_array().expect("places").iter().map(one).collect()
    }

    #[test]
    fn a_town_is_found_by_any_of_its_names_and_the_larger_one_first() {
        let ids = |n: &str| names(n, 10).into_iter().map(|p| p.0).collect::<Vec<_>>();
        for n in ["Zürich", "zurich", "ZUERICH", "チューリッヒ", "Zür"] {
            assert_eq!(ids(n), [2_657_896], "{n}");
        }
        assert_eq!(ids("paris"), [2_988_507, 4_717_560, 1_000_001]);
        assert_eq!(names("paris", 1).len(), 1);
        assert!(ids("Atlantis").is_empty());
        let area = Area::parse(&names("Zurich", 1)[0].1).expect("an area");
        assert_eq!(area.resolution(), DEFAULT_RESOLUTION);
        assert!(area.distance_km(47.36667, 8.55).expect("a distance") < 12.0);
    }

    #[test]
    fn only_the_table_is_taken_for_it() {
        assert_eq!(GeoNames.check(&towns()), Ok(()));
        for bad in [b"<html>Please sign in</html>".to_vec(), zip_of(b"other.txt", b"x"), zip_of(FILE, b"a\tb\n"), Vec::new(), b"PK\x05\x06".to_vec()] {
            assert!(GeoNames.check(&bad).is_err());
        }
        // Cut anywhere, it is refused and nothing panics.
        let whole = towns();
        for n in 0..whole.len() {
            assert!(GeoNames.check(&whole[..n]).is_err(), "cut at {n}");
        }
    }

    #[tokio::test]
    #[ignore = "asks download.geonames.org; run by hand"]
    async fn live_geonames() {
        let bytes = crate::environment::sources::live(&GeoNames, None).await;
        let q = Question { area: None, name: Some("Chicago".into()), limit: 3, now: chrono::Utc::now() };
        println!("{:#}", GeoNames.reading(&q, &bytes).expect("a reading"));
    }
}
