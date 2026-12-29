//! The sources, one file each.

use std::sync::Arc;

use super::source::Source;

mod geonames;
mod met_norway;
mod nws;
mod usgs;

/// Every source, in the order in which those of one tool are asked.
#[must_use]
pub fn all() -> Vec<Arc<dyn Source>> {
    vec![Arc::new(geonames::GeoNames), Arc::new(met_norway::MetNorway), Arc::new(nws::Nws), Arc::new(usgs::Usgs)]
}

#[cfg(test)]
pub(super) fn met_forecast() -> &'static str {
    met_norway::tests::FORECAST
}

/// The live tests' way to ask: the real client, no node.
#[cfg(test)]
pub(super) async fn live_response(s: &dyn Source, area: Option<super::area::Area>) -> super::host::Response {
    let a = s.about();
    let r = super::host::Request {
        url: format!("{}{}", a.address, s.path(area.map(super::area::Area::centre).as_ref())),
        accept: a.accept,
        etag: None,
        last_modified: None,
        max_bytes: a.max_bytes,
    };
    let client = super::http::client(true).expect("a client");
    super::http::fetch(&client, r, chrono::Utc::now()).await.expect("an answer")
}

/// The same, where an answer of the source is expected.
#[cfg(test)]
pub(super) async fn live(s: &dyn Source, area: Option<super::area::Area>) -> Vec<u8> {
    let a = s.about();
    let r = live_response(s, area).await;
    assert_eq!(r.status, 200);
    s.check(&r.body).expect("an answer of this source");
    println!("{}: {} bytes, fresh for {:?}, etag {:?}, last-modified {:?}", a.id, r.body.len(), r.fresh_for, r.etag, r.last_modified);
    r.body
}
