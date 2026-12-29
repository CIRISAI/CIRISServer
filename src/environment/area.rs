//! An area: one H3 cell, never finer than the store lets a location proof be.

use ciris_persist::federation::location::{validate_location_cell, MAX_LOCATION_PROOF_RESOLUTION};
use h3o::{CellIndex, LatLng, Resolution};

/// Why a cell was not taken. Neither says which cell: a refusal is logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AreaError {
    /// Not the one spelling of an H3 cell.
    NotACell,
    /// Finer than [`MAX_LOCATION_PROOF_RESOLUTION`].
    TooFine,
}

/// An H3 cell no finer than [`MAX_LOCATION_PROOF_RESOLUTION`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Area(CellIndex);

/// The centre of an area, as a source is told it. Two decimals (a kilometre)
/// are far inside any cell this module sends, and under the four that
/// api.met.no allows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Centre {
    /// Degrees north.
    pub lat: String,
    /// Degrees east.
    pub lon: String,
}

impl Area {
    /// Read a cell as persist reads a location proof's.
    ///
    /// # Errors
    /// [`AreaError`].
    pub fn parse(cell: &str) -> Result<Self, AreaError> {
        let raw = u64::from_str_radix(cell, 16).map_err(|_| AreaError::NotACell)?;
        let index = CellIndex::try_from(raw).map_err(|_| AreaError::NotACell)?;
        let resolution = u8::from(index.resolution());
        if resolution > MAX_LOCATION_PROOF_RESOLUTION {
            return Err(AreaError::TooFine);
        }
        validate_location_cell(cell, resolution).map_err(|_| AreaError::NotACell)?;
        Ok(Self(index))
    }

    /// The cell of `resolution` that a published place (a town of a data set)
    /// lies in. Never for where a person is: that arrives as a cell.
    pub(crate) fn of_published_place(lat: f64, lon: f64, resolution: u8) -> Option<Self> {
        let r = Resolution::try_from(resolution.min(MAX_LOCATION_PROOF_RESOLUTION)).ok()?;
        Some(Self(LatLng::new(lat, lon).ok()?.to_cell(r)))
    }

    /// This area, or the one of `resolution` around it where this is finer.
    #[must_use]
    pub fn no_finer_than(self, resolution: u8) -> Self {
        Resolution::try_from(resolution).ok().and_then(|r| self.0.parent(r)).map_or(self, Self)
    }

    /// Its H3 resolution.
    #[must_use]
    pub fn resolution(self) -> u8 {
        u8::from(self.0.resolution())
    }

    /// Its centre, for a request.
    #[must_use]
    pub fn centre(self) -> Centre {
        let at = LatLng::from(self.0);
        Centre { lat: two_decimals(at.lat()), lon: two_decimals(at.lng()) }
    }

    /// Whether its centre lies in one of `boxes`, each `[south, west, north, east]`.
    pub(crate) fn centre_in(self, boxes: &[[f64; 4]]) -> bool {
        let at = LatLng::from(self.0);
        boxes.iter().any(|[s, w, n, e]| (*s..=*n).contains(&at.lat()) && (*w..=*e).contains(&at.lng()))
    }

    /// How far a published event is from its centre.
    pub(crate) fn distance_km(self, lat: f64, lon: f64) -> Option<f64> {
        Some(LatLng::from(self.0).distance_km(LatLng::new(lat, lon).ok()?))
    }
}

impl std::fmt::Display for Area {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:x}", u64::from(self.0))
    }
}

fn two_decimals(degrees: f64) -> String {
    let s = format!("{degrees:.2}");
    if s == "-0.00" { "0.00".to_owned() } else { s }
}
