//! **An RNode LoRa radio on the mesh** (0.6 rev 20, CIRISServer#912; 0.5's
//! `radio`).
//!
//! 0.5 drove a serial RNode itself (a KISS driver behind the legacy edge's
//! packet-radio transport). Edge 47's Reticulum layer builds leviculum's own
//! `RNodeInterface` from `InterfaceConfig::RNode`, so the server only reads the
//! operator's `net.radio.*` config (the Transport card,
//! `config_reconcile::KEY_RADIO_*`) and hands the interface to the mesh at
//! start (`MeshStart::interfaces`). Boot-structural: a change applies at the
//! next start. A port that does not open is leviculum's to report; the node
//! runs on its other interfaces. Units: the config is in Hz, leviculum takes
//! MHz and kHz.

use ciris_edge::mesh::rns::{InterfaceConfig, RNodeConfig};

use crate::config_reconcile::ResolvedConfig;

/// The RNode interface the config asks for: `net.radio.enabled` and a
/// non-empty `net.radio.serial_port`; `None` otherwise.
#[must_use]
pub fn interface(c: &ResolvedConfig) -> Option<InterfaceConfig> {
    let port = c.radio_serial_port.trim();
    if !c.radio_enabled || port.is_empty() {
        return None;
    }
    tracing::info!(
        port,
        freq_hz = c.radio_frequency_hz,
        bw_hz = c.radio_bandwidth_hz,
        sf = c.radio_spreading_factor,
        cr = c.radio_coding_rate,
        tx_dbm = c.radio_tx_power_dbm,
        "radio: an RNode LoRa interface joins the mesh (net.radio.enabled)"
    );
    Some(InterfaceConfig::RNode(RNodeConfig {
        device_path: port.into(),
        freq_mhz: f64::from(c.radio_frequency_hz) / 1_000_000.0,
        bw_khz: c.radio_bandwidth_hz / 1_000,
        sf: c.radio_spreading_factor,
        cr: c.radio_coding_rate,
        txpower_dbm: i32::from(c.radio_tx_power_dbm),
        baud_rate: None,
        airtime_limit_short_pct: None,
        airtime_limit_long_pct: None,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_config_asks_for_the_radio_or_nothing_is_attached() {
        let mut c = ResolvedConfig::default();
        assert!(interface(&c).is_none(), "off by default");
        c.radio_enabled = true;
        assert!(interface(&c).is_none(), "no port, no radio");
        c.radio_serial_port = "/dev/ttyUSB0".into();
        c.radio_frequency_hz = 868_100_000;
        c.radio_bandwidth_hz = 125_000;
        c.radio_spreading_factor = 9;
        c.radio_coding_rate = 5;
        c.radio_tx_power_dbm = 14;
        let Some(InterfaceConfig::RNode(r)) = interface(&c) else { panic!("an RNode") };
        assert_eq!(r.device_path, std::path::PathBuf::from("/dev/ttyUSB0"));
        assert!((r.freq_mhz - 868.1).abs() < 1e-9);
        assert_eq!((r.bw_khz, r.sf, r.cr, r.txpower_dbm), (125, 9, 5, 14));
    }
}
