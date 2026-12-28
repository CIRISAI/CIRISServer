//! **The wheel installs no ciris-verify** (0.7.2). Verify's code is compiled
//! into this wheel and into persist 63.1's; neither declares the Verify
//! Python package, and the substrate overrides the conformance and publish
//! lanes install beside the wheel name none.

use std::path::Path;

fn read(rel: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)).expect(rel)
}

#[test]
fn the_wheel_declares_no_ciris_verify_dependency() {
    let py = read("pyproject.toml");
    let deps = py
        .split("\ndependencies = [")
        .nth(1)
        .and_then(|r| r.split(']').next())
        .expect("pyproject.toml lists its dependencies");
    assert!(!deps.contains("ciris-verify"), "pyproject dependencies name ciris-verify: [{deps}]");
}

#[test]
fn the_substrate_overrides_name_no_ciris_verify() {
    let out = std::process::Command::new("python3")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/substrate_pin_overrides.py"))
        .output()
        .expect("run tools/substrate_pin_overrides.py");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let pins: serde_json::Value = serde_json::from_slice(&out.stdout).expect("the overrides are JSON");
    let keys: Vec<&String> = pins.as_object().expect("an object").keys().collect();
    assert!(!keys.iter().any(|k| k.contains("ciris-verify")), "{keys:?}");
    assert!(pins.get("ciris-persist").is_some() && pins.get("ciris-edge").is_some(), "{pins}");
}
