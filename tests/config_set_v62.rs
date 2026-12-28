//! **Config set on 0.6** (CIRISServer#899): the node writes a `config:{key}:v1`
//! row through persist 62's producer, persist's claim reading says which row
//! is in force, and the resolved config follows it. Until this, every 0.6
//! node ran on baked defaults and no key could be set.

mod rooms_support;

use ciris_server::config_reconcile::{self, KEY_SCORER_CRC_V1E_WINDOW_SECS, KEY_SCORER_TARGET_N_EFF};
use ciris_server::graph_config::{self, ConfigScope, ConfigValue};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_is_set_renewed_read_back_and_deleted() {
    let a = rooms_support::node("cfgset", 0x76, None).await;
    let e = &a.engine;
    let key = KEY_SCORER_CRC_V1E_WINDOW_SECS;

    // Unset: the default (no window length).
    assert_eq!(config_reconcile::resolve(e).await.scorer_crc_v1e_window_secs, None);
    assert!(graph_config::get_config(e, key).await.expect("read").is_none());

    // Set.
    let first = graph_config::set_config(e, key, ConfigValue::I64(86_400), &a.person, ConfigScope::Local)
        .await
        .expect("set");
    assert_eq!((first.version, first.previous_version.as_deref()), (1, None));
    let r = config_reconcile::resolve(e).await;
    assert_eq!(r.scorer_crc_v1e_window_secs, Some(86_400));
    assert_eq!(
        ciris_server::scorer::ScorerConfig::from_resolved(&r).crc_v1e_window,
        Some(std::time::Duration::from_secs(86_400))
    );

    // Renew: version 2, naming the row it replaces; one row in force.
    let second = graph_config::set_config(e, key, ConfigValue::I64(3_600), &a.person, ConfigScope::Local)
        .await
        .expect("renew");
    assert_eq!(second.version, 2);
    assert!(second.previous_version.is_some());
    let got = graph_config::get_config(e, key).await.expect("read").expect("in force");
    assert_eq!((got.value.as_i64(), got.version, got.updated_by.as_str()), (Some(3_600), 2, a.person.as_str()));
    assert_eq!(config_reconcile::resolve(e).await.scorer_crc_v1e_window_secs, Some(3_600));

    // A value under a minute reads as not set.
    graph_config::set_config(e, key, ConfigValue::I64(5), &a.person, ConfigScope::Local).await.expect("set 5");
    assert_eq!(config_reconcile::resolve(e).await.scorer_crc_v1e_window_secs, None);

    // A float round-trips; another key does not disturb the first.
    graph_config::set_config(e, KEY_SCORER_TARGET_N_EFF, ConfigValue::F64(5.5), &a.person, ConfigScope::Local)
        .await
        .expect("set a float");
    assert_eq!(graph_config::get_f64(e, KEY_SCORER_TARGET_N_EFF).await.expect("read"), Some(5.5));
    assert_eq!(graph_config::list_configs(e, Some("scorer.")).await.expect("list").len(), 2);

    // Delete: a tombstone; the key reads as absent.
    graph_config::delete_config(e, key, &a.person).await.expect("delete");
    assert!(graph_config::get_config(e, key).await.expect("read").is_none());
    // A deleted key can be written again, and reads the new value.
    graph_config::set_config(e, key, ConfigValue::I64(1_800), &a.person, ConfigScope::default())
        .await
        .expect("write after delete");
    let back = graph_config::get_config(e, key).await.expect("read").expect("written again");
    assert_eq!(back.value.as_i64(), Some(1_800));
    let _ = std::fs::remove_dir_all(&a.home);
}
