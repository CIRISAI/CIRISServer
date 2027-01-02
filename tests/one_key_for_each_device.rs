//! 0.7.14 — **one key for each device** (CC 3.3.6.4; `src/rooms/one_key.rs`).
//!
//! | test | what it proves |
//! |---|---|
//! | `a_new_home_speaks_with_the_first_key_alone` | the device a person begins with puts no second key on their list, and an invitation can still be sealed to it |
//! | `an_earlier_home_gives_its_second_key_up` | a home from 0.7.13 with a phone beside it: the second key is off the list at once, on the phone too, and what contacts seal to stays the same |
//! | `who_acts_for_a_person_follows_their_list` | an added device's key acts for its person, on both devices; one that was taken off does not; the app's list of devices says the same |
//! | `every_live_key_of_the_owner_signs_in_and_stops` | CIRISServer#1171: an added device's key signs in to the computer and signs the owner's stop, each named by the key that signed; a key that was taken off, a stranger's and a false name are refused |
//! | `with_four_keys_nothing_is_given_up` | there the two are not more than half, so neither decides anything alone and nothing is begun that would take a day |
//!
//! `cargo test --test one_key_for_each_device -- --nocapture --test-threads=1`

mod rooms_support;

use std::collections::BTreeSet;

use ciris_persist::ask::seats::{devices_of, Device, Reader};
use ciris_persist::prelude::Engine;
use ciris_server::rooms::SecondKey;
use rooms_support::Node;

static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Every statement of `from` into `to`, as often as the order needs.
async fn carry(from: &Engine, to: &Engine) {
    let dir = from.federation_directory();
    let ids = dir.edition2_statement_ids_since(None, 100_000).await.expect("statement index");
    for _ in 0..2 {
        for id in &ids {
            let raw: [u8; 32] = hex::decode(id).expect("hex").try_into().expect("32 bytes");
            let Some(s) = dir.edition2_statement(&raw).await.expect("read") else { continue };
            if to.put_edition2_statement(&s, None).await.is_err() {
                let _ = to.submit_voice(&s).await;
            }
        }
    }
}

async fn list(engine: &Engine, person: &str) -> Vec<Device> {
    devices_of(engine.federation_directory().as_ref(), &person.to_owned(), false, Reader::Everyone).await.expect("the list")
}

fn live(ds: &[Device]) -> BTreeSet<String> {
    ds.iter().filter(|d| d.live).map(|d| d.key.clone()).collect()
}

/// Seat the device `b` under the person of `a`, as add-a-device does.
async fn add(a: &Node, b: &Node) -> String {
    let offer = b.rooms.device_join_offer(&a.person).await.expect("the join");
    let seated = a.rooms.seat_device(&a.pen, &offer.record, &offer.binding, "phone").await.expect("the seat");
    let voice = b.rooms.device_voice(&a.person, &seated.statement).await.expect("its voice");
    b.rooms.accept_seat(&seated.carry, &offer.record, &seated.statement, &voice).await.expect("accepted");
    a.rooms.put_device_voice(&seated.row, &seated.device, &voice).await.expect("put");
    assert!(a.rooms.device_seated(&a.person, &seated.device).await.unwrap());
    seated.device
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_home_speaks_with_the_first_key_alone() {
    let _one = ONE_AT_A_TIME.lock().await;
    let a = rooms_support::node("ada", 61, None).await;
    a.claimed.as_ref().expect("claimed");
    let key = a.rooms.ensure_device_occurrence(&a.pen).await.expect("the occurrence");
    assert_eq!(key, a.person, "the device the person began with speaks with their first key");
    let ds = list(&a.engine, &a.person).await;
    assert_eq!(live(&ds), BTreeSet::from([a.person.clone()]), "a second key is on the list");
    assert!(ds[0].room_binding_xwing_pubkey.is_some(), "no invitation can be sealed to it");
    assert_eq!(a.rooms.own_device_key(&a.person).await.unwrap(), Some(a.person.clone()));
    // Asked again it writes nothing.
    let held = a.engine.federation_directory().edition2_statement_ids_since(None, 100_000).await.unwrap().len();
    a.rooms.ensure_device_occurrence(&a.pen).await.expect("again");
    assert_eq!(a.engine.federation_directory().edition2_statement_ids_since(None, 100_000).await.unwrap().len(), held);
    assert_eq!(a.rooms.give_up_second_key(&a.pen).await.unwrap(), SecondKey::None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_earlier_home_gives_its_second_key_up() {
    let _one = ONE_AT_A_TIME.lock().await;
    let a = rooms_support::node("ada", 62, None).await;
    let b = rooms_support::node_unclaimed("phone", 63, None).await;
    let second = a.rooms.second_key_for_tests(&a.pen).await.expect("as 0.7.13 did");
    let before = list(&a.engine, &a.person).await;
    assert_eq!(live(&before), BTreeSet::from([a.person.clone(), second.clone()]));
    let sealed_to = before.iter().find(|d| d.key == second).and_then(|d| d.room_binding_xwing_pubkey.clone()).expect("its binding key");
    // It goes on with that key until the key is given up.
    assert_eq!(a.rooms.ensure_device_occurrence(&a.pen).await.unwrap(), second);

    let phone = add(&a, &b).await;
    carry(&a.engine, &b.engine).await;
    assert_eq!(live(&list(&b.engine, &a.person).await), BTreeSet::from([a.person.clone(), second.clone(), phone.clone()]));

    assert_eq!(a.rooms.give_up_second_key(&a.pen).await.expect("given up"), SecondKey::GivenUp);
    let two = BTreeSet::from([a.person.clone(), phone.clone()]);
    let after = list(&a.engine, &a.person).await;
    assert_eq!(live(&after), two, "one key for each device");
    let first = after.iter().find(|d| d.key == a.person).unwrap();
    assert_eq!(first.room_binding_xwing_pubkey.as_ref(), Some(&sealed_to), "contacts seal to another key than before");
    assert_eq!(a.rooms.ensure_device_occurrence(&a.pen).await.unwrap(), a.person);
    assert_eq!(a.rooms.give_up_second_key(&a.pen).await.unwrap(), SecondKey::None);

    carry(&a.engine, &b.engine).await;
    assert_eq!(live(&list(&b.engine, &a.person).await), two, "the phone reads another list");

    // And the list can be changed afterwards.
    let c = rooms_support::node_unclaimed("tablet", 64, None).await;
    let tablet = add(&a, &c).await;
    assert!(live(&list(&a.engine, &a.person).await).contains(&tablet), "no device can be added any more");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_four_keys_nothing_is_given_up() {
    let _one = ONE_AT_A_TIME.lock().await;
    let a = rooms_support::node("ada", 65, None).await;
    let second = a.rooms.second_key_for_tests(&a.pen).await.expect("as 0.7.13 did");
    let b = rooms_support::node_unclaimed("phone", 66, None).await;
    let c = rooms_support::node_unclaimed("tablet", 67, None).await;
    let (phone, tablet) = (add(&a, &b).await, add(&a, &c).await);
    let four = BTreeSet::from([a.person.clone(), second.clone(), phone, tablet]);
    assert_eq!(live(&list(&a.engine, &a.person).await), four);
    let held = a.engine.federation_directory().edition2_statement_ids_since(None, 100_000).await.unwrap().len();
    assert_eq!(a.rooms.give_up_second_key(&a.pen).await.unwrap(), SecondKey::Stays);
    assert_eq!(a.engine.federation_directory().edition2_statement_ids_since(None, 100_000).await.unwrap().len(), held, "something was signed");
}

/// CIRISPersist#1433: whose key a signer's is was read from a table that no added
/// device is in. Until 0.7.13 the first two lines about the phone were `false`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_acts_for_a_person_follows_their_list() {
    use ciris_server::auth::verify::signer_acts_for;
    let _one = ONE_AT_A_TIME.lock().await;
    let a = rooms_support::node("ada", 68, None).await;
    let b = rooms_support::node_unclaimed("phone", 69, None).await;
    let second = a.rooms.second_key_for_tests(&a.pen).await.expect("as 0.7.13 did");
    let phone = add(&a, &b).await;
    carry(&a.engine, &b.engine).await;
    let stranger = ciris_server::rooms::Writer::of(rooms_support::signer_of(70, "someone")).await.expect("pen").iss().to_owned();
    for (at, e) in [("the computer", &a.engine), ("the phone", &b.engine)] {
        assert!(signer_acts_for(e, &a.person, &a.person).await, "{at}: the person themselves");
        assert!(signer_acts_for(e, &phone, &a.person).await, "{at}: the added phone does not act for its person");
        assert!(signer_acts_for(e, &second, &a.person).await, "{at}: the second key, still on the list");
        assert!(!signer_acts_for(e, &stranger, &a.person).await, "{at}: a stranger acts for the person");
        assert!(!signer_acts_for(e, &a.person, &phone).await, "{at}: the person acts for one of their keys as though it were one");
    }

    // The list as the app asks for it: the owner sees their devices, a stranger none.
    let app = ciris_server::auth::occurrence::router(std::sync::Arc::clone(&a.engine), ciris_server::gone::persist::prelude::HybridPolicy::Strict);
    let ask = |more: &str| format!("/v1/self/occurrences?identity_key_id={}{more}", a.person);
    let keys = |v: &serde_json::Value, revoked: bool| -> BTreeSet<String> {
        v["occurrences"].as_array().expect("a list").iter().filter(|o| o["revoked"] == revoked).map(|o| o["occurrence_key_id"].as_str().unwrap().to_owned()).collect()
    };
    let (st, v) = rooms_support::call(&app, "GET", &ask(""), Some(&a.token), None).await;
    assert_eq!((st.as_u16(), v["audience"].as_str()), (200, Some("owner")), "{v}");
    assert!(keys(&v, false).is_superset(&BTreeSet::from([phone.clone(), second.clone()])), "{v}");
    let of_phone = v["occurrences"].as_array().unwrap().iter().find(|o| o["occurrence_key_id"] == phone.as_str()).unwrap();
    assert_eq!((of_phone["device_class"].as_str(), &of_phone["agreed"]), (Some("phone"), &serde_json::json!(true)), "{v}");
    assert!(!of_phone["asserted_at"].as_str().unwrap().starts_with("1970"), "{v}");
    let (st, v) = rooms_support::call(&app, "GET", &ask("&include_revoked=true"), None, None).await;
    assert_eq!((st.as_u16(), v["audience"].as_str(), keys(&v, false).len()), (200, Some("public"), 0), "{v}");

    // One is taken off.
    assert_eq!(a.rooms.give_up_second_key(&a.pen).await.expect("given up"), SecondKey::GivenUp);
    carry(&a.engine, &b.engine).await;
    for (at, e) in [("the computer", &a.engine), ("the phone", &b.engine)] {
        assert!(!signer_acts_for(e, &second, &a.person).await, "{at}: a key that was taken off still acts for the person");
        assert!(signer_acts_for(e, &phone, &a.person).await, "{at}: the phone, which stayed");
    }
    let (_, v) = rooms_support::call(&app, "GET", &ask(""), Some(&a.token), None).await;
    assert!(!keys(&v, false).contains(&second) && keys(&v, false).contains(&phone) && keys(&v, true).is_empty(), "{v}");
    let (_, v) = rooms_support::call(&app, "GET", &ask("&include_revoked=true"), Some(&a.token), None).await;
    assert_eq!(keys(&v, true), BTreeSet::from([second]), "{v}");
}

/// CIRISServer#1171. Until 0.7.13 the phone's sign-in was "not the owner" and its
/// stop could not be signed at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_live_key_of_the_owner_signs_in_and_stops() {
    use base64::Engine as _;
    use ciris_persist::federation::edition2::composite_verify::now_ms;
    use ciris_persist::federation::edition2::signing_domain::{verify_domain_composite_via_directory, SigningDomain};
    use ciris_server::auth::owner_login;
    use ciris_server::emergency_compose::{compose, Command, SHUTDOWN_NOW};
    use ciris_server::rooms::Writer;
    let b64 = |b: Vec<u8>| base64::engine::general_purpose::STANDARD.encode(b);
    let _one = ONE_AT_A_TIME.lock().await;
    let a = rooms_support::node("ada", 71, None).await;
    let b = rooms_support::node_unclaimed("phone", 72, None).await;
    let second = a.rooms.second_key_for_tests(&a.pen).await.expect("as 0.7.13 did");
    let second_pen = a.rooms.seated_device_pen(&a.person).await.expect("read").expect("the second key is on the list");
    assert_eq!(second_pen.key_ref(), second);
    let phone = add(&a, &b).await;
    carry(&a.engine, &b.engine).await;
    let phone_pen = b.rooms.seated_device_pen(&a.person).await.expect("read").expect("the phone is on the list");
    assert_eq!((phone_pen.iss(), phone_pen.key_ref()), (a.person.as_str(), phone.clone()), "it speaks for the person with its own key");
    let stranger = Writer::of(rooms_support::signer_of(73, "someone")).await.expect("pen");

    let app = owner_login::router(std::sync::Arc::clone(&a.engine))
        .merge(ciris_server::auth::session::router(std::sync::Arc::clone(&a.engine)));
    let sign_in = |pen: Writer, name: String| {
        let app = app.clone();
        async move {
            let (_, ch) = rooms_support::call(&app, "POST", "/v1/auth/owner/challenge", None, None).await;
            let (node, challenge) = (ch["node_key_id"].as_str().unwrap(), ch["challenge"].as_str().unwrap());
            let sig = pen.signer().sign_composite(&owner_login::login_message(node, challenge)).await.expect("signed");
            let body = serde_json::json!({"key_id": name, "challenge": challenge, "signature_base64": b64(sig)});
            rooms_support::call(&app, "POST", "/v1/auth/owner/login", None, Some(body)).await
        }
    };
    let refused = |r: &(axum::http::StatusCode, serde_json::Value)| (r.0.as_u16(), r.1["reason_id"].as_str().unwrap_or("").to_owned());

    for (pen, key) in [(&a.pen, &a.person), (&second_pen, &second), (&phone_pen, &phone)] {
        let (st, v) = sign_in(pen.clone(), key.clone()).await;
        assert_eq!((st.as_u16(), v["signed_by"].as_str()), (200, Some(key.as_str())), "{v}");
        assert_eq!(v["user_id"], format!("wa-root-{}", a.person), "{v}");
        let (st, me) = rooms_support::call(&app, "GET", "/v1/auth/me", v["access_token"].as_str(), None).await;
        assert_eq!(st.as_u16(), 200, "{me}");
    }
    let not_the_owner = (403, "auth.owner_login.not_the_owner".to_owned());
    assert_eq!(refused(&sign_in(stranger.clone(), stranger.key_ref()).await), not_the_owner);
    // The phone's name with a stranger's signature, and the person's with the phone's.
    let bad = (401, "auth.owner_login.bad_signature".to_owned());
    assert_eq!(refused(&sign_in(stranger.clone(), phone.clone()).await), bad);
    assert_eq!(refused(&sign_in(phone_pen.clone(), a.person.clone()).await), bad);

    // The stop from the phone: it names the phone's key, and the computer, where the agent is, can check it.
    let v = compose(&phone_pen, SHUTDOWN_NOW, "a test", Some("agent-1"), None, chrono::Utc::now()).await.expect("composed");
    assert_eq!(v["signer_key_id"], phone.as_str(), "{v}");
    let text = |k: &str| v[k].as_str().unwrap().to_owned();
    let order = Command {
        command_id: text("command_id"),
        command_type: text("command_type"),
        expires_at: None,
        issued_at: text("issued_at"),
        reason: text("reason"),
        signer_key_id: text("signer_key_id"),
        target_agent_id: Some("agent-1".into()),
    };
    let sig = base64::engine::general_purpose::STANDARD.decode(text("signature")).unwrap();
    let dir = a.engine.federation_directory();
    verify_domain_composite_via_directory(dir.as_ref(), SigningDomain::EmergencyShutdown, &order.signed_bytes(), &phone, &sig, now_ms())
        .await
        .expect("the computer checks the phone's stop");

    // A key that was taken off signs in no more; the others do.
    assert_eq!(a.rooms.give_up_second_key(&a.pen).await.expect("given up"), SecondKey::GivenUp);
    assert_eq!(refused(&sign_in(second_pen, second).await), not_the_owner);
    assert_eq!(sign_in(phone_pen, phone).await.0.as_u16(), 200);
}
