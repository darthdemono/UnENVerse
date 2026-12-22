// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
//! The desktop commands that work on an unlocked vault, called through the mock
//! runtime. The rules held to account are the ones the UI depends on: names are
//! unique with a message a person can read, a second factor is never reported
//! as enabled before it is confirmed, a destination keeps its packages, and
//! "Open to LAN" never outlives the unlock.

// Windows resolves app_data_dir from the profile, not from XDG_DATA_HOME, so these tests would unlock the runner's (or a developer's) real vault. They run on Unix, where the harness isolates the data directory.
#![cfg(unix)]

mod common;
use common::{desk, Desk};
use serde_json::{json, Value};

fn unlocked(tag: &str) -> Desk {
    let d = desk(tag);
    d.unlock("session-master-password-1").unwrap();
    d
}

fn id(v: &Value) -> String {
    v["id"].as_str().unwrap().to_string()
}

#[test]
fn a_user_name_is_unique_and_the_refusal_is_in_words_not_sql() {
    let d = unlocked("usernames");
    let alice = d.ok(
        "create_user",
        json!({ "username": "alice", "password": "alice-password-12345" }),
    );
    assert_eq!(alice["username"], "alice");
    assert_eq!(alice["has_password"], true);
    assert_eq!(alice["is_owner"], false);
    // Bug it pins: a duplicate name surfaced as `UNIQUE constraint failed: users.username`.
    let dup = d
        .call(
            "create_user",
            json!({ "username": "alice", "password": "other-password-12345" }),
        )
        .unwrap_err();
    assert_eq!(dup, json!("That name is already taken"));

    let bob = d.ok(
        "create_user",
        json!({ "username": "bob", "password": "bob-password-1234567" }),
    );
    let clash = d
        .call(
            "rename_user",
            json!({ "userId": id(&bob), "newUsername": "alice" }),
        )
        .unwrap_err();
    assert_eq!(clash, json!("That name is already taken"));
    d.ok(
        "rename_user",
        json!({ "userId": id(&bob), "newUsername": "robert" }),
    );
    let names: Vec<String> = d
        .ok("list_users", json!({}))
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["username"].as_str().unwrap().to_string())
        .collect();
    assert!(
        names.contains(&"robert".to_string()) && names.contains(&"owner".to_string()),
        "{names:?}"
    );

    d.ok("delete_user", json!({ "userId": id(&bob) }));
    assert!(!d.ok("list_users", json!({})).to_string().contains("robert"));
}

#[test]
fn a_class_name_is_unique_and_permissions_are_read_back_as_written() {
    let d = unlocked("classes");
    let new = |name: &str| json!({ "name": name, "description": "d", "capManageUsers": false, "capManageClasses": false, "capDeleteProjects": false });
    let ops = d.ok("create_user_class", new("Ops"));
    assert_eq!(ops["cap_manage_users"], false);
    let dup = d.call("create_user_class", new("Ops")).unwrap_err();
    assert_eq!(dup, json!("That name is already taken"));
    let other = d.ok("create_user_class", new("Dev"));
    let mut rename = new("Ops");
    rename["classId"] = json!(id(&other));
    assert_eq!(
        d.call("update_user_class", rename).unwrap_err(),
        json!("That name is already taken")
    );

    d.ok(
        "set_class_permissions",
        json!({ "classId": id(&ops), "permissions": { "read": "project:Web", "write": "" } }),
    );
    let got = d.ok("get_class_permissions", json!({ "classId": id(&ops) }));
    assert_eq!(got, json!({ "read": "project:Web", "write": "" }));

    let user = d.ok(
        "create_user",
        json!({ "username": "carol", "password": "carol-password-12345" }),
    );
    d.ok(
        "assign_user_class",
        json!({ "userId": id(&user), "classId": id(&ops) }),
    );
    let listed = d.ok("list_users", json!({}));
    assert!(
        listed
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["username"] == "carol" && u["class_id"] == json!(id(&ops))),
        "{listed}"
    );
    assert!(
        d.call("delete_user_class", json!({ "classId": id(&ops) }))
            .is_err(),
        "a class with members is not deleted"
    );
    d.ok(
        "assign_user_class",
        json!({ "userId": id(&user), "classId": null }),
    );
    d.ok("delete_user_class", json!({ "classId": id(&ops) }));
}

#[test]
fn a_second_factor_is_not_enabled_until_a_code_confirms_it() {
    let d = unlocked("totp");
    let user = d.ok(
        "create_user",
        json!({ "username": "dave", "password": "dave-password-123456" }),
    );
    let uid = id(&user);
    assert_eq!(
        d.ok("totp_status", json!({ "userId": uid }))["enrolled"],
        false
    );
    let enrolled = d.ok("totp_enroll", json!({ "userId": uid }));
    assert_eq!(
        (enrolled["enrolled"].clone(), enrolled["enabled"].clone()),
        (json!(true), json!(false)),
        "{enrolled}"
    );
    assert!(
        enrolled["uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/"),
        "{enrolled}"
    );
    let wrong = d.ok("totp_confirm", json!({ "userId": uid, "code": "000000" }));
    assert_eq!(wrong, json!(false), "a wrong code does not enable it");
    assert_eq!(
        d.ok("totp_status", json!({ "userId": uid }))["enabled"],
        false
    );
    d.ok("totp_disable", json!({ "userId": uid }));
    assert_eq!(
        d.ok("totp_status", json!({ "userId": uid }))["enrolled"],
        false
    );
}

#[test]
fn tokens_are_listed_without_their_value_and_can_be_revoked() {
    let d = unlocked("tokens");
    let user = d.ok(
        "create_user",
        json!({ "username": "erin", "password": "erin-password-123456" }),
    );
    let uid = id(&user);
    let made = d.ok(
        "create_user_token",
        json!({ "userId": uid, "description": "ci" }),
    );
    let value = made["token"].as_str().unwrap().to_string();
    let listed = d.ok("list_user_tokens", json!({ "userId": uid }));
    assert_eq!(listed[0]["description"], "ci");
    assert!(
        !listed.to_string().contains(&value),
        "a token is shown once, at creation"
    );
    d.ok("revoke_user_token", json!({ "tokenId": made["token_id"] }));
    assert!(d
        .ok("list_user_tokens", json!({ "userId": uid }))
        .as_array()
        .unwrap()
        .is_empty());
}

#[test]
fn passwords_permissions_and_strict_write_apply_to_the_user() {
    let d = unlocked("userprefs");
    let user = d.ok(
        "create_user",
        json!({ "username": "fay", "password": "fay-password-1234567" }),
    );
    let uid = id(&user);
    d.ok(
        "set_user_password",
        json!({ "userId": uid, "password": "fay-new-password-123" }),
    );
    d.ok(
        "set_user_permissions",
        json!({ "userId": uid, "permissions": { "read": "project:Web", "write": "" } }),
    );
    assert_eq!(
        d.ok("get_user_permissions", json!({ "userId": uid })),
        json!({ "read": "project:Web", "write": "" })
    );
    d.ok(
        "set_strict_write",
        json!({ "subjectKind": "user", "subjectId": uid, "strict": true }),
    );
    let listed = d.ok("list_users", json!({}));
    assert!(
        listed
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["username"] == "fay" && u["strict_write"] == true),
        "{listed}"
    );
    assert!(d
        .call(
            "set_strict_write",
            json!({ "subjectKind": "planet", "subjectId": uid, "strict": true })
        )
        .is_err());
    d.ok(
        "set_user_password",
        json!({ "userId": uid, "password": null }),
    );
    assert!(
        d.ok("list_users", json!({}))
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["username"] == "fay" && u["has_password"] == false),
        "a null password removes the login"
    );
}

#[test]
fn history_timeline_doctor_and_audit_read_the_unlocked_vault() {
    let d = unlocked("reads");
    let doc = json!({ "api_keys": [{ "id": "k1", "provider": "GitHub", "api_key": "ghp_secret_value_123456" }], "projects": [], "user_categories": [] });
    d.ok("save_vault", json!({ "data": doc, "expectVersion": null }));
    assert!(d.ok("history_call", json!({ "op": "stats", "args": {} }))["snapshots"].is_number());
    assert!(d
        .call("history_call", json!({ "op": "no-such-op", "args": {} }))
        .is_err());
    assert!(d
        .ok("entry_timeline", json!({ "entryId": "nope" }))
        .as_array()
        .unwrap()
        .is_empty());
    let timeline = d.ok("entry_timeline", json!({ "entryId": "k1" }));
    assert!(
        !timeline.to_string().contains("ghp_secret_value_123456"),
        "secret-free: {timeline}"
    );
    let checks = d.ok("doctor_file", json!({}));
    assert!(
        checks
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["check"] == "integrity" && c["level"] == "ok"),
        "{checks}"
    );
    assert!(!checks.to_string().contains("ghp_secret_value_123456"));
}

#[test]
fn a_migration_plan_is_redacted_and_apply_saves_what_it_planned() {
    let d = unlocked("migrate");
    let args = json!({ "format": "env", "sourceLabel": "app.env", "text": "DB_PASSWORD=hunter2-real-pass\nMODE=live\n", "template": false });
    let plan = d.ok("migrate_plan", args.clone());
    assert!(
        !plan.to_string().contains("hunter2-real-pass"),
        "a plan shows fingerprints, never values: {plan}"
    );
    assert!(plan["counts"]["imported"].as_u64().unwrap() >= 1, "{plan}");
    assert!(
        d.ok("load_vault", json!({})).is_null()
            || d.ok("load_vault", json!({}))["data"]["api_keys"]
                .as_array()
                .is_none_or(|a| a.is_empty()),
        "planning writes nothing"
    );
    let applied = d.ok("migrate_apply", args);
    assert!(
        applied["counts"]["imported"].as_u64().unwrap() >= 1,
        "{applied}"
    );
    assert!(!applied.to_string().contains("hunter2-real-pass"));
    let after = d.ok("load_vault", json!({}));
    assert!(
        after["data"]["api_keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k["provider"] == "DB_PASSWORD"),
        "{after}"
    );
}

#[test]
fn the_recovery_key_is_shown_once_and_destinations_packages_drills_and_schedules_work() {
    let d = unlocked("recovery");
    d.ok("save_vault", json!({ "data": { "api_keys": [{ "id": "k1", "provider": "Seed", "api_key": "seed-secret-123456" }], "projects": [], "user_categories": [] }, "expectVersion": null }));
    let key = d.ok("backup_recovery_key", json!({}));
    assert!(
        key[0].as_str().unwrap().starts_with("age1")
            && key[1].as_str().unwrap().starts_with("AGE-SECRET-KEY-"),
        "recipient and identity"
    );

    let dest = d.dir.join("dest");
    std::fs::create_dir_all(&dest).unwrap();
    let added = d.ok(
        "backup_destination_add",
        json!({ "id": "main", "path": dest }),
    );
    assert_eq!(added["id"], "main");
    assert!(
        d.call(
            "backup_destination_add",
            json!({ "id": "main", "path": dest })
        )
        .is_err(),
        "an id is unique"
    );
    assert_eq!(
        d.ok("backup_destination_list", json!({}))
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let receipt = d.ok("backup_package", json!({ "dest": "main" }));
    assert_eq!(receipt["destination_id"], "main", "{receipt}");
    let drill = d.ok("backup_drill", json!({ "dest": "main" }));
    assert_eq!(drill["state"], "succeeded", "{drill}");
    assert!(d
        .ok("ops_list", json!({}))
        .as_array()
        .is_some_and(|a| !a.is_empty()));
    let run_id = id(&drill);
    assert_eq!(
        d.ok("ops_show", json!({ "id": run_id }))["id"],
        json!(run_id)
    );
    assert_eq!(d.ok("ops_show", json!({ "id": "nope" })), Value::Null);
    assert!(d
        .call("ops_cancel", json!({ "id": "nope" }))
        .unwrap_err()
        .as_str()
        .unwrap()
        .contains("No such operation"));

    let interval = d.ok("backup_schedule_add", json!({ "dest": "main", "interval": 3600, "daily": null, "timeZone": null, "maxLateness": null }));
    assert_eq!(interval["target"], "main");
    assert!(d.call("backup_schedule_add", json!({ "dest": "nope", "interval": 60, "daily": null, "timeZone": null, "maxLateness": null })).is_err());
    d.ok(
        "backup_schedule_drill",
        json!({ "dest": "main", "day": null, "at": null, "timeZone": null, "maxLateness": null }),
    );
    assert_eq!(
        d.ok("backup_schedule_list", json!({}))
            .as_array()
            .unwrap()
            .len(),
        2
    );

    d.ok("backup_destination_remove", json!({ "id": "main" }));
    assert_eq!(
        std::fs::read_dir(&dest)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "unvpkg"))
            .count(),
        1,
        "removing a destination keeps its packages"
    );
}

#[test]
fn an_archive_round_trips_with_its_password_and_a_wrong_one_restores_nothing() {
    let d = unlocked("archive");
    d.ok("save_vault", json!({ "data": { "api_keys": [{ "id": "k1", "provider": "Kept", "api_key": "kept-secret-123456" }], "projects": [], "user_categories": [] }, "expectVersion": null }));
    // The archive copies the database file, so the pane says to lock first: an open
    // database can hold its latest pages in the write-ahead log.
    d.ok("lock_vault", json!({}));
    let text = d.ok(
        "backup_archive_build",
        json!({ "password": "archive-password-123" }),
    );
    d.unlock("session-master-password-1").unwrap();
    assert!(
        !text.as_str().unwrap().contains("kept-secret-123456"),
        "an archive is ciphertext"
    );
    d.ok("save_vault", json!({ "data": { "api_keys": [], "projects": [], "user_categories": [] }, "expectVersion": null }));
    assert!(d
        .call(
            "backup_archive_restore",
            json!({ "text": text, "password": "wrong-password-123456" })
        )
        .is_err());
    d.ok(
        "backup_archive_restore",
        json!({ "text": text, "password": "archive-password-123" }),
    );
    d.unlock("session-master-password-1").unwrap();
    let back = d.ok("load_vault", json!({}));
    assert!(
        back["data"]["api_keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k["provider"] == "Kept"),
        "{back}"
    );
}

#[test]
fn open_to_lan_creates_no_user_serves_the_vault_and_does_not_outlive_the_lock() {
    let d = unlocked("lan");
    // Bug it replaces: sharing made an admin "guest" account. It opens and creates nobody.
    let st = d.ok("lan_start", json!({ "port": 38744, "tls": false }));
    assert_eq!(st["has_user"], false, "{st}");
    d.ok("lan_stop", json!({}));
    let users = d.ok("list_users", json!({}));
    assert!(!users.to_string().contains("guest"), "{users}");
    d.ok(
        "create_user",
        json!({ "username": "peer", "password": "peer-password-123456" }),
    );
    let st = d.ok("lan_start", json!({ "port": 38744, "tls": false }));
    assert_eq!(st["running"], true, "{st}");
    assert_eq!(st["has_user"], true, "{st}");
    let port = st["port"].as_u64().unwrap() as u16;
    let answers = (0..40).any(|_| {
        std::thread::sleep(std::time::Duration::from_millis(100));
        std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
    });
    assert!(answers, "the port answers");
    assert!(
        d.call("lan_start", json!({ "port": 38744, "tls": false }))
            .is_err(),
        "a second start is refused"
    );
    assert_eq!(d.ok("lan_status", json!({}))["running"], true);

    d.ok("lock_vault", json!({}));
    assert_eq!(
        d.ok("lan_status", json!({}))["running"],
        false,
        "locking stops the server that holds a copy of the key"
    );
    assert!(
        d.call("lan_start", json!({ "port": 38745, "tls": false }))
            .is_err(),
        "and a locked vault cannot be opened to the LAN"
    );
}

#[test]
fn a_remote_request_reaches_a_plain_server_and_reports_status_etag_and_body() {
    let d = desk("remote");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nETag: \"v7\"\r\nx-vault-merged: 1\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi");
        }
    });
    // Bug it pins: an unpinned request built a reqwest client with no rustls crypto
    // provider installed, and panicked instead of answering.
    let r = d.ok("remote_request", json!({ "url": format!("http://127.0.0.1:{port}/api/vault"), "method": "GET", "headersJson": "{}", "body": null, "fingerprint": null }));
    assert_eq!(
        (r["status"].clone(), r["body"].clone(), r["merged"].clone()),
        (json!(200), json!("hi"), json!(true)),
        "{r}"
    );
    assert_eq!(r["etag"], "\"v7\"");

    let down = d.call("remote_request", json!({ "url": "http://127.0.0.1:1/x", "method": "GET", "headersJson": "{}", "body": null, "fingerprint": null }));
    assert!(
        down.is_err(),
        "an unreachable server is an error the UI can show"
    );
    assert!(d.call("remote_request", json!({ "url": "http://127.0.0.1:1/x", "method": "NOT A METHOD", "headersJson": "{}", "body": null, "fingerprint": null })).is_err());
    assert!(d
        .call(
            "probe_cert_fingerprint",
            json!({ "url": "https://127.0.0.1:1" })
        )
        .is_err());
    assert!(d
        .call(
            "backup_sftp_host_key",
            json!({ "host": "127.0.0.1", "port": 1 })
        )
        .unwrap_err()
        .as_str()
        .unwrap()
        .contains("failed"));
}

#[test]
fn the_desktop_shows_the_instance_and_activation_raises_the_epoch_once() {
    let d = unlocked("instance");
    let before = d.ok("vault_identity", json!({}));
    assert_eq!(before["role"], "active");
    let epoch = before["epoch"].as_u64().unwrap();
    // The same call the CLI makes: activating bumps the epoch and keeps the vault id.
    let after = d.ok("vault_activate", json!({}));
    assert_eq!(after["role"], "active");
    assert_eq!(after["epoch"].as_u64().unwrap(), epoch + 1);
    assert_eq!(after["vault_id"], before["vault_id"]);
    // A locked vault answers in words, not with a path or a SQL error.
    d.ok("lock_vault", json!({}));
    assert_eq!(
        d.call("vault_identity", json!({})).unwrap_err(),
        json!("Vault is locked")
    );
    assert_eq!(
        d.call("vault_activate", json!({})).unwrap_err(),
        json!("Vault is locked")
    );
}

#[test]
fn the_support_bundle_from_the_desktop_holds_counts_and_no_values() {
    let d = unlocked("supportbundle");
    let doc = json!({ "api_keys": [{ "id": "k1", "provider": "SecretName", "api_key": "bundle-canary-value-123" }], "projects": [], "user_categories": [] });
    d.ok("save_vault", json!({ "data": doc, "expectVersion": null }));
    let text = d.ok("support_bundle", json!({}));
    let text = text.as_str().unwrap();
    let v: Value = serde_json::from_str(text).unwrap();
    assert_eq!(v["bundle_version"], 1);
    // Bug class it pins: a bundle that carried a name or a value would leak on every report.
    assert!(!text.contains("bundle-canary-value-123"));
    assert!(!text.contains("SecretName"));
    d.ok("lock_vault", json!({}));
    assert_eq!(
        d.call("support_bundle", json!({})).unwrap_err(),
        json!("Vault is locked")
    );
}

#[test]
fn a_wrong_current_password_changes_nothing_and_the_new_one_opens_the_vault() {
    let d = unlocked("rekeydesk");
    // A typo must not lock the session or touch the files.
    let err = d
        .call(
            "change_master_password",
            json!({ "current": "not-the-password-1", "newPassword": "a-brand-new-password-1" }),
        )
        .unwrap_err();
    assert_eq!(err, json!("Wrong master password"));
    assert_eq!(d.ok("vault_is_unlocked", json!({})), json!(true));
    // A short new password is refused in words, and the vault stays unlocked.
    let short = d
        .call(
            "change_master_password",
            json!({ "current": "session-master-password-1", "newPassword": "short" }),
        )
        .unwrap_err();
    assert!(short.as_str().unwrap().contains("at least 12"), "{short}");
    assert_eq!(d.ok("vault_is_unlocked", json!({})), json!(true));
    let same = d
        .call(
            "change_master_password",
            json!({ "current": "session-master-password-1", "newPassword": "session-master-password-1" }),
        )
        .unwrap_err();
    assert_eq!(
        same,
        json!("The new master password is the same as the old one")
    );
    d.ok(
        "change_master_password",
        json!({ "current": "session-master-password-1", "newPassword": "a-brand-new-password-1" }),
    );
    // The change locks the vault; only the new password opens it.
    assert_eq!(d.ok("vault_is_unlocked", json!({})), json!(false));
    // Nothing to change while locked.
    assert_eq!(
        d.call(
            "change_master_password",
            json!({ "current": "a-brand-new-password-1", "newPassword": "yet-another-password-12" })
        )
        .unwrap_err(),
        json!("Vault is locked")
    );
    assert!(d.unlock("session-master-password-1").is_err());
    assert_eq!(d.unlock("a-brand-new-password-1").unwrap(), json!(true));
}

#[test]
fn forgetting_names_the_entry_by_id_and_refuses_an_unknown_one() {
    let d = unlocked("forgetdesk");
    // Nothing has been saved yet, so there is no entry to name.
    assert_eq!(
        d.call("forget_entry_history", json!({ "entryId": "k1" }))
            .unwrap_err(),
        json!("The vault is empty")
    );
    let doc = json!({ "api_keys": [{ "id": "k1", "provider": "GitHub", "api_key": "ghp_secret_value_123456" }], "projects": [], "user_categories": [] });
    d.ok("save_vault", json!({ "data": doc, "expectVersion": null }));
    let report = d.ok("forget_entry_history", json!({ "entryId": "k1" }));
    assert!(!report["unreachable"].as_array().unwrap().is_empty());
    assert_eq!(report["history_versions"], 0);
    let err = d
        .call("forget_entry_history", json!({ "entryId": "nope" }))
        .unwrap_err();
    assert_eq!(err, json!("No entry with id nope"));
    d.ok("lock_vault", json!({}));
    assert_eq!(
        d.call("forget_entry_history", json!({ "entryId": "k1" }))
            .unwrap_err(),
        json!("Vault is locked")
    );
}

#[test]
fn the_desktop_plugin_list_is_read_only_and_needs_an_unlocked_vault() {
    let d = unlocked("pluginlist");
    let l = d.ok("plugin_list", json!({}));
    assert!(l["installed"].as_array().unwrap().is_empty());
    assert!(l["available"].is_array() && l["problems"].is_array());
    d.ok("lock_vault", json!({}));
    assert_eq!(
        d.call("plugin_list", json!({})).unwrap_err(),
        json!("Vault is locked")
    );
}

#[test]
fn the_idle_backstop_locks_only_after_the_page_timer_plus_its_grace() {
    use std::time::{Duration, Instant};
    let d = unlocked("idletick");
    let app = d.handle();
    let minutes = |m: u64| Duration::from_secs(m * 60);
    let far = Instant::now() + minutes(600);
    // Off by default: no amount of silence locks it.
    assert!(!unenverse_lib::idle_tick(&app, far));
    d.ok(
        "idle_lock_configure",
        json!({ "minutes": 5, "paused": false }),
    );
    // The page's own timer fires at five minutes; the backstop waits a minute longer.
    assert!(!unenverse_lib::idle_tick(&app, Instant::now() + minutes(5)));
    // Paused while a LAN server runs.
    d.ok(
        "idle_lock_configure",
        json!({ "minutes": 5, "paused": true }),
    );
    assert!(!unenverse_lib::idle_tick(&app, far));
    d.ok(
        "idle_lock_configure",
        json!({ "minutes": 5, "paused": false }),
    );
    assert!(unenverse_lib::idle_tick(&app, Instant::now() + minutes(7)));
    assert_eq!(d.ok("vault_is_unlocked", json!({})), json!(false));
    // Already locked: nothing to do.
    assert!(!unenverse_lib::idle_tick(&app, far));
}

#[test]
fn an_app_without_the_idle_state_is_left_alone() {
    use tauri::test::{mock_builder, mock_context, noop_assets};
    let app = mock_builder()
        .build(mock_context(noop_assets()))
        .expect("app");
    assert!(!unenverse_lib::idle_tick(
        app.handle(),
        std::time::Instant::now()
    ));
}

#[test]
fn the_local_nodes_pane_is_answered_by_the_embedded_hub_and_only_while_unlocked() {
    let d = unlocked("nodespane");
    let call = |method: &str, path: &str, body: Value| {
        d.ok(
            "nodes_local_request",
            json!({ "method": method, "path": path, "body": body }),
        )
    };
    let list = call("GET", "/api/nodes", Value::Null);
    assert_eq!(list["status"], 200);
    assert!(list["body"]["nodes"].as_array().unwrap().is_empty());
    let minted = call(
        "POST",
        "/api/nodes/tokens",
        json!({ "name": "edge-1", "projects": ["web"] }),
    );
    assert_eq!(minted["status"], 200, "{minted}");
    assert!(!minted["body"]["token"].as_str().unwrap().is_empty());
    // A node pulling a file needs a server, and the answer says so.
    let pull = call("POST", "/api/nodes/x/pull", json!({ "target": "t" }));
    assert_eq!(pull["status"], 404);
    let key = d.ok("hub_automation_key", json!({}));
    assert_eq!(key["public_key"].as_str().unwrap().len(), 64);
    assert_eq!(key["fingerprint"].as_str().unwrap().len(), 64);
    // The poller runs while unlocked and is gone once locked.
    use tauri::Manager;
    let app = d.handle();
    assert!(app
        .state::<unenverse_lib::HubPoller>()
        .0
        .lock()
        .unwrap()
        .is_some());
    d.ok("lock_vault", json!({}));
    assert!(app
        .state::<unenverse_lib::HubPoller>()
        .0
        .lock()
        .unwrap()
        .is_none());
    // Locked: nothing can be changed, and the key is not shown.
    let locked = call(
        "POST",
        "/api/nodes/tokens",
        json!({ "name": "n", "projects": ["web"] }),
    );
    assert_eq!(locked["status"], 503);
    assert_eq!(
        d.call("hub_automation_key", json!({})).unwrap_err(),
        json!("Vault is locked")
    );
}

/// First-run row 7: unlock creates the vault under the typed password, then a later step failed
/// (here an unreadable legacy `vault.json`), and the vault stayed behind. The next try, with the
/// password the person meant, met "Wrong master password" for a vault they never saw.
#[test]
fn a_failed_first_unlock_leaves_no_vault_behind() {
    use tauri::Manager;
    let d = desk("first-run-row-7");
    let data = d.handle().path().app_data_dir().unwrap();
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("vault.json"), "this is not json").unwrap();

    let err = d.unlock("first-typed-password-1").unwrap_err();
    assert!(
        err.to_string().contains("Legacy vault.json invalid"),
        "{err}"
    );
    assert!(!data.join("vault.db").exists(), "the half-made vault stays");
    assert!(!data.join("vault.salt").exists(), "the salt stays");

    // The cause is fixed; any password now makes a vault, and it reopens with that password.
    std::fs::remove_file(data.join("vault.json")).unwrap();
    d.unlock("second-typed-password-2").unwrap();
    d.ok("lock_vault", json!({}));
    d.unlock("second-typed-password-2").unwrap();
}

/// R38 row 8: a second launch of the app calls this on the copy that is already running. It raises
/// the main window and says so; with no window (the app is shutting down) it says that too and does
/// not panic. (The mock runtime does not model visibility, so what is asserted is the answer.)
#[test]
fn a_second_launch_raises_the_main_window_when_there_is_one() {
    let d = desk("second-launch");
    let h = d.handle();
    assert!(unenverse_lib::show_main_window(&h));
    assert!(
        unenverse_lib::show_main_window(&h),
        "a second call is harmless"
    );
    // An app with no window (it is shutting down, or has not made one yet) is told so, not panicked at.
    let bare = tauri::test::mock_app();
    assert!(
        !unenverse_lib::show_main_window(bare.handle()),
        "no window to raise"
    );
}

/// The login plan on a bundle card comes from `vault_core::login`: steps in the fixed order whatever
/// order the members are given in, no value anywhere, and the bundle's `terminate_codes` setting.
#[test]
fn the_login_plan_is_ordered_by_rust_and_carries_no_values() {
    let d = desk("login-plan");
    let bundle =
        json!({ "id": "b", "provider": "Bank", "secretType": "bundle", "terminate_codes": "auto" });
    let members = json!([
        { "id": "c", "provider": "Bank codes", "secretType": "recovery_codes", "bundle_id": "b",
          "extra_vars": [{ "key": "codes", "value": "secret-code-1" }] },
        { "id": "p", "provider": "Bank", "secretType": "password", "bundle_id": "b",
          "api_key": "secret-password-1" },
    ]);
    let plan = d.ok(
        "login_plan",
        json!({ "bundle": bundle, "entries": members }),
    );
    let steps: Vec<&str> = plan["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["step"].as_str().unwrap())
        .collect();
    assert_eq!(steps, ["password", "recovery_code"]);
    assert_eq!(plan["terminate"], "auto");
    let text = plan.to_string();
    assert!(
        !text.contains("secret-password-1") && !text.contains("secret-code-1"),
        "{text}"
    );
    // No setting stored means `ask`; a bundle with no members has no steps.
    let bare = d.ok(
        "login_plan",
        json!({ "bundle": { "id": "x" }, "entries": [] }),
    );
    assert_eq!(bare["terminate"], "ask");
    assert!(bare["steps"].as_array().unwrap().is_empty());
}
