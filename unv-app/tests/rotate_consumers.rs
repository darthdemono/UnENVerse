// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
//! R27: a rotation with `--revoke-now` waits until every node host that used the secret reports the
//! new value. A scratch vault, a real node registry and a stand-in for Cloudflare's token API.
//! One vault for the whole file (the paths are process-wide), so it is a single ordered story.

use serde_json::json;
use std::io::{BufRead, BufReader, Read, Write};
use std::sync::{Arc, Mutex};
use unv_app::access::{self, Access, AuthOpts};
use unv_app::rotate_cmd::{self, Opts, PgOpts};
use vault_core::nodes::{ApplyResult, NodeRecord, NodeStore};
use vault_core::rotation::{self, Run, Status};

/// Answers the calls a create-overlapping rotation makes and logs each one.
fn cloudflare(log: Arc<Mutex<Vec<String>>>) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        let mut made = 0;
        for stream in listener.incoming() {
            let mut reader = BufReader::new(stream.unwrap());
            let (mut first, mut length) = (String::new(), 0);
            reader.read_line(&mut first).unwrap();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line.trim().is_empty() {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap();
                }
            }
            reader.read_exact(&mut vec![0; length]).unwrap();
            let mut words = first.split_whitespace();
            let (method, path) = (words.next().unwrap(), words.next().unwrap());
            log.lock().unwrap().push(format!("{method} {path}"));
            let result = if method == "POST" {
                made += 1;
                format!(r#"{{"id":"made-{made}","value":"issued-value-{made}-{made}"}}"#)
            } else {
                r#"{"status":"active","policies":[]}"#.into()
            };
            let body = format!(r#"{{"success":true,"result":{result}}}"#);
            write!(
                reader.get_mut(),
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    base
}

struct World {
    a: Access,
    base: String,
    log: Arc<Mutex<Vec<String>>>,
}

impl World {
    fn opts<'a>(&'a self, entry: &'a str, resume: Option<&'a str>, revoke_now: bool) -> Opts<'a> {
        Opts {
            entry,
            issuer: "cloudflare",
            field: "api_key",
            token_id: Some(entry),
            base_url: Some(&self.base),
            allow_roll: false,
            revoke_now,
            resume,
            override_checks: None,
            pg: PgOpts::default(),
        }
    }

    fn run_of(&self, entry: &str) -> Run {
        rotation::list_runs(&self.a.conn().unwrap())
            .unwrap()
            .into_iter()
            .find(|r| r.entry == entry)
            .unwrap()
    }

    fn report(&self, entry_id: &str, target: &str, ok: bool) {
        let result = if ok { "applied" } else { "failed: check" };
        assert!(vault_core::lifecycle::record_deployment(
            &self.a.conn().unwrap(),
            entry_id,
            "api_key",
            target,
            "sha",
            &vault_core::iso_now(),
            ok,
            result,
            None,
        )
        .unwrap());
    }

    /// The tokens deleted at the issuer so far.
    fn revoked(&self) -> Vec<String> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter_map(|l| l.strip_prefix("DELETE /user/tokens/"))
            .map(String::from)
            .collect()
    }
}

fn enroll(store: &mut NodeStore, name: &str, seed: &str) -> NodeRecord {
    let now = 1_800_000_000;
    let (token, _) = store.mint_token(name, vec!["p".into()], 600, now).unwrap();
    let public = vault_core::nodes::hub_public(&seed.repeat(32)).unwrap();
    store
        .enroll(&token, &public, None, now, &vault_core::iso_now())
        .unwrap()
}

#[test]
fn revocation_waits_for_every_node_host() {
    let dir = std::env::temp_dir().join(format!("unv-rotcons-{}", vault_core::new_uuid()));
    std::fs::create_dir_all(&dir).unwrap();
    access::set_paths(Some(dir.join("vault.db")), Some(dir.join("vault.salt")));
    let password = vault_core::new_uuid();
    let a = access::open_access(&AuthOpts {
        server: None,
        password: Some(&password),
        user: None,
        token: None,
        session_token: None,
        totp: None,
        init: true,
        bridge: unv_app::access::Bridge::Off,
    })
    .unwrap();
    let mut vault = a.load_vault_or_empty().unwrap();
    for (id, name) in [
        ("e1", "Edge"),
        ("e2", "Broken"),
        ("e3", "Late"),
        ("e4", "Gate"),
    ] {
        unv_app::data::entries_mut(&mut vault).push(json!({
            "id": id, "provider": name, "api_key": format!("first-value-of-{name}"),
            "price_type": "free", "secretType": "api_key", "categories": [],
            "projectIds": ["Universal"], "scopes": []
        }));
    }
    a.save(&vault).unwrap();
    let mut nodes = NodeStore::open(&dir.join("nodes.json")).unwrap();
    let web = enroll(&mut nodes, "web", "11");
    enroll(&mut nodes, "worker", "22");
    let gone = enroll(&mut nodes, "gone", "33");
    nodes.revoke(&gone.id, &vault_core::iso_now()).unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let w = World {
        base: cloudflare(log.clone()),
        log,
        a,
    };

    // ── every host has to report the new value; a revoked node is not waited for ──
    for target in ["web/db", "worker/db", "gone/db"] {
        w.report("e1", target, true);
    }
    rotate_cmd::run(&w.a, &w.opts("Edge", None, true)).unwrap();
    let run = w.run_of("Edge");
    assert!(
        matches!(run.status, Status::RevocationPending(_)),
        "{:?}",
        run.status
    );
    assert_eq!(
        run.consumers.keys().collect::<Vec<_>>(),
        ["web/db", "worker/db"]
    );
    w.report("e1", "web/db", true);
    rotate_cmd::run(&w.a, &w.opts("Edge", Some(&run.id), true)).unwrap();
    assert!(matches!(
        w.run_of("Edge").status,
        Status::RevocationPending(_)
    ));
    assert!(w.revoked().is_empty(), "one host still has the old value");

    // Options that would point the resume somewhere else are refused and change nothing.
    let mut o = w.opts("Edge", Some(&run.id), true);
    o.field = "api_secret";
    let mut vault = w.a.load_vault().unwrap();
    unv_app::data::entries_mut(&mut vault)[0]["api_secret"] = json!("unrelated-second-value");
    w.a.save(&vault).unwrap();
    let e = rotate_cmd::run(&w.a, &o).unwrap_err();
    assert!(e.message.contains("--field api_key"), "{}", e.message);
    std::env::set_var("UNV_PG_ADMIN_PASSWORD", vault_core::new_uuid());
    let mut o = w.opts("Edge", Some(&run.id), true);
    o.issuer = "postgres";
    let e = rotate_cmd::run(&w.a, &o).unwrap_err();
    assert!(e.message.contains("another issuer"), "{}", e.message);
    let e = rotate_cmd::run(&w.a, &w.opts("Late", Some(&run.id), true)).unwrap_err();
    assert!(e.message.contains("no longer holds"), "{}", e.message);
    assert!(w.revoked().is_empty());

    // Resuming without --revoke-now keeps the old credential, however the hosts stand.
    w.report("e1", "worker/db", true);
    rotate_cmd::run(&w.a, &w.opts("Edge", Some(&run.id), false)).unwrap();
    assert!(matches!(
        w.run_of("Edge").status,
        Status::RevocationPending(_)
    ));
    assert!(w.revoked().is_empty());

    rotate_cmd::run(&w.a, &w.opts("Edge", Some(&run.id), true)).unwrap();
    let done = w.run_of("Edge");
    assert_eq!(done.status, Status::Succeeded);
    assert!(done.revoked);
    assert_eq!(w.revoked(), ["Edge"], "revoked once, the old one");
    let e = rotate_cmd::run(&w.a, &w.opts("Edge", Some(&run.id), true)).unwrap_err();
    assert!(e.message.contains("already finished"), "{}", e.message);

    // ── one host that fails the new value stops the run for a person ──
    w.report("e2", "web/x", true);
    w.report("e2", "worker/x", true);
    rotate_cmd::run(&w.a, &w.opts("Broken", None, true)).unwrap();
    let id = w.run_of("Broken").id;
    w.report("e2", "web/x", true);
    w.report("e2", "worker/x", false);
    let e = rotate_cmd::run(&w.a, &w.opts("Broken", Some(&id), true)).unwrap_err();
    assert!(e.message.contains("worker/x"), "{}", e.message);
    assert!(matches!(
        w.run_of("Broken").status,
        Status::NeedsAttention(_)
    ));
    assert_eq!(w.revoked(), ["Edge"]);

    // ── a report of the old bytes that arrives late is not the new value ──
    let Access::Local(key) = &w.a else {
        panic!("a local vault")
    };
    let push = |value: &str| {
        let content = format!("KEY={value}\n");
        let vault = w.a.load_vault().unwrap();
        // What the hub does before a push: record which secrets the bytes hold.
        let exposed =
            serde_json::to_string(&unv_app::exposure::Matcher::from_vault(&vault).find(&content))
                .unwrap();
        let stream = vault_core::config_history::Stream {
            project: "p",
            project_name: "p",
            exporter: "env",
        };
        vault_core::config_history::record(
            &w.a.conn().unwrap(),
            &stream,
            &content,
            "KEY=***\n",
            &exposed,
            "push:web",
            None,
        )
        .unwrap();
        ApplyResult {
            target: "late".into(),
            at: vault_core::iso_now(),
            sha256: vault_core::nodes_apply::sha256_hex(content.as_bytes()),
            ok: true,
            error: None,
            phases: Vec::new(),
        }
    };
    // The host applies the current file before the rotation and reports it only afterwards.
    let old = push("first-value-of-Late");
    w.report("e3", "web/late", true);
    rotate_cmd::run(&w.a, &w.opts("Late", None, true)).unwrap();
    let first = w.run_of("Late").id;
    let mut vault = w.a.load_vault().unwrap();
    let kept = unv_app::data::entries(&vault)[2]["rotation"].clone();
    unv_app::data::entries_mut(&mut vault)[2]["rotation"] = json!({ "token_id": "someone-else" });
    w.a.save(&vault).unwrap();
    let e = rotate_cmd::run(&w.a, &w.opts("Late", Some(&first), true)).unwrap_err();
    assert!(e.message.contains("no longer holds"), "{}", e.message);
    unv_app::data::entries_mut(&mut vault)[2]["rotation"] = kept;
    w.a.save(&vault).unwrap();

    // An entry rotated again is refused above; now the late report of the old bytes.
    unv_app::hub::record_results(&dir.join("vault.db"), key, &web, std::slice::from_ref(&old));
    rotate_cmd::run(&w.a, &w.opts("Late", Some(&first), true)).unwrap();
    assert!(matches!(
        w.run_of("Late").status,
        Status::RevocationPending(_)
    ));
    assert_eq!(w.revoked(), ["Edge"], "the host still holds the old value");
    let vault = w.a.load_vault().unwrap();
    let now = unv_app::data::entries(&vault)[2]["api_key"]
        .as_str()
        .unwrap()
        .to_string();
    let new = push(&now);
    unv_app::hub::record_results(&dir.join("vault.db"), key, &web, &[new]);
    rotate_cmd::run(&w.a, &w.opts("Late", Some(&first), true)).unwrap();
    assert_eq!(w.run_of("Late").status, Status::Succeeded);
    assert_eq!(w.revoked(), ["Edge", "Late"]);

    // ── the review screen: the checks as they stand now, and the typed override ──
    w.report("e4", "web/gate", true);
    rotate_cmd::run(&w.a, &w.opts("Gate", None, true)).unwrap();
    let id = w.run_of("Gate").id;
    let view = rotate_cmd::review(&w.a, Some(&id)).unwrap().remove(0);
    assert_eq!(
        (&view["pending"], &view["can_revoke"]),
        (&json!(true), &json!(false))
    );
    assert_eq!(view["checks"][0]["target"], "web/gate");
    assert_eq!(view["checks"][0]["check"], "waiting");
    let still = rotate_cmd::finish(&w.a, &id, None).unwrap();
    assert_eq!(still["status"]["status"], "revocation_pending");
    let e = rotate_cmd::finish(&w.a, &id, Some("gate")).unwrap_err();
    assert!(e.message.contains("typed exactly"), "{}", e.message);
    let mut o = w.opts("Gate", None, true);
    o.override_checks = Some("Gate");
    let e = rotate_cmd::run(&w.a, &o).unwrap_err();
    assert!(e.message.contains("pass --resume"), "{}", e.message);
    assert_eq!(
        w.revoked(),
        ["Edge", "Late"],
        "nothing was revoked by those"
    );
    w.report("e4", "web/gate", false);
    let view = rotate_cmd::review(&w.a, Some(&id)).unwrap().remove(0);
    assert_eq!(view["checks"][0]["check"], "failed");
    let done = rotate_cmd::finish(&w.a, &id, Some("Gate")).unwrap();
    assert_eq!(done["status"]["status"], "succeeded");
    assert_eq!(done["can_revoke"], false);
    assert_eq!(w.revoked(), ["Edge", "Late", "Gate"]);
    let e = rotate_cmd::finish(&w.a, &id, None).unwrap_err();
    assert!(e.message.contains("not waiting"), "{}", e.message);
    assert!(rotate_cmd::finish(&w.a, "nope", None).is_err());
    assert!(rotate_cmd::review(&w.a, Some("nope")).is_err());

    // A PostgreSQL run needs the admin password, so the app sends its owner to a terminal; a run
    // whose entry is gone can be shown but never passes its checks.
    let conn = w.a.conn().unwrap();
    let mut pg = w.run_of("Gate");
    pg.id = "pg-run".into();
    pg.entry = "Nobody".into();
    pg.issuer = "postgres".into();
    pg.revoked = false;
    pg.status = Status::RevocationPending("waiting".into());
    use vault_core::rotation::RunStore;
    rotation::SqlStore { conn: &conn }.save(&pg).unwrap();
    let e = rotate_cmd::finish(&w.a, "pg-run", None).unwrap_err();
    assert!(e.message.contains("in a terminal"), "{}", e.message);
    let view = rotate_cmd::review(&w.a, Some("pg-run")).unwrap().remove(0);
    assert_eq!(view["can_revoke"], false);

    let _ = std::fs::remove_dir_all(&dir);
}
