// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
//! R13: the vault is locked by another writer in the middle of a rotation, with a real SQLite lock
//! on the real database, and the run is resumed once it is free. One vault for the whole file (the
//! paths are process-wide), so it is a single ordered story.

use serde_json::json;
use std::io::{BufRead, BufReader, Read, Write};
use std::sync::{Arc, Mutex};
use unv_app::access::{self, AuthOpts};
use unv_app::rotate_cmd::{self, Opts, PgOpts};
use vault_core::rotation::{self, Status, Step};
use vault_core::SqlConnection;

#[derive(Default)]
struct Issuer {
    calls: Vec<String>,
    names: Vec<String>,
    /// The request that makes the other writer take the vault, once.
    lock_on: Option<&'static str>,
    other: Option<SqlConnection>,
}

fn cloudflare(state: Arc<Mutex<Issuer>>) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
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
            let mut sent = vec![0; length];
            reader.read_exact(&mut sent).unwrap();
            let mut words = first.split_whitespace();
            let request = format!("{} {}", words.next().unwrap(), words.next().unwrap());
            let mut s = state.lock().unwrap();
            if s.lock_on == Some(request.as_str()) {
                s.lock_on = None;
                s.other
                    .as_ref()
                    .unwrap()
                    .execute_batch("BEGIN IMMEDIATE")
                    .unwrap();
            }
            let result = match request.as_str() {
                "POST /user/tokens" => {
                    let body: serde_json::Value = serde_json::from_slice(&sent).unwrap();
                    s.names.push(body["name"].as_str().unwrap().to_string());
                    let n = s.names.len();
                    json!({ "id": format!("made-{n}"), "value": format!("issued-value-{n}-{n}") })
                }
                "GET /user/tokens?page=1&per_page=50" => json!(s
                    .names
                    .iter()
                    .map(|n| json!({ "name": n }))
                    .collect::<Vec<_>>()),
                _ => json!({ "status": "active", "policies": [] }),
            };
            s.calls.push(request);
            drop(s);
            let body = json!({ "success": true, "result": result }).to_string();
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

#[test]
fn a_rotation_survives_another_writer_holding_the_vault() {
    let dir = std::env::temp_dir().join(format!("unv-rotlock-{}", vault_core::new_uuid()));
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
    for name in ["Edge", "Lost"] {
        unv_app::data::entries_mut(&mut vault).push(json!({
            "id": name, "provider": name, "api_key": format!("first-value-of-{name}"),
            "price_type": "free", "secretType": "api_key", "categories": [],
            "projectIds": ["Universal"], "scopes": []
        }));
    }
    a.save(&vault).unwrap();
    let state = Arc::new(Mutex::new(Issuer {
        other: Some(a.conn().unwrap()),
        ..Default::default()
    }));
    let base = cloudflare(state.clone());
    let opts = |entry: &'static str, resume: Option<&str>| {
        rotate_cmd::execute(
            &a,
            &Opts {
                entry,
                issuer: "cloudflare",
                field: "api_key",
                token_id: Some("old-id"),
                base_url: Some(&base),
                allow_roll: false,
                revoke_now: false,
                resume,
                override_checks: None,
                pg: PgOpts::default(),
            },
        )
    };
    let unlock = || {
        let s = state.lock().unwrap();
        s.other.as_ref().unwrap().execute_batch("ROLLBACK").unwrap();
    };
    let run_of = |entry: &str| {
        rotation::list_runs(&a.conn().unwrap())
            .unwrap()
            .into_iter()
            .find(|r| r.entry == entry)
            .unwrap()
    };
    let value_of = |i: usize| {
        unv_app::data::entries(&a.load_vault().unwrap())[i]["api_key"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let made = || {
        let s = state.lock().unwrap();
        s.calls.iter().filter(|c| *c == "POST /user/tokens").count()
    };

    // ── locked after the token exists and is stored as pending: nothing is lost ──
    state.lock().unwrap().lock_on = Some("GET /user/tokens/verify");
    let e = opts("Edge", None).unwrap_err();
    assert!(e.message.contains("locked"), "{}", e.message);
    unlock();
    let run = run_of("Edge");
    assert_eq!((run.step, &run.status), (Step::Verifying, &Status::Running));
    assert_eq!(
        value_of(0),
        "first-value-of-Edge",
        "not written while locked"
    );
    let done = opts("Edge", Some(&run.id)).unwrap();
    assert!(
        matches!(done.status, Status::RevocationPending(_)),
        "{:?}",
        done.status
    );
    assert_eq!(value_of(0), "issued-value-1-1");
    assert_eq!(made(), 1, "the resume issued nothing more");

    // ── locked while the token is being made: the value is kept in a file, and no second one ──
    state.lock().unwrap().lock_on = Some("POST /user/tokens");
    let e = opts("Lost", None).unwrap_err();
    unlock();
    let path = e
        .message
        .split("it is in ")
        .nth(1)
        .and_then(|rest| rest.split(" (0600)").next())
        .unwrap_or_else(|| panic!("no recovery file named: {}", e.message))
        .to_string();
    assert!(std::fs::read_to_string(&path)
        .unwrap()
        .contains("issued-value-2-2"));
    assert!(!e.message.contains("issued-value"));
    let _ = std::fs::remove_file(path);
    let run = run_of("Lost");
    assert_eq!((run.step, run.in_flight), (Step::Issuing, true));
    let done = opts("Lost", Some(&run.id)).unwrap();
    assert!(
        matches!(&done.status, Status::NeedsAttention(m) if m.contains(&run.name)),
        "{:?}",
        done.status
    );
    assert_eq!(made(), 2, "the resume asked, and did not issue a third");
    assert_eq!(value_of(1), "first-value-of-Lost");
    let _ = std::fs::remove_dir_all(&dir);
}
