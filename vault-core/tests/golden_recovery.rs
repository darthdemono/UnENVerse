// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
//! Golden recovery package (`.unvpkg`, format 1; roadmap R20).
//!
//! The fixture in `fixtures/recovery-0.84.x/` was written by the 0.84.0 build. Every later build
//! must still restore and verify it; if this fails, the format changed and a migration is owed, not
//! a new fixture. Its identity and password are random throwaway values that open nothing but this
//! file. The identity is stored without its `AGE-SECRET-KEY-` prefix, so secret scanners do not
//! read a fixture as a leaked key; the test puts the prefix back.
//!
//! Regenerate only on purpose, from the build you want to pin:
//! `cargo test -p vault-core --test golden_recovery -- --ignored generate`

use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use vault_core::recovery::{self, PackageInput};
use vault_core::{derive_key, init_schema, open_db, save_vault, SaveCtx};

const PREFIX: &str = concat!("AGE-SECRET", "-KEY-");

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/recovery-0.84.x")
        .join(name)
}

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("unv-golden-pkg-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn a_package_written_by_0_84_0_still_restores_and_verifies() {
    let manifest = recovery::inspect_package(&fixture("golden.unvpkg")).unwrap();
    assert_eq!(manifest.format_version, 1);
    assert_eq!(manifest.entry_count, 1);

    let dir = temp("restore");
    let target = dir.join("restored");
    let identity = dir.join("identity.txt");
    let body = fs::read_to_string(fixture("identity.body")).unwrap();
    fs::write(&identity, format!("{PREFIX}{}\n", body.trim())).unwrap();
    recovery::restore_package(&fixture("golden.unvpkg"), &target, &identity)
        .expect("a 0.84.0 package must still restore");
    let password = fs::read_to_string(fixture("password.txt")).unwrap();
    recovery::verify_restored(&target, password.trim()).expect("and verify");
    let key = derive_key(
        password.trim(),
        &fs::read(target.join("vault.salt")).unwrap(),
    )
    .unwrap();
    let conn = open_db(&target.join("vault.db"), &key).unwrap();
    let vault = vault_core::load_vault(&conn).unwrap().unwrap();
    assert_eq!(vault["api_keys"][0]["provider"], "golden");
    assert_eq!(vault["api_keys"][0]["version_history"][0]["value"], "first");
    drop(conn); // Windows will not delete a database that is still open
    fs::remove_dir_all(dir).unwrap();
}

#[test]
#[ignore = "writes the fixture; run on purpose only"]
fn generate() {
    let dir = temp("generate");
    let db = dir.join("vault.db");
    let salt = dir.join("vault.salt");
    let password = vault_core::new_uuid();
    fs::write(&salt, &vault_core::new_uuid().as_bytes()[..16]).unwrap();
    let key = derive_key(&password, &fs::read(&salt).unwrap()).unwrap();
    let conn = open_db(&db, &key).unwrap();
    init_schema(&conn).unwrap();
    for value in ["first", "second"] {
        let doc =
            json!({ "api_keys": [{ "id": "golden-1", "provider": "golden", "api_key": value }] });
        save_vault(&conn, doc, SaveCtx::default()).unwrap();
    }
    let (recipient, identity) = recovery::generate_identity();
    recovery::set_recipient(&conn, &recipient).unwrap();
    fs::create_dir_all(fixture("")).unwrap();
    recovery::write_package(
        PackageInput {
            conn: &conn,
            key: &key,
            db_path: &db,
            salt_path: &salt,
            auxiliary: Vec::new(),
            app_version: "0.84.0",
        },
        fs::File::create(fixture("golden.unvpkg")).unwrap(),
    )
    .unwrap();
    let body = identity.strip_prefix(PREFIX).unwrap();
    fs::write(fixture("identity.body"), format!("{body}\n")).unwrap();
    fs::write(fixture("password.txt"), format!("{password}\n")).unwrap();
}
