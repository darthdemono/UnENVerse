// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
//! Recovery packages ("Backups", README): a streamed, age-encrypted snapshot to a
//! destination, restored with a recovery identity into an EMPTY directory after
//! every member has been validated, and verifiable afterwards.
//!
//! * the package holds no plaintext, and `recover inspect` reads only
//!   non-secret envelope metadata;
//! * a restored directory verifies, and the original master password opens it;
//! * a wrong identity, a damaged package or a directory that is not empty
//!   restores nothing and disturbs nothing.

mod common;
use common::Vault;
use std::path::{Path, PathBuf};

const SECRET: &str = "package-secret-value-1234";

struct Packaged {
    vault: Vault,
    package: PathBuf,
    identity_file: PathBuf,
}

fn packaged(tag: &str) -> Packaged {
    let v = Vault::new(tag);
    v.ok(&["entry", "add", "GitHub", "--key", SECRET]);
    let key = v.ok(&["backup", "recovery-key"]);
    let identity = key["identity"].as_str().unwrap().to_string();
    assert!(identity.starts_with("AGE-SECRET-KEY-"), "{key}");
    let identity_file = v.path("identity.txt");
    std::fs::write(&identity_file, format!("{identity}\n")).unwrap();

    let dest = v.path("dest");
    std::fs::create_dir_all(&dest).unwrap();
    v.ok(&[
        "backup",
        "dest",
        "add",
        "local",
        "main",
        dest.to_str().unwrap(),
    ]);
    let made = v.ok(&["backup", "package", "--dest", "main"]);
    assert!(made["receipt"]["manifest"]["entry_count"] == 1, "{made}");

    let package = std::fs::read_dir(&dest)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|x| x == "unvpkg"))
        .expect("a .unvpkg must be written to the destination");
    Packaged {
        vault: v,
        package,
        identity_file,
    }
}

fn contains_bytes(path: &Path, needle: &str) -> bool {
    let bytes = std::fs::read(path).unwrap();
    bytes.windows(needle.len()).any(|w| w == needle.as_bytes())
}

fn restore(p: &Packaged, to: &Path, identity: &Path) -> common::Out {
    p.vault.run(&[
        "recover",
        "restore",
        p.package.to_str().unwrap(),
        "--to",
        to.to_str().unwrap(),
        "--identity",
        identity.to_str().unwrap(),
    ])
}

fn dir_is_empty(path: &Path) -> bool {
    std::fs::read_dir(path).unwrap().next().is_none()
}

#[test]
fn a_package_is_written_with_a_completion_receipt_and_holds_no_plaintext() {
    let p = packaged("pkg-plain");
    let dest = p.vault.path("dest");
    let names: Vec<String> = std::fs::read_dir(&dest)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        names.iter().any(|n| n.ends_with(".complete.json")),
        "the completion receipt: {names:?}"
    );
    assert!(
        names.iter().any(|n| n == ".unenverse-destination.json"),
        "the destination marker: {names:?}"
    );
    assert!(
        !contains_bytes(&p.package, SECRET),
        "the package must be encrypted"
    );
    assert!(
        !contains_bytes(&p.package, "GitHub"),
        "names stay inside the encryption"
    );
    assert!(
        !contains_bytes(&p.package, "SQLite format"),
        "the database header must not be visible"
    );
}

#[test]
fn inspect_reads_only_non_secret_metadata_without_any_key() {
    let p = packaged("pkg-inspect");
    let o = p
        .vault
        .run(&["recover", "inspect", p.package.to_str().unwrap()]);
    assert_eq!(o.code, 0, "{}", o.all());
    let m = &o.json()["data"]["manifest"];
    assert_eq!(m["entry_count"], 1, "{m}");
    let files: Vec<&str> = m["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["name"].as_str().unwrap())
        .collect();
    assert!(
        files.contains(&"vault.db") && files.contains(&"vault.salt"),
        "{files:?}"
    );
    assert!(
        !o.all().contains(SECRET) && !o.all().contains("GitHub"),
        "{}",
        o.all()
    );
}

#[test]
fn restore_installs_a_verifiable_vault_the_original_password_opens() {
    let p = packaged("pkg-restore");
    let to = p.vault.path("restored");
    std::fs::create_dir_all(&to).unwrap();
    let o = restore(&p, &to, &p.identity_file);
    assert_eq!(o.code, 0, "{}", o.all());
    for f in ["vault.db", "vault.salt", "manifest.json"] {
        assert!(to.join(f).exists(), "{f} must be restored");
    }

    let verify = p.vault.run(&["recover", "verify", to.to_str().unwrap()]);
    assert_eq!(
        verify.code,
        0,
        "a restored directory must verify: {}",
        verify.all()
    );

    // The restored vault is a normal vault: same master password, same entry.
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_unv"));
    let shown = c
        .env_remove("UNV_SERVER_URL")
        .env("UNV_PASSWORD", common::PASSWORD)
        .env("HOME", p.vault.path("home"))
        .env("XDG_STATE_HOME", p.vault.path("state"))
        .args([
            "--db-path",
            to.join("vault.db").to_str().unwrap(),
            "--yes",
            "--json",
            "--reveal",
        ])
        .args(["get", "GitHub", "--field", "api_key"])
        .output()
        .unwrap();
    assert_eq!(
        shown.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&shown.stdout)
    );
    assert!(String::from_utf8_lossy(&shown.stdout).contains(SECRET));
}

#[test]
fn restoring_over_a_newer_vault_lists_what_changed_and_asks_first() {
    let p = packaged("pkg-older");
    let new_value = format!("{SECRET}-rotated");
    p.vault
        .ok(&["entry", "rotate", "GitHub", "--key", &new_value]);
    let to = p.vault.path("restored");
    std::fs::create_dir_all(&to).unwrap();
    let args = [
        "recover",
        "restore",
        p.package.to_str().unwrap(),
        "--to",
        to.to_str().unwrap(),
        "--identity",
        p.identity_file.to_str().unwrap(),
    ];

    let asked = p.vault.run_no_yes(&args);
    assert_eq!(asked.code, 8, "{}", asked.all());
    assert!(asked.all().contains("GitHub api_key"), "{}", asked.all());
    assert!(!asked.all().contains(SECRET), "names only, never a value");
    assert!(dir_is_empty(&to), "nothing is restored before the answer");

    let agreed = p.vault.run(&args);
    assert_eq!(agreed.code, 0, "{}", agreed.all());
    let changed = &agreed.json()["data"]["changed_since"];
    assert_eq!(changed[0]["entry"], "GitHub", "{changed}");
    assert_eq!(changed[0]["field"], "api_key", "{changed}");
}

#[test]
fn a_vault_that_cannot_be_opened_never_blocks_a_restore() {
    let p = packaged("pkg-locked");
    let to = p.vault.path("restored");
    std::fs::create_dir_all(&to).unwrap();
    let wrong = format!("{}-wrong", common::PASSWORD);
    let o = p.vault.run_with(
        &["--password", &wrong],
        &[
            "recover",
            "restore",
            p.package.to_str().unwrap(),
            "--to",
            to.to_str().unwrap(),
            "--identity",
            p.identity_file.to_str().unwrap(),
        ],
    );
    assert_eq!(o.code, 0, "{}", o.all());
    assert!(o.stderr.contains("were not checked"), "{}", o.stderr);
    assert!(to.join("vault.db").exists());
}

#[cfg(unix)]
#[test]
fn a_restore_with_no_password_to_hand_or_no_current_vault_does_not_stop_to_ask() {
    let p = packaged("pkg-nobody");
    let run = |db: &str, to: &str| {
        p.vault.sh(&format!(
            "unset UNV_PASSWORD; \"$UNV\" --db-path {db} recover restore '{}' --to '{}' --identity '{}'",
            p.package.display(),
            p.vault.path(to).display(),
            p.identity_file.display()
        ))
    };
    let silent = run("\"$VAULT\"", "one");
    assert_eq!(silent.code, 0, "{}", silent.all());
    assert!(
        silent.stderr.contains("were not checked"),
        "{}",
        silent.stderr
    );

    // A new computer: there is nothing to compare with, and nothing to say about it.
    let fresh = run("\"$VAULT.none\"", "two");
    assert_eq!(fresh.code, 0, "{}", fresh.all());
    assert!(
        !fresh.stderr.contains("were not checked"),
        "{}",
        fresh.stderr
    );
}

#[test]
fn a_wrong_identity_restores_nothing() {
    let p = packaged("pkg-wrongid");
    let other = p.vault.ok(&["backup", "recovery-key"]);
    let wrong = p.vault.path("wrong.txt");
    std::fs::write(&wrong, format!("{}\n", other["identity"].as_str().unwrap())).unwrap();
    let to = p.vault.path("restored");
    std::fs::create_dir_all(&to).unwrap();
    let o = restore(&p, &to, &wrong);
    assert_ne!(o.code, 0, "{}", o.all());
    assert!(dir_is_empty(&to), "a failed restore must install nothing");
}

#[test]
fn a_directory_that_is_not_empty_is_refused_and_left_untouched() {
    let p = packaged("pkg-notempty");
    let to = p.vault.path("restored");
    std::fs::create_dir_all(&to).unwrap();
    std::fs::write(to.join("precious.txt"), "keep me").unwrap();
    let o = restore(&p, &to, &p.identity_file);
    assert_ne!(o.code, 0, "{}", o.all());
    assert_eq!(
        std::fs::read_to_string(to.join("precious.txt")).unwrap(),
        "keep me"
    );
    assert!(
        !to.join("vault.db").exists(),
        "nothing may be installed beside it"
    );
}

#[test]
fn a_damaged_package_is_rejected_before_anything_is_installed() {
    let p = packaged("pkg-damaged");
    let mut bytes = std::fs::read(&p.package).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xff;
    std::fs::write(&p.package, bytes).unwrap();
    let to = p.vault.path("restored");
    std::fs::create_dir_all(&to).unwrap();
    let o = restore(&p, &to, &p.identity_file);
    assert_ne!(o.code, 0, "tampering must be detected: {}", o.all());
    assert!(
        dir_is_empty(&to),
        "every member is validated before any is installed"
    );
}

#[test]
fn a_directory_with_a_changed_database_fails_verification() {
    let p = packaged("pkg-verify");
    let to = p.vault.path("restored");
    std::fs::create_dir_all(&to).unwrap();
    assert_eq!(restore(&p, &to, &p.identity_file).code, 0);
    let mut db = std::fs::read(to.join("vault.db")).unwrap();
    let at = db.len() / 2;
    db[at] ^= 0xff;
    std::fs::write(to.join("vault.db"), db).unwrap();
    let verify = p.vault.run(&["recover", "verify", to.to_str().unwrap()]);
    assert_ne!(verify.code, 0, "{}", verify.all());
}

/// Bug: a second `backup recovery-key` silently replaced the retained identity,
/// so packages made afterwards no longer opened with the key the owner had saved.
#[test]
fn a_second_recovery_key_is_not_made_without_confirmation() {
    let v = Vault::new("recovery-key-twice");
    v.ok(&["backup", "recovery-key"]);
    let o = v.run_no_yes(&["backup", "recovery-key"]);
    assert_eq!(o.code, 8, "{}", o.all());
    v.ok(&["backup", "recovery-key"]);
}

/// The refusal names the cause and the retained identity still opens the
/// package made before the attempt.
#[test]
fn a_refused_second_recovery_key_leaves_the_first_one_working() {
    let p = packaged("recovery-key-kept");
    let o = p.vault.run_no_yes(&["backup", "recovery-key"]);
    assert_eq!(o.code, 8, "{}", o.all());
    assert!(o.all().contains("already exists"), "{}", o.all());
    let again = p.vault.ok(&["backup", "package", "--dest", "main"]);
    assert_eq!(again["receipt"]["manifest"]["entry_count"], 1, "{again}");
}
