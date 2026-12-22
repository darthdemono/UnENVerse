// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
//! R13: the rotation review commands answer from the unlocked local vault only.
// Windows resolves app_data_dir from the profile, not from XDG_DATA_HOME, so this test would unlock the runner's (or a developer's) real vault.
#![cfg(unix)]

mod common;

use common::desk;
use serde_json::json;

#[test]
fn rotation_review_and_revoke_need_an_unlocked_vault() {
    let d = desk("rotation");
    let revoke = json!({ "run": "nope", "overrideChecks": null });
    for (cmd, body) in [
        ("rotation_review", json!({})),
        ("rotation_revoke", revoke.clone()),
    ] {
        let e = d.call(cmd, body).expect_err(cmd);
        assert!(e.to_string().contains("Vault is locked"), "{cmd}: {e}");
    }
    d.unlock("rotation-master-password").unwrap();
    assert_eq!(d.ok("rotation_review", json!({})), json!([]));
    let e = d.call("rotation_revoke", revoke).expect_err("no such run");
    assert!(e.to_string().contains("No rotation run nope"), "{e}");
}
