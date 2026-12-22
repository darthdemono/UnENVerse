// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
//! `unv rotate --issuer oauth`: the real binary against a mock token endpoint. The refresh is sent
//! once, the new tokens are stored, and a lost answer is never sent again.

mod common;
use common::{http, Vault};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

fn issuer(calls: Arc<AtomicUsize>, status: u16, body: &'static str) -> String {
    http::serve(move |_| {
        calls.fetch_add(1, Ordering::SeqCst);
        (status, body.to_string())
    })
}

fn setup(tag: &str, base: &str) -> Vault {
    let v = Vault::new(tag);
    let url = format!("token_url={base}/token");
    let refresh = format!("refresh_token=rt-old-{}", std::process::id());
    v.ok(&[
        "entry",
        "add",
        "Spot",
        "--type",
        "oauth_client",
        "--var",
        &url,
        "--var",
        &refresh,
        "--var",
        "client_id=cid",
    ]);
    v
}

fn run(v: &Vault, extra: &[&str]) -> common::Out {
    let mut args = vec!["rotate", "run", "Spot", "--issuer", "oauth"];
    args.extend_from_slice(extra);
    v.run(&args)
}

#[test]
fn a_refresh_needs_allow_roll_and_stores_the_new_tokens_once() {
    let calls = Arc::new(AtomicUsize::new(0));
    let base = issuer(
        calls.clone(),
        200,
        r#"{"access_token":"at-new","refresh_token":"rt-new","expires_in":3600}"#,
    );
    let v = setup("rot-oauth", &base);
    let plan = v.run(&["rotate", "plan", "Spot", "--issuer", "oauth"]);
    assert_eq!(plan.code, 0, "{}", plan.all());
    assert!(plan.all().contains("token_url"), "{}", plan.all());

    let refused = run(&v, &[]);
    assert_ne!(refused.code, 0);
    assert!(refused.all().contains("--allow-roll"), "{}", refused.all());
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let done = run(&v, &["--allow-roll"]);
    assert_eq!(done.code, 0, "{}", done.all());
    assert_eq!(done.json()["data"]["status"]["status"], "succeeded");
    assert!(!done.all().contains("rt-new") && !done.all().contains("at-new"));
    assert_eq!(v.reveal_field("Spot", "refresh_token"), "rt-new");
    assert_eq!(v.reveal_field("Spot", "access_token"), "at-new");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn a_refused_or_lost_refresh_changes_nothing_and_is_not_repeated() {
    for (tag, status, body, word) in [
        (
            "rot-oauth-no",
            400,
            r#"{"error":"invalid_grant"}"#,
            "invalid_grant",
        ),
        ("rot-oauth-lost", 502, "bad gateway", "lost"),
    ] {
        let calls = Arc::new(AtomicUsize::new(0));
        let base = issuer(calls.clone(), status, body);
        let v = setup(tag, &base);
        let out = run(&v, &["--allow-roll"]);
        assert_ne!(out.code, 0, "{}", out.all());
        assert!(out.all().contains(word), "{}", out.all());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            v.reveal_field("Spot", "refresh_token"),
            format!("rt-old-{}", std::process::id())
        );
    }
}
