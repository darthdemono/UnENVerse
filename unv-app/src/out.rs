// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
//! Output: one JSON envelope, one redaction rule, one place that decides.
//!
//! The design goal is that an agent (Claude, a Python wrapper, a CI job) can run
//! any command without a secret value ever entering its context. Two mechanisms
//! do that work:
//!
//! - **Redaction is the default.** Every path that would print a stored value to
//!   stdout prints a *fingerprint* instead: `sha256:` plus twelve hex characters.
//!   That is enough to tell "did this change?" and "do these two entries hold the
//!   same secret?" apart, and useless for authenticating anywhere.
//! - **Materialisation never passes through stdout.** `--out`, `unv exec` and
//!   `unv render --out` move real values from the vault into a file or a child
//!   process's environment. The orchestrator arranges the move; it never sees
//!   what moved.
//!
//! `--reveal` opts back in, for a human at a terminal.

use crate::error::CliError;
use serde_json::{json, Value};
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy)]
pub struct Mode {
    pub json: bool,
    pub reveal: bool,
    pub dry_run: bool,
}

static MODE: OnceLock<Mode> = OnceLock::new();

pub fn init(mode: Mode) {
    let _ = MODE.set(mode);
}

pub fn mode() -> Mode {
    *MODE.get().unwrap_or(&Mode {
        json: false,
        reveal: false,
        dry_run: false,
    })
}

pub fn is_json() -> bool {
    mode().json
}

pub fn revealing() -> bool {
    mode().reveal
}

pub fn dry_run() -> bool {
    mode().dry_run
}

// ── Fingerprints ──────────────────────────────────────────────────────────────

/// Full lower-case hex SHA-256 of arbitrary bytes.
///
/// Distinct from [`fingerprint`], which truncates to 12 characters for display.
/// A manifest checksum must be the whole hash: it exists to prove two files
/// belong together, and 48 bits is not a proof.
pub fn raw_sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// `sha256:` + the first 12 hex characters of the SHA-256 of `value`.
///
/// Twelve characters is 48 bits — enough that two different secrets colliding is
/// not a practical concern for comparison, and far too little to attack the
/// value from. An empty string gets its own marker rather than a hash, so
/// "unset" and "set to something" never look alike.
pub fn fingerprint(value: &str) -> String {
    if value.is_empty() {
        return "empty".into();
    }
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(value.as_bytes());
    let digest = h.finalize();
    let hex: String = digest.iter().take(6).map(|b| format!("{b:02x}")).collect();
    format!("sha256:{hex}")
}

/// What a redacted value looks like in text output.
pub fn masked(value: &str) -> String {
    fingerprint(value)
}

/// What a redacted value looks like in JSON output: an object, never a string,
/// so a caller cannot mistake a fingerprint for the secret itself.
pub fn masked_json(value: &str) -> Value {
    json!({
        "redacted": true,
        "fingerprint": fingerprint(value),
        "length": value.chars().count(),
    })
}

// ── Entry / chunk redaction ───────────────────────────────────────────────────

/// Fields of a vault entry that hold secret material.
///
/// `blob_ref` and `api_url` are deliberately absent: a path and a URL are
/// locating information, and blanking them would make the redacted view useless
/// for deciding *which* entry you are looking at.
///
/// `totp_secret` **is** here. It is a stored authenticator seed — it grants a
/// login on its own, forever, and unlike an API key nothing about it expires.
/// The six-digit code derived from it is a different thing and prints freely;
/// see `unv-cli/src/totp_cmd.rs` for why that exemption is written down.
/// Public because every path that can print one of these has to apply the same
/// rule. `entries::cmd_get --field` and `pool::cmd_next --field` each carried
/// their own copy of this list, and the copy is what went stale: `totp_secret`
/// was added here and nowhere else, so `unv get X --field totp_secret` printed
/// an authenticator seed in clear while `unv get X` masked the same value.
pub const SECRET_FIELDS: [&str; 5] = [
    "api_key",
    "api_secret",
    "certificate_data",
    "cert_key_data",
    "totp_secret",
];

/// Entry fields a build knows to be free of secret material.
///
/// **This list is what makes redaction fail closed.** Masking used to be an
/// allow-list of fields to hide, so any field the running binary did not know
/// about was printed verbatim — and a binary reading a vault written by a newer
/// build is the ordinary case, not an edge one. A 0.20.0 `unv list --json`
/// against a vault holding a Phase 22 seed printed `api_key` as a fingerprint
/// and `totp_secret` in clear, because the field did not exist when that binary
/// was compiled.
///
/// So the question is inverted: a field is printed because it is *known* to be
/// safe, and anything else is masked. The cost is that an old binary masks a new
/// *non-secret* field too — visible, recoverable with `--reveal`, and the right
/// direction for the failure to go.
///
/// `key_id` is here deliberately: it is identity, it is what `provider:key_id`
/// disambiguates with, and masking it would break the wiring an agent composes
/// configs from. `custom_icon` is here because it is collapsed separately below.
const PUBLIC_FIELDS: [&str; 44] = [
    "id",
    "provider",
    "account_name",
    "key_id",
    "api_description",
    "description",
    "price_type",
    "environment",
    "categories",
    "api_url",
    "callback_url",
    "expires_at",
    "scopes",
    "rate_limit",
    "rate_limit_count",
    "rate_limit_period",
    "rate_limit_note",
    "purpose",
    "app_name",
    "app_purpose",
    "app_org",
    "app_url",
    "app_version",
    "pool",
    "version",
    "custom_icon",
    "details",
    "version_history",
    "projectIds",
    "secretType",
    "username",
    "email",
    "cert_issuer",
    "blob_ref",
    "env_var_subtype",
    "created_at",
    "last_rotated_at",
    "rotation_days",
    "compromised",
    "tags",
    "pinned",
    "extra_vars",
    "env_prefixes",
    // Phase 22/22.2 parameters. Numbers and an enum, not secret material — the
    // seed beside them is in `SECRET_FIELDS`.
    "totp_algorithm",
];

/// Fields carrying a TOTP seed's non-secret parameters, listed separately only
/// because [`PUBLIC_FIELDS`] is a fixed-size array and these arrived later.
const PUBLIC_FIELDS_EXTRA: [&str; 10] = [
    "totp_digits",
    "totp_period",
    "totp_kind",
    "totp_counter",
    // R40: addresses and the family an entry answers on. Public metadata, not credentials.
    "sites",
    "site_family",
    // R37: the other sites a password was lent to, and whether a browser may be offered it.
    "shared_with",
    "browser_fill",
    // R41: which recipe made the password (name, counter, date), never a draw, and the recipe an
    // entry was pointed at by hand.
    "generated_by",
    "recipe",
];

/// Phase 23 fields. Names, roles and flags — none of them hold secret material.
///
/// `primary_public` and `secret_public` are the E5 opt-out flags themselves, and
/// they are booleans, so the unknown-string sweep would never have touched them;
/// they are listed for the reader rather than for the code.
const PUBLIC_FIELDS_P23: [&str; 11] = [
    "primary_role",
    "secret_role",
    "label",
    "primary_public",
    "secret_public",
    "last_copied_name",
    // How a credential is sent is not the credential (E16). A scheme and a
    // header name are in the issuer's public documentation, and hiding them
    // would make the redacted view useless for the one question it is good at —
    // "what is this and how would I use it" — while protecting nothing.
    "auth_scheme",
    "auth_param",
    "auth_template",
    // A timestamp, and the whole point of E13's check is that a listing can say
    // which sessions nobody has confirmed lately.
    "last_verified_at",
    "mount_path",
];

// `user_agent` is deliberately **not** in that list. It is a browser
// fingerprint: it identifies the machine and build a session was minted in, and
// a listing full of them says which of the user's machines holds which account.
// It is masked like a secret even though it is not one — see the cookie branch
// of `redact_entry`.

/// Phase 24.1 fields. `composite_template` is the holes, not the values — the
/// design is explicit that it "must still be added to `PUBLIC_FIELDS`
/// deliberately, since fail-closed redaction would otherwise mask it" (and a
/// masked template is useless: nobody can tell where the secret parts go).
/// `composite_kind`, `bundle_id` and `bundle_slot` are membership and shape,
/// never a value. `bundle_order` is a number, so the sweep below never touches
/// it regardless.
const PUBLIC_FIELDS_24_1: [&str; 5] = [
    "composite_template",
    "composite_kind",
    "bundle_id",
    "bundle_slot",
    "bundle_primary",
];

/// Lifecycle metadata that is safe as a concept but may contain private
/// locators inside its structured values. The structured redactor below keeps
/// only its documented display fields.
const PUBLIC_FIELDS_R07: [&str; 8] = [
    "local_scripts",
    "release",
    "canary",
    "authority",
    "provenance",
    "issued_at",
    "issued_at_precision",
    "attachments",
];

/// True when a field is known not to hold secret material.
pub fn is_public_field(name: &str) -> bool {
    PUBLIC_FIELDS.contains(&name)
        || PUBLIC_FIELDS_EXTRA.contains(&name)
        || PUBLIC_FIELDS_P23.contains(&name)
        || PUBLIC_FIELDS_24_1.contains(&name)
        || PUBLIC_FIELDS_R07.contains(&name)
}

/// Retain named, non-locating metadata while masking every other member.
fn redact_metadata_object(value: &Value, public: &[&str]) -> Value {
    let Some(object) = value.as_object() else {
        return masked_json(&value.to_string());
    };
    let mut result = serde_json::Map::new();
    for (key, value) in object {
        if public.contains(&key.as_str()) {
            result.insert(key.clone(), value.clone());
        } else if let Some(text) = value.as_str() {
            result.insert(key.clone(), masked_json(text));
        } else {
            result.insert(key.clone(), json!({ "redacted": true }));
        }
    }
    Value::Object(result)
}

/// Redact the lifecycle extension's structured values before the ordinary
/// fail-closed string sweep sees only their outer objects.
fn redact_lifecycle_metadata(entry: &Value, redacted: &mut Value) {
    if let Some(authority) = entry.get("authority") {
        redacted["authority"] = redact_metadata_object(authority, &["kind", "owner"]);
    }
    if let Some(provenance) = entry.get("provenance") {
        redacted["provenance"] = redact_metadata_object(
            provenance,
            &[
                "source_kind",
                "imported_at",
                "source_created_at",
                "source_modified_at",
            ],
        );
    }
    if let Some(attachments) = entry.get("attachments").and_then(|value| value.as_array()) {
        redacted["attachments"] = Value::Array(
            attachments
                .iter()
                .map(|attachment| {
                    redact_metadata_object(attachment, &["name", "media_type", "size"])
                })
                .collect(),
        );
    }
    if let Some(plugin_data) = entry.get("plugin_data") {
        let serialized = serde_json::to_string(plugin_data).unwrap_or_default();
        redacted["plugin_data"] = json!({
            "redacted": true,
            "fingerprint": fingerprint(&serialized),
            "bytes": serialized.len(),
        });
    }
}

/// Whether one of the two fixed value slots is deliberately public.
///
/// This is shared by the redacted display and by the outward redaction engine:
/// a client id explicitly marked public must not become a shield pattern.
fn public_slot(entry: &Value, is_cookie: bool, field: &str) -> bool {
    if is_cookie {
        return false;
    }
    let flag = match field {
        "api_key" => "primary_public",
        "api_secret" => "secret_public",
        _ => return false,
    };
    entry.get(flag).and_then(|v| v.as_bool()).unwrap_or(false)
}

/// Redact a single vault entry for JSON output. Returns it unchanged when
/// `--reveal` is in force.
pub fn redact_entry(entry: &Value) -> Value {
    if revealing() {
        return entry.clone();
    }
    let mut e = entry.clone();
    let is_cookie = entry.get("secretType").and_then(|v| v.as_str()) == Some("cookie");
    redact_lifecycle_metadata(entry, &mut e);
    // The two fixed value slots can each be marked public (Phase 23, E5). An
    // OAuth client id lives in `api_key` and is printed in the issuer's own
    // documentation; masking it protects nothing and stops an agent building an
    // auth URL. The flag is per value and per entry — never per type.
    for f in SECRET_FIELDS {
        if public_slot(entry, is_cookie, f) {
            continue;
        }
        if let Some(v) = e.get(f).and_then(|v| v.as_str()) {
            let masked = masked_json(v);
            e[f] = masked;
        }
    }
    // Anything this build does not recognise is masked rather than printed. Only
    // strings are touched: a number or a boolean is not a credential, and
    // masking one would make a listing unreadable for no gain.
    let unknown: Vec<String> = e
        .as_object()
        .map(|o| {
            o.iter()
                .filter(|(k, v)| {
                    v.is_string() && !is_public_field(k) && !SECRET_FIELDS.contains(&k.as_str())
                })
                .map(|(k, _)| k.clone())
                .collect()
        })
        .unwrap_or_default();
    for f in unknown {
        if let Some(v) = e.get(&f).and_then(|v| v.as_str()) {
            let masked = masked_json(v);
            e[&f] = masked;
        }
    }
    // A captured cookie jar is 2–8 KB and would otherwise dominate every listing
    // an agent reads (E6) — the same shape the embedded-icon collapse below
    // solves, so it gets the same treatment rather than a second one. The count
    // and the fingerprint are what a caller actually needs: two jars can be told
    // apart, and drift detected, without reading either. `--reveal` still
    // returns it whole.
    if is_cookie {
        if let Some(raw) = entry.get("api_key").and_then(|v| v.as_str()) {
            if !raw.is_empty() {
                let jar = crate::cookies::parse_cookie_header(raw);
                let names: Vec<&str> = jar.iter().map(|c| c.name.as_str()).collect();
                e["api_key"] = json!({
                    "cookies": jar.len(),
                    "names": names,
                    "bytes": raw.len(),
                    "fingerprint": fingerprint(raw),
                    "redacted": true,
                });
            }
        }
        // A User-Agent is a fingerprint, not a credential, and it identifies the
        // browser the session was minted in. It must never appear anywhere the
        // redacting resolver writes.
        if let Some(ua) = e.get("user_agent").and_then(|v| v.as_str()) {
            let masked = masked_json(ua);
            e["user_agent"] = masked;
        }
    }

    // An embedded icon is not a secret, but it is 20–90 KB of base64 that would
    // otherwise dominate every listing an agent reads. Collapse it to a
    // description; `--reveal` still returns the data URI intact.
    if let Some(icon) = e.get("custom_icon").and_then(|v| v.as_str()) {
        if icon.starts_with("data:image/") {
            let mime = icon
                .split(';')
                .next()
                .and_then(|h| h.strip_prefix("data:"))
                .unwrap_or("image")
                .to_string();
            e["custom_icon"] = json!({
                "embedded": true,
                "mime": mime,
                "bytes": icon.len(),
                "fingerprint": fingerprint(icon),
            });
        }
    }

    // `extra_vars` are masked **by default**, with `public: true` as the opt-out
    // (Phase 23, E5).
    //
    // They used to be masked only when `secret: true`, and that flag defaults to
    // unset — so an entry whose real payload lives in named variables (an AWS
    // key pair, a Twilio credential, a split cookie jar) printed every one of
    // them in clear, and the first unflagged password was the one that leaked.
    // This is the `env_file`-chunk trap wearing a different hat, and it is the
    // same shape as the Phase 22 seed leak: a value printed because nobody
    // marked it, rather than because somebody vouched for it.
    //
    // Opt-out **per value, never per type**: a client id, a region, an account
    // SID and a publishable key are each safe to print, and the secret beside
    // them is not. Without that, `--profile basic` output is either useless
    // (everything masked) or unsafe (nothing masked).
    if let Some(arr) = e.get_mut("extra_vars").and_then(|v| v.as_array_mut()) {
        for xv in arr.iter_mut() {
            // **A cookie entry's vars are masked whole, `public` ignored**
            // (E5). A jar split one cookie per var is N session credentials,
            // and any one of them is enough to be the account — so there is no
            // "this half is the public half" here, unlike a client id beside a
            // client secret. Same rule `env_file` chunks already follow, for the
            // same reason.
            let is_public =
                !is_cookie && xv.get("public").and_then(|s| s.as_bool()).unwrap_or(false);
            if !is_public {
                if let Some(v) = xv.get("value").and_then(|v| v.as_str()) {
                    let masked = masked_json(v);
                    xv["value"] = masked;
                }
            }
        }
    }
    // version_history is a list of previous secrets — every one of them counts.
    if let Some(arr) = e.get_mut("version_history").and_then(|v| v.as_array_mut()) {
        for h in arr.iter_mut() {
            if let Some(v) = h.get("value").and_then(|v| v.as_str()) {
                let masked = masked_json(v);
                h["value"] = masked;
            }
        }
    }
    e
}

pub fn redact_entries(entries: &[Value]) -> Vec<Value> {
    entries.iter().map(redact_entry).collect()
}

/// Every string value this build treats as private in an entry.
///
/// The outward matcher follows the same fail-closed policy as a redacted
/// listing. A new private field then cannot leak through `unv shield` or evade
/// `unv scan --exposed` while the ordinary listing still masks it.
pub fn secret_values(entry: &Value) -> Vec<String> {
    secret_pairs(entry).into_iter().map(|(_, v)| v).collect()
}

/// As [`secret_values`], each with the name of the part of the entry it came
/// from: a field name, `extra_vars/NAME`, or `version_history` for a value the
/// entry no longer holds. Blast radius (Phase 36) needs the name to say *which*
/// credential was on a host, and to tell a live value from a rotated-away one.
pub fn secret_pairs(entry: &Value) -> Vec<(String, String)> {
    let is_cookie = entry.get("secretType").and_then(|v| v.as_str()) == Some("cookie");
    let mut pairs: Vec<(String, String)> = Vec::new();

    for field in SECRET_FIELDS {
        if !public_slot(entry, is_cookie, field) {
            if let Some(value) = entry.get(field).and_then(|v| v.as_str()) {
                pairs.push((field.to_string(), value.to_string()));
            }
        }
    }
    if let Some(fields) = entry.as_object() {
        pairs.extend(fields.iter().filter_map(|(field, value)| {
            (value.is_string()
                && !is_public_field(field)
                && !SECRET_FIELDS.contains(&field.as_str()))
            .then(|| value.as_str().map(|v| (field.clone(), v.to_string())))
            .flatten()
        }));
    }
    if let Some(vars) = entry.get("extra_vars").and_then(|v| v.as_array()) {
        pairs.extend(vars.iter().filter_map(|var| {
            let is_public =
                !is_cookie && var.get("public").and_then(|v| v.as_bool()).unwrap_or(false);
            if is_public {
                return None;
            }
            let value = var.get("value").and_then(|v| v.as_str())?;
            let name = var.get("key").and_then(|v| v.as_str()).unwrap_or("?");
            Some((format!("extra_vars/{name}"), value.to_string()))
        }));
    }
    if let Some(history) = entry.get("version_history").and_then(|v| v.as_array()) {
        pairs.extend(history.iter().filter_map(|entry| {
            entry
                .get("value")
                .and_then(|value| value.as_str())
                .map(|v| ("version_history".to_string(), v.to_string()))
        }));
    }
    if let Some(plugin_data) = entry.get("plugin_data") {
        let serialized = serde_json::to_string(plugin_data).unwrap_or_default();
        if !serialized.is_empty() {
            pairs.push(("plugin_data".to_string(), serialized));
        }
    }
    pairs
}

/// True when a chunk field holds secret material.
pub fn chunk_field_is_secret(field: &Value) -> bool {
    field
        .get("secret")
        .and_then(|s| s.as_bool())
        .unwrap_or(false)
        || field.get("field_type").and_then(|t| t.as_str()) == Some("secret")
}

/// Redact a project (and its chunks) for JSON output.
pub fn redact_project(project: &Value) -> Value {
    if revealing() {
        return project.clone();
    }
    let mut p = project.clone();
    if let Some(chunks) = p.get_mut("chunks").and_then(|c| c.as_array_mut()) {
        for c in chunks.iter_mut() {
            let is_env_file = c.get("chunk_type").and_then(|t| t.as_str()) == Some("env_file");
            let Some(fields) = c.get_mut("fields").and_then(|f| f.as_array_mut()) else {
                continue;
            };
            for f in fields.iter_mut() {
                // Every value in an env_file is destined for a `.env`, so treat
                // the whole chunk as secret rather than trusting per-field flags
                // that an import may never have set.
                if !(is_env_file || chunk_field_is_secret(f)) {
                    continue;
                }
                let raw = f
                    .get("value")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                // A `${ref}` is a pointer, not a secret. Leaving it visible is
                // what lets an agent wire configs together without ever holding
                // the value the pointer resolves to.
                if raw.starts_with("${") && raw.ends_with('}') {
                    continue;
                }
                let masked = masked_json(&raw);
                f["value"] = masked;
            }
        }
    }
    p
}

// ── Envelope ──────────────────────────────────────────────────────────────────

/// Print a success envelope in JSON mode, or run `text` for humans.
///
/// Every command funnels through here so the JSON shape is identical everywhere:
/// `{"ok": true, "command": "...", "data": ...}`.
pub fn ok(command: &str, data: Value, text: impl FnOnce()) {
    // Anything printed under --reveal may hold real values, whichever command
    // printed it. The log keeps entry, field and fingerprint, never the value
    // (Phase 36); a document with no vault secret in it writes nothing.
    if revealing() {
        crate::matlog::note(
            "stdout",
            &format!("--reveal ({command})"),
            &serde_json::to_string(&data).unwrap_or_default(),
        );
    }
    if is_json() {
        let mut env = json!({ "ok": true, "command": command, "data": data });
        if dry_run() {
            env["dry_run"] = json!(true);
        }
        println!("{}", serde_json::to_string_pretty(&env).unwrap_or_default());
    } else {
        text();
    }
}

/// A result that is also a failure (`doctor` with a broken check, `uid register`
/// when every value collided). Text mode shows the result, then the failure. In
/// envelope mode the result rides inside the error as `error.details`, so stdout
/// is ONE document: printing a success envelope and then an error envelope is two
/// JSON values in a row, which no JSON parser reads, on exactly the run a caller
/// most needs to understand.
pub fn ok_or_fail(
    command: &str,
    data: Value,
    text: impl FnOnce(),
    failure: Option<CliError>,
) -> Result<(), CliError> {
    match failure {
        Some(e) if is_json() => Err(e.with_details(data)),
        Some(e) => {
            ok(command, data, text);
            Err(e)
        }
        None => {
            ok(command, data, text);
            Ok(())
        }
    }
}

/// Print an informational line that is not the command's result.
///
/// Goes to stderr in JSON mode so it cannot corrupt the document a caller is
/// parsing from stdout.
pub fn note(msg: &str) {
    if is_json() {
        eprintln!("{msg}");
    } else {
        println!("{msg}");
    }
}

/// Refuse to print secret material to stdout, and say what to do instead.
pub fn refuse_reveal(what: &str) -> CliError {
    CliError::redacted(format!(
        "{what} would contain secret values. Write it with --out <file>, or pass --reveal to print it."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_metadata_never_leaks_private_locators_or_plugin_values() {
        let entry = json!({
            "provider": "Example",
            "api_key": "very-secret",
            "authority": { "kind": "team", "owner": "platform", "source_id": "acct-4242" },
            "provenance": { "source_kind": "import", "source_id": "private://source" },
            "attachments": [{ "name": "bundle", "media_type": "application/json", "data": "token" }],
            "plugin_data": { "access_token": "plugin-secret" },
        });
        let text = redact_entry(&entry).to_string();
        // Regression: R07 structured metadata used to bypass the top-level
        // string sweep, printing nested locators and adapter credentials.
        for private in [
            "very-secret",
            "acct-4242",
            "private://source",
            "plugin-secret",
            "\"token\"",
        ] {
            assert!(!text.contains(private), "redaction leaked {private}");
        }
        assert!(text.contains("platform"));
        assert!(text.contains("application/json"));
    }
}
