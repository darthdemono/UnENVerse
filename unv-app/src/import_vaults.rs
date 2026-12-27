// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
//! Importers for other password managers — Bitwarden and 1Password.
//!
//! Both vendors export JSON. The shapes differ, so each gets a reader that
//! produces the same intermediate [`Incoming`] record, and one writer turns
//! those into vault entries. Adding a third vendor means writing a reader, not
//! touching the writer.
//!
//! Three rules the whole module follows, all of them learned from bugs this
//! project has already shipped:
//!
//! * **Upsert by identity, never append.** `unv import` used to append
//!   unconditionally, so `unv watch` added a full copy of the file to the vault
//!   on every save. Re-running an import must be a no-op.
//! * **Preview by default.** Writing a hundred entries into someone's vault
//!   because they wanted to see what would happen is not recoverable by undo.
//! * **Never print a secret.** The preview shows fingerprints, exactly as every
//!   other stdout path does.

use serde_json::{json, Value};

use crate::access::Access;
use crate::error::{CliError, CliResult};

/// One credential, normalised away from whichever vendor produced it.
#[derive(Debug, Clone, PartialEq)]
pub struct Incoming {
    pub provider: String,
    pub secret: String,
    pub username: Option<String>,
    pub url: Option<String>,
    pub notes: Option<String>,
    pub totp: Option<String>,
    /// `password`, `api_key`, `ssh_key`, `connection_string`, …
    pub secret_type: String,
    /// Folder / vault name at the source, kept as a category.
    pub folder: Option<String>,
    /// Further private values (a card's code, an identity's fields).
    pub extra: Vec<(String, String)>,
}

impl Incoming {
    fn is_usable(&self) -> bool {
        !self.provider.trim().is_empty() && !self.secret.is_empty()
    }
}

fn s(v: Option<&Value>) -> Option<String> {
    v.and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(str::to_string)
}

// ── Nextcloud (Phase 38.1) ───────────────────────────────────────────────────

/// What a source file parses to, and what in it could not be read.
///
/// Every vendor but Nextcloud exports JSON. Nextcloud keeps its secrets in
/// `config/config.php`, a PHP array literal, read by `vault_core::php_config`
/// without running anything.
pub fn source_value(vendor: &str, text: &str) -> Result<(Value, Vec<String>), String> {
    if vendor == "nextcloud" {
        let p = vault_core::php_config::parse_var(text, "CONFIG")?;
        return Ok((p.value, p.warnings));
    }
    let doc = serde_json::from_str(text)
        .map_err(|e| format!("Not JSON: {e}. Export from {vendor} in JSON format."))?;
    Ok((doc, Vec::new()))
}

/// The secrets in a Nextcloud `config.php`, one record each.
///
/// The provider carries the instance id (`instanceid` is not secret; it is in
/// every cookie name), so two instances do not overwrite each other and
/// importing the same file twice is a no-op. Only values that are actually
/// present are taken: an empty `dbpassword` is not a credential. A value PHP
/// would have had to compute arrives as `null` and is counted as skipped.
pub fn read_nextcloud(doc: &Value) -> (Vec<Incoming>, usize) {
    let id = s(doc.get("instanceid")).unwrap_or_else(|| "instance".into());
    let host = s(doc.get("overwrite.cli.url"))
        .or_else(|| s(doc.get("trusted_domains").and_then(|d| d.get(0))));
    let mut out = Vec::new();
    let mut skipped = 0usize;
    let mut add = |what: &str,
                   secret: Option<&Value>,
                   user: Option<String>,
                   notes: Option<String>,
                   ty: &str| {
        match secret {
            Some(Value::Null) => skipped += 1,
            Some(v) => {
                if let Some(secret) = s(Some(v)) {
                    out.push(Incoming {
                        provider: format!("Nextcloud {what} ({id})"),
                        secret,
                        username: user,
                        url: host.clone(),
                        notes,
                        totp: None,
                        secret_type: ty.into(),
                        folder: Some("Nextcloud".into()),
                        extra: Vec::new(),
                    });
                }
            }
            None => {}
        }
    };

    add(
        "passwordsalt",
        doc.get("passwordsalt"),
        None,
        None,
        "password",
    );
    add("secret", doc.get("secret"), None, None, "password");
    // SQLite has no password; the others do.
    let db = s(doc.get("dbtype")).unwrap_or_default();
    add(
        "database",
        doc.get("dbpassword"),
        s(doc.get("dbuser")),
        Some(format!(
            "{db} at {} / {}",
            s(doc.get("dbhost")).unwrap_or_default(),
            s(doc.get("dbname")).unwrap_or_default()
        )),
        "password",
    );
    add(
        "SMTP",
        doc.get("mail_smtppassword"),
        s(doc.get("mail_smtpname")),
        s(doc.get("mail_smtphost")).map(|h| format!("SMTP host {h}")),
        "password",
    );
    add(
        "Redis",
        doc.get("redis").and_then(|r| r.get("password")),
        None,
        s(doc.get("redis").and_then(|r| r.get("host"))).map(|h| format!("Redis host {h}")),
        "password",
    );
    add("license key", doc.get("license-key"), None, None, "api_key");
    if let Some(args) = doc.get("objectstore").and_then(|o| o.get("arguments")) {
        add(
            "object store",
            args.get("secret").or_else(|| args.get("password")),
            s(args.get("key")).or_else(|| s(args.get("user"))),
            s(args.get("bucket")).map(|b| format!("bucket {b}")),
            "api_key",
        );
    }
    (out, skipped)
}

// ── Bitwarden ────────────────────────────────────────────────────────────────

/// Read a Bitwarden JSON export (`{"folders":[…],"items":[…]}`).
///
/// Bitwarden's `type` is 1=login, 2=secure note, 3=card, 4=identity. Only logins
/// and notes carry something this vault can hold; cards and identities are
/// dropped rather than mangled into an `api_key`, and the count is reported so
/// nobody believes the import was complete when it was not.
pub fn read_bitwarden(doc: &Value) -> (Vec<Incoming>, usize) {
    let folders: std::collections::HashMap<String, String> = doc
        .get("folders")
        .and_then(|f| f.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|f| Some((s(f.get("id"))?, s(f.get("name"))?)))
                .collect()
        })
        .unwrap_or_default();

    let mut out = Vec::new();
    let mut skipped = 0usize;
    let empty = vec![];
    for item in doc
        .get("items")
        .and_then(|i| i.as_array())
        .unwrap_or(&empty)
    {
        let name = s(item.get("name")).unwrap_or_default();
        let folder = s(item.get("folderId")).and_then(|id| folders.get(&id).cloned());
        let notes = s(item.get("notes"));
        let kind = item.get("type").and_then(|t| t.as_u64()).unwrap_or(0);

        let rec = match kind {
            1 => {
                let login = item.get("login");
                let password = s(login.and_then(|l| l.get("password")));
                let username = s(login.and_then(|l| l.get("username")));
                let totp = s(login.and_then(|l| l.get("totp")));
                let url = login
                    .and_then(|l| l.get("uris"))
                    .and_then(|u| u.as_array())
                    .and_then(|a| a.first())
                    .and_then(|u| s(u.get("uri")));
                let Some(secret) = password else {
                    skipped += 1;
                    continue;
                };
                Incoming {
                    // Classified from the value, not assumed from the vendor's
                    // category: a `postgres://` URL kept as a Bitwarden "login"
                    // is a connection string, and typing it as a password makes
                    // the entry render with the wrong fields forever.
                    secret_type: classify(&secret),
                    provider: name,
                    secret,
                    username,
                    url,
                    notes,
                    totp,
                    folder,
                    extra: Vec::new(),
                }
            }
            2 => {
                // A secure note's body *is* the secret. Bitwarden keeps it in
                // `notes`, so it moves to the value and the note is cleared —
                // leaving it in both places would print it in the entry list.
                let Some(secret) = notes.clone() else {
                    skipped += 1;
                    continue;
                };
                Incoming {
                    provider: name,
                    secret,
                    username: None,
                    url: None,
                    notes: None,
                    totp: None,
                    secret_type: classify(&notes.unwrap_or_default()),
                    folder,
                    extra: Vec::new(),
                }
            }
            _ => {
                skipped += 1;
                continue;
            }
        };
        if rec.is_usable() {
            out.push(rec);
        } else {
            skipped += 1;
        }
    }
    (out, skipped)
}

// ── 1Password ────────────────────────────────────────────────────────────────

/// Read a 1Password export.
///
/// Accepts both shapes the CLI produces: `op item list --format json` (a bare
/// array) and the `.1pux`-style `{"accounts":[{"vaults":[{"items":[…]}]}]}`.
/// The field model is the same underneath — an item has `fields`, each with a
/// `purpose` or `id` — so one walker handles both.
pub fn read_onepassword(doc: &Value) -> (Vec<Incoming>, usize) {
    let mut items: Vec<(&Value, Option<String>)> = Vec::new();
    if let Some(arr) = doc.as_array() {
        items.extend(arr.iter().map(|i| (i, None)));
    }
    if let Some(accounts) = doc.get("accounts").and_then(|a| a.as_array()) {
        for acct in accounts {
            for vault in acct
                .get("vaults")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
            {
                let vname = s(vault.get("attrs").and_then(|a| a.get("name")))
                    .or_else(|| s(vault.get("name")));
                for item in vault
                    .get("items")
                    .and_then(|i| i.as_array())
                    .into_iter()
                    .flatten()
                {
                    // .1pux nests the real item under `item`.
                    let inner = item.get("item").unwrap_or(item);
                    items.push((inner, vname.clone()));
                }
            }
        }
    }
    if let Some(arr) = doc.get("items").and_then(|i| i.as_array()) {
        items.extend(arr.iter().map(|i| (i, None)));
    }

    let mut out = Vec::new();
    let mut skipped = 0usize;
    for (item, vault_name) in items {
        let overview = item.get("overview");
        let title = s(item.get("title"))
            .or_else(|| s(overview.and_then(|o| o.get("title"))))
            .unwrap_or_default();
        let url = s(item.get("url")).or_else(|| s(overview.and_then(|o| o.get("url"))));

        let mut secret = None;
        let mut username = None;
        let mut totp = None;
        let mut notes = None;

        let mut consider = |f: &Value| {
            let purpose = s(f.get("purpose")).unwrap_or_default();
            let id = s(f.get("id")).unwrap_or_default();
            let label = s(f.get("label")).unwrap_or_default().to_lowercase();
            let value = s(f.get("value")).or_else(|| s(f.get("v")));
            let designation = s(f.get("designation")).unwrap_or_default();
            match (purpose.as_str(), id.as_str(), designation.as_str()) {
                ("PASSWORD", _, _) | (_, "password", _) | (_, _, "password") => {
                    secret = secret.take().or(value)
                }
                ("USERNAME", _, _) | (_, "username", _) | (_, _, "username") => {
                    username = username.take().or(value)
                }
                ("NOTES", _, _) | (_, "notesPlain", _) => notes = notes.take().or(value),
                _ => {
                    if label.contains("otp") || label.contains("one-time") {
                        totp = totp.take().or(value);
                    } else if secret.is_none()
                        && (label.contains("token")
                            || label.contains("key")
                            || label.contains("secret"))
                    {
                        secret = value;
                    }
                }
            }
        };

        for f in item
            .get("fields")
            .and_then(|f| f.as_array())
            .into_iter()
            .flatten()
        {
            consider(f);
        }
        // .1pux keeps most fields inside sections.
        for sect in item
            .get("details")
            .and_then(|d| d.get("sections"))
            .and_then(|s| s.as_array())
            .into_iter()
            .flatten()
        {
            for f in sect
                .get("fields")
                .and_then(|f| f.as_array())
                .into_iter()
                .flatten()
            {
                consider(f);
            }
        }
        if let Some(v) = s(item.get("details").and_then(|d| d.get("password"))) {
            secret = secret.or(Some(v));
        }
        if let Some(v) = s(item.get("details").and_then(|d| d.get("notesPlain"))) {
            notes = notes.or(Some(v));
        }

        let Some(secret) = secret else {
            skipped += 1;
            continue;
        };
        let rec = Incoming {
            secret_type: classify(&secret),
            provider: title,
            secret,
            username,
            url,
            notes,
            totp,
            folder: vault_name,
            extra: Vec::new(),
        };
        if rec.is_usable() {
            out.push(rec);
        } else {
            skipped += 1;
        }
    }
    (out, skipped)
}

// ── Proton Pass ──────────────────────────────────────────────────────────────

/// Read a Proton Pass JSON export.
///
/// Shape is `{"encrypted":false,"vaults":{"<id>":{"name":…,"items":[…]}}}`, and
/// each item nests the interesting parts two levels down under
/// `data.metadata` and `data.content`.
///
/// An **encrypted** export is refused rather than silently yielding nothing:
/// Proton offers both, and the encrypted one parses as perfectly valid JSON
/// with no readable items in it — so a naive reader reports "0 credentials
/// found" for a file that is full of them.
pub fn read_proton(doc: &Value) -> Result<(Vec<Incoming>, usize), String> {
    if doc.get("encrypted").and_then(|e| e.as_bool()) == Some(true) {
        return Err(
            "This Proton Pass export is encrypted. Re-export with encryption turned off \
             (Settings → Export → uncheck 'Encrypt export'), or decrypt it first — the \
             file parses as JSON either way, so this would otherwise look like an empty \
             vault."
                .to_string(),
        );
    }

    let mut out = Vec::new();
    let mut skipped = 0usize;
    let Some(vaults) = doc.get("vaults").and_then(|v| v.as_object()) else {
        return Err("No `vaults` object — this does not look like a Proton Pass export.".into());
    };

    for vault in vaults.values() {
        let vault_name = s(vault.get("name"));
        for item in vault
            .get("items")
            .and_then(|i| i.as_array())
            .into_iter()
            .flatten()
        {
            // state 2 is trashed. Importing someone's deleted credentials back
            // into a live vault is the opposite of what they asked for.
            if item.get("state").and_then(|s| s.as_u64()) == Some(2) {
                skipped += 1;
                continue;
            }
            let data = item.get("data");
            let meta = data.and_then(|d| d.get("metadata"));
            let content = data.and_then(|d| d.get("content"));
            let kind = s(data.and_then(|d| d.get("type"))).unwrap_or_default();
            let name = s(meta.and_then(|m| m.get("name"))).unwrap_or_default();
            let note = s(meta.and_then(|m| m.get("note")));

            let rec = match kind.as_str() {
                "login" => {
                    let Some(password) = s(content.and_then(|c| c.get("password"))) else {
                        skipped += 1;
                        continue;
                    };
                    // Proton splits identity across two fields and fills
                    // whichever the user gave.
                    let username = s(content.and_then(|c| c.get("itemUsername")))
                        .or_else(|| s(content.and_then(|c| c.get("itemEmail"))))
                        .or_else(|| s(content.and_then(|c| c.get("username"))));
                    let url = content
                        .and_then(|c| c.get("urls"))
                        .and_then(|u| u.as_array())
                        .and_then(|a| a.first())
                        .and_then(|u| u.as_str())
                        .map(str::to_string);
                    Incoming {
                        secret_type: classify(&password),
                        provider: name,
                        secret: password,
                        username,
                        url,
                        notes: note,
                        totp: s(content.and_then(|c| c.get("totpUri"))),
                        folder: vault_name.clone(),
                        extra: Vec::new(),
                    }
                }
                "note" => {
                    let Some(secret) = note.clone() else {
                        skipped += 1;
                        continue;
                    };
                    Incoming {
                        secret_type: classify(&secret),
                        provider: name,
                        secret,
                        username: None,
                        url: None,
                        notes: None,
                        totp: None,
                        folder: vault_name.clone(),
                        extra: Vec::new(),
                    }
                }
                "creditCard" | "identity" | "sshKey" | "wifi" => {
                    let Some(rec) = proton_other(&kind, content, name, note, vault_name.clone())
                    else {
                        skipped += 1;
                        continue;
                    };
                    rec
                }
                // An alias holds no secret; custom items have no fixed shape.
                _ => {
                    skipped += 1;
                    continue;
                }
            };
            if rec.is_usable() {
                out.push(rec);
            } else {
                skipped += 1;
            }
        }
    }
    Ok((out, skipped))
}

/// A Proton card, identity, SSH key or Wi-Fi item: the value that identifies it becomes the
/// secret and every other filled field is kept beside it, private.
fn proton_other(
    kind: &str,
    content: Option<&Value>,
    provider: String,
    notes: Option<String>,
    folder: Option<String>,
) -> Option<Incoming> {
    let fields = content?.as_object()?;
    let (keys, secret_type): (&[&str], &str) = match kind {
        "creditCard" => (&["number"], "api_key"),
        "identity" => (
            &[
                "passportNumber",
                "socialSecurityNumber",
                "licenseNumber",
                "email",
                "fullName",
            ],
            "identity_document",
        ),
        "sshKey" => (&["privateKey"], "ssh_key"),
        _ => (&["password"], "password"),
    };
    let (used, secret) = keys.iter().find_map(|k| Some((*k, s(fields.get(*k))?)))?;
    let mut extra: Vec<(String, String)> = fields
        .iter()
        .filter(|(k, _)| k.as_str() != used)
        .filter_map(|(k, v)| Some((k.clone(), s(Some(v))?)))
        .collect();
    // A Wi-Fi password or an identity document belongs to no web page.
    if kind == "identity" || kind == "wifi" {
        extra.push(("kind".into(), kind.into()));
    }
    Some(Incoming {
        provider,
        secret,
        username: None,
        url: None,
        notes,
        totp: None,
        secret_type: secret_type.into(),
        folder,
        extra,
    })
}

/// Guess a secret type from the value's own shape.
///
/// Deliberately conservative: only shapes that are unambiguous. Everything else
/// is a password, because that is what a password manager mostly holds and a
/// wrong guess makes the entry render with the wrong fields.
fn classify(v: &str) -> String {
    let t = v.trim();
    if t.starts_with("-----BEGIN") {
        if t.contains("CERTIFICATE") {
            return "certificate".into();
        }
        return "ssh_key".into();
    }
    if t.starts_with("postgres://")
        || t.starts_with("postgresql://")
        || t.starts_with("mysql://")
        || t.starts_with("mongodb://")
        || t.starts_with("redis://")
    {
        return "connection_string".into();
    }
    // Issuer prefixes `enrich` already knows. Keeping the list short beats
    // duplicating that table badly.
    for p in [
        "ghp_",
        "gho_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "sk_live_",
        "sk_test_",
        "sk-ant-",
        "sk-",
        "dop_v1_",
        "npm_",
        "AKIA",
    ] {
        if t.starts_with(p) {
            return "api_key".into();
        }
    }
    "password".into()
}

// ── Writing ──────────────────────────────────────────────────────────────────

pub struct ImportOpts<'a> {
    pub apply: bool,
    pub project: Option<&'a str>,
    pub category: Option<&'a str>,
    /// Use the source folder/vault name as the category.
    pub keep_folders: bool,
    /// Replace an existing entry's secret with a different one. Without it a
    /// differing secret, or a name that matches several entries, is a conflict.
    pub force: bool,
}

/// Turn incoming records into vault entries.
///
/// Returns `(entries_to_write, created, updated, unchanged, conflicts)`.
fn merge(
    vault: &Value,
    incoming: &[Incoming],
    opts: &ImportOpts<'_>,
) -> (Vec<Value>, usize, usize, usize, Vec<String>) {
    let mut entries = crate::data::entries(vault).to_vec();
    let (mut created, mut updated, mut unchanged) = (0, 0, 0);
    let mut conflicts: Vec<String> = Vec::new();

    for rec in incoming {
        let same_name = |e: &&Value| crate::data::provider_of(e) == rec.provider;
        // Prefer the entry that already holds this exact secret, so a second
        // import of the same export is a no-op even when names repeat.
        let idx = entries
            .iter()
            .position(|e| {
                same_name(&e)
                    && e.get("api_key").and_then(|v| v.as_str()) == Some(rec.secret.as_str())
            })
            .or_else(|| entries.iter().position(|e| same_name(&e)));

        let categories: Vec<String> = opts
            .category
            .map(|c| vec![c.to_string()])
            .or_else(|| {
                opts.keep_folders
                    .then(|| rec.folder.clone().map(|f| vec![f]))
                    .flatten()
            })
            .unwrap_or_default();
        let projects = vec![opts.project.unwrap_or("Universal").to_string()];

        match idx {
            Some(i) => {
                // Upsert, not append. Importing the same export twice must not
                // double the vault — `unv import` shipped that bug once.
                let same =
                    entries[i].get("api_key").and_then(|v| v.as_str()) == Some(rec.secret.as_str());
                // Integrations rule: never replace an existing secret with a
                // different one on import without --force. Several entries with
                // this name is the same question (which one?), so it needs --force too.
                if !same && !opts.force {
                    conflicts.push(rec.provider.clone());
                    continue;
                }
                // A seed the entry does not have yet is added. A *different* seed
                // is never replaced (integrations rule: no silent overwrite).
                let new_seed = rec
                    .totp
                    .as_deref()
                    .and_then(|t| vault_core::totp::parse_seed(t).ok())
                    .filter(|_| {
                        entries[i]
                            .get("totp_secret")
                            .and_then(|v| v.as_str())
                            .is_none_or(str::is_empty)
                    });
                if same && new_seed.is_none() {
                    unchanged += 1;
                    continue;
                }
                if let Some(stored) = &new_seed {
                    vault_core::totp_import::write_fields(&mut entries[i], stored);
                }
                if same {
                    updated += 1;
                    continue;
                }
                entries[i]["api_key"] = json!(rec.secret);
                entries[i]["secretType"] = json!(rec.secret_type);
                if let Some(u) = &rec.username {
                    entries[i]["account_name"] = json!(u);
                }
                updated += 1;
            }
            None => {
                let mut e = json!({
                    "id": uuid::Uuid::new_v4().to_string(),
                    "provider": rec.provider,
                    "api_key": rec.secret,
                    "secretType": rec.secret_type,
                    "price_type": "free",
                    "categories": categories,
                    "projectIds": projects,
                    "scopes": [],
                    // Import time, not issue time. Bitwarden and 1Password both
                    // record a creation date, but it is the date the *other*
                    // vault first held it — carrying it over would date this
                    // entry to a history this vault does not have.
                    "created_at": vault_core::iso_now(),
                });
                if let Some(u) = &rec.username {
                    e["account_name"] = json!(u);
                }
                if let Some(u) = &rec.url {
                    e["api_url"] = json!(u);
                }
                if let Some(n) = &rec.notes {
                    e["notes"] = json!(n);
                }
                if !rec.extra.is_empty() {
                    let extra: Vec<Value> = rec
                        .extra
                        .iter()
                        .map(|(k, v)| json!({ "key": k, "value": v, "public": false }))
                        .collect();
                    e["extra_vars"] = json!(extra);
                }
                // A card number or an identity document is never offered to a web page.
                if rec
                    .extra
                    .iter()
                    .any(|(k, _)| k == "verificationNumber" || k == "kind")
                {
                    e["browser_fill"] = json!(false);
                }
                if let Some(t) = &rec.totp {
                    // The vault holds third-party TOTP seeds (Phase 22), so the
                    // seed goes in `totp_secret` through the same normaliser the
                    // CLI flag and the form use: a bare base32 seed and an
                    // `otpauth://` URI both land as a seed plus its parameters.
                    // A value that is not a usable seed is kept in the notes
                    // rather than dropped, so the user can still see it.
                    match vault_core::totp::parse_seed(t) {
                        Ok(stored) => vault_core::totp_import::write_fields(&mut e, &stored),
                        Err(_) => {
                            e["notes"] = json!(format!(
                                "{}{}TOTP secret imported (not a usable seed): {t}",
                                rec.notes.clone().unwrap_or_default(),
                                if rec.notes.is_some() { "\n\n" } else { "" }
                            ));
                        }
                    }
                }
                entries.push(e);
                created += 1;
            }
        }
    }
    (entries, created, updated, unchanged, conflicts)
}

/// Everything an import would do, computed without writing anything. Shared by
/// `unv import-vault` and the desktop app's import pane (Phase 33.3), so what the
/// app previews is what the CLI would write.
pub struct ImportPlan {
    /// The whole entry array after the import.
    pub entries: Vec<Value>,
    pub created: usize,
    pub updated: usize,
    pub unchanged: usize,
    pub skipped: usize,
    /// Names whose stored secret differs from the incoming one (left untouched).
    pub conflicts: Vec<String>,
    /// One row per incoming credential: fingerprint, never the value.
    pub preview: Vec<Value>,
}

pub fn plan_import(
    vault: &Value,
    vendor: &str,
    doc: &Value,
    opts: &ImportOpts<'_>,
) -> CliResult<ImportPlan> {
    let (incoming, skipped) = match vendor {
        "bitwarden" => read_bitwarden(doc),
        "onepassword" => read_onepassword(doc),
        "proton" => read_proton(doc).map_err(CliError::invalid)?,
        "nextcloud" => read_nextcloud(doc),
        other => return Err(CliError::invalid(format!("Unknown vendor '{other}'"))),
    };
    if incoming.is_empty() {
        return Err(CliError::invalid(format!(
            "No importable credentials found. {skipped} item(s) were skipped: cards, \
             identities and items with no password have nothing this vault can store."
        )));
    }
    let (entries, created, updated, unchanged, conflicts) = merge(vault, &incoming, opts);
    let preview = incoming
        .iter()
        .map(|r| {
            json!({
                "provider": r.provider,
                "secret_type": r.secret_type,
                // Fingerprint, never the value: this is stdout.
                "fingerprint": crate::out::fingerprint(&r.secret),
                "username": r.username,
                "folder": r.folder,
            })
        })
        .collect();
    Ok(ImportPlan {
        entries,
        created,
        updated,
        unchanged,
        skipped,
        conflicts,
        preview,
    })
}

/// The most an export inside a ZIP may expand to.
const MAX_EXPORT: u64 = 64 * 1024 * 1024;

/// The export as text. Proton Pass hands out a ZIP holding `Proton Pass/data.json`, so that is
/// opened here rather than asking the person to unpack their passwords onto disk.
fn export_text(vendor: &str, bytes: Vec<u8>) -> Result<String, String> {
    use std::io::Read;
    if vendor != "proton" || !bytes.starts_with(b"PK\x03\x04") {
        return String::from_utf8(bytes).map_err(|_| "not a text export".to_string());
    }
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes))
        .map_err(|e| format!("Corrupt ZIP: {e}"))?;
    let Ok(file) = zip.by_name("Proton Pass/data.json") else {
        return Err(
            "no Proton Pass/data.json in this ZIP; an encrypted export holds data.pgp, so export \
             again with encryption off"
                .into(),
        );
    };
    let mut text = String::new();
    file.take(MAX_EXPORT)
        .read_to_string(&mut text)
        .map_err(|e| format!("Cannot read data.json: {e}"))?;
    Ok(text)
}

/// `unv import bitwarden FILE` / `unv import onepassword FILE`.
pub fn run(
    access: &Access,
    vendor: &str,
    file: &std::path::Path,
    opts: &ImportOpts<'_>,
) -> CliResult {
    let bytes = std::fs::read(file)
        .map_err(|e| CliError::not_found(format!("Cannot read {}: {e}", file.display())))?;
    let raw = export_text(vendor, bytes)
        .map_err(|e| CliError::invalid(format!("{}: {e}", file.display())))?;
    let (doc, warnings) = source_value(vendor, &raw)
        .map_err(|e| CliError::invalid(format!("{}: {e}", file.display())))?;

    let vault = access.load_vault_or_empty()?;
    let ImportPlan {
        entries,
        created,
        updated,
        unchanged,
        skipped,
        conflicts,
        preview,
    } = plan_import(&vault, vendor, &doc, opts)?;

    if !opts.apply {
        crate::out::ok(
            &format!("import.{vendor}"),
            json!({
                "applied": false,
                "created": created, "updated": updated, "unchanged": unchanged,
                "skipped": skipped,
                "conflicts": conflicts,
                "warnings": warnings,
                "items": preview,
            }),
            || {
                for w in &warnings {
                    println!("warning: {w}");
                }
                println!(
                    "{} would create, {updated} update, {unchanged} unchanged, {skipped} skipped.",
                    created
                );
                if !conflicts.is_empty() {
                    println!(
                        "{} would conflict (stored secret differs or name is ambiguous): {}. --force replaces.",
                        conflicts.len(),
                        conflicts.join(", ")
                    );
                }
                for p in &preview {
                    println!(
                        "  {:<28} {:<18} {}",
                        p["provider"].as_str().unwrap_or(""),
                        p["secret_type"].as_str().unwrap_or(""),
                        p["fingerprint"].as_str().unwrap_or("")
                    );
                }
                println!("\nNothing was written. Re-run with --apply.");
            },
        );
        return Ok(());
    }

    if !conflicts.is_empty() {
        return Err(CliError::conflict(format!(
            "{} existing entries hold a different secret or share a name: {}. Nothing was written; re-run with --force to replace them.",
            conflicts.len(),
            conflicts.join(", ")
        )));
    }
    let mut next = vault.clone();
    next["api_keys"] = json!(entries);
    // `Access::save` is the single write point — it is also where `--dry-run`
    // is enforced, so an import that forgot the flag still cannot write.
    access.save(&next)?;

    crate::out::ok(
        &format!("import.{vendor}"),
        json!({
            "applied": true,
            "created": created, "updated": updated, "unchanged": unchanged, "skipped": skipped,
        }),
        || {
            println!("Imported: {created} created, {updated} updated, {unchanged} unchanged, {skipped} skipped.")
        },
    );
    Ok(())
}

#[cfg(test)]
mod export_text_tests {
    #[test]
    fn a_proton_zip_export_is_opened_and_an_encrypted_one_says_so() {
        use std::io::Write;
        let zipped = |name: &str| {
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            w.start_file(name, zip::write::SimpleFileOptions::default())
                .unwrap();
            w.write_all(b"{\"vaults\":{}}").unwrap();
            w.finish().unwrap().into_inner()
        };
        let text = super::export_text("proton", zipped("Proton Pass/data.json")).unwrap();
        assert_eq!(text, "{\"vaults\":{}}");
        let refused = super::export_text("proton", zipped("Proton Pass/data.pgp")).unwrap_err();
        assert!(refused.contains("encryption off"));
        assert!(super::export_text("bitwarden", vec![0xff]).is_err());
    }

    /// These were dropped as "skipped", so leaving Proton Pass lost them.
    #[test]
    fn proton_cards_identities_keys_and_wifi_are_kept() {
        let item = |kind: &str, content: serde_json::Value| serde_json::json!({ "data": { "type": kind, "metadata": { "name": kind }, "content": content } });
        let filled = |k: &str| "7".repeat(k.len());
        let doc = serde_json::json!({ "vaults": { "v": { "items": [
            item("creditCard", serde_json::json!({ "number": filled("number"), "verificationNumber": "000", "pin": "" })),
            item("identity", serde_json::json!({ "fullName": "A Person", "city": "Pécs" })),
            item("sshKey", serde_json::json!({ "privateKey": filled("key"), "publicKey": "ssh-ed25519 AAAA" })),
            item("wifi", serde_json::json!({ "ssid": "home", "password": filled("wifi") })),
            item("identity", serde_json::json!({})),
            item("alias", serde_json::json!({})),
        ] } } });
        let (out, skipped) = super::read_proton(&doc).unwrap();
        assert_eq!(skipped, 2);
        let kinds: Vec<&str> = out.iter().map(|r| r.secret_type.as_str()).collect();
        assert_eq!(
            kinds,
            ["api_key", "identity_document", "ssh_key", "password"]
        );
        assert!(out[0].extra.iter().any(|(k, _)| k == "verificationNumber"));
        assert!(!out[0]
            .extra
            .iter()
            .any(|(k, _)| k == "pin" || k == "number"));
        assert!(out[1].extra.iter().any(|(k, _)| k == "kind"));
    }
}
