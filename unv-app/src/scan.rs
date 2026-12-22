// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
//! Health scan, audit-chain verification and vault statistics — the Tools
//! panel's read-only analyses, ported from `src/ts/tools.ts` and `src/ts/audit.ts`.

use crate::access::Access;
use crate::data;
use crate::error::{CliError, CliResult};
use crate::fmt::cell;
use crate::refs::resolve_value;
use serde_json::Value;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    High,
    Med,
    Low,
}

impl Severity {
    fn label(&self) -> &'static str {
        match self {
            Severity::High => "HIGH",
            Severity::Med => "MED",
            Severity::Low => "LOW",
        }
    }
}

pub struct Issue {
    pub severity: Severity,
    pub subject: String,
    pub message: String,
    /// The entry's `secretType`, filled in by [`analyse`] from the subject.
    /// Empty for findings that are not about one entry (stale references).
    pub secret_type: String,
    /// Which field the finding is about (`api_secret`, `extra_vars/codes`, …).
    pub field: String,
}

fn today() -> String {
    vault_core::iso_now().chars().take(10).collect()
}

fn days_from_now(days: i64) -> String {
    // Date arithmetic on the ISO string only, matching the UI's comparisons,
    // which are lexical on `YYYY-MM-DD`.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let target = now + days * 86_400;
    let dt = time::OffsetDateTime::from_unix_timestamp(target)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    format!("{:04}-{:02}-{:02}", dt.year(), dt.month() as u8, dt.day())
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let (m, n) = (a.len(), b.len());
    let mut prev: Vec<usize> = (0..=n).collect();
    let mut cur = vec![0usize; n + 1];
    for i in 1..=m {
        cur[0] = i;
        for j in 1..=n {
            let cost = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[n]
}

/// Every check the Health Dashboard runs, in the same order and with the same
/// thresholds — a CLI that disagreed with the UI about what "weak" means would
/// be worse than no CLI check at all.
pub fn analyse(vault: &Value) -> Vec<Issue> {
    let entries = data::entries(vault);
    let projects = data::projects(vault);
    let today = today();
    let warn30 = days_from_now(30);
    let mut issues: Vec<Issue> = Vec::new();

    for k in &entries {
        let prov = match k.get("provider").and_then(|v| v.as_str()) {
            Some(p) if !p.is_empty() => p.to_string(),
            _ => "?".to_string(),
        };
        let api_key = k.get("api_key").and_then(|v| v.as_str()).unwrap_or("");
        let stype = k
            .get("secretType")
            .and_then(|v| v.as_str())
            .unwrap_or("api_key");

        if k.get("compromised")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            issues.push(Issue {
                secret_type: String::new(),
                field: String::new(),
                severity: Severity::High,
                subject: prov.clone(),
                message: "Marked COMPROMISED — rotate immediately".into(),
            });
        }
        let token_shaped = api_key.chars().count() >= 20
            && api_key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if (stype == "password" || stype == "api_key")
            && api_key.chars().count() < 12
            && !token_shaped
        {
            issues.push(Issue {
                secret_type: String::new(),
                field: String::new(),
                severity: Severity::High,
                subject: prov.clone(),
                message: "Short or weak secret value (< 12 chars)".into(),
            });
        }
        const WEAK: [&str; 9] = [
            "password", "secret", "changeme", "admin", "test", "123456", "qwerty", "letmein",
            "default",
        ];
        let lower = api_key.to_lowercase();
        if !api_key.is_empty() && WEAK.iter().any(|w| lower.starts_with(w)) {
            issues.push(Issue {
                secret_type: String::new(),
                field: String::new(),
                severity: Severity::High,
                subject: prov.clone(),
                message: "Secret starts with a common weak value".into(),
            });
        }
        if let Some(exp) = k
            .get("expires_at")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            let day: String = exp.chars().take(10).collect();
            if day < today {
                issues.push(Issue {
                    secret_type: String::new(),
                    field: String::new(),
                    severity: Severity::High,
                    subject: prov.clone(),
                    message: format!("Expired on {day}"),
                });
            } else if day <= warn30 {
                issues.push(Issue {
                    secret_type: String::new(),
                    field: String::new(),
                    severity: Severity::Med,
                    subject: prov.clone(),
                    message: format!("Expiring {day}"),
                });
            }
        }
        // Rotation means nothing for a browser session: "rotate" is "log in
        // again in a browser", which nothing here can do, so the entry would be
        // flagged overdue forever with no available fix — and a nag with no fix
        // is how a health scan trains people to ignore it (Phase 23, E13).
        // Expiry above, and the never-verified check below, are what *is*
        // actionable for a session.
        let is_cookie = crate::data::secret_type_of(k) == "cookie";
        let rotation_days = k.get("rotation_days").and_then(|v| v.as_i64()).unwrap_or(0);
        if !is_cookie && rotation_days > 0 {
            if let Some(last) = k.get("last_rotated_at").and_then(|v| v.as_str()) {
                if let Ok(t) = time::OffsetDateTime::parse(
                    last,
                    &time::format_description::well_known::Rfc3339,
                ) {
                    let due = t.unix_timestamp() + rotation_days * 86_400;
                    let now = time::OffsetDateTime::now_utc().unix_timestamp();
                    if due < now {
                        let overdue = (now - due) / 86_400;
                        issues.push(Issue {
                            secret_type: String::new(),
                            field: String::new(),
                            severity: Severity::Med,
                            subject: prov.clone(),
                            message: format!(
                                "Rotation overdue by {overdue}d (every {rotation_days}d)"
                            ),
                        });
                    }
                }
            }
        }
        let never_rotated = k
            .get("last_rotated_at")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .is_empty()
            && k.get("version_history")
                .and_then(|v| v.as_array())
                .is_none_or(|a| a.is_empty());
        if never_rotated && !is_cookie {
            issues.push(Issue {
                secret_type: String::new(),
                field: String::new(),
                severity: Severity::Low,
                subject: prov.clone(),
                message: "Never rotated".into(),
            });
        }
        // The session equivalent: a jar nobody has confirmed still works.
        // Actionable — open the site — which "never rotated" was not.
        if is_cookie
            && k.get("last_verified_at")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .is_empty()
        {
            issues.push(Issue {
                secret_type: String::new(),
                field: String::new(),
                severity: Severity::Low,
                subject: prov.clone(),
                message: "Session never verified — open the site and confirm it is still signed in"
                    .into(),
            });
        }
        // A recovery-code set is single-use: at two left, the next lockout is
        // permanent. Actionable — generate a fresh set at the service.
        {
            let st = vault_core::type_emit::code_status(k);
            if st.total > 0 && st.remaining <= 2 {
                issues.push(Issue {
                    secret_type: String::new(),
                    field: String::new(),
                    severity: if st.remaining == 0 {
                        Severity::High
                    } else {
                        Severity::Med
                    },
                    subject: prov.clone(),
                    message: format!(
                        "Only {} of {} recovery codes left — generate a new set at the service",
                        st.remaining, st.total
                    ),
                });
            }
        }
        // A mnemonic with a bad checksum is a typo discovered when the funds are
        // needed. Checked against the bundled BIP39 wordlist; never echoed.
        let ty = crate::data::secret_type_of(k);
        // A secret phrase in another word list cannot be checked against BIP39.
        let other_list = k
            .get("extra_vars")
            .and_then(|v| v.as_array())
            .and_then(|vars| {
                vars.iter()
                    .find(|v| v.get("key").and_then(|x| x.as_str()) == Some("wordlist"))
            })
            .and_then(|v| v.get("value").and_then(|x| x.as_str()))
            .is_some_and(|w| !w.trim().is_empty() && w.trim() != "bip39-english");
        if ty == "crypto_wallet" || (ty == "secret_phrase" && !other_list) {
            let m = k.get("api_key").and_then(|v| v.as_str()).unwrap_or("");
            if !m.trim().is_empty() {
                if let Err(e) = vault_core::type_emit::bip39_validate(m) {
                    issues.push(Issue {
                        secret_type: String::new(),
                        field: String::new(),
                        severity: Severity::High,
                        subject: prov.clone(),
                        message: format!("Recovery phrase does not validate: {e}"),
                    });
                }
            }
        }
        let described = !k
            .get("api_description")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .is_empty()
            || !k
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .is_empty();
        if !described {
            issues.push(Issue {
                secret_type: String::new(),
                field: String::new(),
                severity: Severity::Low,
                subject: prov.clone(),
                message: "No description — hard to identify later".into(),
            });
        }
    }

    // Duplicate value detection — the same secret stored under several entries.
    let mut by_value: std::collections::BTreeMap<&str, Vec<String>> = Default::default();
    for k in &entries {
        let v = k.get("api_key").and_then(|x| x.as_str()).unwrap_or("");
        if v.chars().count() < 6 {
            continue;
        }
        by_value.entry(v).or_default().push(
            k.get("provider")
                .and_then(|p| p.as_str())
                .unwrap_or("?")
                .to_string(),
        );
    }
    for (_, provs) in by_value {
        if provs.len() > 1 {
            issues.push(Issue {
                secret_type: String::new(),
                field: String::new(),
                severity: Severity::Med,
                subject: provs.join(", "),
                message: format!(
                    "Same secret value in {} entries — consider merging",
                    provs.len()
                ),
            });
        }
    }

    // Stale ${ref} detection, with a "did you mean" suggestion by edit distance.
    let providers: Vec<String> = {
        let mut v: Vec<String> = entries
            .iter()
            .filter_map(|e| e.get("provider").and_then(|p| p.as_str()).map(String::from))
            .filter(|p| !p.is_empty())
            .collect();
        v.sort();
        v.dedup();
        v
    };
    let nearest = |target: &str| -> Option<String> {
        let mut best: Option<(usize, &String)> = None;
        for p in &providers {
            let d = levenshtein(&target.to_lowercase(), &p.to_lowercase());
            if best.is_none_or(|(bd, _)| d < bd) {
                best = Some((d, p));
            }
        }
        let limit = 2.max((target.chars().count() as f64 * 0.4).ceil() as usize);
        best.filter(|(d, _)| *d <= limit).map(|(_, p)| p.clone())
    };

    let env_field = crate::refs::env_copy_field();
    let mut seen: std::collections::BTreeSet<String> = Default::default();
    for p in &projects {
        let pname = p.get("name").and_then(|v| v.as_str()).unwrap_or("");
        for c in p
            .get("chunks")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            let cname = c.get("name").and_then(|v| v.as_str()).unwrap_or("");
            for f in c
                .get("fields")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
            {
                let raw = f.get("value").and_then(|v| v.as_str()).unwrap_or("");
                if !(raw.starts_with("${") && raw.ends_with('}') && raw.len() > 3) {
                    continue;
                }
                if !resolve_value(&entries, &projects, raw, &env_field).unresolved {
                    continue;
                }
                let dedupe = format!("{pname}|{raw}");
                if !seen.insert(dedupe) {
                    continue;
                }
                let inner = raw[2..raw.len() - 1].trim_start_matches("chunk:");
                let prov_part = inner
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .split('_')
                    .next()
                    .unwrap_or("");
                let hint = nearest(prov_part)
                    .map(|g| format!(" — did you mean ${{{g}/…}}?"))
                    .unwrap_or_default();
                issues.push(Issue {
                    secret_type: String::new(),
                    field: String::new(),
                    severity: Severity::High,
                    subject: format!("{pname} / {cname}"),
                    message: format!("Stale ref {raw}{hint}"),
                });
            }
        }
    }

    // Name the type and field each finding is about, so the CLI says what the
    // app's health scan says (Phase 24.2). The message is the only signal the
    // checks above leave, so the table is keyed on it; a new check adds a row.
    for i in &mut issues {
        if let Some(e) = entries
            .iter()
            .find(|e| e.get("provider").and_then(|p| p.as_str()) == Some(i.subject.as_str()))
        {
            i.secret_type = crate::data::secret_type_of(e).to_string();
        }
        i.field = match i.message.as_str() {
            m if m.starts_with("Marked COMPROMISED") => "compromised",
            m if m.starts_with("Short or weak") || m.starts_with("Secret starts") => "api_key",
            m if m.starts_with("Expired") || m.starts_with("Expiring") => "expires_at",
            m if m.starts_with("Rotation overdue") => "rotation_days",
            m if m.starts_with("Never rotated") => "last_rotated_at",
            m if m.starts_with("Session never verified") => "last_verified_at",
            m if m.starts_with("Only ") && m.contains("recovery codes") => "extra_vars/codes",
            m if m.starts_with("Recovery phrase") => "api_key",
            m if m.starts_with("No description") => "description",
            m if m.starts_with("Same secret value") => "api_key",
            _ => "",
        }
        .to_string();
    }
    issues.sort_by_key(|i| i.severity);
    issues
}

/// How many lines of a `.env` file hold a plaintext value: `KEY=value` with a non-empty value that
/// is not a `${…}` pointer. Comments, blanks and empty values do not count. The values themselves
/// are never kept or returned.
pub fn plain_env_values(text: &str) -> usize {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .filter(|(k, _)| !k.trim().is_empty())
        .filter(|(_, v)| {
            let v = v.trim().trim_matches(|c| c == '"' || c == '\'');
            !v.is_empty() && !crate::refs::is_ref(v)
        })
        .count()
}

/// Whether a file name is a real environment file rather than a template that is meant to be
/// committed (`.env.example` and its kin hold placeholders).
fn is_env_file_name(name: &str) -> bool {
    if name != ".env" && !name.starts_with(".env.") {
        return false;
    }
    !["example", "sample", "template", "dist", "tpl"]
        .iter()
        .any(|suffix| name.ends_with(&format!(".{suffix}")))
}

/// Plaintext secret files an agent could read (R30): the `.env` and `.env.*` files in the
/// directory that holds the nearest `.unv.json`, and in each of its parents. Findings name the file
/// and how many values it holds, never a value. Without a `.unv.json` there is no project
/// directory to speak of, so nothing is reported.
pub fn plaintext_env_issues(start: &std::path::Path) -> Vec<Issue> {
    let Some(ctx) = crate::context::find_file(start) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut dir = ctx.parent();
    while let Some(d) = dir {
        if let Ok(read) = std::fs::read_dir(d) {
            let mut names: Vec<_> = read
                .filter_map(Result::ok)
                .filter(|e| e.path().is_file())
                .filter(|e| is_env_file_name(&e.file_name().to_string_lossy()))
                .map(|e| e.path())
                .collect();
            names.sort();
            for path in names {
                let n = std::fs::read_to_string(&path)
                    .map(|t| plain_env_values(&t))
                    .unwrap_or(0);
                if n > 0 {
                    out.push(Issue {
                        severity: Severity::Med,
                        subject: path.display().to_string(),
                        message: format!(
                            "{n} plaintext value(s) in a file an agent can read; point each at an entry with ${{Entry}} and write the file with `unv env --refs`"
                        ),
                        secret_type: String::new(),
                        field: String::new(),
                    });
                }
            }
        }
        dir = d.parent();
    }
    out
}

/// Private key files the vault already holds (R32): once `unv ssh-agent` serves a key, the copy in
/// `~/.ssh` is only something to steal. Names the file and the entry, never the key.
pub fn ssh_key_issues(vault: &Value, ssh_dir: &std::path::Path) -> Vec<Issue> {
    // Line endings and outer blanks differ between a paste and a file; the key does not.
    let norm = |s: &str| s.replace("\r\n", "\n").trim().to_string();
    let mut held = std::collections::HashMap::new();
    for e in data::entries(vault) {
        for value in crate::out::secret_values(&e) {
            if value.contains("PRIVATE KEY") {
                held.insert(norm(&value), data::provider_of(&e).to_string());
            }
        }
    }
    if held.is_empty() {
        return Vec::new();
    }
    let Ok(read) = std::fs::read_dir(ssh_dir) else {
        return Vec::new();
    };
    let mut paths: Vec<_> = read
        .filter_map(Result::ok)
        .map(|e| e.path())
        // A key file is a few kilobytes; anything large is something else and is not read.
        .filter(|p| p.metadata().is_ok_and(|m| m.is_file() && m.len() <= 65_536))
        .collect();
    paths.sort();
    paths
        .into_iter()
        .filter_map(|path| {
            let text = std::fs::read_to_string(&path).ok()?;
            let name = held.get(&norm(&text))?;
            Some(Issue {
                severity: Severity::Med,
                subject: path.display().to_string(),
                message: format!(
                    "this private key is also in the vault as '{name}'; serve it with `unv ssh-agent` and delete the file"
                ),
                secret_type: String::new(),
                field: String::new(),
            })
        })
        .collect()
}

pub fn cmd_scan(access: &Access, min_severity: &str, json_out: bool) -> CliResult {
    let vault = access.load_vault()?;
    let floor = match min_severity {
        "high" => Severity::High,
        "med" => Severity::Med,
        _ => Severity::Low,
    };
    let mut issues: Vec<Issue> = analyse(&vault)
        .into_iter()
        .filter(|i| i.severity <= floor)
        .collect();
    if let Ok(cwd) = std::env::current_dir() {
        issues.extend(
            plaintext_env_issues(&cwd)
                .into_iter()
                .filter(|i| i.severity <= floor),
        );
    }

    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        issues.extend(
            ssh_key_issues(&vault, &std::path::Path::new(&home).join(".ssh"))
                .into_iter()
                .filter(|i| i.severity <= floor),
        );
    }

    let high = issues
        .iter()
        .filter(|i| i.severity == Severity::High)
        .count();
    let med = issues
        .iter()
        .filter(|i| i.severity == Severity::Med)
        .count();
    let low = issues
        .iter()
        .filter(|i| i.severity == Severity::Low)
        .count();

    if json_out || crate::out::is_json() {
        let arr: Vec<Value> = issues
            .iter()
            .map(|i| {
                serde_json::json!({
                    "severity": i.severity.label().to_lowercase(),
                    "subject": i.subject,
                    "message": i.message,
                    "secretType": i.secret_type,
                    "field": i.field,
                })
            })
            .collect();
        crate::out::ok(
            "scan",
            serde_json::json!({
                "count": arr.len(),
                "high": high, "medium": med, "low": low,
                "issues": arr,
            }),
            || {},
        );
        return Ok(());
    }

    if issues.is_empty() {
        println!("No issues found.");
        return Ok(());
    }
    println!("{:<6} {:<34} Issue", "Sev", "Subject");
    println!("{}", "-".repeat(96));
    for i in &issues {
        println!(
            "{:<6} {} {}",
            i.severity.label(),
            cell(&i.subject, 34),
            i.message
        );
    }
    println!(
        "\n{} issue(s): {high} high, {med} medium, {low} low",
        issues.len()
    );
    Ok(())
}

/// `unv scan --exposed PATH --out REPORT`.
///
/// The locations are valuable to an attacker, so this is deliberately unlike
/// the health scan: it is never a stdout report, even with `--reveal`.
pub fn cmd_exposed(
    access: &Access,
    path: &std::path::Path,
    out_path: Option<&std::path::Path>,
) -> CliResult {
    let Some(out_path) = out_path else {
        return Err(CliError::redacted(
            "An exposure report names sensitive locations. Pass --out <file>; it is never printed.",
        ));
    };
    let engine = crate::shield::Engine::for_exposure(&access.load_vault()?);
    let findings = engine.scan_path(path)?;
    let report = crate::shield::exposure_report(&findings);
    crate::fmt::write_secret_file(out_path, &report)?;
    eprintln!("Wrote {}", out_path.display());
    Ok(())
}

// ── Audit chain verification ──────────────────────────────────────────────────

fn sha256_hex(input: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    hex_encode(&h.finalize())
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Recompute the audit hash chain oldest-first.
///
/// Two checks per row: the stored `entry_hash` must equal a fresh hash of the
/// row's contents, and `prev_hash` must equal the previous row's `entry_hash`.
/// The first chained row must anchor to `genesis` — without that check, deleting
/// the *start* of the log verifies clean, which is the most useful part to erase.
/// Verify the audit hash chain, returning the number of chained rows checked.
///
/// Split out of `cmd_verify` in Phase 17 so `unv doctor` can run the same
/// check. Two implementations of a tamper check is one too many — the second
/// one would eventually disagree with the first, and there is no way to tell
/// which was right.
pub fn verify_chain(access: &Access) -> CliResult<usize> {
    let rows: Vec<Value> = match access {
        Access::Bridge(_) => return Err(Access::bridge_refusal()),
        Access::Local(_) => {
            let conn = access.conn()?;
            vault_core::load_audit(&conn)?
                .into_iter()
                .map(|r| {
                    serde_json::json!({
                        "id": r.id, "action": r.action, "entry_provider": r.entry_provider,
                        "timestamp": r.timestamp, "entry_hash": r.entry_hash,
                        "prev_hash": r.prev_hash, "actor": r.actor,
                    })
                })
                .collect()
        }
        Access::Remote(c) => c.get_audit()?,
    };

    let mut ordered = rows;
    ordered.sort_by_key(|r| r.get("id").and_then(|v| v.as_i64()).unwrap_or(0));
    let chained: Vec<&Value> = ordered
        .iter()
        .filter(|r| {
            !r.get("entry_hash")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .is_empty()
        })
        .collect();

    if chained.is_empty() {
        return Ok(0);
    }
    let first_prev = chained[0]
        .get("prev_hash")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !first_prev.is_empty() && first_prev != "genesis" {
        return Err(CliError::new(crate::error::Code::Error, format!(
            "Row #{} is the oldest hashed row but links to an earlier hash — rows before it were removed.",
            chained[0].get("id").and_then(|v| v.as_i64()).unwrap_or(0)
        )));
    }

    let mut prev: Option<String> = None;
    for (i, r) in chained.iter().enumerate() {
        let id = r.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
        let action = r.get("action").and_then(|v| v.as_str()).unwrap_or("");
        let provider = r
            .get("entry_provider")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let ts = r.get("timestamp").and_then(|v| v.as_str()).unwrap_or("");
        let actor = r
            .get("actor")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());
        let stored = r.get("entry_hash").and_then(|v| v.as_str()).unwrap_or("");
        let prev_for_hash = r
            .get("prev_hash")
            .and_then(|v| v.as_str())
            .unwrap_or("genesis");

        // Two chain formats coexist, mirroring `compute_audit_hash`:
        //   v2  action|provider|timestamp|actor|prev
        //   v1  action|provider|timestamp|prev   (rows predating actor tracking)
        let expected = match actor {
            Some(a) => sha256_hex(&format!("{action}|{provider}|{ts}|{a}|{prev_for_hash}")),
            None => sha256_hex(&format!("{action}|{provider}|{ts}|{prev_for_hash}")),
        };
        if expected != stored {
            return Err(CliError::new(
                crate::error::Code::Error,
                format!(
                    "Chain broken at row {} (#{id}): contents do not match the stored hash.",
                    i + 1
                ),
            ));
        }
        if let Some(p) = &prev {
            if r.get("prev_hash").and_then(|v| v.as_str()).unwrap_or("") != p {
                return Err(CliError::new(
                    crate::error::Code::Error,
                    format!(
                        "Chain broken at row {} (#{id}): does not link to the previous row.",
                        i + 1
                    ),
                ));
            }
        }
        prev = Some(stored.to_string());
    }
    Ok(chained.len())
}

/// `unv audit --verify` / `unv scan --verify`.
pub fn cmd_verify(access: &Access) -> CliResult {
    let checked = verify_chain(access)?;
    if checked == 0 {
        crate::out::ok(
            "audit.verify",
            serde_json::json!({ "ok": true, "checked": 0, "note": "no hash-chained rows yet" }),
            || println!("No hash-chained rows yet — nothing to verify."),
        );
        return Ok(());
    }
    crate::out::ok(
        "audit.verify",
        serde_json::json!({ "ok": true, "checked": checked }),
        || println!("All {checked} chained rows verified."),
    );
    Ok(())
}

// ── Status / stats ────────────────────────────────────────────────────────────

pub fn cmd_status(access: &Access) -> CliResult {
    let (mode, location, fingerprint) = match access {
        Access::Bridge(_) => return Err(Access::bridge_refusal()),
        Access::Local(_) => (
            "local",
            crate::access::default_db_path().display().to_string(),
            None,
        ),
        Access::Remote(c) => {
            let fp = c.get_json("/api/status").ok().and_then(|s| {
                s.get("cert_fingerprint")
                    .and_then(|v| v.as_str())
                    .map(String::from)
            });
            ("remote", c.base.clone(), fp)
        }
    };

    // Local vaults report their salt, because losing it is the one failure this
    // program cannot undo: it is 16 bytes of CSPRNG output, written once,
    // derived from nothing and copied nowhere. `status` is where someone looks
    // when they are about to move a vault between machines, which is exactly
    // when they are about to copy vault.db and leave vault.salt behind.
    let salt_info = match access {
        Access::Bridge(_) => return Err(Access::bridge_refusal()),
        Access::Local(_) => {
            let p = crate::access::default_salt_path();
            Some((p.display().to_string(), p.exists()))
        }
        Access::Remote(_) => None,
    };

    // An empty vault is a state to report, not an error: `status` is the command
    // you reach for when you are not sure what this CLI is pointed at.
    let vault = access.load_vault_or_empty()?;
    let entries = data::entries(&vault);
    let projects = data::projects(&vault);
    let chunks: usize = projects
        .iter()
        .map(|p| {
            p.get("chunks")
                .and_then(|c| c.as_array())
                .map_or(0, |a| a.len())
        })
        .sum();
    let mut by_type: std::collections::BTreeMap<&str, usize> = Default::default();
    for e in &entries {
        *by_type
            .entry(
                e.get("secretType")
                    .and_then(|v| v.as_str())
                    .unwrap_or("api_key"),
            )
            .or_insert(0) += 1;
    }

    crate::out::ok(
        "status",
        serde_json::json!({
            "mode": mode,
            "location": location,
            "cert_fingerprint": fingerprint,
            "entries": entries.len(),
            "projects": projects.len(),
            "categories": data::categories(&vault).len(),
            "chunks": chunks,
            "by_type": by_type,
            "redacting": !crate::out::revealing(),
            "salt_path": salt_info.as_ref().map(|(p, _)| p.clone()),
            "salt_present": salt_info.as_ref().map(|(_, e)| *e),
        }),
        || {
            println!("Mode        {mode}");
            println!(
                "{:<11} {location}",
                if mode == "local" { "Vault" } else { "Server" }
            );
            if let Some(fp) = &fingerprint {
                println!("Cert SHA256 {fp}");
            }
            println!("Entries     {}", entries.len());
            println!("Projects    {}", projects.len());
            println!("Categories  {}", data::categories(&vault).len());
            println!("Chunks      {chunks}");
            if let Some((path, present)) = &salt_info {
                println!("Salt        {path}");
                if *present {
                    println!(
                        "            Back it up with the database — `unv backup archive` does both.\n\
                         \x20           A vault.db without its vault.salt cannot be opened by anyone,\n\
                         \x20           including you. Nothing can regenerate it."
                    );
                } else {
                    println!("            MISSING — this vault cannot be opened. See `unv backup restore-archive`.");
                }
            }
            if !by_type.is_empty() {
                println!("\nBy type:");
                for (t, n) in &by_type {
                    println!("  {} {n}", cell(t, 20));
                }
            }
        },
    );
    Ok(())
}

#[cfg(test)]
mod ssh_key_tests {
    use super::ssh_key_issues;
    use serde_json::json;

    #[test]
    fn a_key_file_the_vault_holds_is_named_and_others_are_not() {
        let dir = std::env::temp_dir().join(format!("unv-sshscan-{}", vault_core::new_uuid()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        // Assembled here so no scanner reads a key block in the source.
        let pem = |body: &str| {
            let kind = concat!("OPENSSH PRIVATE", " KEY");
            format!("-----BEGIN {kind}-----\n{body}\n-----END {kind}-----")
        };
        // Windows line endings and a trailing newline are still the same key.
        let held = pem("aGVsZA==").replace('\n', "\r\n") + "\r\n";
        std::fs::write(dir.join("id_held"), held).unwrap();
        std::fs::write(dir.join("id_other"), pem("b3RoZXI=")).unwrap();
        std::fs::write(dir.join("binary"), [0xff_u8, 0xfe]).unwrap();
        let vault =
            json!({ "api_keys": [ { "provider": "Laptop key", "api_key": pem("aGVsZA==") } ] });

        let found = ssh_key_issues(&vault, &dir);
        assert_eq!(found.len(), 1);
        assert!(found[0].subject.ends_with("id_held"));
        assert!(found[0].message.contains("Laptop key"));
        assert!(!found[0].message.contains("aGVsZA"));
        assert!(ssh_key_issues(&vault, &dir.join("missing")).is_empty());
        // A vault with no private key reads nothing.
        assert!(ssh_key_issues(&json!({ "api_keys": [] }), &dir).is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(test)]
mod finding_shape_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn findings_name_the_entry_type_and_the_field() {
        let vault = json!({ "api_keys": [
            { "provider": "Backup codes", "secretType": "recovery_codes", "api_key": "",
              "description": "d", "extra_vars": [{ "key": "codes", "value": "a\tUSED x\nb\tUSED x\nc" }] },
            { "provider": "Wallet", "secretType": "crypto_wallet", "description": "d",
              "api_key": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon" },
        ]});
        let issues = analyse(&vault);
        let codes = issues
            .iter()
            .find(|i| i.subject == "Backup codes")
            .expect("low-codes finding");
        assert_eq!(
            (codes.secret_type.as_str(), codes.field.as_str()),
            ("recovery_codes", "extra_vars/codes")
        );
        let wallet = issues
            .iter()
            .find(|i| i.message.starts_with("Recovery phrase"))
            .expect("bad phrase");
        assert_eq!(wallet.secret_type, "crypto_wallet");
        assert_eq!(wallet.field, "api_key");
        // The phrase itself never appears in a finding.
        assert!(!wallet.message.contains("abandon"));
    }

    /// A secret phrase is checked like a wallet's: a bad BIP39 checksum is a finding that never
    /// echoes a word, a good one is not, and a phrase in another word list is left alone.
    #[test]
    fn a_secret_phrase_is_checked_against_bip39_unless_it_names_another_list() {
        let bad = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
        let good = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let vault = json!({ "api_keys": [
            { "provider": "Bad", "secretType": "secret_phrase", "description": "d", "api_key": bad },
            { "provider": "Good", "secretType": "secret_phrase", "description": "d", "api_key": good },
            { "provider": "Other", "secretType": "secret_phrase", "description": "d", "api_key": bad,
              "extra_vars": [{ "key": "wordlist", "value": "eff-large" }] },
            { "provider": "Named", "secretType": "secret_phrase", "description": "d", "api_key": good,
              "extra_vars": [{ "key": "wordlist", "value": "bip39-english" }] },
        ]});
        let issues = analyse(&vault);
        let phrase = |name: &str| {
            issues
                .iter()
                .any(|i| i.subject == name && i.message.starts_with("Recovery phrase"))
        };
        assert!(phrase("Bad"));
        assert!(!phrase("Good"));
        assert!(!phrase("Other"));
        assert!(!phrase("Named"));
        assert!(issues.iter().all(|i| !i.message.contains("abandon")));
    }
}

#[cfg(test)]
mod plaintext_env_tests {
    use super::*;

    fn dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("unv-plainenv-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn only_non_empty_non_pointer_values_count() {
        let text = "# comment\n\nA=real-secret\nB=${GitHub}\nC=\nD=\"quoted-secret\"\nE='${Other/field}'\n=nokey\nnoequals\n";
        // A and D are plaintext; B and E are pointers, C is empty, the rest are not assignments.
        assert_eq!(plain_env_values(text), 2);
    }

    #[test]
    fn templates_are_not_env_files_but_real_ones_are() {
        for yes in [".env", ".env.local", ".env.production"] {
            assert!(is_env_file_name(yes), "{yes}");
        }
        for no in [
            ".env.example",
            ".env.sample",
            ".env.template",
            ".envrc",
            "env",
            "x.env",
        ] {
            assert!(!is_env_file_name(no), "{no}");
        }
    }

    #[test]
    fn a_project_dir_and_its_parents_are_reported_by_name_and_count_never_by_value() {
        let root = dir("walk");
        let project = root.join("app");
        std::fs::create_dir_all(project.join("src")).unwrap();
        std::fs::write(project.join(".unv.json"), "{}").unwrap();
        std::fs::write(
            project.join(".env"),
            "TOKEN=super-secret-value-1\nURL=${Web/url}\n",
        )
        .unwrap();
        std::fs::write(project.join(".env.example"), "TOKEN=changeme\n").unwrap();
        std::fs::write(root.join(".env.local"), "A=1\nB=2\n").unwrap();
        let issues = plaintext_env_issues(&project.join("src"));
        let subjects: Vec<_> = issues.iter().map(|i| i.subject.clone()).collect();
        assert_eq!(
            subjects,
            vec![
                project.join(".env").display().to_string(),
                root.join(".env.local").display().to_string()
            ]
        );
        assert!(
            issues[0].message.starts_with("1 plaintext"),
            "{}",
            issues[0].message
        );
        assert!(
            issues[1].message.starts_with("2 plaintext"),
            "{}",
            issues[1].message
        );
        for i in &issues {
            assert!(!format!("{} {}", i.subject, i.message).contains("super-secret-value-1"));
            assert!(i.severity == Severity::Med);
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn without_a_project_context_nothing_is_reported() {
        let root = dir("noctx");
        std::fs::write(root.join(".env"), "TOKEN=secret-secret\n").unwrap();
        assert!(plaintext_env_issues(&root).is_empty());
        let _ = std::fs::remove_dir_all(root);
    }
}
