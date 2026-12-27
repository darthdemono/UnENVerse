// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
//! R37: what the browser extension may see and do, decided once (invariant 10).
//!
//! The extension sends the page's origin (taken by the background script from the tab, never from
//! the page) and a description of the fields it found. Everything else is decided here. Answers
//! carry entry ids, names and usernames; a value leaves only through `fill`, one field at a time.
//!
//! **Borrowed credentials.** A field often asks for another service's password: a tracker asking
//! for your Last.fm password, a sync tool asking for your Nextcloud one. The words around the
//! field (its label, placeholder, name, the form's heading) are matched against the names of your
//! entries and the domains they are used on. Such a field is offered that service's entry, never
//! the page's own, and the first fill needs an explicit confirmation that names the page. The
//! confirmation is remembered on the entry as `shared_with`, so the card can say who else holds
//! the password and a password change can list the places to update. A page that only looks like a
//! service (`lastfm-login.com`) is refused outright.

use crate::browser_secret::{asks_for_key, detect, Found, SECOND_FACTOR};
use crate::data::{entries, entries_mut};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use vault_core::sites::{self, Site};

/// Longest cue string read from a page; a page may send anything.
const MAX_CUE: usize = 200;
const MAX_FIELDS: usize = 24;

/// The answer and whether the vault was changed and must be saved.
pub struct Outcome {
    pub reply: Value,
    pub changed: bool,
    /// A value that was released, for the materialisation log.
    pub released: Option<String>,
}

fn answer(reply: Value) -> Outcome {
    Outcome {
        reply,
        changed: false,
        released: None,
    }
}

fn refuse(code: &str, message: &str) -> Outcome {
    answer(json!({ "ok": false, "error": code, "message": message }))
}

fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

// ── Names ────────────────────────────────────────────────────────────────────

/// Words that are no service's name, however an entry is called.
const GENERIC: [&str; 18] = [
    "account", "admin", "api", "app", "home", "key", "local", "login", "mail", "password",
    "secret", "server", "signin", "test", "token", "user", "username", "web",
];

fn squash(s: &str) -> String {
    s.chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase()
}

/// The names a host is known by: the whole domain run together (`last.fm` is `lastfm`) and, under
/// a generic suffix, the label itself (`github.com` is `github`).
fn host_names(host: &str) -> Vec<String> {
    let labels: Vec<&str> = host.split('.').collect();
    let n = labels.len();
    if n < 2 || labels[n - 1].parse::<u8>().is_ok() {
        return Vec::new();
    }
    let second_level =
        n >= 3 && matches!(labels[n - 2], "co" | "com" | "org" | "net" | "ac" | "gov");
    let at = if second_level { n - 3 } else { n - 2 };
    let mut names = vec![squash(&labels[at..].concat())];
    if second_level || matches!(labels[n - 1], "com" | "org" | "net" | "io" | "app" | "dev") {
        names.push(squash(labels[at]));
    }
    names.retain(|s| s.len() >= 3 && !GENERIC.contains(&s.as_str()));
    names
}

/// Every name the entry's service goes by.
fn service_names(entry: &Value) -> Vec<String> {
    let mut names = vec![squash(text(entry, "provider"))];
    for s in sites::entry_sites(entry) {
        names.extend(host_names(&s.site.host));
    }
    names.retain(|s| s.len() >= 3 && !GENERIC.contains(&s.as_str()));
    names.sort();
    names.dedup();
    names
}

/// Runs of one to three adjacent words of a cue, so `Last.fm password`, `lastfm_password` and
/// `lastFmPassword` all contain `lastfm` and `blast from` does not.
fn grams(cue: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut lower = false;
    for c in cue.chars().take(MAX_CUE) {
        let boundary = !c.is_ascii_alphanumeric() || (lower && c.is_ascii_uppercase());
        if boundary && !word.is_empty() {
            words.push(std::mem::take(&mut word));
        }
        if c.is_ascii_alphanumeric() {
            word.push(c.to_ascii_lowercase());
        }
        lower = c.is_ascii_lowercase();
    }
    if !word.is_empty() {
        words.push(word);
    }
    let mut out = Vec::new();
    for i in 0..words.len() {
        for j in i + 1..=(i + 3).min(words.len()) {
            out.push(words[i..j].concat());
        }
    }
    out
}

// ── Entries ──────────────────────────────────────────────────────────────────

/// May this entry be offered to a browser at all: a password, or one explicitly allowed.
fn fillable(entry: &Value) -> bool {
    let allowed = entry.get("browser_fill").and_then(Value::as_bool);
    allowed != Some(false)
        && (text(entry, "secretType") == "password" || allowed == Some(true))
        && !text(entry, "api_key").is_empty()
}

/// May this entry be offered to a key or token field.
fn key_like(entry: &Value) -> bool {
    entry.get("browser_fill").and_then(Value::as_bool) != Some(false)
        && matches!(
            text(entry, "secretType"),
            "" | "api_key" | "connection_string" | "ssh_key" | "certificate"
        )
        && !text(entry, "api_key").is_empty()
}

fn wants_key(field: &Value) -> bool {
    asks_for_key(&cues(field, "near"))
}

/// Keys go to fields that ask for one, passwords to every other field.
fn usable(entry: &Value, key_field: bool) -> bool {
    if key_field {
        key_like(entry)
    } else {
        fillable(entry)
    }
}

fn username(entry: &Value) -> &str {
    ["username", "email", "account_name"]
        .iter()
        .map(|k| text(entry, k))
        .find(|v| !v.is_empty())
        .unwrap_or("")
}

fn shared_with<'a>(entry: &'a Value) -> impl Iterator<Item = &'a Value> + 'a {
    entry
        .get("shared_with")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

/// Whether the person already let `origin` have this entry, in a field like `hint`.
fn is_shared(entry: &Value, origin: &str, hint: &str) -> bool {
    shared_with(entry).any(|s| {
        text(s, "origin") == origin && (text(s, "hint").is_empty() || text(s, "hint") == hint)
    })
}

/// Records that `origin` holds this entry's password. Returns whether anything changed.
fn share(entry: &mut Value, origin: &str, hint: &str) -> bool {
    if is_shared(entry, origin, hint) {
        return false;
    }
    let record = json!({ "origin": origin, "hint": hint, "added_at": vault_core::iso_now() });
    match entry.get_mut("shared_with").and_then(Value::as_array_mut) {
        Some(list) => list.push(record),
        None => entry["shared_with"] = json!([record]),
    }
    true
}

/// Removes every record for the origin. Returns whether there was one.
pub fn unshare(entry: &mut Value, origin: &str) -> bool {
    let Some(list) = entry.get_mut("shared_with").and_then(Value::as_array_mut) else {
        return false;
    };
    let before = list.len();
    list.retain(|s| text(s, "origin") != origin);
    let removed = list.len() != before;
    if list.is_empty() {
        if let Some(o) = entry.as_object_mut() {
            o.remove("shared_with");
        }
    }
    removed
}

fn card(entry: &Value) -> Value {
    json!({
        "id": text(entry, "id"),
        "name": text(entry, "provider"),
        "username": username(entry),
        "shared_with": shared_with(entry).map(|s| text(s, "origin")).collect::<Vec<_>>(),
    })
}

// ── The page ─────────────────────────────────────────────────────────────────

struct Page {
    site: Site,
    origin: String,
    names: Vec<String>,
}

fn page(req: &Value) -> Option<Page> {
    let site = sites::parse_site(text(req, "origin")).ok()?;
    if !matches!(site.scheme.as_deref(), Some("http" | "https")) {
        return None;
    }
    Some(Page {
        origin: site.display(),
        names: host_names(&site.host),
        site,
    })
}

fn offered(vault: &Value, entry: &Value, page: &Page) -> bool {
    sites::entry_offered(entry, &sites::known_families(vault), &page.site)
}

/// One character swapped for a look-alike, added or removed.
fn one_edit(a: &str, b: &str) -> bool {
    let fold = |s: &str| {
        s.replace('0', "o")
            .replace('1', "l")
            .replace('3', "e")
            .replace('5', "s")
            .replace("rn", "m")
    };
    if a != b && fold(a) == fold(b) {
        return true;
    }
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let (s, l) = (short.as_bytes(), long.as_bytes());
    let Some(i) = s.iter().zip(l).position(|(x, y)| x != y) else {
        return l.len() == s.len() + 1;
    };
    if s.len() == l.len() {
        s[i + 1..] == l[i + 1..]
    } else {
        l.len() == s.len() + 1 && s[i..] == l[i + 1..]
    }
}

/// The real host this page imitates, if any. Only asked about entries not offered here.
fn lookalike(vault: &Value, page: &Page) -> Option<String> {
    let all = entries(vault);
    if all.iter().any(|e| offered(vault, e, page)) {
        return None;
    }
    let labels: Vec<&str> = page.site.host.split('.').collect();
    let main = labels.get(labels.len().checked_sub(2)?)?;
    let squashed = squash(main);
    for entry in all.iter().filter(|e| fillable(e)) {
        for s in sites::entry_sites(entry) {
            let host = &s.site.host;
            if sites::is_private_host(host) || page.site.host.ends_with(&format!(".{host}")) {
                continue;
            }
            for name in host_names(host) {
                let inside = squashed.contains(&name) && squashed != name;
                if name.len() >= 5 && (inside || one_edit(&squashed, &name)) {
                    return Some(host.clone());
                }
            }
        }
    }
    None
}

// ── Classify ─────────────────────────────────────────────────────────────────

fn cues(field: &Value, key: &str) -> Vec<String> {
    field
        .get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        // A "Sign in with X" button or heading offers another way in; it does not say this
        // form wants X's password.
        .filter(|t| key != "context" || !is_third_party_button(t))
        .take(8)
        .flat_map(grams)
        .collect()
}

fn is_third_party_button(text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    [
        "sign in with",
        "sign up with",
        "log in with",
        "login with",
        "register with",
        "continue with",
    ]
    .iter()
    .any(|phrase| t.contains(phrase))
}

/// The entries whose service a field names, excluding the page's own service. The words on the
/// field itself beat the words around the form.
fn named<'a>(vault: &Value, all: &'a [Value], page: &Page, field: &Value) -> Vec<&'a Value> {
    for key in ["near", "context"] {
        let said = cues(field, key);
        let hits: Vec<&Value> = all
            .iter()
            // An entry already used on this page is the page's own, whatever it is called.
            .filter(|e| usable(e, wants_key(field)) && !offered(vault, e, page))
            .filter(|e| {
                let names = service_names(e);
                !names.iter().any(|n| page.names.contains(n))
                    && names.iter().any(|n| said.contains(n))
            })
            .collect();
        if !hits.is_empty() {
            return hits;
        }
    }
    Vec::new()
}

struct Field {
    kind: &'static str,
    candidates: Vec<String>,
}

fn ids(list: &[&Value]) -> Vec<String> {
    list.iter().map(|e| text(e, "id").to_string()).collect()
}

/// What one field may be offered.
fn classify(vault: &Value, all: &[Value], page: &Page, field: &Value) -> Field {
    let hint = text(field, "hint");
    let key = wants_key(field);
    let borrowed = named(vault, all, page, field);
    if !borrowed.is_empty() {
        return Field {
            kind: "borrowed",
            candidates: ids(&borrowed),
        };
    }
    let remembered: Vec<&Value> = all
        .iter()
        .filter(|e| usable(e, key) && is_shared(e, &page.origin, hint))
        .collect();
    let own: Vec<&Value> = all
        .iter()
        .filter(|e| usable(e, key) && offered(vault, e, page))
        .collect();
    // A field remembered by its hint belongs to the lender, even on a page with its own login.
    if remembered
        .iter()
        .any(|e| shared_with(e).any(|s| !hint.is_empty() && text(s, "hint") == hint))
        || own.is_empty() && !remembered.is_empty()
    {
        return Field {
            kind: "borrowed",
            candidates: ids(&remembered),
        };
    }
    if !own.is_empty() {
        return Field {
            kind: "own",
            candidates: ids(&own),
        };
    }
    let suggested: Vec<&Value> = all
        .iter()
        .filter(|e| usable(e, key) && service_names(e).iter().any(|n| page.names.contains(n)))
        .collect();
    Field {
        kind: if suggested.is_empty() {
            "none"
        } else {
            "suggested"
        },
        candidates: ids(&suggested),
    }
}

fn by_id<'a>(all: &'a [Value], id: &str) -> Option<&'a Value> {
    all.iter().find(|e| !id.is_empty() && text(e, "id") == id)
}

fn op_classify(vault: &Value, page: &Page, req: &Value) -> Outcome {
    let all = entries(vault);
    let fields: Vec<Value> = req
        .get("fields")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(MAX_FIELDS)
        .map(|f| {
            let c = classify(vault, &all, page, f);
            let cards: Vec<Value> = c
                .candidates
                .iter()
                .filter_map(|id| by_id(&all, id))
                .map(|e| {
                    let mut v = card(e);
                    v["remembered"] = json!(is_shared(e, &page.origin, text(f, "hint")));
                    v["has_totp"] = json!(totp_seed(&all, e).is_some());
                    v
                })
                .collect();
            json!({ "fid": f.get("fid"), "kind": c.kind, "candidates": cards })
        })
        .collect();
    answer(json!({
        "ok": true,
        "origin": page.origin,
        "lookalike_of": lookalike(vault, page),
        "fields": fields,
    }))
}

// ── Fill ─────────────────────────────────────────────────────────────────────

/// The entry that holds the 2FA seed of this login: itself, or a member of its bundle.
fn totp_seed(all: &[Value], entry: &Value) -> Option<Value> {
    if !text(entry, "totp_secret").is_empty() {
        return Some(entry.clone());
    }
    let bundle = json!({ "id": text(entry, "bundle_id") });
    let step = vault_core::login::login_sequence(all, &bundle)
        .into_iter()
        .find(|s| s.step == "2fa")?;
    by_id(all, &step.entry_id).cloned()
}

fn warning(entry: &Value, page: &Page) -> String {
    let what = if fillable(entry) { "password" } else { "key" };
    format!(
        "This gives your {} {what} to {}. Anyone running that site can use your {} account with it.",
        text(entry, "provider"),
        page.origin,
        text(entry, "provider"),
    )
}

fn op_fill(vault: &mut Value, page: &Page, req: &Value) -> Outcome {
    let all = entries(vault);
    let field = req.get("field").cloned().unwrap_or(Value::Null);
    let id = text(req, "id");
    let want = text(req, "want");
    let confirmed = req.get("confirmed").and_then(Value::as_bool) == Some(true);
    if page.site.scheme.as_deref() == Some("http") && !sites::is_private_host(&page.site.host) {
        return refuse("insecure", "This page is not encrypted");
    }
    let c = classify(vault, &all, page, &field);
    let Some(entry) = by_id(&all, id).filter(|_| c.candidates.iter().any(|x| x == id)) else {
        // One answer for unknown, unflagged and not matching: the host is no existence oracle.
        return refuse("none", "Nothing to fill here");
    };
    if c.kind != "own" {
        if let Some(real) = lookalike(vault, page) {
            return refuse(
                "lookalike",
                &format!("{} looks like {real} but is not it", page.origin),
            );
        }
    }
    let hint = text(&field, "hint");
    let needs_yes = match c.kind {
        "borrowed" => !is_shared(entry, &page.origin, hint),
        "suggested" => true,
        _ => false,
    };
    if needs_yes && !confirmed {
        let message = if c.kind == "borrowed" {
            warning(entry, page)
        } else {
            format!(
                "{} has never been used on {}. Fill it here and remember the site?",
                text(entry, "provider"),
                page.origin
            )
        };
        return answer(json!({ "ok": true, "confirm": message }));
    }
    let value = match want {
        "password" => text(entry, "api_key").to_string(),
        "username" => username(entry).to_string(),
        // The box asks for an email address, and the account may sign in under another name.
        "email" if !text(entry, "email").is_empty() => text(entry, "email").to_string(),
        "email" => username(entry).to_string(),
        // A second factor is never lent to another site.
        "otp" if c.kind == "own" => {
            let Some(seed) = totp_seed(&all, entry) else {
                return refuse("none", "No 2FA code is stored for this login");
            };
            match crate::totp_cmd::live_of(&seed) {
                Ok(code) => code,
                Err(e) => return refuse("invalid", &e),
            }
        }
        _ => return refuse("none", "Nothing to fill here"),
    };
    let mut changed = false;
    if needs_yes {
        let target = entries_mut(vault).iter_mut().find(|e| text(e, "id") == id);
        if let Some(target) = target {
            changed = if c.kind == "borrowed" {
                share(target, &page.origin, hint)
            } else {
                sites::site_value(&page.origin, Some("web"), None, "", "learned")
                    .map(|s| sites::add_site(target, s))
                    .unwrap_or(false)
            };
        }
    }
    Outcome {
        released: (!value.is_empty()).then(|| value.clone()),
        reply: json!({ "ok": true, "value": value }),
        changed,
    }
}

// ── What was typed ───────────────────────────────────────────────────────────

fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// What to offer after the person submitted a password themselves. Names only.
fn op_submitted(vault: &Value, page: &Page, req: &Value) -> Outcome {
    let typed = text(req, "password");
    if typed.is_empty() {
        return answer(json!({ "ok": true, "action": "none" }));
    }
    if let Some(real) = lookalike(vault, page) {
        return answer(json!({ "ok": true, "action": "danger", "lookalike_of": real }));
    }
    let all = entries(vault);
    let user = text(req, "username");
    let field = req.get("field").cloned().unwrap_or(Value::Null);
    let hint = text(&field, "hint");
    let is_new = req.get("new").and_then(Value::as_bool) == Some(true);
    let secret = detect(typed, &cues(&field, "near"));
    // A field that is not a password box only ever yields a recognised secret.
    if secret.is_none() && req.get("secret").and_then(Value::as_bool) == Some(true) {
        return answer(json!({ "ok": true, "action": "none" }));
    }
    if secret
        .as_ref()
        .is_some_and(|s| s.secret_type == SECOND_FACTOR)
    {
        return offer_second_factor(vault, &all, page, typed, user);
    }
    let key = secret.is_some() || wants_key(&field);
    let cued = named(vault, &all, page, &field);
    let own: Vec<&Value> = all
        .iter()
        .filter(|e| usable(e, key) && offered(vault, e, page))
        // A new database address does not replace an API key.
        .filter(|e| {
            secret.as_ref().is_none_or(|s| {
                s.secret_type == "api_key" || text(e, "secretType") == s.secret_type
            })
        })
        .filter(|e| {
            user.is_empty()
                || ["username", "email", "account_name"]
                    .iter()
                    .any(|k| text(e, k).eq_ignore_ascii_case(user))
        })
        .collect();
    let matches: Vec<&Value> = all
        .iter()
        .filter(|e| usable(e, key) && same(text(e, "api_key"), typed))
        .collect();
    let what = secret.as_ref().map_or("password", |s| s.label);
    let offer = |action: &str, e: &Value| {
        let mut v = card(e);
        v["what"] = json!(what);
        v["ok"] = json!(true);
        v["action"] = json!(action);
        answer(v)
    };
    // The field names another service: it is that service's password, not this page's.
    if let Some(lender) = cued.iter().find(|e| same(text(e, "api_key"), typed)) {
        return if is_shared(lender, &page.origin, hint) {
            answer(json!({ "ok": true, "action": "none" }))
        } else {
            offer("offer_share", lender)
        };
    }
    // Only a service's own page may change its entry: what was typed here may be a typo, or
    // whatever this page wants the vault to hold.
    if let Some(stale) = cued.first() {
        return offer("mismatch", stale);
    }
    if let Some(mine) = own.first() {
        if own.iter().any(|e| same(text(e, "api_key"), typed)) {
            return answer(json!({ "ok": true, "action": "none" }));
        }
        return offer("offer_update", mine);
    }
    if let Some(lender) = matches.first() {
        if is_shared(lender, &page.origin, hint) {
            return answer(json!({ "ok": true, "action": "none" }));
        }
        return offer(
            if is_new {
                "reuse_warning"
            } else {
                "offer_share"
            },
            lender,
        );
    }
    // Already stored somewhere the browser is not offered it from: nothing to add.
    if all.iter().any(|e| holds(e, typed)) {
        return answer(json!({ "ok": true, "action": "none" }));
    }
    let name = entry_name(page, secret.as_ref());
    answer(json!({ "ok": true, "action": "offer_save", "name": name, "what": what }))
}

/// Whether the entry already stores this value, as its primary or as one of its fields.
fn holds(entry: &Value, value: &str) -> bool {
    same(text(entry, "api_key"), value)
        || entry
            .get("extra_vars")
            .and_then(Value::as_array)
            .is_some_and(|vars| vars.iter().any(|v| same(text(v, "value"), value)))
}

/// What a new entry is called: the service, and what kind of secret when it is not a password.
fn entry_name(page: &Page, secret: Option<&Found>) -> String {
    let service = secret.and_then(|s| s.issuer.clone()).unwrap_or_else(|| {
        host_names(&page.site.host)
            .pop()
            .unwrap_or_else(|| page.site.host.clone())
    });
    match secret {
        Some(s) => format!("{service} {}", s.label),
        None => service,
    }
}

/// Entry names must stay unambiguous for references and lookups.
fn unused_name(all: &[Value], wanted: String) -> String {
    let taken = |n: &str| {
        all.iter()
            .any(|e| text(e, "provider").eq_ignore_ascii_case(n))
    };
    if !taken(&wanted) {
        return wanted;
    }
    (2..)
        .map(|i| format!("{wanted} {i}"))
        .find(|n| !taken(n))
        .expect("a finite vault leaves a number free")
}

/// Offers to attach an authenticator key to this site's own login.
fn offer_second_factor(
    vault: &Value,
    all: &[Value],
    page: &Page,
    typed: &str,
    user: &str,
) -> Outcome {
    let login = all
        .iter()
        .filter(|e| fillable(e) && offered(vault, e, page))
        .find(|e| user.is_empty() || username(e).eq_ignore_ascii_case(user));
    let same_key = |e: &Value| {
        vault_core::totp::parse_seed(typed)
            .is_ok_and(|seed| same(text(e, "totp_secret"), &seed.secret))
    };
    match login {
        Some(e) if !same_key(e) => {
            let mut v = card(e);
            v["ok"] = json!(true);
            v["action"] = json!("offer_totp");
            v["what"] = json!("2FA key");
            answer(v)
        }
        _ => answer(json!({ "ok": true, "action": "none" })),
    }
}

/// Stores the key on a login of this site, through the same reader `entry set --totp` uses.
fn save_second_factor(vault: &mut Value, page: &Page, id: &str, key: &str) -> Outcome {
    let all = entries(vault);
    if !by_id(&all, id).is_some_and(|e| fillable(e) && offered(vault, e, page)) {
        return refuse(
            "none",
            "Open this from the site whose login the key belongs to",
        );
    }
    let Some(entry) = entries_mut(vault).iter_mut().find(|e| text(e, "id") == id) else {
        return refuse("none", "That entry is gone");
    };
    let fields = crate::entries::EntryFields {
        totp: Some(key.to_string()),
        ..Default::default()
    };
    if let Err(e) = fields.apply_totp(entry) {
        return refuse("invalid", &e.message);
    }
    Outcome {
        reply: json!({ "ok": true, "name": text(entry, "provider") }),
        changed: true,
        released: None,
    }
}

fn op_save(vault: &mut Value, page: &Page, req: &Value) -> Outcome {
    let password = text(req, "password");
    let user = text(req, "username");
    let id = text(req, "id");
    if password.is_empty() {
        return refuse("invalid", "There is no password to save");
    }
    if lookalike(vault, page).is_some() {
        return refuse("lookalike", "Refusing to save a look-alike page");
    }
    let words = cues(req.get("field").unwrap_or(&Value::Null), "near");
    if detect(password, &words).is_some_and(|s| s.secret_type == SECOND_FACTOR) {
        return save_second_factor(vault, page, id, password);
    }
    if !id.is_empty() {
        let all = entries(vault);
        // Only an entry of this page's own may be overwritten from it, never a borrowed one.
        let allowed = by_id(&all, id)
            .is_some_and(|e| (fillable(e) || key_like(e)) && offered(vault, e, page));
        if !allowed {
            return refuse("none", "That entry cannot be changed from this page");
        }
        let Some(entry) = entries_mut(vault).iter_mut().find(|e| text(e, "id") == id) else {
            return refuse("none", "That entry is gone");
        };
        entry["api_key"] = json!(password);
        // Where else this password was given out: those copies are now stale.
        let also: Vec<String> = shared_with(entry)
            .map(|s| text(s, "origin").to_string())
            .filter(|o| *o != page.origin)
            .collect();
        return Outcome {
            reply: json!({ "ok": true, "name": text(entry, "provider"), "also_update": also }),
            changed: true,
            released: None,
        };
    }
    let field = req.get("field").cloned().unwrap_or(Value::Null);
    // Decided here again: the extension does not get to say what type a value is.
    let secret = detect(password, &cues(&field, "near"));
    let name = match text(req, "name").trim() {
        "" => unused_name(&entries(vault), entry_name(page, secret.as_ref())),
        n => unused_name(&entries(vault), n.chars().take(64).collect()),
    };
    let mut entry = json!({
        "id": vault_core::new_uuid(),
        "provider": name,
        "secretType": secret.as_ref().map_or("password", |s| s.secret_type),
        "api_key": password,
        "projectIds": ["Universal"],
        "created_at": vault_core::iso_now(),
    });
    // Another service's key typed here is used by this page, not owned by it.
    let issued_elsewhere = secret
        .as_ref()
        .and_then(|s| s.issuer.as_deref())
        .is_some_and(|i| !page.names.contains(&squash(i)));
    if issued_elsewhere {
        share(&mut entry, &page.origin, text(&field, "hint"));
    } else {
        match sites::site_value(&page.origin, Some("web"), None, "", "learned") {
            Ok(site) => entry["sites"] = json!([site]),
            Err(e) => return refuse("invalid", &e),
        }
    }
    if !user.is_empty() && secret.is_none() {
        entry["username"] = json!(user);
    }
    entries_mut(vault).push(entry);
    Outcome {
        reply: json!({ "ok": true, "name": name }),
        changed: true,
        released: None,
    }
}

/// "Yes, that site holds this password": after the person typed it there themselves.
fn op_share(vault: &mut Value, page: &Page, req: &Value) -> Outcome {
    let id = text(req, "id");
    let hint = req.get("field").map(|f| text(f, "hint")).unwrap_or("");
    let forget = req.get("forget").and_then(Value::as_bool) == Some(true);
    let Some(entry) = entries_mut(vault).iter_mut().find(|e| text(e, "id") == id) else {
        return refuse("none", "No such entry");
    };
    let changed = if forget {
        unshare(entry, &page.origin)
    } else {
        (fillable(entry) || key_like(entry)) && share(entry, &page.origin, hint)
    };
    Outcome {
        reply: json!({ "ok": true }),
        changed,
        released: None,
    }
}

fn op_generate(req: &Value) -> Outcome {
    let length = req
        .get("length")
        .and_then(Value::as_u64)
        .unwrap_or(20)
        .clamp(8, 128) as usize;
    let opts = crate::gen::PwOpts {
        length,
        upper: true,
        lower: true,
        digits: true,
        symbols: req.get("symbols").and_then(Value::as_bool) != Some(false),
        no_ambiguous: true,
    };
    match crate::gen::password(&opts, &vault_core::entropy::Source::Os) {
        Ok((value, _)) => answer(json!({ "ok": true, "value": value })),
        Err(e) => refuse("invalid", &e.message),
    }
}

/// May this entry be listed and copied from the popup: anything with a value of its own, unless
/// the person kept it out of the browser.
fn listed(entry: &Value) -> bool {
    entry.get("browser_fill").and_then(Value::as_bool) != Some(false)
        && !text(entry, "api_key").is_empty()
}

const MAX_RESULTS: usize = 20;

/// Entries whose name, username, type or site contains every word typed. Names only; the ones for
/// this site come first.
/// What is wrong with a stored password, in words for the popup. Never says which other entry.
fn health(all: &[Value], entry: &Value) -> Option<String> {
    let password = text(entry, "api_key");
    if text(entry, "secretType") != "password" {
        return None;
    }
    let reused = all
        .iter()
        .filter(|o| text(o, "id") != text(entry, "id") && same(text(o, "api_key"), password))
        .count();
    if reused > 0 {
        return Some(format!("Same password as {reused} other"));
    }
    (password.chars().count() < 10).then(|| "Short password".to_string())
}

fn op_search(vault: &Value, req: &Value) -> Outcome {
    let query = text(req, "query").to_lowercase();
    let page = page(req);
    // The popup's item list asks for everything; a plain empty search stays this site only.
    let everything = req.get("all").and_then(Value::as_bool) == Some(true);
    let all = entries(vault);
    let mut hits: Vec<(bool, &Value)> = all
        .iter()
        .filter(|e| listed(e))
        .filter(|e| {
            let sites: Vec<String> = sites::entry_sites(e)
                .into_iter()
                .map(|s| s.site.host)
                .collect();
            let about = format!(
                "{} {} {} {}",
                text(e, "provider"),
                username(e),
                text(e, "secretType"),
                sites.join(" ")
            )
            .to_lowercase();
            query.split_whitespace().all(|word| about.contains(word))
        })
        .map(|e| (page.as_ref().is_some_and(|p| offered(vault, e, p)), e))
        // With nothing typed, only what belongs to this site is shown.
        .filter(|(here, _)| *here || everything || !query.trim().is_empty())
        .collect();
    hits.sort_by_key(|(here, e)| (!here, text(e, "provider").to_lowercase()));
    let cards: Vec<Value> = hits
        .into_iter()
        .take(MAX_RESULTS)
        .map(|(here, e)| {
            let mut v = card(e);
            v["here"] = json!(here);
            v["warning"] = json!(health(&all, e));
            v["type"] = json!(text(e, "secretType"));
            v["has_totp"] = json!(totp_seed(&all, e).is_some());
            v
        })
        .collect();
    answer(json!({ "ok": true, "entries": cards }))
}

/// The value the person asked to copy. The host puts it on the clipboard and drops it from the
/// answer.
fn op_copy(vault: &Value, req: &Value) -> Outcome {
    let all = entries(vault);
    let Some(entry) = by_id(&all, text(req, "id")).filter(|e| listed(e)) else {
        return refuse("none", "Nothing to copy");
    };
    let value = match text(req, "want") {
        "password" => text(entry, "api_key").to_string(),
        "username" => username(entry).to_string(),
        "otp" => match totp_seed(&all, entry).map(|seed| crate::totp_cmd::live_of(&seed)) {
            Some(Ok(code)) => code,
            Some(Err(e)) => return refuse("invalid", &e),
            None => String::new(),
        },
        _ => String::new(),
    };
    if value.is_empty() {
        return refuse("none", "Nothing to copy");
    }
    Outcome {
        released: Some(value.clone()),
        reply: json!({ "ok": true, "value": value }),
        changed: false,
    }
}

/// The ops this module answers; the host sends the rest to the paste guard.
pub const OPS: [&str; 8] = [
    "classify",
    "fill",
    "submitted",
    "save",
    "share",
    "generate",
    "search",
    "copy",
];

/// Answers one request against `vault`. When `changed` is set the caller saves the vault before
/// sending the reply.
pub fn handle(vault: &mut Value, req: &Value) -> Outcome {
    let op = text(req, "op");
    // These do not depend on a page: the popup opens on any tab.
    match op {
        "generate" => return op_generate(req),
        "search" => return op_search(vault, req),
        "copy" => return op_copy(vault, req),
        _ => {}
    }
    let Some(page) = page(req) else {
        return refuse("invalid", "Not a web page");
    };
    match op {
        "classify" => op_classify(vault, &page, req),
        "fill" => op_fill(vault, &page, req),
        "submitted" => op_submitted(vault, &page, req),
        "save" => op_save(vault, &page, req),
        "share" => op_share(vault, &page, req),
        _ => refuse("invalid", "unknown op"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Built at run time: a literal in a password position is flagged by scanners.
    fn pw(tag: &str) -> String {
        format!("{tag}-{}", "x".repeat(12))
    }

    fn vault() -> Value {
        json!({ "api_keys": [
            { "id": "fm", "provider": "Last.fm", "secretType": "password", "api_key": pw("fm"),
              "username": "joy", "api_url": "https://www.last.fm" },
            { "id": "ml", "provider": "MediaLedger", "secretType": "password", "api_key": pw("ml"),
              "username": "joy@example.org", "totp_secret": "JBSWY3DPEHPK3PXP",
              "sites": [{ "url": "https://medialedger.example" }] },
            { "id": "key", "provider": "Simkl", "secretType": "api_key", "api_key": pw("key") },
            { "id": "pp", "provider": "PayPal", "secretType": "password", "api_key": pw("pp"),
              "sites": [{ "url": "https://paypal.com" }] },
        ] })
    }

    const ML: &str = "https://medialedger.example";

    fn field(near: &str, hint: &str) -> Value {
        json!({ "fid": 1, "near": [near], "hint": hint })
    }

    fn run(v: &mut Value, mut req: Value, origin: &str) -> Outcome {
        req["origin"] = json!(origin);
        handle(v, &req)
    }

    fn classified(v: &mut Value, origin: &str, f: Value) -> Value {
        run(v, json!({ "op": "classify", "fields": [f] }), origin).reply["fields"][0].clone()
    }

    #[test]
    fn a_field_naming_another_service_is_offered_that_service_and_not_the_page() {
        let mut v = vault();
        for label in [
            "Last.fm password",
            "lastfm_password",
            "lastFmPassword",
            "Your Last.fm account",
        ] {
            let c = classified(&mut v, ML, field(label, "x"));
            assert_eq!(c["kind"], "borrowed", "{label}");
            assert_eq!(c["candidates"][0]["id"], "fm", "{label}");
            assert_eq!(c["candidates"].as_array().unwrap().len(), 1, "{label}");
        }
        let own = classified(&mut v, ML, field("Password", "password"));
        assert_eq!(own["kind"], "own");
        assert_eq!(own["candidates"][0]["id"], "ml");
        // The page's own name is not a borrowed one, and words that merely contain a name are not it.
        assert_eq!(
            classified(&mut v, ML, field("MediaLedger password", "p"))["kind"],
            "own"
        );
        assert_eq!(
            classified(&mut v, ML, field("Blast from the past", "p"))["kind"],
            "own"
        );
    }

    #[test]
    fn the_heading_of_the_form_counts_when_the_field_says_nothing() {
        let mut v = vault();
        let f =
            json!({ "fid": 1, "near": ["Password"], "context": ["Connect Last.fm"], "hint": "p" });
        assert_eq!(classified(&mut v, ML, f)["kind"], "borrowed");
    }

    #[test]
    fn a_typed_key_is_saved_with_its_kind_and_then_offered_back() {
        let mut v = vault();
        let key = "a1b2c3d4".repeat(4);
        let f = json!({ "fid": 1, "near": ["API key"], "hint": "api_key" });
        let req = json!({ "op": "submitted", "password": key, "field": f, "secret": true });
        let asked = run(&mut v, req.clone(), ML);
        assert_eq!(asked.reply["action"], "offer_save");
        assert_eq!(asked.reply["what"], "API key");
        let saved = run(
            &mut v,
            json!({ "op": "save", "password": key, "field": f }),
            ML,
        );
        assert!(saved.changed);
        let entry = v["api_keys"].as_array().unwrap().last().unwrap().clone();
        assert_eq!(entry["secretType"], "api_key");
        assert_eq!(run(&mut v, req, ML).reply["action"], "none");
        let kinds = classified(&mut v, ML, f);
        assert_eq!(kinds["kind"], "own");
        assert_eq!(kinds["candidates"][0]["id"], entry["id"]);
    }

    #[test]
    fn ordinary_text_in_a_plain_box_is_never_offered() {
        let mut v = vault();
        let req = json!({ "op": "submitted", "password": "a1b2c3d4".repeat(4), "secret": true,
            "field": { "near": ["Search"] } });
        assert_eq!(run(&mut v, req, ML).reply["action"], "none");
    }

    #[test]
    fn a_borrowing_page_can_never_overwrite_the_lender() {
        let mut v = vault();
        let r = run(
            &mut v,
            json!({ "op": "save", "id": "fm", "password": pw("typo"), "field": field("Last.fm password", "h") }),
            ML,
        );
        assert_eq!(r.reply["error"], "none");
        assert_eq!(v["api_keys"][0]["api_key"], pw("fm"));
    }

    #[test]
    fn a_sign_in_with_button_does_not_make_the_password_box_theirs() {
        let mut v = vault();
        let f = json!({ "fid": 1, "near": ["Password"], "context": ["Sign in with Last.fm"], "hint": "p" });
        assert_eq!(classified(&mut v, ML, f)["kind"], "own");
    }

    #[test]
    fn an_email_box_gets_the_email_and_either_name_recognises_the_account() {
        let mut v = vault();
        v["api_keys"][1]["email"] = json!("joy@mail.example");
        let got = run(
            &mut v,
            json!({ "op": "fill", "id": "ml", "want": "email", "field": field("Email", "e") }),
            ML,
        );
        assert_eq!(got.reply["value"], "joy@mail.example");
        let same = run(
            &mut v,
            json!({ "op": "submitted", "username": "joy@mail.example", "password": pw("ml"),
                "field": field("Password", "p") }),
            ML,
        );
        assert_eq!(same.reply["action"], "none");
    }

    #[test]
    fn search_lists_names_only_and_puts_this_site_first() {
        let mut v = vault();
        let found = run(&mut v, json!({ "op": "search", "query": "" }), ML).reply;
        assert_eq!(found["entries"].as_array().unwrap().len(), 1);
        assert_eq!(found["entries"][0]["id"], "ml");
        let typed = run(&mut v, json!({ "op": "search", "query": "last joy" }), ML).reply;
        assert_eq!(typed["entries"][0]["id"], "fm");
        assert!(!typed.to_string().contains(&pw("fm")));
        v["api_keys"][0]["browser_fill"] = json!(false);
        let hidden = run(&mut v, json!({ "op": "search", "query": "last" }), ML).reply;
        assert!(hidden["entries"].as_array().unwrap().is_empty());
        let refused = run(
            &mut v,
            json!({ "op": "copy", "id": "fm", "want": "password" }),
            ML,
        );
        assert_eq!(refused.reply["error"], "none");
        let copied = run(
            &mut v,
            json!({ "op": "copy", "id": "key", "want": "password" }),
            ML,
        );
        assert_eq!(copied.released, Some(pw("key")));
        let code = run(
            &mut v,
            json!({ "op": "copy", "id": "ml", "want": "otp" }),
            ML,
        );
        assert_eq!(code.reply["value"].as_str().unwrap().len(), 6);
    }

    #[test]
    fn a_setup_key_is_attached_to_this_sites_login_and_nowhere_else() {
        let mut v = vault();
        v["api_keys"][1]
            .as_object_mut()
            .unwrap()
            .remove("totp_secret");
        let key = "JBSWY3DP".repeat(4);
        let f = json!({ "near": ["Authenticator setup key"] });
        let req = json!({ "op": "submitted", "password": key, "secret": true, "field": f });
        assert_eq!(run(&mut v, req.clone(), ML).reply["action"], "offer_totp");
        let elsewhere = json!({ "op": "save", "id": "fm", "password": key, "field": f });
        assert_eq!(run(&mut v, elsewhere, ML).reply["error"], "none");
        let save = json!({ "op": "save", "id": "ml", "password": key, "field": f });
        assert!(run(&mut v, save, ML).changed);
        assert_eq!(v["api_keys"][1]["totp_secret"], key);
        assert_eq!(v["api_keys"][1]["api_key"], pw("ml"));
        assert_eq!(run(&mut v, req, ML).reply["action"], "none");
    }

    #[test]
    fn a_reused_or_short_password_is_flagged_in_search() {
        let mut v = vault();
        let same_as_ml = v["api_keys"][1]["api_key"].clone();
        v["api_keys"][0]["api_key"] = same_as_ml;
        v["api_keys"][3]["api_key"] = json!("ab".repeat(3));
        let warned = |v: &mut Value, q: &str| {
            run(v, json!({ "op": "search", "query": q }), ML).reply["entries"][0]["warning"].clone()
        };
        assert_eq!(warned(&mut v, "last"), "Same password as 1 other");
        assert_eq!(warned(&mut v, "paypal"), "Short password");
        assert_eq!(warned(&mut v, "simkl"), Value::Null);
    }

    #[test]
    fn lending_a_password_needs_a_yes_once_and_is_then_remembered() {
        let mut v = vault();
        let ask = json!({ "op": "fill", "id": "fm", "want": "password", "field": field("Last.fm password", "lfm") });
        let first = run(&mut v, ask.clone(), ML);
        assert!(first.reply["confirm"].as_str().unwrap().contains("Last.fm"));
        assert!(first.reply.get("value").is_none() && !first.changed);
        let mut yes = ask.clone();
        yes["confirmed"] = json!(true);
        let second = run(&mut v, yes, ML);
        assert_eq!(second.reply["value"], pw("fm"));
        assert!(second.changed);
        assert_eq!(v["api_keys"][0]["shared_with"][0]["origin"], ML);
        // Remembered: no question, even though the label no longer names the service.
        let third = run(
            &mut v,
            json!({ "op": "fill", "id": "fm", "want": "password", "field": field("Password", "lfm") }),
            ML,
        );
        assert_eq!(third.reply["value"], pw("fm"));
        // The page's own field stays its own.
        assert_eq!(
            classified(&mut v, ML, field("Password", "password"))["kind"],
            "own"
        );
    }

    #[test]
    fn a_second_factor_is_never_lent() {
        let mut v = vault();
        v["api_keys"][0]["totp_secret"] = json!("JBSWY3DPEHPK3PXP");
        let r = run(
            &mut v,
            json!({ "op": "fill", "id": "fm", "want": "otp", "confirmed": true, "field": field("Last.fm code", "c") }),
            ML,
        );
        assert_eq!(r.reply["ok"], false);
        let own = run(
            &mut v,
            json!({ "op": "fill", "id": "ml", "want": "otp", "field": field("Code", "c") }),
            ML,
        );
        assert_eq!(own.reply["value"].as_str().unwrap().len(), 6);
    }

    #[test]
    fn a_page_cannot_get_what_it_was_not_offered() {
        let mut v = vault();
        for (id, origin) in [
            ("fm", ML),
            ("key", ML),
            ("nope", ML),
            ("ml", "https://evil.example"),
        ] {
            let r = run(
                &mut v,
                json!({ "op": "fill", "id": id, "want": "password", "confirmed": true, "field": field("Password", "p") }),
                origin,
            );
            assert_eq!(r.reply["error"], "none", "{id} {origin}");
        }
        let plain = run(
            &mut v,
            json!({ "op": "fill", "id": "pp", "want": "password", "field": field("Password", "p") }),
            "http://paypal.com",
        );
        assert_eq!(plain.reply["error"], "insecure");
    }

    #[test]
    fn a_lookalike_is_refused_even_when_it_names_the_service() {
        let mut v = vault();
        for origin in ["https://paypa1.com", "https://paypal-login.com"] {
            let r = run(&mut v, json!({ "op": "classify", "fields": [] }), origin);
            assert_eq!(r.reply["lookalike_of"], "paypal.com", "{origin}");
            let f = run(
                &mut v,
                json!({ "op": "fill", "id": "pp", "want": "password", "confirmed": true, "field": field("PayPal password", "p") }),
                origin,
            );
            assert_eq!(f.reply["error"], "lookalike", "{origin}");
        }
        let fine = run(&mut v, json!({ "op": "classify", "fields": [] }), ML);
        assert_eq!(fine.reply["lookalike_of"], Value::Null);
    }

    #[test]
    fn typing_a_known_password_elsewhere_is_recognised() {
        let mut v = vault();
        let typed = |v: &mut Value, p: &str, label: &str, new: bool| {
            run(
                v,
                json!({ "op": "submitted", "username": "joy", "password": p, "new": new, "field": field(label, "h") }),
                "https://tracker.example",
            )
            .reply
        };
        assert_eq!(
            typed(&mut v, &pw("fm"), "Last.fm password", false)["action"],
            "offer_share"
        );
        assert_eq!(
            typed(&mut v, &pw("fm"), "Password", false)["action"],
            "offer_share"
        );
        assert_eq!(
            typed(&mut v, &pw("fm"), "Choose a password", true)["action"],
            "reuse_warning"
        );
        assert_eq!(
            typed(&mut v, &pw("zz"), "Last.fm password", false)["action"],
            "mismatch"
        );
        assert_eq!(
            typed(&mut v, &pw("zz"), "Password", false)["action"],
            "offer_save"
        );
        let answer = typed(&mut v, &pw("fm"), "Password", false).to_string();
        assert!(!answer.contains(&pw("fm")));
    }

    #[test]
    fn changing_a_password_lists_the_sites_that_hold_the_old_one() {
        let mut v = vault();
        run(
            &mut v,
            json!({ "op": "share", "id": "fm", "field": { "hint": "h" } }),
            ML,
        );
        let new = pw("rotated");
        let r = run(
            &mut v,
            json!({ "op": "save", "id": "fm", "password": new }),
            "https://www.last.fm",
        );
        assert!(r.changed);
        assert_eq!(r.reply["also_update"][0], ML);
        assert_eq!(v["api_keys"][0]["api_key"], new);
        // A page with no claim on an entry cannot overwrite it.
        let no = run(
            &mut v,
            json!({ "op": "save", "id": "pp", "password": pw("x") }),
            ML,
        );
        assert_eq!(no.reply["error"], "none");
        assert!(
            run(
                &mut v,
                json!({ "op": "share", "id": "fm", "forget": true }),
                ML
            )
            .changed
        );
        assert!(v["api_keys"][0].get("shared_with").is_none());
    }

    #[test]
    fn a_new_login_is_saved_with_its_site() {
        let mut v = vault();
        let r = run(
            &mut v,
            json!({ "op": "save", "username": "joy", "password": pw("n") }),
            "https://www.newsite.com/signup",
        );
        assert!(r.changed);
        assert_eq!(r.reply["name"], "newsite");
        let e = v["api_keys"].as_array().unwrap().last().unwrap().clone();
        assert_eq!(e["sites"][0]["url"], "https://www.newsite.com");
    }

    #[test]
    fn generate_needs_no_page_and_other_ops_do() {
        let mut v = vault();
        assert_eq!(
            handle(&mut v, &json!({ "op": "generate", "length": 24 })).reply["value"]
                .as_str()
                .unwrap()
                .len(),
            24
        );
        assert_eq!(
            handle(&mut v, &json!({ "op": "classify" })).reply["error"],
            "invalid"
        );
        assert_eq!(
            run(&mut v, json!({ "op": "dump" }), ML).reply["error"],
            "invalid"
        );
    }

    #[test]
    fn one_edit_is_a_swap_an_insert_or_a_lookalike_glyph() {
        assert!(one_edit("paypa1", "paypal"));
        assert!(one_edit("paypall", "paypal"));
        assert!(one_edit("paypol", "paypal"));
        assert!(!one_edit("paypal", "paypal"));
        assert!(!one_edit("github", "gitlab"));
    }
}
