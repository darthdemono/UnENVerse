// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
//! R37: is what a person typed or copied on a page a secret worth keeping, and of what kind.
//! Passwords have their own path in [`crate::browser`]; this covers keys, tokens, webhooks,
//! calendar feed addresses, database addresses and private keys.

/// The type given to an authenticator key. No entry has it: the key is stored on a login.
pub const SECOND_FACTOR: &str = "totp";

/// What a value turned out to be.
pub struct Found {
    pub secret_type: &'static str,
    /// Words for the entry name and the question, such as `API key`.
    pub label: &'static str,
    /// Who issued it, when the prefix says so.
    pub issuer: Option<String>,
}

/// Field words that ask for a key. Matched against runs of words, so `api_key` is `apikey`.
const KEY_CUES: [&str; 11] = [
    "apikey",
    "apitoken",
    "apisecret",
    "accesstoken",
    "accesskey",
    "secretkey",
    "clientsecret",
    "signingsecret",
    "apppassword",
    "token",
    "secret",
];

/// Whether the field's own words ask for a key, token or secret address.
pub fn asks_for_key(said: &[String]) -> bool {
    let has = |w: &str| said.iter().any(|s| s == w);
    !has("csrf")
        && !has("captcha")
        && (KEY_CUES.iter().any(|c| has(c))
            || [
                "webhook",
                "webhookurl",
                "icalurl",
                "icsurl",
                "calendarurl",
                "databaseurl",
                "connectionstring",
                "privatekey",
            ]
            .iter()
            .any(|c| has(c)))
}

fn found(secret_type: &'static str, label: &'static str) -> Option<Found> {
    Some(Found {
        secret_type,
        label,
        issuer: None,
    })
}

/// A URL that is itself the credential, or carries one.
fn url_kind(value: &str, said: &[String]) -> Option<Found> {
    let (scheme, rest) = value.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let database = [
        "postgres",
        "postgresql",
        "mysql",
        "mariadb",
        "mongodb",
        "mongodb+srv",
        "redis",
        "rediss",
        "amqp",
        "amqps",
    ];
    if database.contains(&scheme.as_str()) {
        let password = authority
            .rsplit_once('@')
            .and_then(|(user, _)| user.split_once(':'))
            .is_some_and(|(_, p)| !p.is_empty());
        return password.then(|| found("connection_string", "database URL"))?;
    }
    if !matches!(scheme.as_str(), "http" | "https" | "webcal") {
        return None;
    }
    let path = path.to_ascii_lowercase();
    let file = path.split(['?', '#']).next().unwrap_or("");
    let calendar_cue = said.iter().any(|s| {
        matches!(
            s.as_str(),
            "ical" | "ics" | "calendar" | "icalurl" | "icsurl"
        )
    });
    // A public calendar file has a short address; a private feed has a long random part.
    let long_part = path.split(['/', '?', '=', '&', '.']).any(|p| p.len() >= 20);
    if (scheme == "webcal" || file.ends_with(".ics") || path.contains("/ical/"))
        && (long_part || calendar_cue)
    {
        return found("api_key", "calendar feed");
    }
    let host = authority.to_ascii_lowercase();
    let webhook = (host == "hooks.slack.com" && path.starts_with("services/"))
        || (host.ends_with("discord.com") && path.starts_with("api/webhooks/"))
        || (long_part && said.iter().any(|s| s == "webhook" || s == "webhookurl"));
    webhook.then(|| found("api_key", "webhook"))?
}

/// `said` is the field's own words as runs of words. Without a cue only a value whose shape
/// says what it is counts, so ordinary typing is never offered.
pub fn detect(value: &str, said: &[String]) -> Option<Found> {
    let value = value.trim();
    if value.len() < 8 || value.len() > 16 * 1024 {
        return None;
    }
    // The key a site shows when two-factor is switched on: it belongs to a login, not on its own.
    if value.starts_with("otpauth://") {
        return found(SECOND_FACTOR, "2FA key");
    }
    let enrolling = said.iter().any(|s| {
        matches!(
            s.as_str(),
            "totp" | "2fa" | "mfa" | "authenticator" | "setupkey" | "twofactor"
        )
    });
    let base32 = value.len() >= 16
        && value.len() <= 128
        && value
            .chars()
            .all(|c| c.is_ascii_alphabetic() || ('2'..='7').contains(&c));
    if enrolling && base32 {
        return found(SECOND_FACTOR, "2FA key");
    }
    if value.starts_with("-----BEGIN ") && value.contains("PRIVATE KEY-----") {
        return if value.starts_with("-----BEGIN OPENSSH") {
            found("ssh_key", "SSH key")
        } else {
            found("certificate", "private key")
        };
    }
    if value.chars().any(char::is_whitespace) {
        return None;
    }
    if value.contains("://") {
        return url_kind(value, said);
    }
    if value.len() >= 16 {
        if let Some((issuer, _)) = crate::enrich::issuer_of(value) {
            return Some(Found {
                secret_type: "api_key",
                label: "API key",
                issuer: Some(issuer),
            });
        }
    }
    if !asks_for_key(said) {
        return None;
    }
    if said.iter().any(|s| s == "clientsecret") {
        return found("api_key", "client secret");
    }
    if said.iter().any(|s| s == "token" || s.ends_with("token")) {
        return found("api_key", "token");
    }
    found("api_key", "API key")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(value: &str, said: &[&str]) -> Option<&'static str> {
        let said: Vec<String> = said.iter().map(|s| s.to_string()).collect();
        detect(value, &said).map(|f| f.label)
    }

    #[test]
    fn shapes_and_cues_decide_what_is_kept() {
        let long = "a1b2c3d4".repeat(4);
        let prefixed = format!("{}{long}", "ghp_");
        assert_eq!(kind(&prefixed, &[]), Some("API key"));
        assert_eq!(kind(&long, &["apikey"]), Some("API key"));
        assert_eq!(kind(&long, &["clientsecret"]), Some("client secret"));
        assert_eq!(kind(&long, &["accesstoken"]), Some("token"));
        assert_eq!(kind(&long, &[]), None);
        assert_eq!(kind(&long, &["csrf", "token"]), None);
        assert_eq!(kind("short", &["apikey"]), None);
        assert_eq!(kind("two words here", &["apikey"]), None);
        let pem = |k: &str| format!("-----BEGIN {k}PRIVATE KEY-----\nAAAA\n");
        assert_eq!(kind(&pem("OPENSSH "), &[]), Some("SSH key"));
        assert_eq!(kind(&pem(""), &[]), Some("private key"));
    }

    #[test]
    fn an_authenticator_key_is_recognised_where_two_factor_is_being_set_up() {
        let key = "JBSWY3DP".repeat(4);
        assert_eq!(kind(&key, &["authenticator"]), Some("2FA key"));
        assert_eq!(
            kind(&format!("otpauth://totp/x?secret={key}"), &[]),
            Some("2FA key")
        );
        assert_eq!(kind(&key, &[]), None);
        assert_eq!(kind(&"abcd1890".repeat(4), &["2fa"]), None);
    }

    #[test]
    fn only_addresses_that_hold_a_credential_count() {
        let long = "a1b2c3d4".repeat(4);
        let db = format!("postgres://app:{long}@db.lan/app");
        assert_eq!(kind(&db, &[]), Some("database URL"));
        assert_eq!(kind("postgres://db.lan/app", &[]), None);
        let feed = format!("https://cal.example/private-{long}/basic.ics");
        assert_eq!(kind(&feed, &[]), Some("calendar feed"));
        assert_eq!(
            kind("webcal://x.example/a.ics", &["calendar"]),
            Some("calendar feed")
        );
        assert_eq!(kind("https://x.example/holidays.ics", &[]), None);
        let hook = format!("https://hooks.slack.com/services/{long}");
        assert_eq!(kind(&hook, &[]), Some("webhook"));
        let other = format!("https://x.example/hook/{long}");
        assert_eq!(kind(&other, &["webhookurl"]), Some("webhook"));
        assert_eq!(kind(&other, &[]), None);
        assert_eq!(kind("ftp://x.example/file", &[]), None);
    }
}
