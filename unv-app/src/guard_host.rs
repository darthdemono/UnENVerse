// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
//! `unv guard host` (R35 slice 3): the local half of the browser paste guard.
//!
//! A browser extension cannot read the vault and must not hold a secret, so it asks this process,
//! which the browser starts itself, using the browser's native-messaging protocol over stdin and
//! stdout: each message is a 4-byte length in native byte order followed by that many bytes of
//! JSON. There is no socket and no network code; the only things that can talk to the host are the
//! browser that spawned it and, through the host manifest's allow-list, one named extension.
//!
//! A request is `{"op":"check","text":"…"}` or `{"op":"ping"}`. The answer to a check names the
//! entries found and nothing else, so a value, a hash and a fingerprint never travel back to the
//! page, and the text is matched in this process and dropped.

use crate::guard_cmd::summarise;
use serde_json::{json, Value};
use std::io::{Read, Write};

/// The most text one request may carry. A paste is a few kilobytes; this stops a page from
/// making the host buffer without limit.
pub const MAX_TEXT: usize = 1024 * 1024;
/// The browser refuses a message from a host larger than this, so answers stay far below it.
pub const MAX_FRAME: usize = MAX_TEXT + 4096;

/// Reads one length-prefixed message, or `None` at a clean end of input (the browser closed the
/// pipe). A length above `max` is an error and nothing is read.
pub fn read_frame<R: Read>(r: &mut R, max: usize) -> std::io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let n = u32::from_ne_bytes(len) as usize;
    if n > max {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("message of {n} bytes is over the {max} byte limit"),
        ));
    }
    let mut body = vec![0u8; n];
    r.read_exact(&mut body)?;
    Ok(Some(body))
}

pub fn write_frame<W: Write>(w: &mut W, body: &[u8]) -> std::io::Result<()> {
    let n = u32::try_from(body.len())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "message too long"))?;
    w.write_all(&n.to_ne_bytes())?;
    w.write_all(body)?;
    w.flush()
}

/// The answer to one request. `vault` is `Err` with a short reason when the vault cannot be read
/// (locked), so the page is told "unavailable" instead of being given a false "clean".
pub fn handle(request: &[u8], vault: Result<&Value, &str>) -> Value {
    let Ok(msg) = serde_json::from_slice::<Value>(request) else {
        return json!({ "ok": false, "error": "invalid", "message": "the request is not JSON" });
    };
    match msg.get("op").and_then(Value::as_str) {
        Some("ping") => json!({ "ok": true, "host": "unv-guard/1", "unlocked": vault.is_ok() }),
        Some("check") => {
            let Some(text) = msg.get("text").and_then(Value::as_str) else {
                return json!({ "ok": false, "error": "invalid", "message": "check needs text" });
            };
            if text.len() > MAX_TEXT {
                return json!({ "ok": false, "error": "too_long", "message": "the text is too long" });
            }
            match vault {
                Ok(v) => {
                    let mut s = summarise(text, v);
                    s["ok"] = json!(true);
                    s["spans"] = json!(crate::guard_cmd::spans(text, v));
                    s
                }
                Err(why) => json!({ "ok": false, "error": "unavailable", "message": why }),
            }
        }
        _ => json!({ "ok": false, "error": "invalid", "message": "unknown op" }),
    }
}

/// Serves requests until the input closes. `vault` is asked for the current vault on every
/// request, so an entry added a minute ago is matched and a vault that locked meanwhile is
/// reported as such.
pub fn serve<R: Read, W: Write>(
    r: &mut R,
    w: &mut W,
    mut vault: impl FnMut() -> Result<Value, String>,
) -> std::io::Result<()> {
    while let Some(req) = read_frame(r, MAX_FRAME)? {
        let current = vault();
        let answer = handle(&req, current.as_ref().map_err(String::as_str));
        write_frame(w, answer.to_string().as_bytes())?;
    }
    Ok(())
}

fn request_op(request: &[u8]) -> Option<Value> {
    serde_json::from_slice::<Value>(request).ok()
}

/// One request against an open vault: a browser op (R37) or a paste check. The boolean says the
/// vault was changed and the caller must save it before sending the answer.
pub fn dispatch(request: &[u8], vault: &mut Value) -> (Value, bool) {
    let msg = request_op(request).unwrap_or(Value::Null);
    let op = msg.get("op").and_then(Value::as_str).unwrap_or("");
    if !crate::browser::OPS.contains(&op) {
        return (handle(request, Ok(vault)), false);
    }
    let out = crate::browser::handle(vault, &msg);
    if let Some(value) = &out.released {
        crate::matlog::remember(vault, "browser");
        let origin = msg.get("origin").and_then(Value::as_str).unwrap_or("");
        crate::matlog::note("browser_fill", origin, value);
    }
    let reply = if op == "copy" {
        deliver_copy(out.reply, copy_for_a_while)
    } else {
        out.reply
    };
    (reply, out.changed)
}

/// How long a copied secret stays on the clipboard.
const COPY_SECONDS: u64 = 30;

/// Copies, then clears if nothing else was copied meanwhile. The timer lives in this process, which
/// the browser keeps running while the extension is connected.
fn copy_for_a_while(text: &str) -> bool {
    static CLEARER: std::sync::OnceLock<crate::clipboard::Clearer> = std::sync::OnceLock::new();
    let done = crate::clipboard::put(text);
    if done {
        CLEARER
            .get_or_init(crate::clipboard::Clearer::system)
            .schedule(
                text.to_string(),
                std::time::Duration::from_secs(COPY_SECONDS),
                |_| {},
            );
    }
    done
}

/// Takes the value out of a `copy` answer and puts it on the clipboard: the browser is told only
/// that it happened.
fn deliver_copy(mut reply: Value, put: impl FnOnce(&str) -> bool) -> Value {
    let Some(value) = reply.as_object_mut().and_then(|o| o.remove("value")) else {
        return reply;
    };
    if put(value.as_str().unwrap_or("")) {
        reply["clears_in"] = json!(COPY_SECONDS);
        reply
    } else {
        json!({ "ok": false, "error": "clipboard", "message": "Could not reach the clipboard" })
    }
}

// ── Which vault ──────────────────────────────────────────────────────────────

/// A server address the popup may send a password to: https, or http to this computer only.
fn server_url(raw: &str) -> Result<String, &'static str> {
    const WANT: &str = "Type the server address, such as https://vault.example.com";
    let typed = raw.trim().trim_end_matches('/');
    let url = reqwest::Url::parse(typed).map_err(|_| WANT)?;
    let host = url.host_str().ok_or(WANT)?;
    let local = host == "localhost"
        || host == "[::1]"
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|a| a.is_loopback());
    if !url.username().is_empty() || url.password().is_some() {
        return Err("Leave the name and password out of the address");
    }
    match url.scheme() {
        "https" => Ok(typed.to_string()),
        "http" if local => Ok(typed.to_string()),
        "http" => Err("Use https: a password must not cross the network unencrypted"),
        _ => Err(WANT),
    }
}

/// The server in use: what the popup chose, else what the wrapper was installed with.
fn chosen_server(fallback: Option<&str>) -> Option<String> {
    match crate::session::browser_choice() {
        Some(choice) => Some(choice).filter(|c| !c.is_empty()),
        None => fallback.map(str::to_string),
    }
}

/// The current vault and the ones that can be picked. No token is ever included.
fn vault_status(current: Option<&str>, fallback: Option<&str>) -> Value {
    let mut urls: Vec<String> = crate::session::list_all()
        .as_object()
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();
    urls.extend(current.into_iter().chain(fallback).map(str::to_string));
    urls.sort();
    urls.dedup();
    let servers: Vec<Value> = urls
        .iter()
        .map(|u| json!({ "url": u, "signed_in": crate::session::load(u, None).is_some() }))
        .collect();
    json!({ "ok": true, "server": current.unwrap_or(""), "servers": servers })
}

/// Signs in and caches the session exactly as `unv login` does. The password is used once here
/// and never written anywhere.
fn sign_in(
    server: &str,
    user: &str,
    password: &str,
    totp: Option<&str>,
) -> crate::error::CliResult {
    crate::tls::use_remembered(crate::session::fingerprint(server).as_deref());
    let remote = if user.is_empty() {
        crate::access::RemoteClient::connect(server, password)?
    } else {
        crate::access::RemoteClient::connect_as_user(server, user, password, totp)?
    };
    let subject = if user.is_empty() {
        crate::session::OWNER_SUBJECT
    } else {
        user
    };
    crate::session::save(server, &remote.token, subject)
}

/// The popup's vault picker: `vault`, `vault_use` and `vault_signout`. `None` for any other op.
fn vault_op(msg: &Value, fallback: Option<&str>) -> Option<Value> {
    let field = |k: &str| msg.get(k).and_then(Value::as_str).unwrap_or_default();
    let refuse =
        |code: &str, message: &str| json!({ "ok": false, "error": code, "message": message });
    let current = chosen_server(fallback);
    let choose = |server: &str| match crate::session::set_browser_choice(server) {
        Ok(()) => vault_status(Some(server).filter(|s| !s.is_empty()), fallback),
        Err(e) => refuse("save", &e.message),
    };
    Some(match field("op") {
        "vault" => vault_status(current.as_deref(), fallback),
        "vault_use" if field("server").is_empty() => choose(""),
        "vault_use" => {
            // A server signed in from a terminal is taken as it was written there.
            let asked = field("server");
            let server = match crate::session::load(asked, None) {
                Some(_) => asked.to_string(),
                None => match server_url(asked) {
                    Ok(s) => s,
                    Err(why) => return Some(refuse("invalid", why)),
                },
            };
            let password = field("password");
            if !password.is_empty() {
                let totp = Some(field("totp")).filter(|t| !t.is_empty());
                if let Err(e) = sign_in(&server, field("user").trim(), password, totp) {
                    return Some(refuse("signin", &e.message));
                }
            } else if crate::session::load(&server, None).is_none() {
                return Some(refuse("signin", "Type the password to sign in"));
            }
            choose(&server)
        }
        "vault_signout" => match current.as_deref() {
            Some(server) => match crate::session::clear(server, None) {
                Ok(()) => vault_status(Some(server), fallback),
                Err(e) => refuse("save", &e.message),
            },
            None => refuse("invalid", "This computer has no sign-in to remove"),
        },
        _ => return None,
    })
}

/// Says on a page classification which vault answered, for the popup to show.
fn name_vault(mut reply: Value, server: Option<&str>) -> Value {
    if reply.get("fields").is_some() {
        reply["vault"] = json!(server.unwrap_or("this computer"));
    }
    reply
}

/// Runs the host on this process's stdin and stdout until the browser closes the pipe.
///
/// The popup may choose another vault at any time; `fallback` is only the installed default.
/// With a server every request goes there. Without one it goes to the unlocked desktop when
/// that allows the browser (it is then the only holder of the key), and otherwise to `open`,
/// which works with a cached session or `UNV_PASSWORD`. `open` runs again for every request, so
/// a lock is noticed at once.
pub fn run(
    fallback: Option<&str>,
    mut open: impl FnMut(Option<&str>) -> crate::error::CliResult<crate::access::Access>,
) -> crate::error::CliResult {
    let io = |e: std::io::Error| crate::error::CliError::from(e.to_string());
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let (mut r, mut w) = (stdin.lock(), stdout.lock());
    while let Some(req) = read_frame(&mut r, MAX_FRAME).map_err(io)? {
        let msg = request_op(&req).unwrap_or(Value::Null);
        if let Some(reply) = vault_op(&msg, fallback) {
            write_frame(&mut w, reply.to_string().as_bytes()).map_err(io)?;
            continue;
        }
        let chosen = chosen_server(fallback);
        let server = chosen.as_deref();
        if let Some(s) = server {
            crate::tls::use_remembered(crate::session::fingerprint(s).as_deref());
        }
        // The desktop holds the local vault, which is not the one a server user means.
        let relayed = if server.is_none() {
            crate::bridge::relay(&req)
        } else {
            None
        };
        let reply = match relayed {
            Some(reply) => reply,
            None => match open(server).and_then(|a| a.load_vault().map(|v| (a, v))) {
                Ok((access, mut vault)) => {
                    let (reply, changed) = dispatch(&req, &mut vault);
                    match changed.then(|| access.save(&vault)) {
                        Some(Err(e)) => {
                            json!({ "ok": false, "error": "save", "message": e.message })
                        }
                        _ => name_vault(reply, server),
                    }
                }
                Err(e) => json!({ "ok": false, "error": "unavailable", "message": e.message }),
            },
        };
        write_frame(&mut w, reply.to_string().as_bytes()).map_err(io)?;
    }
    Ok(())
}

/// The name browsers know the host by. It appears in the extension and in the host manifest.
pub const HOST_NAME: &str = "io.unenverse.guard";
/// The Firefox add-on id the host manifest allows.
pub const FIREFOX_ID: &str = "guard@unenverse.io";

/// Single-quotes a path for a POSIX shell.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The wrapper a browser starts. A browser runs the manifest's `path` with no chosen arguments,
/// so the wrapper is what says `guard host`. The browser's own arguments (the calling origin) are
/// dropped on purpose: the allow-list in the manifest already decided who may call.
///
/// A browser does not have the shell's `UNV_SERVER_URL`, so the server is written into the
/// wrapper. A password or token never is: the host uses the session `unv login` caches.
pub fn wrapper_script(unv: &str, server: Option<&str>) -> String {
    let server = server
        .map(|s| format!(" --server {}", sh_quote(s)))
        .unwrap_or_default();
    format!("#!/bin/sh\nexec {}{server} guard host\n", sh_quote(unv))
}

/// Where a browser looks for host manifests, relative to the home directory, on `os`
/// (`std::env::consts::OS`). `None` where this is not supported.
pub fn manifest_dir(browser: &str, os: &str) -> Option<std::path::PathBuf> {
    let rel = match (os, browser) {
        ("linux", "chrome") => ".config/google-chrome/NativeMessagingHosts",
        ("linux", "chromium") => ".config/chromium/NativeMessagingHosts",
        ("linux", "brave") => ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
        ("linux", "firefox") => ".mozilla/native-messaging-hosts",
        ("macos", "chrome") => "Library/Application Support/Google/Chrome/NativeMessagingHosts",
        ("macos", "chromium") => "Library/Application Support/Chromium/NativeMessagingHosts",
        ("macos", "brave") => {
            "Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts"
        }
        ("macos", "firefox") => "Library/Application Support/Mozilla/NativeMessagingHosts",
        _ => return None,
    };
    Some(std::path::PathBuf::from(rel))
}

/// The host manifest for `browser`. Chrome-family browsers allow one extension by origin, so they
/// need its id; Firefox allows the fixed add-on id.
pub fn host_manifest(
    browser: &str,
    wrapper: &str,
    extension_id: Option<&str>,
) -> Result<Value, String> {
    let mut m = json!({
        "name": HOST_NAME,
        "description": "UnENVerse paste guard: checks pasted text against the vault, locally",
        "path": wrapper,
        "type": "stdio",
    });
    if browser == "firefox" {
        m["allowed_extensions"] = json!([FIREFOX_ID]);
    } else {
        let id = extension_id
            .filter(|i| !i.is_empty() && i.chars().all(|c| c.is_ascii_lowercase()))
            .ok_or("Chrome, Chromium and Brave need --extension-id: the 32 lowercase letters shown on chrome://extensions")?;
        m["allowed_origins"] = json!([format!("chrome-extension://{id}/")]);
    }
    Ok(m)
}

/// `unv guard install-host`: writes the wrapper and the manifest where the browser looks.
pub fn install(
    browser: &str,
    extension_id: Option<&str>,
    server: Option<&str>,
) -> crate::error::CliResult {
    use crate::error::CliError;
    let os = std::env::consts::OS;
    let rel = manifest_dir(browser, os).ok_or_else(|| {
        CliError::invalid(format!(
            "installing the host for {browser} is not supported on {os}"
        ))
    })?;
    let home = dirs::home_dir().ok_or_else(|| CliError::from("Cannot find the home directory"))?;
    // nosemgrep: rust.lang.security.current-exe.current-exe (writes the path of the program the user is running into the user's own wrapper script; nothing is trusted or compared)
    let unv = std::env::current_exe()
        .map_err(|e| CliError::from(format!("Cannot find this program: {e}")))?;
    let data = dirs::data_dir()
        .ok_or_else(|| CliError::from("Cannot find the data directory"))?
        .join("io.unenverse");
    let wrapper = data.join("guard-host.sh");
    let manifest = host_manifest(browser, &wrapper.display().to_string(), extension_id)
        .map_err(CliError::invalid)?;
    let dir = home.join(rel);
    if crate::out::dry_run() {
        crate::out::ok(
            "guard.install_host",
            json!({ "dry_run": true, "wrapper": wrapper.display().to_string(), "manifest": dir.join(format!("{HOST_NAME}.json")).display().to_string() }),
            || {
                println!(
                    "would write {} and the manifest in {}",
                    wrapper.display(),
                    dir.display()
                )
            },
        );
        return Ok(());
    }
    std::fs::create_dir_all(&data).map_err(|e| CliError::from(e.to_string()))?;
    std::fs::write(&wrapper, wrapper_script(&unv.display().to_string(), server))
        .map_err(|e| CliError::from(format!("Cannot write {}: {e}", wrapper.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| CliError::from(e.to_string()))?;
    }
    std::fs::create_dir_all(&dir).map_err(|e| CliError::from(e.to_string()))?;
    let path = dir.join(format!("{HOST_NAME}.json"));
    std::fs::write(
        &path,
        serde_json::to_string_pretty(&manifest).unwrap_or_default(),
    )
    .map_err(|e| CliError::from(format!("Cannot write {}: {e}", path.display())))?;
    crate::out::ok(
        "guard.install_host",
        json!({ "wrapper": wrapper.display().to_string(), "manifest": path.display().to_string() }),
        || {
            println!(
                "Installed {}. Restart the browser, then use the extension.",
                path.display()
            )
        },
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn vault() -> Value {
        json!({ "api_keys": [
            { "id": "1", "provider": "GitHub", "api_key": "plain-token-with-no-known-prefix-9" }
        ] })
    }

    fn frame(v: &Value) -> Vec<u8> {
        let b = v.to_string().into_bytes();
        let mut out = (b.len() as u32).to_ne_bytes().to_vec();
        out.extend(b);
        out
    }

    #[test]
    fn a_password_is_only_sent_to_https_or_this_computer() {
        for ok in [
            "https://vault.example.com/",
            " http://localhost:8743 ",
            "http://127.0.0.1:1",
            "http://[::1]:2",
        ] {
            assert_eq!(server_url(ok).unwrap(), ok.trim().trim_end_matches('/'));
        }
        for bad in [
            "",
            "vault.example.com",
            "ftp://vault.example.com",
            "http://vault.example.com",
            "http://192.168.1.4",
            "http://localhost.evil.example",
            "https://me@vault.example.com",
        ] {
            assert!(server_url(bad).is_err(), "{bad}");
        }
    }

    fn answers(out: &[u8]) -> Vec<Value> {
        let mut c = Cursor::new(out.to_vec());
        let mut v = Vec::new();
        while let Some(b) = read_frame(&mut c, MAX_FRAME).unwrap() {
            v.push(serde_json::from_slice(&b).unwrap());
        }
        v
    }

    #[test]
    fn a_check_names_the_entry_and_never_the_value() {
        let mut input =
            frame(&json!({ "op": "check", "text": "x plain-token-with-no-known-prefix-9 y" }));
        input.extend(frame(&json!({ "op": "check", "text": "nothing here" })));
        let mut out = Vec::new();
        serve(&mut Cursor::new(input), &mut out, || Ok(vault())).unwrap();
        let a = answers(&out);
        assert_eq!(a.len(), 2);
        assert_eq!(a[0]["ok"], true);
        assert_eq!(a[0]["blocking"], 1);
        assert_eq!(a[0]["hits"][0]["entry"], "GitHub");
        assert_eq!(a[0]["spans"][0]["start"], 2);
        assert_eq!(a[0]["spans"][0]["ref"], "${GitHub}");
        assert!(!String::from_utf8_lossy(&out).contains("plain-token-with-no-known-prefix-9"));
        assert_eq!(a[1]["clean"], true);
    }

    #[test]
    fn a_locked_vault_is_unavailable_never_clean() {
        let mut out = Vec::new();
        serve(
            &mut Cursor::new(frame(&json!({ "op": "check", "text": "anything" }))),
            &mut out,
            || Err("locked".into()),
        )
        .unwrap();
        let a = answers(&out);
        assert_eq!(a[0]["ok"], false);
        assert_eq!(a[0]["error"], "unavailable");
        assert!(a[0].get("clean").is_none());
    }

    #[test]
    fn ping_reports_whether_the_vault_is_readable() {
        let v = vault();
        assert_eq!(handle(br#"{"op":"ping"}"#, Ok(&v))["unlocked"], true);
        assert_eq!(
            handle(br#"{"op":"ping"}"#, Err("locked"))["unlocked"],
            false
        );
    }

    #[test]
    fn bad_requests_get_a_clear_refusal() {
        let v = vault();
        for bad in [
            &b"not json"[..],
            br#"{"op":"dump"}"#,
            br#"{"op":"check"}"#,
            br#"[]"#,
        ] {
            let r = handle(bad, Ok(&v));
            assert_eq!(r["ok"], false, "{}", String::from_utf8_lossy(bad));
            assert_eq!(r["error"], "invalid");
        }
        let long = json!({ "op": "check", "text": "a".repeat(MAX_TEXT + 1) }).to_string();
        assert_eq!(handle(long.as_bytes(), Ok(&v))["error"], "too_long");
    }

    #[test]
    fn frames_over_the_limit_are_refused_without_reading_the_body_and_eof_is_clean() {
        let mut huge = ((MAX_FRAME + 1) as u32).to_ne_bytes().to_vec();
        huge.push(b'x');
        assert!(read_frame(&mut Cursor::new(huge), MAX_FRAME).is_err());
        assert!(read_frame(&mut Cursor::new(Vec::new()), MAX_FRAME)
            .unwrap()
            .is_none());
        // A short body behind an honest length is an error, not a partial message.
        let mut short = 10u32.to_ne_bytes().to_vec();
        short.extend_from_slice(b"abc");
        assert!(read_frame(&mut Cursor::new(short), MAX_FRAME).is_err());
    }

    #[test]
    fn a_vault_added_between_requests_is_matched_on_the_next_one() {
        let mut input = frame(&json!({ "op": "check", "text": "added-later-value-12345" }));
        input.extend(frame(
            &json!({ "op": "check", "text": "added-later-value-12345" }),
        ));
        let mut calls = 0;
        let mut out = Vec::new();
        serve(&mut Cursor::new(input), &mut out, || {
            calls += 1;
            Ok(if calls == 1 {
                json!({ "api_keys": [] })
            } else {
                json!({ "api_keys": [{ "id": "2", "provider": "New", "api_key": "added-later-value-12345" }] })
            })
        })
        .unwrap();
        let a = answers(&out);
        assert_eq!(a[0]["clean"], true);
        assert_eq!(a[1]["blocking"], 1);
    }

    #[test]
    fn the_wrapper_names_guard_host_and_quotes_the_path() {
        assert_eq!(
            wrapper_script("/opt/my tools/unv", None),
            "#!/bin/sh\nexec '/opt/my tools/unv' guard host\n"
        );
        assert_eq!(
            wrapper_script("/it's/unv", None),
            "#!/bin/sh\nexec '/it'\\''s/unv' guard host\n"
        );
    }

    #[test]
    fn each_browser_has_its_own_manifest_folder_and_unknown_ones_have_none() {
        assert!(manifest_dir("firefox", "linux")
            .unwrap()
            .starts_with(".mozilla"));
        for os in ["linux", "macos"] {
            assert!(manifest_dir("brave", os)
                .unwrap()
                .to_string_lossy()
                .contains("BraveSoftware"));
        }
        assert!(manifest_dir("chrome", "macos")
            .unwrap()
            .starts_with("Library"));
        assert!(manifest_dir("chrome", "windows").is_none());
        assert!(manifest_dir("opera", "linux").is_none());
    }

    #[test]
    fn a_copied_value_never_reaches_the_browser() {
        let held = std::cell::RefCell::new(String::new());
        let value = "a1".repeat(10);
        let reply = deliver_copy(json!({ "ok": true, "value": value }), |v| {
            held.borrow_mut().push_str(v);
            true
        });
        assert_eq!(*held.borrow(), value);
        assert!(reply.get("value").is_none());
        assert_eq!(reply["clears_in"], COPY_SECONDS);
        let failed = deliver_copy(json!({ "ok": true, "value": value }), |_| false);
        assert_eq!(failed["error"], "clipboard");
        assert!(failed.get("value").is_none());
        let refused = json!({ "ok": false, "error": "none" });
        assert_eq!(deliver_copy(refused.clone(), |_| true), refused);
    }

    #[test]
    fn a_server_is_written_into_the_wrapper_and_named_in_answers() {
        let script = wrapper_script("/bin/unv", Some("http://localhost:8743"));
        assert!(script.contains("--server 'http://localhost:8743' guard host"));
        let page = name_vault(json!({ "ok": true, "fields": [] }), None);
        assert_eq!(page["vault"], "this computer");
        assert!(name_vault(json!({ "ok": true }), None)
            .get("vault")
            .is_none());
    }

    #[test]
    fn firefox_allows_the_fixed_add_on_and_chrome_needs_an_id() {
        let ff = host_manifest("firefox", "/w", None).unwrap();
        assert_eq!(ff["allowed_extensions"][0], FIREFOX_ID);
        assert!(ff.get("allowed_origins").is_none());
        assert!(host_manifest("chrome", "/w", None).is_err());
        assert!(host_manifest("chrome", "/w", Some("NOT-an-id")).is_err());
        let ch = host_manifest("chrome", "/w", Some("abcdefghijklmnopabcdefghijklmnop")).unwrap();
        assert_eq!(
            ch["allowed_origins"][0],
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/"
        );
        assert_eq!(ch["type"], "stdio");
        assert_eq!(ch["name"], HOST_NAME);
    }
}
