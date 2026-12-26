// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
//! UnENVerse — Tauri backend.
//!
//! Thin wrappers around `vault-core`; resolves filesystem paths via Tauri's
//! `AppHandle` and exposes each operation as a `#[tauri::command]`.
//!
//! All commands live inside `mod commands {}` to avoid Tauri 2 E0255
//! proc-macro namespace collision.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Manager};
use vault_core::VaultKey;
use zeroize::Zeroize;

// ── Managed state ─────────────────────────────────────────────────────────────

/// Holds the in-memory AES-256 vault key.  `None` means locked.
pub struct VaultState(pub Mutex<Option<VaultKey>>);

/// A running "Open to LAN" server.
pub struct LanServer {
    /// Firing this asks axum to shut down gracefully.
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    state: unv_server::AppState,
    port: u16,
    url: String,
    fingerprint: Option<String>,
}

/// The LAN server, when one is running. `None` means we are not serving.
pub struct LanState(pub Mutex<Option<LanServer>>);

/// The desktop bridge socket (R18), present only while unlocked with Allow local scripts on.
pub struct BridgeState(pub Mutex<Option<unv_app::bridge::BridgeServer>>);

/// The node registry the embedded hub and the Nodes pane share (R12), opened on first use.
#[derive(Default)]
pub struct NodesRegistry(pub std::sync::Arc<Mutex<Option<vault_core::nodes::NodeStore>>>);

/// The poller that dials listening nodes, present only while the vault is unlocked (R12).
#[derive(Default)]
pub struct HubPoller(pub Mutex<Option<unv_app::hub::Poller>>);

/// The desktop's face for the shared hub logic: the unlocked session key, the vault file, and the
/// node registry beside it.
pub struct DesktopHost<R: tauri::Runtime> {
    app: AppHandle<R>,
    registry: std::sync::Arc<Mutex<Option<vault_core::nodes::NodeStore>>>,
}

impl<R: tauri::Runtime> DesktopHost<R> {
    pub fn new(app: &AppHandle<R>) -> Self {
        let registry = app
            .try_state::<NodesRegistry>()
            .map(|r| std::sync::Arc::clone(&r.0))
            .unwrap_or_default();
        Self {
            app: app.clone(),
            registry,
        }
    }
}

fn nodes_path<R: tauri::Runtime>(app: &AppHandle<R>) -> Result<PathBuf, String> {
    app.path()
        .app_data_dir()
        .map(|d| d.join("nodes.json"))
        .map_err(|e| e.to_string())
}

impl<R: tauri::Runtime> unv_app::hub::HubHost for DesktopHost<R> {
    fn owner_key(&self) -> Option<VaultKey> {
        let state = self.app.try_state::<VaultState>()?;
        let guard = state.0.lock().ok()?;
        let key = guard.as_ref().copied();
        key
    }

    fn db_path(&self) -> PathBuf {
        db_path(&self.app).unwrap_or_default()
    }

    fn store<T>(
        &self,
        f: impl FnOnce(&mut vault_core::nodes::NodeStore) -> T,
    ) -> Result<T, String> {
        let mut g = self
            .registry
            .lock()
            .map_err(|_| "Node registry lock poisoned".to_string())?;
        if g.is_none() {
            *g = Some(vault_core::nodes::NodeStore::open(&nodes_path(&self.app)?)?);
        }
        Ok(f(g.as_mut().expect("opened above")))
    }

    /// A desktop receives no uploads: pulling a node's file needs a server.
    fn wanted_uploads(&self, _node_id: &str, _pull_targets: &[String]) -> Vec<String> {
        Vec::new()
    }
}

/// Starts the poller when the vault is unlocked and stops it when it locks, so a locked app
/// holds no key and dials nobody (R12). Always stops the old poller first.
fn hub_apply<R: tauri::Runtime>(app: &AppHandle<R>, key: Option<VaultKey>) {
    let Some(slot) = app.try_state::<HubPoller>() else {
        return;
    };
    let Ok(mut g) = slot.0.lock() else { return };
    if let Some(old) = g.take() {
        old.stop_nowait();
    }
    if key.is_some() {
        *g = Some(unv_app::hub::Poller::spawn(std::sync::Arc::new(
            DesktopHost::new(app),
        )));
    }
}

/// Wakes the poller for an immediate pass.
fn hub_wake<R: tauri::Runtime>(app: &AppHandle<R>) {
    if let Some(slot) = app.try_state::<HubPoller>() {
        if let Ok(g) = slot.0.lock() {
            if let Some(p) = g.as_ref() {
                p.wake();
            }
        }
    }
}

/// R15: the pending clipboard clear. The page tells Rust what it copied and how long to wait; the
/// timer and the comparison run here, so a hidden or hung webview still gets its clipboard cleared.
pub struct ClipboardTimer(pub unv_app::clipboard::Clearer);

impl Default for ClipboardTimer {
    fn default() -> Self {
        Self(unv_app::clipboard::Clearer::system())
    }
}

/// R15: the idle lock kept on the Rust side. The page's own timer locks first; this is the
/// backstop for a page that has stopped running (a hung webview), which would otherwise leave an
/// unlocked vault open with nobody looking at it.
pub struct IdleState {
    /// Minutes of silence before the lock; 0 is off.
    pub minutes: AtomicU64,
    pub last_touch: Mutex<Instant>,
    /// The page paused auto-lock (LAN serving), so the backstop pauses too.
    pub paused: std::sync::atomic::AtomicBool,
}

impl IdleState {
    pub fn new() -> Self {
        Self {
            minutes: AtomicU64::new(0),
            last_touch: Mutex::new(Instant::now()),
            paused: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl Default for IdleState {
    fn default() -> Self {
        Self::new()
    }
}

/// How long after the page's own timer the backstop waits, so the page always locks first.
pub const IDLE_GRACE: Duration = Duration::from_secs(60);

/// One pass of the idle backstop, called every ten seconds by the watcher thread. Locks the vault
/// the way `lock_vault` does when [`idle_expired`] says so, and returns whether it did. `now` is a
/// parameter so a test can move the clock forward instead of waiting.
pub fn idle_tick<R: tauri::Runtime>(app: &AppHandle<R>, now: Instant) -> bool {
    let Some(idle) = app.try_state::<IdleState>() else {
        return false;
    };
    let silent = idle
        .last_touch
        .lock()
        .map(|t| now.saturating_duration_since(*t))
        .unwrap_or_default();
    let unlocked = app
        .try_state::<VaultState>()
        .map(|v| v.0.lock().map(|g| g.is_some()).unwrap_or(false))
        .unwrap_or(false);
    let paused = idle.paused.load(Ordering::SeqCst);
    if !idle_expired(
        idle.minutes.load(Ordering::SeqCst),
        silent,
        unlocked,
        paused,
    ) {
        return false;
    }
    commands::lock_vault(
        app.clone(),
        app.state(),
        app.state(),
        app.state(),
        app.state(),
    )
    .is_ok()
}

/// Whether the backstop should lock now. Pure, so the rule is testable without a clock.
pub fn idle_expired(minutes: u64, silent: Duration, unlocked: bool, paused: bool) -> bool {
    unlocked && !paused && minutes > 0 && silent >= Duration::from_secs(minutes * 60) + IDLE_GRACE
}

/// The unlocked-only durable operations executor. It owns a second copy of the
/// derived key, so locking must stop and join it before the vault key is wiped.
pub struct OpsState(pub Mutex<Option<unv_app::recovery_ops::Executor>>);

/// Best-effort LAN address of this machine, for display.
///
/// Opens a UDP socket toward a routable address and reads back which local
/// interface the kernel picked. No packet is ever sent — UDP `connect` only sets
/// the peer — so this works offline and needs no interface-enumeration crate.
fn local_ip() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.0.2.1:80").ok()?; // TEST-NET-1: reserved, never routed
    Some(sock.local_addr().ok()?.ip().to_string())
}

// ── Path helpers ──────────────────────────────────────────────────────────────

fn db_path<R: tauri::Runtime>(app: &AppHandle<R>) -> Result<PathBuf, String> {
    app.path()
        .app_data_dir()
        .map(|d| d.join("vault.db"))
        .map_err(|e| e.to_string())
}
fn salt_path<R: tauri::Runtime>(app: &AppHandle<R>) -> Result<PathBuf, String> {
    app.path()
        .app_data_dir()
        .map(|d| d.join("vault.salt"))
        .map_err(|e| e.to_string())
}
fn legacy_json_path<R: tauri::Runtime>(app: &AppHandle<R>) -> Result<PathBuf, String> {
    app.path()
        .app_data_dir()
        .map(|d| d.join("vault.json"))
        .map_err(|e| e.to_string())
}
/// Removes the files of a vault that unlock just created, after a later step failed.
fn discard_new_vault(db: &Path, salt: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut name = db.as_os_str().to_owned();
        name.push(suffix);
        let _ = fs::remove_file(PathBuf::from(name));
    }
    let _ = fs::remove_file(salt);
}
fn ensure_parent(path: &Path) -> Result<(), String> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn recovery_paths<R: tauri::Runtime>(
    app: &AppHandle<R>,
) -> Result<unv_app::recovery_ops::RecoveryPaths, String> {
    let data_dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    Ok(unv_app::recovery_ops::RecoveryPaths {
        db_path: data_dir.join("vault.db"),
        salt_path: data_dir.join("vault.salt"),
        materialisation_log: unv_app::matlog::path(),
        data_dir,
    })
}

/// Keeps one durable executor for the lifetime of an unlocked local session.
///
/// A renderer reload can show the unlock screen while Rust still retains the
/// already-validated key and executor. Revalidating its password must not start
/// a second executor over the same advisory lock.
fn retain_unlocked_session(
    state: &Mutex<Option<VaultKey>>,
    ops: &Mutex<Option<unv_app::recovery_ops::Executor>>,
    mut key: VaultKey,
    paths: unv_app::recovery_ops::RecoveryPaths,
) -> Result<(), String> {
    // Keep the same order as lock_vault: OpsState, then VaultState.
    let mut ops_guard = ops.lock().map_err(|_| "Operations state lock poisoned")?;
    let mut state_guard = state.lock().map_err(|_| "State lock poisoned")?;
    if state_guard.is_some() {
        key.zeroize();
        return Ok(());
    }
    // The executor runs scheduled backups; the vault works without it. A second window of the
    // app, or a data folder that cannot take a file lock, makes `start` fail, and that used to
    // fail the whole unlock with a message about an "operations executor". The session opens
    // regardless; the copy that holds the lock keeps the schedules.
    match unv_app::recovery_ops::Executor::start(key, paths) {
        Ok(executor) => *ops_guard = Some(executor),
        Err(e) => eprintln!("Scheduled operations are off in this window: {e}"),
    }
    *state_guard = Some(key);
    Ok(())
}

fn bridge_flag_path<R: tauri::Runtime>(app: &AppHandle<R>) -> Result<PathBuf, String> {
    app.path()
        .app_data_dir()
        .map(|d| d.join("bridge.enabled"))
        .map_err(|e| e.to_string())
}

fn bridge_enabled<R: tauri::Runtime>(app: &AppHandle<R>) -> bool {
    bridge_flag_path(app).map(|p| p.exists()).unwrap_or(false)
}

/// R37: "Allow the browser extension", a separate switch from local scripts.
fn browser_flag_path<R: tauri::Runtime>(app: &AppHandle<R>) -> Result<PathBuf, String> {
    bridge_flag_path(app).map(|p| p.with_file_name("browser.enabled"))
}

fn browser_enabled<R: tauri::Runtime>(app: &AppHandle<R>) -> bool {
    browser_flag_path(app).map(|p| p.exists()).unwrap_or(false)
}

/// One browser request against the desktop's vault. A change is saved with the version it was
/// read at, so it merges with whatever the window wrote meanwhile.
fn browser_answer(db: &Path, key: &VaultKey, request: &[u8]) -> Result<serde_json::Value, String> {
    let conn = vault_core::open_db(db, key)?;
    let (version, doc) = vault_core::snapshot_vault(&conn)?;
    let mut doc = doc.ok_or("Vault is empty")?;
    let (reply, changed) = unv_app::guard_host::dispatch(request, &mut doc);
    if changed {
        let actor = vault_core::ensure_owner_user(&conn).ok();
        vault_core::save_vault(
            &conn,
            doc,
            vault_core::SaveCtx {
                actor: actor.as_deref(),
                expect_version: version.as_deref(),
            },
        )?;
    }
    Ok(reply)
}

/// Bring the bridge in line with "unlocked and switched on". Always stops the old listener
/// first, so a lock, a quit or a switch-off unlinks the socket before the key is wiped.
fn bridge_apply<R: tauri::Runtime>(
    app: &AppHandle<R>,
    bridge: &Mutex<Option<unv_app::bridge::BridgeServer>>,
    key: Option<VaultKey>,
) -> Result<(), String> {
    let mut g = bridge.lock().map_err(|_| "Bridge state lock poisoned")?;
    let _ = g.take();
    let Some(key) = key else { return Ok(()) };
    let (scripts, browser) = (bridge_enabled(app), browser_enabled(app));
    if !scripts && !browser {
        return Ok(());
    }
    let db = db_path(app)?;
    let key = zeroize::Zeroizing::new(key);
    let browser: Option<unv_app::bridge::BrowserHandler> = browser.then(|| {
        let (db, key) = (db.clone(), key.clone());
        std::sync::Arc::new(move |request: &[u8]| {
            browser_answer(&db, &key, request).unwrap_or_else(
                |e| serde_json::json!({ "ok": false, "error": "unavailable", "message": e }),
            )
        }) as unv_app::bridge::BrowserHandler
    });
    let provider: std::sync::Arc<dyn Fn() -> Result<serde_json::Value, String> + Send + Sync> =
        std::sync::Arc::new(move || {
            if !scripts {
                return Err("Allow local scripts is off".to_string());
            }
            let conn = vault_core::open_db(&db, &key)?;
            let (_, doc) = vault_core::snapshot_vault(&conn)?;
            doc.ok_or_else(|| "Vault is empty".to_string())
        });
    *g = Some(unv_app::bridge::serve_with(
        unv_app::bridge::socket_path(),
        provider,
        browser,
    )?);
    Ok(())
}

/// A taken name says so, in words, instead of the SQL text of the constraint
/// that refused it (the server's `rejected` does the same for the same reason).
fn taken(e: String) -> String {
    if e.contains("UNIQUE constraint failed") {
        "That name is already taken".into()
    } else {
        e
    }
}

pub mod single_instance;

// ── Commands ──────────────────────────────────────────────────────────────────

mod commands {
    use super::*;
    use tauri::State;
    // Use fully-qualified vault_core:: calls inside each fn to avoid
    // name collision with the Tauri command functions (which keep original names).

    /// Current lock state from the desktop session, or `None` where the
    /// platform cannot report it. Linux reads GDK's keymap (X11 and Wayland);
    /// Windows reads the Caps Lock toggle bit; macOS reads the session's modifier flags.
    #[tauri::command]
    pub fn caps_lock_state() -> Option<bool> {
        #[cfg(target_os = "linux")]
        {
            let display = gtk::gdk::Display::default()?;
            gtk::gdk::Keymap::for_display(&display).map(|keymap| keymap.is_caps_locked())
        }
        #[cfg(target_os = "windows")]
        {
            #[link(name = "user32")]
            unsafe extern "system" {
                fn GetKeyState(key: i32) -> i16;
            }
            // VK_CAPITAL = 0x14; the low bit is the toggle state.
            Some(unsafe { GetKeyState(0x14) } & 1 != 0) // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage (one Win32 call, no pointers)
        }
        #[cfg(target_os = "macos")]
        {
            #[link(name = "ApplicationServices", kind = "framework")]
            unsafe extern "C" {
                fn CGEventSourceFlagsState(state_id: i32) -> u64;
            }
            // kCGEventSourceStateCombinedSessionState = 0; kCGEventFlagMaskAlphaShift is Caps Lock.
            Some(unsafe { CGEventSourceFlagsState(0) } & 0x0001_0000 != 0) // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage (one CoreGraphics call, no pointers)
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        {
            None
        }
    }

    #[tauri::command]
    pub fn unlock_vault<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        ops: State<OpsState>,
        bridge: State<BridgeState>,
        password: String,
    ) -> Result<bool, String> {
        let db = db_path(&app)?;
        let salt_file = salt_path(&app)?;
        ensure_parent(&db)?;

        // A database whose salt has gone missing must say so. Generating a fresh
        // one here made every unlock report "Wrong master password" for a
        // password that was perfectly correct.
        vault_core::rekey::recover_interrupted(&db, &salt_file, &password)?;
        vault_core::check_salt_pairing(&db, &salt_file)?;
        // Opening creates the vault when there is none, under this password. If a later step
        // fails, that vault must not stay behind: the retry (perhaps with another password) would
        // meet "Wrong master password" for a vault the person never saw.
        let fresh = !db.exists();
        let salt = vault_core::read_or_create_salt(&salt_file)?;
        let key = vault_core::derive_key(&password, &salt)?;
        let setup = || -> Result<(), String> {
            let conn = vault_core::open_db(&db, &key)?;
            vault_core::init_schema(&conn)?;
            vault_core::rekey::cleanup_after_unlock(&db, &salt_file);

            // Phase 1 migration: import legacy vault.json then remove it.
            let legacy = legacy_json_path(&app)?;
            if legacy.exists() {
                let raw = fs::read_to_string(&legacy).map_err(|e| e.to_string())?;
                let _: serde_json::Value = serde_json::from_str(&raw)
                    .map_err(|e| format!("Legacy vault.json invalid: {e}"))?;
                vault_core::migrate_legacy_json(&conn, &raw)?;
                fs::remove_file(&legacy).ok();
            }

            // Ensure the owner row exists (password_hash NULL — it cannot be logged
            // into; it exists so owner actions have a resolvable identity in the
            // audit log and the user list).
            //
            // Deliberately no *password* seeding: a previous version created an
            // "admin" row whose hash was the master password itself, turning the
            // sub-user login path into an oracle for the vault key.
            vault_core::ensure_owner_user(&conn)?;
            Ok(())
        };
        if let Err(e) = setup() {
            if fresh {
                discard_new_vault(&db, &salt_file);
            }
            return Err(e);
        }

        if let Err(e) = retain_unlocked_session(&state.0, &ops.0, key, recovery_paths(&app)?) {
            if fresh {
                discard_new_vault(&db, &salt_file);
            }
            return Err(e);
        }
        // A failure to open the socket must not fail the unlock: scripts just fall back to a prompt.
        if let Err(e) = bridge_apply(&app, &bridge.0, Some(key)) {
            eprintln!("Local scripts bridge not started: {e}");
        }
        hub_apply(&app, Some(key));
        Ok(true)
    }

    /// Lock the vault.
    ///
    /// Stops the LAN server first: it holds a copy of the key, so leaving it up
    /// would mean "locked" on screen while peers kept reading and writing.
    #[tauri::command]
    pub fn lock_vault<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        lan: State<LanState>,
        ops: State<OpsState>,
        bridge: State<BridgeState>,
    ) -> Result<(), String> {
        bridge_apply(&app, &bridge.0, None)?;
        hub_apply(&app, None);
        // Join before LAN shutdown or key zeroization: the executor uses its
        // own key copy and marks any in-flight run paused on this path.
        if let Some(mut executor) = ops
            .0
            .lock()
            .map_err(|_| "Operations state lock poisoned")?
            .take()
        {
            executor.stop();
        }
        lan_stop(lan)?;
        let mut g = state.0.lock().map_err(|_| "State lock poisoned")?;
        if let Some(mut k) = g.take() {
            k.zeroize();
        }
        Ok(())
    }

    /// Whether local scripts may read flagged entries through this unlocked desktop (R18).
    #[derive(serde::Serialize)]
    pub struct BridgeStatus {
        pub enabled: bool,
        /// Whether the browser extension may ask this unlocked desktop (R37).
        pub browser: bool,
        pub serving: bool,
        pub socket: String,
        /// The last programs that asked, oldest first. Empty where the bridge does not run.
        pub recent: Vec<BridgeCaller>,
    }

    /// One request to the bridge: when, and the asking process where the system tells.
    #[derive(serde::Serialize)]
    pub struct BridgeCaller {
        pub at: String,
        pub pid: Option<i32>,
    }

    #[tauri::command]
    pub fn bridge_status<R: tauri::Runtime>(
        app: AppHandle<R>,
        bridge: State<BridgeState>,
    ) -> Result<BridgeStatus, String> {
        let server = bridge.0.lock().map_err(|_| "Bridge state lock poisoned")?;
        #[cfg(unix)]
        let recent = server
            .iter()
            .flat_map(|s| s.recent())
            .map(|s| BridgeCaller {
                at: s.at,
                pid: s.pid,
            })
            .collect();
        #[cfg(not(unix))]
        let recent = Vec::new();
        Ok(BridgeStatus {
            enabled: bridge_enabled(&app),
            browser: browser_enabled(&app),
            serving: server.is_some(),
            socket: unv_app::bridge::socket_path().display().to_string(),
            recent,
        })
    }

    /// Switch "Allow the browser extension" on or off. Takes effect at once when unlocked.
    #[tauri::command]
    pub fn browser_set_enabled<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        bridge: State<BridgeState>,
        enabled: bool,
    ) -> Result<BridgeStatus, String> {
        let flag = browser_flag_path(&app)?;
        if enabled {
            ensure_parent(&flag)?;
            fs::write(&flag, b"1").map_err(|e| e.to_string())?;
        } else {
            let _ = fs::remove_file(&flag);
        }
        let key = *state.0.lock().map_err(|_| "State lock poisoned")?;
        bridge_apply(&app, &bridge.0, key)?;
        bridge_status(app, bridge)
    }

    /// Switch "Allow local scripts" on or off. Takes effect at once when unlocked.
    #[tauri::command]
    pub fn bridge_set_enabled<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        bridge: State<BridgeState>,
        enabled: bool,
    ) -> Result<BridgeStatus, String> {
        let flag = bridge_flag_path(&app)?;
        if enabled {
            ensure_parent(&flag)?;
            fs::write(&flag, b"1").map_err(|e| e.to_string())?;
        } else {
            let _ = fs::remove_file(&flag);
        }
        let key = *state.0.lock().map_err(|_| "State lock poisoned")?;
        bridge_apply(&app, &bridge.0, key)?;
        bridge_status(app, bridge)
    }

    /// R20: change the master password (`unv vault rekey`). The current password is checked
    /// first, so a typo does not lock the session for nothing. Then the vault is locked the way
    /// `lock_vault` does it (the executor, LAN server and bridge all hold the old key), the files
    /// are re-encrypted, and the person unlocks again with the new password.
    #[tauri::command]
    pub fn change_master_password<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        lan: State<LanState>,
        ops: State<OpsState>,
        bridge: State<BridgeState>,
        current: String,
        new_password: String,
    ) -> Result<(), String> {
        if state.0.lock().map_err(|_| "State lock poisoned")?.is_none() {
            return Err("Vault is locked".into());
        }
        // The same two refusals as `rekey`, asked before the vault is locked: a short or
        // unchanged password must not cost the person their unlocked session.
        let min = vault_core::rekey::MIN_PASSWORD_CHARS;
        if new_password.chars().count() < min {
            return Err(format!(
                "The new master password must be at least {min} characters"
            ));
        }
        if new_password == current {
            return Err("The new master password is the same as the old one".into());
        }
        let db = db_path(&app)?;
        let salt_file = salt_path(&app)?;
        vault_core::check_salt_pairing(&db, &salt_file)?;
        let salt = vault_core::read_or_create_salt(&salt_file)?;
        let key = vault_core::derive_key(&current, &salt)?;
        // Fails with "Wrong master password" before anything is stopped.
        drop(vault_core::open_db(&db, &key)?);
        lock_vault(app, state, lan, ops, bridge)?;
        vault_core::rekey::rekey(&db, &salt_file, &current, &new_password)?;
        Ok(())
    }

    /// R20: purge the old values of one entry from history and stored config copies
    /// (`unv entry forget`). The current value stays. The report names what no command reaches.
    #[tauri::command]
    pub fn forget_entry_history<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        entry_id: String,
    ) -> Result<vault_core::forget::Report, String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        let vault = vault_core::load_vault(&conn)?.ok_or("The vault is empty")?;
        let provider = unv_app::data::entries(&vault)
            .iter()
            .find(|e| e.get("id").and_then(|v| v.as_str()) == Some(entry_id.as_str()))
            .map(|e| unv_app::data::provider_of(e).to_string())
            .ok_or_else(|| format!("No entry with id {entry_id}"))?;
        vault_core::forget::forget_entry(&conn, &entry_id, &provider, None)
    }

    /// R14: the plugin list (`unv plugin ls`), read only. Installing and enabling a plugin stay
    /// command-line acts, because a plugin runs with the person's rights.
    #[tauri::command]
    pub fn plugin_list<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
    ) -> Result<serde_json::Value, String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = *g.as_ref().ok_or("Vault is locked")?;
        unv_app::access::set_paths(Some(db_path(&app)?), Some(salt_path(&app)?));
        unv_app::plugin_cmd::listing(&unv_app::access::Access::Local(key), None)
            .map(|l| l.to_json())
            .map_err(|e| e.message)
    }

    /// R15: tell the Rust idle lock how long to wait, and whether the page paused auto-lock.
    /// The page repeats this at most every ten seconds while the person is active, which also
    /// restarts the idle clock.
    #[tauri::command]
    pub fn idle_lock_configure(idle: State<IdleState>, minutes: u64, paused: bool) {
        idle.minutes.store(minutes, Ordering::SeqCst);
        idle.paused.store(paused, Ordering::SeqCst);
        if let Ok(mut t) = idle.last_touch.lock() {
            *t = Instant::now();
        }
    }

    /// R15: empty the system clipboard `secs` seconds from now, if it still holds `text` then. A
    /// newer call replaces an older one; `secs` of 0 cancels the pending clear.
    #[tauri::command]
    pub fn clipboard_clear_after(clip: State<ClipboardTimer>, text: String, secs: u64) {
        if secs == 0 {
            clip.0.cancel();
            return;
        }
        clip.0
            .schedule(text, Duration::from_secs(secs.min(3600)), |_| {});
    }

    /// R12: the Nodes pane's requests for a local vault, answered from the embedded hub's registry.
    /// The same paths and answers as a server's `/api/nodes*` routes; what needs a server says so.
    #[tauri::command]
    pub fn nodes_local_request<R: tauri::Runtime>(
        app: AppHandle<R>,
        method: String,
        path: String,
        body: Option<serde_json::Value>,
    ) -> serde_json::Value {
        let host = DesktopHost::new(&app);
        let wake = || hub_wake(&app);
        let r = unv_app::hub_owner::local_request(
            &host,
            &method,
            &path,
            &body.unwrap_or(serde_json::Value::Null),
            &wake,
        );
        serde_json::json!({ "status": r.status, "body": r.body })
    }

    /// R15: the Operations centre's page: runs, held approvals, deployments, leases.
    #[tauri::command]
    pub fn operations_overview<R: tauri::Runtime>(
        app: AppHandle<R>,
    ) -> Result<serde_json::Value, String> {
        let host = DesktopHost::new(&app);
        match unv_app::hub_owner::operations_overview(&host) {
            Err(e) if e == "locked" => Err("Vault is locked".into()),
            other => other,
        }
    }

    /// R12: the public half of the hub's automation key and its fingerprint, for a node's
    /// `automation_approver`. The seed never leaves the vault.
    #[tauri::command]
    pub fn hub_automation_key<R: tauri::Runtime>(
        app: AppHandle<R>,
    ) -> Result<serde_json::Value, String> {
        let host = DesktopHost::new(&app);
        match unv_app::hub_owner::automation_key(&host) {
            Ok((public, fingerprint)) => {
                Ok(serde_json::json!({ "public_key": public, "fingerprint": fingerprint }))
            }
            Err(e) if e == "locked" => Err("Vault is locked".into()),
            Err(e) => Err(e),
        }
    }

    /// R25: the support bundle (`unv support bundle`): versions, counts and check results only.
    /// The text is returned to the page, which asks where to save it; the person reads it first.
    #[tauri::command]
    pub fn support_bundle<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
    ) -> Result<String, String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = *g.as_ref().ok_or("Vault is locked")?;
        unv_app::access::set_paths(Some(db_path(&app)?), Some(salt_path(&app)?));
        let b = unv_app::support_cmd::build(&unv_app::access::Access::Local(key))
            .map_err(|e| e.message)?;
        serde_json::to_string_pretty(&b).map_err(|e| e.to_string())
    }

    /// R13: the rotation review screen: every run with what its consumers report now. Names, ids
    /// and states only; no value is in a run.
    #[tauri::command]
    pub fn rotation_review<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
    ) -> Result<Vec<serde_json::Value>, String> {
        let key = *state
            .0
            .lock()
            .map_err(|_| "State lock poisoned")?
            .as_ref()
            .ok_or("Vault is locked")?;
        unv_app::access::set_paths(Some(db_path(&app)?), Some(salt_path(&app)?));
        unv_app::rotate_cmd::review(&unv_app::access::Access::Local(key), None)
            .map_err(|e| e.message)
    }

    /// R13: revoke the old credential of a run that is waiting. With `override_checks` (the entry's
    /// name, typed by the person) it does not wait for the consumers. It cannot be undone.
    #[tauri::command]
    pub async fn rotation_revoke<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<'_, VaultState>,
        run: String,
        override_checks: Option<String>,
    ) -> Result<serde_json::Value, String> {
        let key = *state
            .0
            .lock()
            .map_err(|_| "State lock poisoned")?
            .as_ref()
            .ok_or("Vault is locked")?;
        unv_app::access::set_paths(Some(db_path(&app)?), Some(salt_path(&app)?));
        // The issuer call blocks; keep it off the async runtime.
        tauri::async_runtime::spawn_blocking(move || {
            unv_app::rotate_cmd::finish(
                &unv_app::access::Access::Local(key),
                &run,
                override_checks.as_deref(),
            )
            .map_err(|e| e.message)
        })
        .await
        .map_err(|e| e.to_string())?
    }

    /// R26: what an update check found. No update is `Ok(None)`, never an empty record.
    #[derive(serde::Serialize)]
    pub struct UpdateInfo {
        pub version: String,
        pub current: String,
        pub notes: String,
        pub date: Option<String>,
    }

    /// R26: ask the signed feed whether a newer desktop build exists. Runs only when the person
    /// presses Check for updates; nothing is downloaded or installed here.
    #[tauri::command]
    pub async fn update_check<R: tauri::Runtime>(
        app: AppHandle<R>,
    ) -> Result<Option<UpdateInfo>, String> {
        use tauri_plugin_updater::UpdaterExt;
        if let Some(why) = super::update_blocked(
            cfg!(target_os = "linux"),
            std::env::var("APPIMAGE").ok().as_deref(),
        ) {
            return Err(why.into());
        }
        let found = app
            .updater()
            .map_err(|e| e.to_string())?
            .check()
            .await
            .map_err(|e| e.to_string())?;
        Ok(found.map(|u| UpdateInfo {
            version: u.version.clone(),
            current: u.current_version.clone(),
            notes: u.body.clone().unwrap_or_default(),
            date: u.date.map(|d| d.to_string()),
        }))
    }

    /// R26: download and install the version the person was shown. The updater checks the
    /// signature against the key embedded in the app before it installs anything; the app is
    /// never restarted here.
    #[tauri::command]
    pub async fn update_install<R: tauri::Runtime>(
        app: AppHandle<R>,
        version: String,
    ) -> Result<(), String> {
        use tauri_plugin_updater::UpdaterExt;
        if let Some(why) = super::update_blocked(
            cfg!(target_os = "linux"),
            std::env::var("APPIMAGE").ok().as_deref(),
        ) {
            return Err(why.into());
        }
        let found = app
            .updater()
            .map_err(|e| e.to_string())?
            .check()
            .await
            .map_err(|e| e.to_string())?;
        match found {
            Some(u) if u.version == version => u
                .download_and_install(|_, _| {}, || {})
                .await
                .map_err(|e| e.to_string()),
            Some(_) => Err("A different version is offered now. Check again.".into()),
            None => Err("No update is available.".into()),
        }
    }

    /// R19: which instance of the vault this is (the same record `unv vault status` prints).
    #[tauri::command]
    pub fn vault_identity<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
    ) -> Result<vault_core::identity::Identity, String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        vault_core::identity::ensure(&conn)
    }

    /// R19: make this instance the live one (`unv vault activate`). The desktop asks the person
    /// whether the old instance is retired before it calls this; the epoch only ever goes up.
    #[tauri::command]
    pub fn vault_activate<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
    ) -> Result<vault_core::identity::Identity, String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        vault_core::identity::activate(&conn)
    }

    #[tauri::command]
    pub fn vault_is_unlocked(state: State<VaultState>) -> bool {
        state.0.lock().map(|g| g.is_some()).unwrap_or(false)
    }

    #[tauri::command]
    pub fn vault_exists<R: tauri::Runtime>(app: AppHandle<R>) -> Result<bool, String> {
        Ok(db_path(&app)?.exists())
    }

    #[tauri::command]
    pub fn reset_vault<R: tauri::Runtime>(
        app: AppHandle<R>,
        bridge: State<BridgeState>,
        state: State<VaultState>,
        lan: State<LanState>,
        ops: State<OpsState>,
    ) -> Result<(), String> {
        bridge_apply(&app, &bridge.0, None)?;
        hub_apply(&app, None);
        if let Some(mut executor) = ops
            .0
            .lock()
            .map_err(|_| "Operations state lock poisoned")?
            .take()
        {
            executor.stop();
        }
        lan_stop(lan)?;
        let mut g = state.0.lock().map_err(|_| "State lock poisoned")?;
        if let Some(mut k) = g.take() {
            k.zeroize();
        }
        let _ = fs::remove_file(db_path(&app)?);
        let _ = fs::remove_file(salt_path(&app)?);
        Ok(())
    }

    /// Vault contents plus the version they were read at.
    #[derive(serde::Serialize)]
    pub struct VersionedVault {
        pub data: serde_json::Value,
        /// Pass back to `save_vault` so a concurrent write cannot be clobbered.
        pub version: Option<String>,
    }

    #[tauri::command]
    pub fn load_vault<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
    ) -> Result<Option<VersionedVault>, String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        // Version first, then data — see the same ordering note in the server's
        // PUT handler. Mis-pairing this way fails closed. A v1 vault is converted
        // first, or the version read here would be the old blob's hash.
        vault_core::ensure_current_schema(&conn)?;
        let version = vault_core::vault_version(&conn)?;
        Ok(vault_core::load_vault(&conn)?.map(|data| VersionedVault { data, version }))
    }

    /// Persist the vault, returning its new version.
    ///
    /// `expect_version` makes this a compare-and-swap. The desktop must pass the
    /// version it last read: while "Open to LAN" is running, peers write to this
    /// same database, and an unconditional write would silently discard whatever
    /// they had just saved.
    #[tauri::command]
    pub fn save_vault<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        data: serde_json::Value,
        expect_version: Option<String>,
    ) -> Result<String, String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        // Local desktop edits are always the owner acting directly; attribute
        // them to the owner row so the audit log is uniform with the server's.
        let actor = vault_core::ensure_owner_user(&conn).ok();
        // Phase 35: the config history renders from the document that was saved.
        let for_history = data.clone();
        let version = vault_core::save_vault(
            &conn,
            data,
            vault_core::SaveCtx {
                actor: actor.as_deref(),
                expect_version: expect_version.as_deref(),
            },
        )?;
        // Best effort: a history that cannot record is logged, never a failed save.
        unv_app::history::after_save(&conn, &for_history, actor.as_deref());
        Ok(version)
    }

    /// Phase 30.1: save a delta (see `vault_core::apply_row_patch`) instead of the
    /// whole document. Same compare-and-swap, audit and history as `save_vault`.
    #[tauri::command]
    pub fn save_vault_rows<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        patch: serde_json::Value,
        expect_version: Option<String>,
    ) -> Result<String, String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        let actor = vault_core::ensure_owner_user(&conn).ok();
        // No expected version means "what is stored now", read before the document (see
        // `begin_row_patch`), not "nothing": a delta must not revert another writer's rows.
        let (base, doc) = vault_core::begin_row_patch(&conn, expect_version.as_deref())?;
        let data = vault_core::apply_row_patch(doc, &patch)?;
        let for_history = data.clone();
        let version = vault_core::save_vault(
            &conn,
            data,
            vault_core::SaveCtx {
                actor: actor.as_deref(),
                expect_version: base.as_deref(),
            },
        )?;
        unv_app::history::after_save(&conn, &for_history, actor.as_deref());
        Ok(version)
    }

    /// Phase 24.5: what an OpenPGP key says about itself (`gpg_key`). Pure over
    /// its argument. Public values only: fingerprint, key id, user ids and when it
    /// expires; the private half is never read.
    #[tauri::command]
    pub fn pgp_inspect(text: String) -> Result<serde_json::Value, String> {
        let k = vault_core::pgp::inspect(text.as_bytes())?;
        Ok(serde_json::json!({
            "fingerprint": k.primary.fingerprint,
            "key_id": k.primary.key_id,
            "user_ids": k.user_ids,
            "expires_at": k.soonest_expiry().map(vault_core::pgp::iso),
        }))
    }

    /// Phase 34: what reading a pulled `.env` file back into an `env_file` chunk
    /// would change. Pure over its arguments (the chunk's fields and the text), so
    /// it needs no vault key and the rules are the CLI's, once. Returns names
    /// only, plus the fields the chunk would have afterwards.
    #[tauri::command]
    pub fn env_import_plan(fields: Vec<serde_json::Value>, text: String) -> serde_json::Value {
        let vars = unv_app::envfile::parse_env_file(&text);
        let plan = unv_app::node_cmd::plan_env_import(&fields, &vars);
        serde_json::json!({
            "fields": plan.fields, "added": plan.added, "changed": plan.changed,
            "removed": plan.removed, "kept_references": plan.kept_references,
        })
    }

    /// Builds the same redacted plan as `unv migrate plan`; copied values never
    /// return through IPC.
    #[tauri::command]
    pub fn migrate_plan<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        format: String,
        source_label: String,
        text: String,
        template: bool,
    ) -> Result<unv_app::migrate::Preview, String> {
        let key = *state
            .0
            .lock()
            .map_err(|_| "State lock poisoned")?
            .as_ref()
            .ok_or("Vault is locked")?;
        unv_app::access::set_paths(Some(db_path(&app)?), Some(salt_path(&app)?));
        let access = unv_app::access::Access::Local(key);
        let kind = unv_app::migrate::SourceKind::parse(&format)?;
        unv_app::migrate::plan(&access, kind, &source_label, &text, template)
            .map(|plan| plan.preview)
            .map_err(|error| error.message)
    }

    /// Re-plans immediately before applying, so a reviewed preview cannot
    /// overwrite a vault change that landed after the preview.
    #[tauri::command]
    pub fn migrate_apply<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        format: String,
        source_label: String,
        text: String,
        template: bool,
    ) -> Result<unv_app::migrate::Preview, String> {
        let key = *state
            .0
            .lock()
            .map_err(|_| "State lock poisoned")?
            .as_ref()
            .ok_or("Vault is locked")?;
        unv_app::access::set_paths(Some(db_path(&app)?), Some(salt_path(&app)?));
        let access = unv_app::access::Access::Local(key);
        let kind = unv_app::migrate::SourceKind::parse(&format)?;
        let plan = unv_app::migrate::plan(&access, kind, &source_label, &text, template)
            .map_err(|error| error.message)?;
        unv_app::migrate::apply(&access, plan).map_err(|error| error.message)
    }

    /// Phase 36: the app's clipboard writes, for the materialisation log that
    /// `unv blast-radius --host local` reads. The renderer sends the text it just
    /// copied and the vault it holds; Rust records which vault secrets that text
    /// contained, as entry, field and fingerprint, never the value, and writes
    /// nothing when it contained none. Best effort: it never fails a copy.
    #[tauri::command]
    pub fn matlog_note(text: String, note: String, vault: serde_json::Value) {
        if text.len() > 1 << 20 {
            return;
        }
        unv_app::matlog::remember(&vault, "app");
        unv_app::matlog::note("clipboard", &note, &text);
    }

    /// Where this machine's approver key lives: the same directory the CLI uses, which on Windows
    /// is the machine-local profile. A vault moved elsewhere with `--db-path` keeps its key beside it.
    fn approver_dir<R: tauri::Runtime>(app: &AppHandle<R>) -> Result<std::path::PathBuf, String> {
        let beside = db_path(app)?
            .parent()
            .map(std::path::Path::to_path_buf)
            .ok_or("no data directory")?;
        match vault_core::nodes::default_approver_dir() {
            Some(default)
                if default.ends_with("io.unenverse") && beside.ends_with("io.unenverse") =>
            {
                Ok(default)
            }
            _ => Ok(beside),
        }
    }

    /// Phase 37.1: this machine's approver public key and fingerprint, the key made
    /// on first use. The seed never crosses this boundary; only signatures do. The
    /// CLI reads the same file (`unv node approver show`).
    #[tauri::command]
    pub fn approver_public<R: tauri::Runtime>(
        app: AppHandle<R>,
    ) -> Result<serde_json::Value, String> {
        let dir = approver_dir(&app)?;
        let seed = vault_core::nodes::approver_seed(&dir)?;
        let public = vault_core::nodes::hub_public(&seed)?;
        let fingerprint = vault_core::nodes::key_fingerprint(&public)?;
        Ok(serde_json::json!({ "public_key": public, "fingerprint": fingerprint }))
    }

    /// Phase 37.1: sign a yes for exactly one held push with this machine's
    /// approver key. The renderer names the request; the token (lifetime, nonce,
    /// approver) is built here, so a compromised page cannot choose any of them.
    #[tauri::command]
    pub fn approver_sign<R: tauri::Runtime>(
        app: AppHandle<R>,
        node_id: String,
        target: String,
        sha256: String,
        approval_id: String,
    ) -> Result<vault_core::nodes::SignedApproval, String> {
        let dir = approver_dir(&app)?;
        let seed = vault_core::nodes::approver_seed(&dir)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        vault_core::nodes::sign_device_approval(
            &seed,
            &node_id,
            &target,
            &sha256,
            &approval_id,
            now,
            &vault_core::iso_now(),
        )
    }

    /// One config-history operation (Phase 35, ADR-0141). The desktop app, the
    /// server's `POST /api/history` and `unv history` all call the same
    /// dispatcher, so the three cannot disagree. Local vault only: a remote
    /// vault's history is reached over HTTP by the frontend.
    #[tauri::command]
    pub fn history_call<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        op: String,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        let actor = vault_core::ensure_owner_user(&conn).ok();
        unv_app::history::call(&conn, &op, &args, actor.as_deref())
    }

    /// Secret-free lifecycle events for an entry detail view.
    #[tauri::command]
    pub fn entry_timeline<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        entry_id: String,
    ) -> Result<Vec<vault_core::lifecycle::TimelineEvent>, String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        vault_core::lifecycle::timeline(&conn, &entry_id)
    }

    /// The version marker of what is on disk right now.
    ///
    /// This is the `data_hash` `save_vault` writes, in the same transaction as
    /// the data — so it is by construction the hash of exactly the bytes stored,
    /// and it is already what the compare-and-swap compares. Reading it is one
    /// indexed `SELECT` against a table with a handful of rows.
    ///
    /// It exists because the desktop app holds the vault in memory and had no
    /// way to learn that something else had written to it: `unv entry set` from
    /// a terminal, `unv totp advance`, or a LAN peer would change the database
    /// under an app that went on showing — and saving — what it read at unlock.
    /// The app polls this and reloads when it moves (`src/ts/vault-watch.ts`).
    ///
    /// Returns `None` rather than an error while the vault is locked: the poller
    /// runs on a timer, and a locked vault is the ordinary state rather than a
    /// failure worth reporting once a second.
    #[tauri::command]
    pub fn vault_version<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
    ) -> Result<Option<String>, String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let Some(key) = g.as_ref() else {
            return Ok(None);
        };
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        vault_core::vault_version(&conn)
    }

    #[tauri::command]
    pub fn get_vault_path<R: tauri::Runtime>(app: AppHandle<R>) -> Result<String, String> {
        db_path(&app).map(|p| p.display().to_string())
    }

    #[tauri::command]
    pub fn get_audit_log<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
    ) -> Result<Vec<vault_core::AuditRow>, String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        vault_core::load_audit(&conn)
    }

    // ── Key pools ────────────────────────────────────────────────────────────
    //
    // Pool state (cursor, cooldowns, use counts) lives in `pools.json` in the
    // per-user state directory, NOT in the vault — see `vault_core::pool` for
    // why. The CLI writes the same file, and the app's `app_data_dir` resolves
    // to the same `io.unenverse` directory the CLI defaults to, so a key reported
    // rate limited from CI shows as cooling here.
    //
    // Note what does NOT cross this boundary: the frontend sends only the
    // identity fields needed to compute `entry_ck` (id, provider, account_name,
    // key_id) and the pool name. No secret is passed in either direction, so
    // these commands cannot leak one however they are called.

    /// Identity of one entry, as the frontend knows it.
    ///
    /// Deliberately not `VaultEntry`: `entry_ck` needs exactly these four
    /// fields, and accepting the whole entry would mean secrets crossing the IPC
    /// boundary for a feature that has no use for them.
    #[derive(serde::Deserialize)]
    pub struct PoolMemberRef {
        #[serde(default)]
        pub id: Option<String>,
        #[serde(default)]
        pub provider: Option<String>,
        #[serde(default)]
        pub account_name: Option<String>,
        #[serde(default)]
        pub key_id: Option<String>,
    }

    impl PoolMemberRef {
        /// The stable key this member's state is filed under.
        ///
        /// Computed by `vault_core::entry_ck`, the same function version history
        /// and audit attribution use — reimplementing it in TypeScript would be
        /// a second identity scheme that agrees until it does not.
        fn ck(&self) -> String {
            vault_core::entry_ck(&serde_json::json!({
                "id": self.id.clone().unwrap_or_default(),
                "provider": self.provider.clone().unwrap_or_default(),
                "account_name": self.account_name.clone().unwrap_or_default(),
                "key_id": self.key_id.clone().unwrap_or_default(),
            }))
        }
    }

    /// What the panel shows for one member.
    #[derive(serde::Serialize)]
    pub struct PoolMemberState {
        pub ck: String,
        pub uses: u64,
        pub cooling: bool,
        pub cooling_until: Option<String>,
        pub last_used_at: Option<String>,
    }

    /// Which vault's state to read.
    ///
    /// `remote_base` is passed by the frontend when it is connected to a remote
    /// vault, so the panel does not show the local vault's cursors under the
    /// remote's data — the same class of mistake the LAN gate exists to prevent.
    fn pool_vault_key<R: tauri::Runtime>(
        app: &AppHandle<R>,
        remote_base: Option<String>,
    ) -> Result<String, String> {
        Ok(match remote_base.filter(|b| !b.trim().is_empty()) {
            Some(base) => vault_core::pool::remote_vault_key(base.trim()),
            None => vault_core::pool::local_vault_key(&db_path(app)?),
        })
    }

    /// Per-member pool state for the given entries.
    #[tauri::command]
    pub fn pool_state<R: tauri::Runtime>(
        app: AppHandle<R>,
        pool: String,
        members: Vec<PoolMemberRef>,
        remote_base: Option<String>,
    ) -> Result<Vec<PoolMemberState>, String> {
        let vk = pool_vault_key(&app, remote_base)?;
        let st = vault_core::pool::load();
        let now = vault_core::pool::now_ts();
        Ok(members
            .into_iter()
            .map(|m| {
                let ck = m.ck();
                let s = vault_core::pool::member_state(&st, &vk, &pool, &ck);
                PoolMemberState {
                    cooling: vault_core::pool::is_cooling(s.cooling_until.as_deref(), now),
                    uses: s.uses,
                    cooling_until: s.cooling_until,
                    last_used_at: s.last_used_at,
                    ck,
                }
            })
            .collect())
    }

    /// Picks the next non-cooling member, round-robin, and advances the
    /// cursor — Phase 24.2's pool card Copy button, and the pure IPC twin of
    /// `unv pool next` / `unv get --pool`. `None` when every member is
    /// cooling, so the caller can say so rather than copying nothing with no
    /// explanation.
    #[tauri::command]
    pub fn pool_next<R: tauri::Runtime>(
        app: AppHandle<R>,
        pool: String,
        members: Vec<PoolMemberRef>,
        remote_base: Option<String>,
    ) -> Result<Option<usize>, String> {
        let vk = pool_vault_key(&app, remote_base)?;
        let mut st = vault_core::pool::load();
        let now = vault_core::pool::now_ts();
        let cks: Vec<String> = members.iter().map(|m| m.ck()).collect();
        let cooling: Vec<bool> = cks
            .iter()
            .map(|ck| {
                let s = vault_core::pool::member_state(&st, &vk, &pool, ck);
                vault_core::pool::is_cooling(s.cooling_until.as_deref(), now)
            })
            .collect();
        let cursor = vault_core::pool::cursor(&st, &vk, &pool);
        let Some(i) = vault_core::pool::pick_index(&cooling, cursor) else {
            return Ok(None);
        };
        let n = cks.len();
        vault_core::pool::record_use(&mut st, &vk, &pool, &cks[i], (i + 1) % n, now);
        // Not fatal: the caller already has the chosen index and can copy the
        // member's value. A cursor that fails to advance on a read-only state
        // directory is a worse day than a repeated pick, not a blocked copy.
        let _ = vault_core::pool::save(&st);
        Ok(Some(i))
    }

    /// Put one member on cooldown, or clear it with `seconds: None`.
    #[tauri::command]
    pub fn pool_set_cooldown<R: tauri::Runtime>(
        app: AppHandle<R>,
        pool: String,
        member: PoolMemberRef,
        seconds: Option<i64>,
        remote_base: Option<String>,
    ) -> Result<(), String> {
        let vk = pool_vault_key(&app, remote_base)?;
        let mut st = vault_core::pool::load();
        // A negative or zero cooldown is a cleared cooldown, not one that
        // expired in the past: writing a stale timestamp would leave the panel
        // showing a "cooling until" that already passed.
        let until = seconds
            .filter(|s| *s > 0)
            .map(|s| vault_core::pool::now_ts() + s);
        vault_core::pool::set_cooldown(&mut st, &vk, &pool, &member.ck(), until);
        vault_core::pool::save(&st)
    }

    /// Forget a pool's cursor, cooldowns and counts on this machine.
    #[tauri::command]
    pub fn pool_reset<R: tauri::Runtime>(
        app: AppHandle<R>,
        pool: String,
        remote_base: Option<String>,
    ) -> Result<(), String> {
        let vk = pool_vault_key(&app, remote_base)?;
        let mut st = vault_core::pool::load();
        vault_core::pool::forget(&mut st, &vk, &pool);
        vault_core::pool::save(&st)
    }

    /// Where `pools.json` is, for the panel's footer.
    ///
    /// Worth showing: the file is outside the vault and outside the backup, so
    /// someone looking for "where did my cursor go" has nothing to search for
    /// unless the UI says.
    #[tauri::command]
    pub fn pool_state_path() -> Option<String> {
        vault_core::pool::state_path().map(|p| p.display().to_string())
    }

    #[tauri::command]
    pub fn generate_certificate(
        common_name: String,
        validity_days: u32,
        entropy_source: Option<String>,
    ) -> Result<serde_json::Value, String> {
        let source = vault_core::entropy::Source::parse(entropy_source.as_deref().unwrap_or("os"))?;
        vault_core::generate_certificate(&common_name, validity_days, &source)
    }

    #[tauri::command]
    pub fn generate_ssh_keypair(
        comment: String,
        entropy_source: Option<String>,
    ) -> Result<serde_json::Value, String> {
        let source = vault_core::entropy::Source::parse(entropy_source.as_deref().unwrap_or("os"))?;
        vault_core::generate_ssh_keypair(&comment, &source)
    }

    /// Entropy sources this build offers, and whether each one is usable here.
    ///
    /// The UI dropdown is populated from this rather than from a hard-coded
    /// list, so it can never offer a source the backend would refuse.
    #[tauri::command]
    pub fn entropy_sources() -> Vec<serde_json::Value> {
        use vault_core::entropy::{Availability, Source};
        let candidates = [
            Source::Os,
            Source::File {
                path: "/dev/random".into(),
            },
            Source::File {
                path: "/dev/hwrng".into(),
            },
        ];
        candidates
            .iter()
            .map(|s| {
                let (ready, why) = match s.availability() {
                    Availability::Ready => (true, String::new()),
                    Availability::Missing(w) => (false, w),
                };
                serde_json::json!({
                    "id": s.label(),
                    "ready": ready,
                    "detail": why,
                    "hardware": s.is_external(),
                })
            })
            .collect()
    }

    /// Phase 33.3: `unv backup archive` in the app. Returns the encrypted
    /// `.vaultarc` text for the caller to save with `saveFile` (0600). The vault's
    /// connections are opened and closed per command, so the file on disk is whole;
    /// an archive taken while another process (a LAN server, `unv`) is mid-write
    /// could still miss its last pages, so the pane says to lock first.
    #[tauri::command]
    pub fn backup_archive_build<R: tauri::Runtime>(
        app: AppHandle<R>,
        password: String,
    ) -> Result<String, String> {
        let db = fs::read(db_path(&app)?).map_err(|e| format!("Cannot read the vault: {e}"))?;
        let salt = fs::read(salt_path(&app)?).map_err(|e| format!("Cannot read the salt: {e}"))?;
        unv_app::backup::build_archive(&db, &salt, &password)
            .map(|(text, _)| text)
            .map_err(|e| e.message)
    }

    /// Phase 33.3: `unv backup restore-archive` in the app. Verifies the archive
    /// (password, checksums, salt length) before touching a file, then stops the
    /// LAN server, zeroizes the in-memory key like `reset_vault`, writes the salt
    /// first (a salt without a database is recoverable, the reverse is not), then
    /// the database, and removes a stale WAL. The renderer reloads afterwards.
    #[tauri::command]
    pub fn backup_archive_restore<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        lan: State<LanState>,
        ops: State<OpsState>,
        bridge: State<BridgeState>,
        text: String,
        password: String,
    ) -> Result<(), String> {
        let (db, salt) = unv_app::backup::open_archive(&text, &password).map_err(|e| e.message)?;
        bridge_apply(&app, &bridge.0, None)?;
        hub_apply(&app, None);
        if let Some(mut executor) = ops
            .0
            .lock()
            .map_err(|_| "Operations state lock poisoned")?
            .take()
        {
            executor.stop();
        }
        lan_stop(lan)?;
        let mut g = state.0.lock().map_err(|_| "State lock poisoned")?;
        if let Some(mut k) = g.take() {
            k.zeroize();
        }
        let (dbp, sp) = (db_path(&app)?, salt_path(&app)?);
        ensure_parent(&dbp)?;
        fs::write(&sp, &salt).map_err(|e| format!("Cannot write the salt: {e}"))?;
        vault_core::restrict_to_owner(&sp)?;
        fs::write(&dbp, &db).map_err(|e| format!("Cannot write the vault: {e}"))?;
        vault_core::restrict_to_owner(&dbp)?;
        for suffix in ["-wal", "-shm"] {
            let mut p = dbp.clone().into_os_string();
            p.push(suffix);
            let _ = fs::remove_file(p);
        }
        Ok(())
    }

    /// Phase 33.4: bytes from a chosen entropy source for the UI generators, the
    /// app side of `--entropy-source`. Returned as hex. The source is mixed with OS
    /// entropy exactly as the CLI does (`vault_core::entropy::fill`), so picking a
    /// hardware device can add to the OS CSPRNG but never replace it. Capped,
    /// because the renderer asks for a pool, not a stream.
    #[tauri::command]
    pub fn entropy_fill(source: String, length: usize) -> Result<String, String> {
        let source = vault_core::entropy::Source::parse(&source)?;
        if length == 0 || length > 8192 {
            return Err("length must be between 1 and 8192".into());
        }
        let mut buf = vec![0u8; length];
        vault_core::entropy::fill(&source, "ui-generator", &mut buf)?;
        Ok(hex::encode(buf))
    }

    // ── User management (owner-only Tauri commands) ────────────────────────

    #[tauri::command]
    pub fn list_users<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
    ) -> Result<Vec<vault_core::UserRecord>, String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        vault_core::list_users(&conn)
    }

    #[tauri::command]
    pub fn create_user<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        username: String,
        password: Option<String>,
    ) -> Result<vault_core::UserRecord, String> {
        vault_core::users::check_user_password(password.as_deref())?;
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        vault_core::create_user(&conn, &username, password.as_deref(), false).map_err(taken)
    }

    // ── User class commands ──────────────────────────────────────────────────

    #[tauri::command]
    pub fn list_user_classes<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
    ) -> Result<Vec<vault_core::UserClass>, String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        vault_core::list_user_classes(&vault_core::open_db(&db_path(&app)?, key)?)
    }

    #[tauri::command]
    pub fn create_user_class<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        name: String,
        description: String,
        cap_manage_users: bool,
        cap_manage_classes: bool,
        cap_delete_projects: bool,
    ) -> Result<vault_core::UserClass, String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        vault_core::create_user_class(
            &vault_core::open_db(&db_path(&app)?, key)?,
            &name,
            &description,
            cap_manage_users,
            cap_manage_classes,
            cap_delete_projects,
        )
        .map_err(taken)
    }

    #[tauri::command]
    pub fn update_user_class<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        class_id: String,
        name: String,
        description: String,
        cap_manage_users: bool,
        cap_manage_classes: bool,
        cap_delete_projects: bool,
    ) -> Result<(), String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        vault_core::update_user_class(
            &vault_core::open_db(&db_path(&app)?, key)?,
            &class_id,
            &name,
            &description,
            cap_manage_users,
            cap_manage_classes,
            cap_delete_projects,
        )
        .map_err(taken)
    }

    #[tauri::command]
    pub fn delete_user_class<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        class_id: String,
    ) -> Result<(), String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        vault_core::delete_user_class(&vault_core::open_db(&db_path(&app)?, key)?, &class_id)
    }

    /// Read/write permission expressions for one subject (user or class).
    #[derive(serde::Serialize, serde::Deserialize, Default)]
    pub struct PermissionExprs {
        pub read: String,
        pub write: String,
    }

    fn load_exprs(
        conn: &vault_core::SqlConnection,
        kind: &str,
        id: &str,
    ) -> Result<PermissionExprs, String> {
        Ok(PermissionExprs {
            read: vault_core::get_permission_expr(conn, kind, id, "read")?.unwrap_or_default(),
            write: vault_core::get_permission_expr(conn, kind, id, "write")?.unwrap_or_default(),
        })
    }

    fn store_exprs(
        conn: &vault_core::SqlConnection,
        kind: &str,
        id: &str,
        e: &PermissionExprs,
    ) -> Result<(), String> {
        vault_core::set_permission_expr(conn, kind, id, "read", &e.read)?;
        vault_core::set_permission_expr(conn, kind, id, "write", &e.write)?;
        Ok(())
    }

    fn recovery_connection<R: tauri::Runtime>(
        app: &AppHandle<R>,
        state: &State<VaultState>,
    ) -> Result<(VaultKey, vault_core::SqlConnection), String> {
        let key = *state
            .0
            .lock()
            .map_err(|_| "State lock poisoned")?
            .as_ref()
            .ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(app)?, &key)?;
        Ok((key, conn))
    }

    // ── Recovery packages and durable operations (R05/R06) ─────────────────

    #[tauri::command]
    pub fn backup_recovery_key<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
    ) -> Result<(String, String), String> {
        let (_, conn) = recovery_connection(&app, &state)?;
        let (recipient, identity) = vault_core::recovery::generate_identity();
        vault_core::recovery::set_recipient(&conn, &recipient)?;
        vault_core::recovery::set_drill_identity(&conn, &identity)?;
        Ok((recipient, identity))
    }

    #[tauri::command]
    pub fn backup_destination_add<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        id: String,
        path: String,
    ) -> Result<unv_app::recovery_ops::Destination, String> {
        let (_, conn) = recovery_connection(&app, &state)?;
        unv_app::recovery_ops::add_destination(&conn, &id, Path::new(&path))
    }

    /// Reads a presented key only.  The frontend displays it and must pass the
    /// exact fingerprint back to `backup_destination_add_sftp` after explicit
    /// confirmation; this command never creates or repins a destination.
    #[tauri::command]
    pub fn backup_sftp_host_key(host: String, port: u16) -> Result<String, String> {
        unv_app::destinations::probe_sftp_host_key(&host, port)
    }

    #[tauri::command]
    pub fn backup_destination_add_sftp<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        id: String,
        host: String,
        port: u16,
        user: String,
        path: String,
        credential: String,
        auth: String,
        host_key: String,
    ) -> Result<unv_app::recovery_ops::Destination, String> {
        let (_, conn) = recovery_connection(&app, &state)?;
        let auth = match auth.as_str() {
            "password" => unv_app::destinations::SftpAuthMethod::Password,
            "private-key" => unv_app::destinations::SftpAuthMethod::PrivateKey,
            _ => return Err("SFTP authentication must be password or private-key".to_string()),
        };
        // Probe again immediately before persisting.  The add helper makes a
        // pinned authenticated connection too, but this produces a clear error
        // when a server changed between the confirmation dialog and submit.
        let actual = unv_app::destinations::probe_sftp_host_key(&host, port)?;
        if actual != host_key {
            return Err(format!(
                "SFTP host key changed; confirmed {host_key}, presented {actual}"
            ));
        }
        unv_app::recovery_ops::add_sftp_destination(
            &conn,
            &id,
            unv_app::destinations::SftpConfig {
                host,
                port,
                username: user,
                remote_path: path,
                credential_entry: credential,
                auth,
                host_key_fingerprint: host_key,
            },
        )
    }

    #[tauri::command]
    pub fn backup_destination_list<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
    ) -> Result<Vec<unv_app::recovery_ops::Destination>, String> {
        let (_, conn) = recovery_connection(&app, &state)?;
        unv_app::recovery_ops::list_destinations(&conn)
    }

    #[tauri::command]
    pub fn backup_destination_remove<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        id: String,
    ) -> Result<(), String> {
        let (_, conn) = recovery_connection(&app, &state)?;
        unv_app::recovery_ops::remove_destination(&conn, &id)
    }

    #[tauri::command]
    pub fn backup_package<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        dest: String,
    ) -> Result<unv_app::recovery_ops::PackageReceipt, String> {
        let (key, conn) = recovery_connection(&app, &state)?;
        unv_app::recovery_ops::package_for_paths(&conn, &key, &recovery_paths(&app)?, &dest)
    }

    #[tauri::command]
    pub fn backup_drill<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        dest: String,
    ) -> Result<vault_core::ops::Run, String> {
        let (key, conn) = recovery_connection(&app, &state)?;
        unv_app::recovery_ops::run_drill_for_paths(&conn, &key, &recovery_paths(&app)?, &dest)
    }

    #[tauri::command]
    pub fn backup_schedule_add<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        dest: String,
        interval: Option<u64>,
        daily: Option<String>,
        time_zone: Option<String>,
        max_lateness: Option<i64>,
    ) -> Result<vault_core::ops::Schedule, String> {
        let (_, conn) = recovery_connection(&app, &state)?;
        let rule = match (interval, daily) {
            (Some(seconds), None) => unv_app::recovery_ops::ScheduleRule::Interval { seconds },
            (None, Some(at)) => unv_app::recovery_ops::ScheduleRule::Daily {
                at,
                time_zone: time_zone.unwrap_or_else(|| "UTC".to_string()),
            },
            _ => return Err("Specify exactly one of interval or daily".to_string()),
        };
        unv_app::recovery_ops::add_schedule_for_conn(&conn, &dest, rule, max_lateness)
    }

    #[tauri::command]
    pub fn backup_schedule_drill<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        dest: String,
        day: Option<u8>,
        at: Option<String>,
        time_zone: Option<String>,
        max_lateness: Option<i64>,
    ) -> Result<vault_core::ops::Schedule, String> {
        let (_, conn) = recovery_connection(&app, &state)?;
        unv_app::recovery_ops::add_monthly_drill_schedule_for_conn(
            &conn,
            &dest,
            day.unwrap_or(1),
            at.as_deref().unwrap_or("03:00"),
            time_zone.as_deref().unwrap_or("UTC"),
            max_lateness,
        )
    }

    #[tauri::command]
    pub fn backup_schedule_list<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
    ) -> Result<Vec<vault_core::ops::Schedule>, String> {
        let (_, conn) = recovery_connection(&app, &state)?;
        vault_core::ops::list_schedules(&conn)
    }

    #[tauri::command]
    pub fn ops_list<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
    ) -> Result<Vec<vault_core::ops::Run>, String> {
        let (_, conn) = recovery_connection(&app, &state)?;
        vault_core::ops::list_runs(&conn)
    }

    #[tauri::command]
    pub fn ops_show<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        id: String,
    ) -> Result<Option<vault_core::ops::Run>, String> {
        let (_, conn) = recovery_connection(&app, &state)?;
        vault_core::ops::get_run(&conn, &id)
    }

    #[tauri::command]
    pub fn ops_cancel<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        id: String,
    ) -> Result<vault_core::ops::Run, String> {
        let (_, conn) = recovery_connection(&app, &state)?;
        vault_core::ops::transition_run(
            &conn,
            &id,
            vault_core::ops::RunState::Cancelled,
            Some("cancelled"),
            None,
        )
    }

    #[tauri::command]
    pub fn get_class_permissions<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        class_id: String,
    ) -> Result<PermissionExprs, String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        load_exprs(
            &vault_core::open_db(&db_path(&app)?, key)?,
            "class",
            &class_id,
        )
    }

    #[tauri::command]
    pub fn set_class_permissions<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        class_id: String,
        permissions: PermissionExprs,
    ) -> Result<(), String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        store_exprs(
            &vault_core::open_db(&db_path(&app)?, key)?,
            "class",
            &class_id,
            &permissions,
        )
    }

    #[tauri::command]
    pub fn assign_user_class<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        user_id: String,
        class_id: Option<String>,
    ) -> Result<(), String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        vault_core::assign_user_class(
            &vault_core::open_db(&db_path(&app)?, key)?,
            &user_id,
            class_id.as_deref(),
        )
    }

    #[tauri::command]
    pub fn set_user_password<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        user_id: String,
        password: Option<String>,
    ) -> Result<(), String> {
        vault_core::users::check_user_password(password.as_deref())?;
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        vault_core::set_user_password(&conn, &user_id, password.as_deref())
    }

    // ── TOTP (sub-user second factor) ────────────────────────────────────────
    //
    // The owner is refused inside `vault-core` rather than here, so the CLI and
    // the app cannot disagree about who may have a factor.

    #[tauri::command]
    pub fn totp_status<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        user_id: String,
    ) -> Result<vault_core::users::TotpStatus, String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        vault_core::users::totp_status(&conn, &user_id)
    }

    /// Phase one. This is the **only** call that ever returns the secret.
    #[tauri::command]
    pub fn totp_enroll<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        user_id: String,
    ) -> Result<vault_core::users::TotpStatus, String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        vault_core::users::totp_enroll(&conn, &user_id, "UnENVerse")
    }

    #[tauri::command]
    pub fn totp_confirm<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        user_id: String,
        code: String,
    ) -> Result<bool, String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        vault_core::users::totp_confirm(&conn, &user_id, &code)
    }

    #[tauri::command]
    pub fn totp_disable<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        user_id: String,
    ) -> Result<(), String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        vault_core::users::totp_disable(&conn, &user_id)
    }

    // ── Stored TOTP seeds (Phase 22) ─────────────────────────────────────────
    //
    // The *other* TOTP: a seed a third-party service issued, held on an entry,
    // from which we generate the code the user types into that service. Above is
    // the second factor on UnENVerse's own login; the two never meet.

    /// The code an entry's stored seed produces right now, with its countdown.
    ///
    /// The seed travels in rather than being looked up here: the frontend
    /// already holds the decrypted vault, and re-reading the entry over the
    /// vault path would mean this command needed an entry id, an ambiguity rule
    /// and a second definition of which field the seed lives in.
    ///
    /// **A11 (2026-09-14): no longer gated on the local `VaultState`.** It used
    /// to refuse with "Vault is locked" whenever the *local* SQLCipher key was
    /// absent — which is the ordinary state of a session connected only to a
    /// remote vault. The renderer had already decrypted the entry it is asking
    /// about (locally or over the remote API); the gate was checking the wrong
    /// vault, the same bug class as the Phase 12 LAN wrong-vault fix. Every 2FA
    /// code on every remote vault came back blank because of this one check.
    /// The command is pure over its arguments now, and the caller gates on
    /// `st.vaultOpen` instead (`src/ts/totp.ts`).
    ///
    /// Generation happens here and only here. The TypeScript side parses seeds
    /// (`src/ts/totp.ts`) and asks for codes; it does not own an HMAC.
    #[tauri::command]
    #[allow(clippy::too_many_arguments)]
    pub fn entry_totp_code(
        secret: String,
        kind: Option<String>,
        algorithm: Option<String>,
        digits: Option<u32>,
        period: Option<u64>,
        counter: Option<u64>,
        with_next: Option<bool>,
    ) -> Result<vault_core::totp::LiveCode, String> {
        // `Params::from_fields` is the only reader of these three values in the
        // project — the CLI's `params_of` and the form's `totpParamsOf` are the
        // other two callers of that one rule. Reading them here instead meant
        // this command answered an out-of-range `digits` with an error where the
        // CLI answered with a code, so the same entry showed a blank card and a
        // working `unv totp code`.
        let params = vault_core::totp::Params::from_fields(
            kind.as_deref(),
            algorithm.as_deref(),
            digits.map(u64::from),
            period,
            counter,
        );
        vault_core::totp::live_code_with(&secret, &params, with_next.unwrap_or(false))
    }

    /// Phase 29: the cross-chunk checks. Pure over its arguments, so it needs no
    /// vault key and works on a remote session (the A1 rule). The rules live in
    /// `vault_core::config_check`, which `unv check` calls too.
    #[tauri::command]
    pub fn config_check_project(
        project: serde_json::Value,
        vault_names: Vec<String>,
        elsewhere: Option<Vec<String>>,
    ) -> Vec<serde_json::Value> {
        vault_core::config_check::check_project_scoped(
            &project,
            &vault_names,
            &elsewhere.unwrap_or_default(),
        )
        .iter()
        .map(vault_core::config_check::Finding::to_json)
        .collect()
    }

    #[tauri::command]
    pub fn parse_toml_import(source: String) -> Result<Vec<(String, String)>, String> {
        vault_core::toml_import::parse(&source)
    }

    /// Parses a DevTools capture (Copy as cURL, HAR, Set-Cookie lines) into
    /// cookies, a User-Agent and the headers worth keeping — Phase 24.5. Pure
    /// over its arguments, like `parse_toml_import`: one implementation in
    /// `vault_core::session_import`, shared with `unv cookie import`.
    #[tauri::command]
    pub fn session_capture_parse(
        text: String,
        origin: Option<String>,
    ) -> Result<vault_core::session_import::Capture, String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        vault_core::session_import::parse_auto(&text, origin.as_deref(), now)
    }

    /// Refreshes an `oauth_client` entry's access token at its `token_url`
    /// (Phase 24.5) and returns the updated entry; the caller **persists it
    /// before using the token**, because a rotating issuer has already killed the
    /// old refresh token. No redirects are followed — one would forward the client
    /// secret — and http is allowed to localhost only. Same
    /// `vault_core::oauth` as `unv oauth refresh`.
    #[tauri::command]
    pub async fn oauth_refresh(mut entry: serde_json::Value) -> Result<serde_json::Value, String> {
        let (url, form) = vault_core::oauth::refresh_request(&entry)?;
        let host = vault_core::oauth::refresh_host(&url).to_string();
        let client = reqwest::ClientBuilder::new()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .map_err(|e| e.to_string())?;
        let resp = client
            .post(&url)
            .header("Accept", "application/json")
            .form(&form)
            .send()
            .await
            .map_err(|e| format!("could not reach {host}: {}", e.without_url()))?;
        let status = resp.status();
        let body: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
        if !status.is_success() && body.get("error").is_none() {
            return Err(format!("{host} answered HTTP {status}"));
        }
        let grant = vault_core::oauth::parse_grant(&body)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        let rotated = vault_core::oauth::apply_grant(&mut entry, &grant, now);
        Ok(serde_json::json!({ "entry": entry, "rotated": rotated }))
    }

    /// Renders a credential in the file its tool reads (`.npmrc`, a DSN, a Wi-Fi
    /// string…) — Phase 24.5. Pure over its arguments; the same
    /// `vault_core::type_emit` as `unv emit`.
    #[tauri::command]
    pub fn type_emit(entry: serde_json::Value, format: String) -> Result<String, String> {
        vault_core::type_emit::emit(&entry, &format)
    }

    /// Phase 33.1: `unv enrich` without `--online`. Pure over its arguments (the
    /// renderer already holds the decrypted vault, the A1 rule): returns, per
    /// entry, the proposals `plan_entry` makes with their reasons and the secret's
    /// fingerprint. The values it proposes are metadata, never the secret, and
    /// nothing is written here: the caller applies what the user accepts.
    #[tauri::command]
    pub fn enrich_plan(entries: Vec<serde_json::Value>, force: bool) -> Vec<serde_json::Value> {
        entries
            .iter()
            .map(|e| {
                let plan = unv_app::enrich::plan_entry(e, force);
                serde_json::json!({
                    "id": e.get("id"),
                    "provider": plan.provider,
                    "fingerprint": plan.fingerprint,
                    "proposals": plan.proposals.iter().map(|p| serde_json::json!({
                        "field": p.field, "value": p.value, "reason": p.reason,
                    })).collect::<Vec<_>>(),
                })
            })
            .filter(|p| p["proposals"].as_array().is_some_and(|a| !a.is_empty()))
            .collect()
    }

    /// Phase 33.1b: which issuer `enrich --online` would send each entry's secret
    /// to. Makes no request. The consent screen shows this list before
    /// `enrich_online` is allowed to run.
    #[tauri::command]
    pub fn enrich_online_targets(entries: Vec<serde_json::Value>) -> Vec<serde_json::Value> {
        entries
            .iter()
            .filter_map(|e| {
                unv_app::enrich::issuer_for(e).map(|issuer| {
                    serde_json::json!({ "id": e.get("id"), "provider": e.get("provider"), "issuer": issuer })
                })
            })
            .collect()
    }

    /// Phase 33.1b: `unv enrich --online`. Sends each given entry's secret over
    /// TLS to the issuer that issued it, and nowhere else, then returns what the
    /// issuer said. Public-CA validation, no redirects (`probe_entry` builds the
    /// client). Blocking HTTP, so it runs off the async runtime. The renderer only
    /// calls this after the user has seen `enrich_online_targets`.
    #[tauri::command]
    pub async fn enrich_online(
        entries: Vec<serde_json::Value>,
        force: bool,
    ) -> Result<Vec<serde_json::Value>, String> {
        tauri::async_runtime::spawn_blocking(move || {
            entries
                .iter()
                .filter_map(|e| {
                    unv_app::enrich::probe_entry(e, 10, force).map(|live| {
                        serde_json::json!({
                            "id": e.get("id"),
                            "provider": e.get("provider"),
                            "issuer": live.issuer,
                            "status": live.status,
                            "detail": live.detail,
                            "proposals": live.proposals.iter().map(|p| serde_json::json!({
                                "field": p.field, "value": p.value, "reason": p.reason,
                            })).collect::<Vec<_>>(),
                        })
                    })
                })
                .collect()
        })
        .await
        .map_err(|e| e.to_string())
    }

    /// Phase 33.2b: the file half of `unv doctor` (integrity, storage hashes, salt
    /// pairing, permissions, audit chain) over this machine's vault. Local only:
    /// against a remote the database is the server's, and `unv doctor` there.
    #[tauri::command]
    pub fn doctor_file<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
    ) -> Result<Vec<serde_json::Value>, String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = *g.as_ref().ok_or("Vault is locked")?;
        unv_app::access::set_paths(Some(db_path(&app)?), Some(salt_path(&app)?));
        Ok(unv_app::doctor::file_findings(
            &unv_app::access::Access::Local(key),
        ))
    }

    /// Phase 33.2: the document half of `unv doctor`. Pure over its argument.
    #[tauri::command]
    pub fn doctor_document(vault: serde_json::Value) -> Vec<serde_json::Value> {
        unv_app::doctor::document_findings(&vault)
    }

    /// Phase 31: which table `enrich` uses (`unv catalogue show`). Reads the
    /// cache and re-verifies it; touches neither the vault nor the network.
    #[tauri::command]
    pub fn catalogue_status() -> serde_json::Value {
        match vault_core::catalogue::load_cached() {
            Some(c) => serde_json::json!({
                "source": "catalogue", "generated_at": c.generated_at, "providers": c.providers.len(),
            }),
            None => serde_json::json!({ "source": "bundled" }),
        }
    }

    /// Phase 31: `unv catalogue update`. Fetches one whole file over https (CA
    /// validation, https only, 4 MiB cap), then `vault_core::catalogue::store`
    /// verifies the signature and refuses a rollback before caching.
    #[tauri::command]
    pub async fn catalogue_update(url: Option<String>) -> Result<serde_json::Value, String> {
        let url = url.unwrap_or_else(|| vault_core::catalogue::DEFAULT_URL.to_string());
        if !url.starts_with("https://") {
            return Err("the catalogue is only fetched over https".into());
        }
        let client = reqwest::ClientBuilder::new()
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .map_err(|e| e.to_string())?;
        let bytes = client
            .get(&url)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|e| format!("could not fetch the catalogue: {}", e.without_url()))?
            .bytes()
            .await
            .map_err(|e| e.without_url().to_string())?;
        if bytes.len() > 4 * 1024 * 1024 {
            return Err("catalogue is over 4 MiB; refusing".into());
        }
        let c = vault_core::catalogue::store(&bytes)?;
        Ok(serde_json::json!({ "generated_at": c.generated_at, "providers": c.providers.len() }))
    }

    /// The login steps of a bundle in their fixed order, and its `terminate_codes` setting (R36).
    /// `entries` are the bundle's members; the order is decided once, in `vault_core::login`.
    #[tauri::command]
    pub fn login_plan(
        bundle: serde_json::Value,
        entries: Vec<serde_json::Value>,
    ) -> serde_json::Value {
        let steps: Vec<serde_json::Value> = vault_core::login::login_sequence(&entries, &bundle)
            .into_iter()
            .map(|s| {
                serde_json::json!({
                    "step": s.step, "label": s.label, "entry_id": s.entry_id, "field": s.field
                })
            })
            .collect();
        serde_json::json!({
            "steps": steps,
            "terminate": vault_core::login::terminate_mode(&bundle).name(),
        })
    }

    /// Pairs of addresses in the entry form that are one place spelled two ways (R40).
    #[tauri::command]
    pub fn site_alternate_spellings(urls: Vec<String>) -> Vec<(String, String)> {
        vault_core::sites::alternate_spellings(&urls)
    }

    /// One family from a name and hosts typed in the Site families tool: hosts normalised to bare
    /// hosts by the same parser `unv site family add` uses (R40).
    #[tauri::command]
    pub fn site_family_normalise(
        name: String,
        hosts: Vec<String>,
    ) -> Result<serde_json::Value, String> {
        let mut vault = serde_json::json!({});
        vault_core::sites::family_add(&mut vault, &name, &hosts)?;
        Ok(vault["site_families"][0].clone())
    }

    /// Normalises the addresses typed in the entry form (R40). The parser is `vault_core::sites`;
    /// the form has no twin of it. A site that was already stored keeps its date.
    #[tauri::command]
    pub fn normalise_sites(
        sites: Vec<serde_json::Value>,
    ) -> Result<Vec<serde_json::Value>, String> {
        sites
            .iter()
            .map(|s| {
                let text = |k: &str| s.get(k).and_then(|v| v.as_str());
                let mut v = vault_core::sites::site_value(
                    text("url").unwrap_or(""),
                    text("kind").filter(|k| !k.is_empty()),
                    text("mode").filter(|m| !m.is_empty()),
                    text("label").unwrap_or(""),
                    text("source").filter(|k| !k.is_empty()).unwrap_or("manual"),
                )?;
                if let Some(at) = text("added_at").filter(|a| !a.is_empty()) {
                    v["added_at"] = serde_json::json!(at);
                }
                Ok(v)
            })
            .collect::<Result<Vec<_>, String>>()
            .map(|mut all| {
                // Two spellings of one address (`Localhost:8989`, `localhost:8989`) are one site.
                let mut seen = std::collections::HashSet::new();
                all.retain(|v| seen.insert(v["url"].as_str().unwrap_or("").to_string()));
                all
            })
    }

    /// The recipe token registry and the built-in list sizes, for the recipe pane's forms (R41).
    #[tauri::command]
    pub fn recipe_registry() -> serde_json::Value {
        let lists: Vec<serde_json::Value> = vault_core::recipe::builtin_lists()
            .iter()
            .map(|(n, w)| serde_json::json!({ "name": n, "words": w.len() }))
            .collect();
        serde_json::json!({ "tokens": vault_core::recipe::registry()["tokens"], "lists": lists })
    }

    /// Samples and the strength of a recipe. `vault` carries only what a recipe may read: the saved
    /// recipes, lists, facts and rules and the project names. The parser and the generator exist
    /// once, here in Rust; the pane has no twin of them.
    #[tauri::command]
    pub fn recipe_preview(
        template: String,
        options: serde_json::Value,
        vault: serde_json::Value,
        entry: Option<serde_json::Value>,
        count: Option<usize>,
    ) -> Result<serde_json::Value, String> {
        let options = vault_core::recipe::Options::from_value(&options)?;
        let now: String = vault_core::iso_now().chars().take(10).collect();
        let ctx = vault_core::recipe::context(&vault, entry.as_ref(), &now);
        let t = vault_core::recipe::parse(&template)?;
        let mut rng = vault_core::recipe::PoolDraw::new(vault_core::entropy::Source::Os);
        let mut samples = Vec::new();
        let mut last = None;
        for _ in 0..count.unwrap_or(1).clamp(1, 10) {
            let g = vault_core::recipe::generate(&t, &options, &ctx, &mut rng)?;
            samples.push(g.text.clone());
            last = Some(g);
        }
        let g = last.ok_or("nothing was generated")?;
        Ok(serde_json::json!({
            "samples": samples,
            "bits": g.bits.round(),
            "private_bits": g.private_bits.round(),
            "length": g.text.chars().count(),
            "parts": g.parts,
            "dropped": g.dropped,
            "warnings": g.warnings,
            "rebuildable_from_memory": g.rebuildable_from_memory,
        }))
    }

    /// Which saved recipe applies to an entry, and why (`null` when none does).
    #[tauri::command]
    pub fn recipe_resolve(
        vault: serde_json::Value,
        entry: serde_json::Value,
    ) -> Option<serde_json::Value> {
        vault_core::recipe::resolve(&vault, &entry)
            .map(|(r, why)| serde_json::json!({ "recipe": r.name, "why": why }))
    }

    /// Recovery codes found in pasted text, in the layouts the services use (R36).
    #[tauri::command]
    pub fn codes_parse(text: String) -> Vec<String> {
        vault_core::type_emit::parse_codes(&text)
    }

    /// The `codes` value with `codes` added (already-present ones skipped) and how many were new.
    #[tauri::command]
    pub fn codes_add(entry: serde_json::Value, codes: Vec<String>) -> serde_json::Value {
        let (value, added) = vault_core::type_emit::add_codes(&entry, &codes);
        serde_json::json!({ "value": value, "added": added })
    }

    /// The `codes` value with one used code put back (the undo for a code a page rejected).
    #[tauri::command]
    pub fn codes_unmark(entry: serde_json::Value, code: String) -> Result<String, String> {
        vault_core::type_emit::unmark_used(&entry, &code)
    }

    /// `Ok(())` when `mnemonic` is a valid BIP39 phrase; the error never echoes a word.
    #[tauri::command]
    pub fn bip39_validate(mnemonic: String) -> Result<(), String> {
        vault_core::type_emit::bip39_validate(&mnemonic)
    }

    /// Converts a CXF document's text into entries ready to append — Phase
    /// 24.5's desktop path for the same `vault_core::cxf::import` the CLI's
    /// `unv cxf import` calls. Pure over its argument: the caller already
    /// holds the decrypted vault and does the appending and the save, the
    /// same split `calendar_build_ics` uses.
    #[tauri::command]
    pub fn cxf_import(text: String) -> Result<Vec<serde_json::Value>, String> {
        let doc = vault_core::cxf::parse(text.as_bytes())?;
        let now = vault_core::iso_now();
        Ok(vault_core::cxf::import(&doc, vault_core::new_uuid, &now))
    }

    /// Builds a CXF document from entries the caller already holds. Returns
    /// pretty-printed JSON text; the caller writes it with `saveFile`, the
    /// same materialising-path rule every export in this project follows —
    /// there is no stdout-equivalent form of this command.
    #[tauri::command]
    pub fn cxf_export(entries: Vec<serde_json::Value>) -> Result<String, String> {
        let doc = vault_core::cxf::export(&entries);
        serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())
    }

    /// Builds the `.ics` calendar feed from entries the caller already holds.
    ///
    /// Phase 24.3: `src/ts/calendar.ts` used to be a second implementation of
    /// this format, pinned against `vault-core/src/calendar.rs` by a golden
    /// fixture — the twin-pair shape. It is gone now; this is the one builder,
    /// exactly as `unv-server`'s `/ics/{token}.ics` route and `unv calendar
    /// export` both already use it. Pure over its arguments rather than reading
    /// `VaultState` — the caller already holds the decrypted vault, local or
    /// remote, the same reasoning as `entry_totp_code` — so a Timeline export
    /// works on a remote vault too, which the old local-only TypeScript builder
    /// never could.
    #[tauri::command]
    pub fn calendar_build_ics(
        entries: Vec<serde_json::Value>,
        kinds: Vec<String>,
        calendar_name: String,
    ) -> Result<String, String> {
        let mut parsed: Vec<vault_core::calendar::EventKind> = kinds
            .iter()
            .filter_map(|k| vault_core::calendar::EventKind::parse(k))
            .collect();
        if parsed.is_empty() {
            parsed = vec![
                vault_core::calendar::EventKind::Created,
                vault_core::calendar::EventKind::Expires,
                vault_core::calendar::EventKind::Rotation,
            ];
        }
        Ok(vault_core::calendar::build_ics(
            &entries,
            &vault_core::calendar::IcsOptions {
                kinds: parsed,
                now: vault_core::iso_now(),
                calendar_name,
            },
        ))
    }

    /// Merge an authenticator export into the entries the frontend holds.
    ///
    /// Parse, plan and apply in one call, returning the new entry array and a
    /// report. One round trip rather than three, and — the reason it exists at
    /// all — the merge rules stay in `vault_core::totp_import`, where
    /// `unv totp import` also reads them. Whether a working second factor
    /// survives an import must not be able to differ between the app and the
    /// terminal.
    ///
    /// `entries` goes in and comes back rather than being read from the vault
    /// here: the frontend is the thing holding the decrypted vault, and having
    /// this command load and save independently would put two writers on one
    /// file with no compare-and-swap between them.
    /// **A11: no longer gated on `VaultState`** — pure over `entries` and
    /// `text`, same reasoning as the other authenticator commands.
    #[tauri::command]
    pub fn totp_import_merge(
        entries: Vec<serde_json::Value>,
        text: String,
        force: bool,
        project: Option<String>,
        category: Option<String>,
    ) -> Result<serde_json::Value, String> {
        use vault_core::totp_import::{self as imp, Plan};

        let report = imp::parse(&text)?;
        let plans = imp::plan(&entries, &report.items, force);
        let mut entries = entries;
        let (mut created, mut updated, mut unchanged, mut conflicts) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new());

        for (item, plan) in report.items.iter().zip(plans.iter()) {
            let label = serde_json::json!({
                "provider": item.suggested_provider(),
                "account": item.account.clone().unwrap_or_default(),
            });
            match plan {
                Plan::Unchanged { .. } => unchanged.push(label),
                Plan::Conflict { .. } => conflicts.push(label),
                Plan::Update { index } => {
                    imp::write_fields(&mut entries[*index], &item.stored);
                    updated.push(label);
                }
                Plan::Create => {
                    entries.push(imp::new_entry(
                        item,
                        &vault_core::new_uuid(),
                        &vault_core::iso_now(),
                        project.as_deref(),
                        category.as_deref(),
                    ));
                    created.push(label);
                }
            }
        }

        Ok(serde_json::json!({
            "entries": entries,
            "format": report.format.as_str(),
            "created": created,
            "updated": updated,
            "unchanged": unchanged,
            "conflicts": conflicts,
            "skipped": report.skipped,
        }))
    }

    /// Write seeds in a format another authenticator reads.
    ///
    /// **The returned string is nothing but secret material.** The frontend hands
    /// it straight to a save dialog; it never reaches a log, a toast or the
    /// clipboard by default. Same rule as `unv totp export --out`.
    ///
    /// **A11: no longer gated on `VaultState`** — pure over `items`.
    #[tauri::command]
    pub fn totp_export_build(
        items: Vec<vault_core::totp_import::Imported>,
        format: String,
    ) -> Result<String, String> {
        let fmt = vault_core::totp_import::Format::parse(&format)
            .ok_or_else(|| format!("Unknown format '{format}'"))?;
        vault_core::totp_import::build(&items, fmt)
    }

    /// Phase 33.4: `unv user strict-write` / `class` in the app. `subject_kind`
    /// is `user` or `class`; the owner is the only caller the app can have.
    #[tauri::command]
    pub fn set_strict_write<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        subject_kind: String,
        subject_id: String,
        strict: bool,
    ) -> Result<(), String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        vault_core::users::set_strict_write(&conn, &subject_kind, &subject_id, strict)
    }

    #[tauri::command]
    pub fn rename_user<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        user_id: String,
        new_username: String,
    ) -> Result<(), String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        vault_core::rename_user(&conn, &user_id, &new_username).map_err(taken)
    }

    #[tauri::command]
    pub fn delete_user<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        user_id: String,
    ) -> Result<(), String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        vault_core::delete_user(&conn, &user_id)
    }

    /// Creates a token and returns the plaintext (shown once only).
    #[tauri::command]
    pub fn create_user_token<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        user_id: String,
        description: String,
    ) -> Result<serde_json::Value, String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        let (token_id, plaintext) = vault_core::create_user_token(
            &conn,
            &user_id,
            if description.is_empty() {
                None
            } else {
                Some(description.as_str())
            },
            None,
        )?;
        Ok(serde_json::json!({ "token_id": token_id, "token": plaintext }))
    }

    #[tauri::command]
    pub fn revoke_user_token<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        token_id: String,
    ) -> Result<(), String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        vault_core::revoke_user_token(&conn, &token_id)
    }

    #[tauri::command]
    pub fn list_user_tokens<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        user_id: String,
    ) -> Result<Vec<vault_core::TokenRecord>, String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        vault_core::list_user_tokens(&conn, &user_id)
    }

    #[tauri::command]
    pub fn get_user_permissions<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        user_id: String,
    ) -> Result<PermissionExprs, String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        load_exprs(&conn, "user", &user_id)
    }

    #[tauri::command]
    pub fn set_user_permissions<R: tauri::Runtime>(
        app: AppHandle<R>,
        state: State<VaultState>,
        user_id: String,
        permissions: PermissionExprs,
    ) -> Result<(), String> {
        let g = state.0.lock().map_err(|_| "State lock poisoned")?;
        let key = g.as_ref().ok_or("Vault is locked")?;
        let conn = vault_core::open_db(&db_path(&app)?, key)?;
        store_exprs(&conn, "user", &user_id, &permissions)
    }

    // ── Open to LAN (Phase 10) ────────────────────────────────────────────────

    /// What the UI needs to render the LAN card.
    #[derive(serde::Serialize, Default)]
    pub struct LanStatus {
        pub running: bool,
        pub port: u16,
        pub url: String,
        pub fingerprint: Option<String>,
        pub peers: usize,
        /// Seconds since a peer last made a request; drives the idle shutdown.
        pub idle_secs: u64,
        /// False when no user besides the owner has a password, so no peer can sign in yet.
        pub has_user: bool,
    }

    /// Serve this vault to the local network.
    ///
    /// Runs the `unv-server` router in-process against the vault that is
    /// already open, so there is no second database, no second master password
    /// and no subprocess to supervise. The server dies with the app.
    ///
    /// `POST /api/unlock` is disabled in this mode — peers sign in as named
    /// users, which keeps the master password off the wire and gives every peer
    /// its own RBAC scope and audit trail.
    #[tauri::command]
    pub async fn lan_start<R: tauri::Runtime>(
        app: AppHandle<R>,
        vault: State<'_, VaultState>,
        lan: State<'_, LanState>,
        port: Option<u16>,
        tls: Option<bool>,
    ) -> Result<LanStatus, String> {
        if lan.0.lock().map_err(|_| "State lock poisoned")?.is_some() {
            return Err("The LAN server is already running".into());
        }

        let key = {
            let g = vault.0.lock().map_err(|_| "State lock poisoned")?;
            *g.as_ref()
                .ok_or("Unlock the vault before opening it to the LAN")?
        };

        let db = db_path(&app)?;
        let salt = salt_path(&app)?;
        let conn = vault_core::open_db(&db, &key)?;

        // Peers can only authenticate as users, never with the master password. Sharing does not
        // create one: who may sign in is the owner's choice, made in the Users panel.
        let has_user = vault_core::list_users(&conn)?
            .iter()
            .any(|u| u.has_password && !u.is_owner);
        let owner_id = vault_core::ensure_owner_user(&conn)?;
        drop(conn);

        let use_tls = tls.unwrap_or(true);
        let cert_dir = app
            .path()
            .app_data_dir()
            .map_err(|e| e.to_string())?
            .join("lan");
        let (tls_files, fingerprint) = if use_tls {
            let (files, fp) = unv_server::ensure_self_signed_cert(&cert_dir)?;
            (Some(files), Some(fp))
        } else {
            (None, None)
        };

        // Default 8744 so a Docker unv-server on 8743 can coexist; step forward
        // if something already holds it.
        let start_port = port.unwrap_or(8744);
        let bound = unv_server::find_free_port("0.0.0.0", start_port, 20)
            .ok_or_else(|| format!("No free port in {start_port}..{}", start_port + 20))?;

        let state = unv_server::AppState::new(
            db,
            salt,
            fingerprint.clone(),
            480,
            // Absolute session ceiling, in hours. A LAN share is a deliberate,
            // supervised act with a stop button on screen; 24h outlives any
            // realistic session while still bounding a peer token that leaks.
            24,
            /* lan_mode */ true,
        );
        // Hand the server the key we already hold: nobody re-enters a password.
        state.adopt_owner_key(key, owner_id);

        let addr: std::net::SocketAddr = format!("0.0.0.0:{bound}")
            .parse()
            .map_err(|e| format!("invalid bind address: {e}"))?;
        let (tx, rx) = tokio::sync::oneshot::channel();

        let serve_state = state.clone();
        tauri::async_runtime::spawn(async move {
            if let Err(e) = unv_server::serve(serve_state, addr, tls_files, rx).await {
                eprintln!("LAN server stopped: {e}");
            }
        });

        let scheme = if use_tls { "https" } else { "http" };
        let host = local_ip().unwrap_or_else(|| "127.0.0.1".to_string());
        let url = format!("{scheme}://{host}:{bound}");

        let status = LanStatus {
            running: true,
            port: bound,
            url: url.clone(),
            fingerprint: fingerprint.clone(),
            peers: 0,
            idle_secs: 0,
            has_user,
        };

        *lan.0.lock().map_err(|_| "State lock poisoned")? = Some(LanServer {
            shutdown: Some(tx),
            state,
            port: bound,
            url,
            fingerprint,
        });
        Ok(status)
    }

    /// Stop serving and drop every peer session.
    #[tauri::command]
    pub fn lan_stop(lan: State<LanState>) -> Result<(), String> {
        let mut g = lan.0.lock().map_err(|_| "State lock poisoned")?;
        if let Some(mut server) = g.take() {
            // Zeroize the keys held by peer sessions before dropping the state.
            server.state.shutdown_all_sessions();
            if let Some(tx) = server.shutdown.take() {
                let _ = tx.send(());
            }
        }
        Ok(())
    }

    #[tauri::command]
    pub fn lan_status(lan: State<LanState>) -> Result<LanStatus, String> {
        let g = lan.0.lock().map_err(|_| "State lock poisoned")?;
        Ok(match g.as_ref() {
            None => LanStatus::default(),
            Some(s) => LanStatus {
                running: true,
                port: s.port,
                url: s.url.clone(),
                fingerprint: s.fingerprint.clone(),
                peers: s.state.peer_count(),
                idle_secs: s.state.idle_secs(),
                has_user: true,
            },
        })
    }

    // ── Remote HTTP proxy (Phase 6 — TLS cert pinning) ────────────────────────

    /// Response type returned by `remote_request`.
    #[derive(serde::Serialize)]
    pub struct RemoteResponse {
        pub status: u16,
        pub body: String,
        /// `ETag`, so a save over the pinned proxy can send the next `If-Match`.
        pub etag: Option<String>,
        /// `X-Vault-Merged: 1`: the save folded in another writer's changes.
        pub merged: bool,
    }

    // The pinning and capturing verifiers used to be defined here, ~150 lines of
    // them. They now live in `vault_core::tls`, because the CLI needs the same
    // trust decision and two implementations of "is this server who it claims to
    // be" is how one of them ends up accepting anything. See vault-core/src/tls.rs.

    /// Learn a server's leaf-certificate SHA-256 fingerprint on first contact.
    ///
    /// Sends **no credentials** — it performs the TLS handshake and an
    /// unauthenticated `GET /api/status`, then reports the fingerprint so the UI
    /// can show it and ask the user to confirm before pinning. A MITM can of
    /// course present its own certificate here; that is the trust decision the
    /// user is being asked to make, exactly as with SSH's host-key prompt.
    /// Every subsequent request goes through `remote_request` and is pinned.
    #[tauri::command]
    pub async fn probe_cert_fingerprint(url: String) -> Result<String, String> {
        let (tls_config, seen) = vault_core::tls::capturing_config()?;

        let client = reqwest::ClientBuilder::new()
            .use_preconfigured_tls(tls_config)
            .build()
            .map_err(|e| e.to_string())?;

        let status_url = format!("{}/api/status", url.trim_end_matches('/'));
        client
            .get(&status_url)
            .send()
            .await
            .map_err(|e| e.to_string())?;

        let fp = seen.lock().unwrap().clone();
        fp.ok_or_else(|| "Server did not present a TLS certificate".to_string())
    }

    /// Writes an export to disk and returns the absolute path it landed at.
    ///
    /// **ADR-0003.** Every app export — ICS included — built a `Blob`,
    /// clicked a `<a download>` anchor, and toasted "Exported ✓" unconditionally
    /// (`downloadText` in `src/ts/import-export.ts`). Tauri's WebKitGTK webview
    /// has no download handler registered and no `tauri-plugin-dialog`/`-fs`
    /// capability either, so the click silently went nowhere — the toast was
    /// true only in a plain browser dev server. This is the app's `--out`: it
    /// writes real bytes before the caller is told anything succeeded.
    ///
    /// No save dialog (the app has no `tauri-plugin-dialog` dependency, and
    /// adding one is a larger change than this defect fix warrants): resolves
    /// the platform downloads directory, falling back to the home directory and
    /// then the OS temp directory if neither exists, and disambiguates a
    /// filename that is already there (`name (2).ext`) rather than silently
    /// overwriting yesterday's export — the write is trusted precisely because
    /// it never clobbers.
    ///
    /// `0600` on Unix: most of what flows through here is a `.env` or a backup,
    /// and there is no reason to leave either group/world-readable. Windows
    /// inherits the directory ACL, the same gap `session.rs` already documents
    /// for `sessions.json`.
    #[tauri::command]
    pub fn write_export_file(filename: String, content: String) -> Result<String, String> {
        let dir = dirs::download_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(std::env::temp_dir);
        write_export_file_to(&dir, &filename, &content)
    }

    pub(super) fn write_export_file_to(
        dir: &Path,
        filename: &str,
        content: &str,
    ) -> Result<String, String> {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;

        // Take only the final path component of whatever the caller sent — this
        // is a *filename*, not a path, and untrusted vault-derived text (a
        // provider name, invariant 4) must never be able to write outside the
        // resolved directory.
        let safe_name = Path::new(filename)
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
            .unwrap_or("unenverse-export")
            .to_string();

        let stem = Path::new(&safe_name)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&safe_name)
            .to_string();
        let ext = Path::new(&safe_name)
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{e}"))
            .unwrap_or_default();

        let mut path = dir.join(&safe_name);
        let mut n = 2;
        while path.exists() {
            path = dir.join(format!("{stem} ({n}){ext}"));
            n += 1;
        }

        fs::write(&path, content.as_bytes()).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        Ok(path.display().to_string())
    }

    /// Proxy an HTTP(S) request through Rust/reqwest so self-signed server certs
    /// can be used.  When `fingerprint` is provided the TLS connection is accepted
    /// **only** if the server's leaf certificate matches that SHA-256 fingerprint
    /// (pinning); when absent, normal CA validation applies.
    #[tauri::command]
    pub async fn remote_request(
        url: String,
        method: String,
        headers_json: String,
        body: Option<String>,
        fingerprint: Option<String>,
    ) -> Result<RemoteResponse, String> {
        let mut builder = reqwest::ClientBuilder::new();
        if let Some(fp) = &fingerprint {
            let policy = vault_core::tls::TlsPolicy::Pin(fp.clone());
            builder = builder.use_preconfigured_tls(vault_core::tls::client_config(&policy)?);
        }
        let client = builder.build().map_err(|e| e.to_string())?;

        let headers: std::collections::HashMap<String, String> =
            serde_json::from_str(&headers_json).unwrap_or_default();

        let mut req = client.request(
            method
                .parse::<reqwest::Method>()
                .map_err(|e| e.to_string())?,
            &url,
        );
        for (k, v) in &headers {
            req = req.header(k.as_str(), v.as_str());
        }
        if let Some(b) = body {
            req = req.body(b);
        }

        let resp = req.send().await.map_err(|e| e.to_string())?;
        let status = resp.status().as_u16();
        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let merged = resp
            .headers()
            .get("x-vault-merged")
            .is_some_and(|v| v == "1");
        let body_text = resp.text().await.unwrap_or_default();
        Ok(RemoteResponse {
            status,
            body: body_text,
            etag,
            merged,
        })
    }
}

// ── Linux display-stack workarounds ───────────────────────────────────────────

/// Apply the WebKitGTK workarounds this app needs, without dictating a backend.
///
/// These were unconditional, which is wrong in two directions. Forcing
/// `GDK_BACKEND=x11` on a Wayland session pushes the whole window through
/// XWayland: blurry on fractional scaling, wrong cursor size on HiDPI, and
/// broken on the distros now shipping without XWayland at all. Meanwhile the
/// compositing and DMABUF flags are genuinely needed — WebKitGTK's DMABUF
/// renderer is a reliable source of blank windows on Nvidia and on older Mesa —
/// but a user with working hardware acceleration should be able to turn them
/// back on.
///
/// So: every variable is a default, not an override. Anything already set in the
/// environment wins, which makes `WEBKIT_DISABLE_COMPOSITING_MODE=0 unenverse` a
/// working escape hatch instead of a no-op.
#[cfg(target_os = "linux")]
fn configure_linux_webkit() {
    fn default_env(key: &str, value: &str) {
        if std::env::var_os(key).is_none() {
            std::env::set_var(key, value);
        }
    }

    // Native Wayland is the better path where it exists; X11 stays the default
    // only when the session is not Wayland to begin with.
    let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some()
        || std::env::var("XDG_SESSION_TYPE")
            .map(|v| v == "wayland")
            .unwrap_or(false);
    if !wayland {
        default_env("GDK_BACKEND", "x11");
    }

    default_env("WEBKIT_DISABLE_COMPOSITING_MODE", "1");
    default_env("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
}

/// The state and every IPC command, on any runtime. `run()` adds the window,
/// plugins and tray around it; the tests drive the same registration through
/// Tauri's mock runtime, so what they call is what the app ships.
/// R26: why this install cannot update itself, if it cannot. Only the AppImage replaces itself on
/// Linux; a .deb or .rpm belongs to the package manager.
fn update_blocked(linux: bool, appimage: Option<&str>) -> Option<&'static str> {
    if linux && appimage.is_none_or(str::is_empty) {
        Some("This copy was installed with a package. Update it with your package manager.")
    } else {
        None
    }
}

#[cfg(test)]
mod update_tests {
    use super::update_blocked;

    #[test]
    fn only_a_linux_copy_outside_an_appimage_is_left_to_the_package_manager() {
        assert!(update_blocked(true, None).is_some());
        assert!(update_blocked(true, Some("")).is_some());
        assert!(update_blocked(true, Some("/tmp/UnENVerse.AppImage")).is_none());
        assert!(update_blocked(false, None).is_none());
    }
}

pub fn register<R: tauri::Runtime>(builder: tauri::Builder<R>) -> tauri::Builder<R> {
    // reqwest is built with `rustls-no-provider`, so a client without an explicit TLS
    // config (an unpinned `remote_request`, OAuth refresh, online enrich, the
    // catalogue update) panics on build until one provider is the process default.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    builder
        .manage(VaultState(Mutex::new(None)))
        .manage(LanState(Mutex::new(None)))
        .manage(OpsState(Mutex::new(None)))
        .manage(BridgeState(Mutex::new(None)))
        .manage(IdleState::new())
        .manage(ClipboardTimer::default())
        .manage(NodesRegistry::default())
        .manage(HubPoller::default())
        .invoke_handler(tauri::generate_handler![
            commands::unlock_vault,
            commands::caps_lock_state,
            commands::lock_vault,
            commands::vault_is_unlocked,
            commands::vault_exists,
            commands::reset_vault,
            commands::load_vault,
            commands::save_vault,
            commands::save_vault_rows,
            commands::approver_public,
            commands::matlog_note,
            commands::env_import_plan,
            commands::migrate_plan,
            commands::migrate_apply,
            commands::pgp_inspect,
            commands::approver_sign,
            commands::history_call,
            commands::entry_timeline,
            commands::get_vault_path,
            commands::pool_state,
            commands::pool_next,
            commands::pool_set_cooldown,
            commands::pool_reset,
            commands::pool_state_path,
            commands::get_audit_log,
            commands::generate_certificate,
            commands::generate_ssh_keypair,
            commands::entropy_sources,
            commands::list_users,
            commands::create_user,
            commands::set_user_password,
            commands::totp_status,
            commands::totp_enroll,
            commands::totp_confirm,
            commands::totp_disable,
            commands::vault_version,
            commands::entry_totp_code,
            commands::config_check_project,
            commands::parse_toml_import,
            commands::session_capture_parse,
            commands::type_emit,
            commands::oauth_refresh,
            commands::bip39_validate,
            commands::normalise_sites,
            commands::recipe_registry,
            commands::recipe_preview,
            commands::recipe_resolve,
            commands::codes_parse,
            commands::codes_add,
            commands::codes_unmark,
            commands::site_alternate_spellings,
            commands::login_plan,
            commands::site_family_normalise,
            commands::enrich_plan,
            commands::enrich_online_targets,
            commands::enrich_online,
            commands::set_strict_write,
            commands::entropy_fill,
            commands::backup_archive_build,
            commands::backup_archive_restore,
            commands::backup_recovery_key,
            commands::backup_destination_add,
            commands::backup_sftp_host_key,
            commands::backup_destination_add_sftp,
            commands::backup_destination_list,
            commands::backup_destination_remove,
            commands::backup_package,
            commands::backup_drill,
            commands::backup_schedule_add,
            commands::backup_schedule_drill,
            commands::backup_schedule_list,
            commands::ops_list,
            commands::ops_show,
            commands::ops_cancel,
            commands::doctor_document,
            commands::doctor_file,
            commands::catalogue_status,
            commands::catalogue_update,
            commands::calendar_build_ics,
            commands::cxf_import,
            commands::cxf_export,
            commands::totp_import_merge,
            commands::totp_export_build,
            commands::rename_user,
            commands::delete_user,
            commands::list_user_classes,
            commands::create_user_class,
            commands::update_user_class,
            commands::delete_user_class,
            commands::get_class_permissions,
            commands::set_class_permissions,
            commands::assign_user_class,
            commands::create_user_token,
            commands::revoke_user_token,
            commands::list_user_tokens,
            commands::get_user_permissions,
            commands::set_user_permissions,
            commands::get_audit_log,
            commands::bridge_status,
            commands::bridge_set_enabled,
            commands::browser_set_enabled,
            commands::vault_identity,
            commands::vault_activate,
            commands::support_bundle,
            commands::rotation_review,
            commands::rotation_revoke,
            commands::update_check,
            commands::update_install,
            commands::nodes_local_request,
            commands::hub_automation_key,
            commands::operations_overview,
            commands::idle_lock_configure,
            commands::clipboard_clear_after,
            commands::plugin_list,
            commands::change_master_password,
            commands::forget_entry_history,
            commands::lan_start,
            commands::lan_stop,
            commands::lan_status,
            commands::remote_request,
            commands::probe_cert_fingerprint,
            commands::write_export_file,
        ])
}

/// Brings the main window to the front: shown again when it was hidden to the tray, restored when
/// minimised, focused. What a second launch of the app does to the copy that is already running.
/// Returns whether there was a window to raise.
pub fn show_main_window<R: tauri::Runtime>(app: &AppHandle<R>) -> bool {
    let Some(win) = app.get_webview_window("main") else {
        return false;
    };
    let _ = win.show();
    let _ = win.unminimize();
    let _ = win.set_focus();
    true
}

// ── App entry ─────────────────────────────────────────────────────────────────

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // `unenverse --version` prints the version like any command line tool; it
    // used to open the window.
    // nosemgrep: rust.lang.security.args.args -- a version flag, not a security decision
    if std::env::args()
        .nth(1)
        .is_some_and(|a| a == "--version" || a == "-V")
    {
        println!("unenverse {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    // Structured logging first, so anything the platform setup below reports is
    // captured. `info` matches the server: a desktop session is long-lived and
    // its log is read after the fact, when something has already gone wrong.
    //
    // The rule from `vault_core::telemetry` applies here too and matters most in
    // this binary: log fingerprints, entry ids and provider names — never a
    // stored value, never the master password, never a session token.
    vault_core::telemetry::init("unenverse-desktop", "info");

    #[cfg(target_os = "linux")]
    configure_linux_webkit();
    tracing::info!(version = env!("CARGO_PKG_VERSION"), "desktop starting");
    // R38 row 8: a second launch asks the copy that is already open to raise its window and exits,
    // so two copies never work on one vault. `_instance` keeps the lock until the app ends.
    let data_dir = unv_app::access::default_db_path()
        .parent()
        .map(std::path::Path::to_path_buf);
    let _instance = data_dir.as_deref().map(single_instance::claim);
    if matches!(_instance, Some(single_instance::Claim::Second)) {
        eprintln!("UnENVerse is already open; its window has been raised.");
        return;
    }
    // Only the first copy watches for rings. (The guard itself stays in `_instance`, outside every
    // closure, so the lock lasts until the app ends.)
    let watch_dir =
        data_dir.filter(|_| matches!(_instance, Some(single_instance::Claim::First(_))));
    let builder = register(tauri::Builder::default());
    // Loopback only: the bridge drives the window and calls commands without any check of its own.
    #[cfg(feature = "ui-test")]
    let builder = builder.plugin(
        tauri_plugin_mcp_bridge::Builder::new()
            .bind_address("127.0.0.1")
            .build(),
    );
    builder
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        // Restore the window where the user left it.
        //
        // VISIBLE is deliberately excluded from the saved flags. Clicking the
        // tray icon hides the window (see the tray handler in `setup` below),
        // so with VISIBLE on, hiding to the tray and then quitting would save
        // "not visible" and the next launch would restore an invisible window —
        // the app would appear to start and do nothing, with only the tray icon
        // as a way back. Size and position are what the user actually wants
        // remembered; visibility is a transient tray state.
        //
        // MAXIMIZED is kept: it is an explicit window-manager state the user
        // set, and restoring maximized is the expected behaviour.
        .plugin(
            tauri_plugin_window_state::Builder::default()
                .with_state_flags(
                    tauri_plugin_window_state::StateFlags::SIZE
                        | tauri_plugin_window_state::StateFlags::POSITION
                        | tauri_plugin_window_state::StateFlags::MAXIMIZED,
                )
                .build(),
        )
        .setup(move |app| {
            // A later launch rings this copy; raise the window when it does. The watcher lives as
            // long as the app does.
            if let Some(dir) = watch_dir {
                let handle = app.handle().clone();
                // Managed state keeps the watcher alive until the app exits.
                app.manage(single_instance::watch(
                    dir,
                    std::time::Duration::from_millis(400),
                    move || {
                        show_main_window(&handle);
                    },
                ));
            }
            // ── System Tray (item 18) ────────────────────────────────────────
            let tray = tauri::tray::TrayIconBuilder::new()
                .tooltip("UnENVerse")
                .on_tray_icon_event(|tray, event| {
                    if let tauri::tray::TrayIconEvent::Click { .. } = event {
                        let app = tray.app_handle();
                        if let Some(win) = app.get_webview_window("main") {
                            if win.is_visible().unwrap_or(false) {
                                let _ = win.hide();
                            } else {
                                let _ = win.show();
                                let _ = win.set_focus();
                            }
                        }
                    }
                })
                .build(app)?;
            let _ = tray; // keep alive

            // ── Idle lock backstop (R15) ─────────────────────────────────────
            let handle = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_secs(10));
                let _ = idle_tick(&handle, Instant::now());
            });

            // Global hotkey removed — Ctrl+Shift+V conflicts with paste in
            // Linux terminals and intercepted system-wide, causing vault lock
            // on unintended keypresses. Use the system tray to show/hide.

            // ── Lock on minimize / window hide (item 20) ─────────────────────
            // Done in JavaScript via visibilitychange event; Rust side exposes
            // the lock_vault command which JS calls when the window is hidden.

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while running UnENVerse")
        .run(|app, event| {
            // Quit takes the local-scripts socket down with it, so no stale file is left.
            if let tauri::RunEvent::Exit = event {
                if let Some(b) = app.try_state::<BridgeState>() {
                    if let Ok(mut g) = b.0.lock() {
                        let _ = g.take();
                    }
                }
            }
        });
}

#[cfg(test)]
mod export_file_tests {
    //! `write_export_file` (A3, 2026-09-14). The rest of `mod commands` needs a
    //! live `AppHandle`/`VaultState`; this one is a plain function over its
    //! arguments, so it is the one command in this file that can be unit
    //! tested directly without a test harness for the others.
    use super::commands::write_export_file_to;
    use std::fs;
    use std::path::PathBuf;

    fn scratch() -> PathBuf {
        // A counter as well as the clock: macOS's clock ticks in microseconds, so two tests
        // running in parallel could share a directory and one would delete the other's.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("unenverse-export-test-{nanos}-{n}"));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn writes_the_content_and_returns_the_real_path() {
        let content = "SPOTIFY_ID=abc123\n";
        let dir = scratch();
        let path = write_export_file_to(&dir, "basic.env", content).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), content);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_filename_that_already_exists_is_disambiguated_rather_than_overwritten() {
        // The whole point of not asking for a save location: the write must
        // never silently clobber yesterday's export.
        let dir = scratch();
        let a = write_export_file_to(&dir, "dup.env", "first").unwrap();
        let b = write_export_file_to(&dir, "dup.env", "second").unwrap();
        assert_ne!(a, b);
        assert_eq!(fs::read_to_string(&a).unwrap(), "first");
        assert_eq!(fs::read_to_string(&b).unwrap(), "second");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_path_in_the_filename_cannot_escape_the_resolved_directory() {
        // The filename is vault-derived text on some call sites (a provider or
        // project name) — untrusted input, invariant 4. `../../etc/passwd`
        // must land as a file literally named that inside the resolved
        // directory, never traverse out of it.
        let dir = scratch();
        let path = write_export_file_to(&dir, "../../etc/passwd", "x").unwrap();
        assert!(!path.contains(".."));
        assert_eq!(PathBuf::from(&path).parent(), Some(dir.as_path()));
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn is_written_0600_on_unix() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch();
        let path = write_export_file_to(&dir, "perms.env", "x").unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(test)]
mod unlocked_session_tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn scratch() -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("unenverse-unlock-reload-test-{nanos}"));
        fs::create_dir_all(&path).unwrap();
        path
    }

    /// The bug: with the app already open, a second copy could not unlock at all. Its
    /// executor could not take the operations lock, and that error was returned as the
    /// unlock's own, so a correct password ended in "Operations executor is already held".
    #[test]
    fn a_second_copy_of_the_app_unlocks_without_the_operations_executor() {
        let dir = scratch();
        let salt = dir.join("vault.salt");
        fs::write(&salt, &vault_core::new_uuid().as_bytes()[..16]).unwrap();
        let paths = unv_app::recovery_ops::RecoveryPaths {
            db_path: dir.join("vault.db"),
            salt_path: salt.clone(),
            materialisation_log: dir.join("materialisations.jsonl"),
            data_dir: dir.clone(),
        };
        let password = vault_core::new_uuid();
        let derive = || vault_core::derive_key(&password, &fs::read(&salt).unwrap()).unwrap();
        let (first_state, first_ops) = (Mutex::new(None), Mutex::new(None));
        retain_unlocked_session(&first_state, &first_ops, derive(), paths.clone()).unwrap();
        assert!(first_ops.lock().unwrap().is_some());

        let (second_state, second_ops) = (Mutex::new(None), Mutex::new(None));
        retain_unlocked_session(&second_state, &second_ops, derive(), paths).unwrap();
        assert!(second_state.lock().unwrap().is_some());
        assert!(second_ops.lock().unwrap().is_none());

        let mut executor = first_ops.lock().unwrap().take().unwrap();
        executor.stop();
        for state in [&first_state, &second_state] {
            if let Some(mut key) = state.lock().unwrap().take() {
                key.zeroize();
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_renderer_reload_reuses_the_existing_operations_executor() {
        // A renderer reload used to display the unlock screen and then fail
        // every second unlock because it attempted to take the same ops lock.
        let dir = scratch();
        let salt = dir.join("vault.salt");
        fs::write(&salt, b"0123456789abcdef").unwrap();
        let paths = unv_app::recovery_ops::RecoveryPaths {
            db_path: dir.join("vault.db"),
            salt_path: salt.clone(),
            materialisation_log: dir.join("materialisations.jsonl"),
            data_dir: dir.clone(),
        };
        let state = Mutex::new(None);
        let ops = Mutex::new(None);
        let key =
            vault_core::derive_key("viewer-test-password", &fs::read(&salt).unwrap()).unwrap();
        retain_unlocked_session(&state, &ops, key, paths.clone()).unwrap();
        let key =
            vault_core::derive_key("viewer-test-password", &fs::read(&salt).unwrap()).unwrap();
        retain_unlocked_session(&state, &ops, key, paths).unwrap();
        assert!(state.lock().unwrap().is_some());
        let mut executor = ops.lock().unwrap().take().unwrap();
        executor.stop();
        if let Some(mut key) = state.lock().unwrap().take() {
            key.zeroize();
        }
        fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(test)]
mod idle_lock_tests {
    use super::{idle_expired, IDLE_GRACE};
    use std::time::Duration;

    const M: u64 = 5;
    fn mins(n: u64) -> Duration {
        Duration::from_secs(n * 60)
    }

    #[test]
    fn the_backstop_waits_for_the_page_timer_plus_a_grace_and_never_locks_early() {
        // Bug it pins: a backstop that fired at the same moment as the page's timer would lock
        // while the page was still deciding whether to warn, or pause for a LAN server.
        assert!(!idle_expired(M, mins(M), true, false));
        assert!(!idle_expired(
            M,
            mins(M) + IDLE_GRACE - Duration::from_secs(1),
            true,
            false
        ));
        assert!(idle_expired(M, mins(M) + IDLE_GRACE, true, false));
    }

    #[test]
    fn it_does_nothing_when_off_paused_or_already_locked() {
        let long = mins(600);
        assert!(!idle_expired(0, long, true, false), "0 minutes is off");
        assert!(!idle_expired(M, long, true, true), "paused while serving");
        assert!(!idle_expired(M, long, false, false), "nothing to lock");
    }
}
