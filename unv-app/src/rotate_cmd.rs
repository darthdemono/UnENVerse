// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
//! `unv rotate plan|run|status`: drives `vault_core::rotation` against an issuer connector and the
//! vault entry. The engine owns the safety rules; this module only supplies the entry store and
//! the connector.
//!
//! `--issuer oauth` is the refresh grant of an `oauth_client` entry (`issuer_oauth`).
//!
//! An entry is rotated in place: its secret field takes the new value as the next generation (the
//! old value stays in the entry's version history) and `rotation.token_id` follows the credential.
//! The old credential is left valid (`revocation_pending`) unless `--revoke-now` is given. With
//! `--revoke-now` every node target that has reported this secret must first report the new value;
//! until then the run stays pending and `--resume` finishes it.

use crate::access::{default_db_path, Access};
use crate::data;
use crate::error::{CliError, CliResult};
use crate::issuer_cloudflare::Cloudflare;
use crate::issuer_oauth::{OAuth, OAuthEntry};
use crate::issuer_postgres::Postgres;
use crate::out;
use crate::rotate_consumers::NodeConsumers;
use serde_json::{json, Value};
use vault_core::rotation::{
    self, Class, Consumers, Credential, Engine, EntryStore, IssuerConnector, Outcome, Policy,
    RevokeRule, RollbackRule, Run, RunStore, SqlStore, Status, Step,
};
use vault_core::type_emit::var;

pub const CLOUDFLARE_BASE: &str = "https://api.cloudflare.com/client/v4";

pub struct Opts<'a> {
    pub entry: &'a str,
    pub issuer: &'a str,
    pub field: &'a str,
    pub token_id: Option<&'a str>,
    pub base_url: Option<&'a str>,
    pub allow_roll: bool,
    pub revoke_now: bool,
    pub resume: Option<&'a str>,
    /// The entry's name, typed to revoke a pending run although not every consumer passed.
    pub override_checks: Option<&'a str>,
    pub pg: PgOpts<'a>,
}

/// PostgreSQL settings; the admin password comes from `UNV_PG_ADMIN_PASSWORD`, never an argument.
#[derive(Default, Clone, Copy)]
pub struct PgOpts<'a> {
    pub host: Option<&'a str>,
    pub port: Option<&'a str>,
    pub database: Option<&'a str>,
    pub admin_user: Option<&'a str>,
    pub roles: Option<&'a str>,
    pub psql: Option<&'a str>,
}

/// The vault entry being rotated, as the engine sees it: a credential in one field, whose id at the
/// issuer is remembered in `rotation.token_id`.
pub struct VaultEntry<'a> {
    access: &'a Access,
    query: String,
    field: String,
    token_id: String,
    previous: Option<Credential>,
}

impl<'a> VaultEntry<'a> {
    pub fn new(access: &'a Access, query: &str, field: &str, token_id: &str) -> Self {
        Self {
            access,
            query: query.into(),
            field: field.into(),
            token_id: token_id.into(),
            previous: None,
        }
    }
}

impl VaultEntry<'_> {
    fn edit(&self, change: impl FnOnce(&mut Value)) -> Result<(), String> {
        let mut vault = self.access.load_vault().map_err(|e| e.message)?;
        let idx = data::find_entry_index(&vault, &self.query).map_err(|e| e.message)?;
        let entry = &mut data::entries_mut(&mut vault)[idx];
        change(entry);
        self.access.save(&vault).map_err(|e| e.message)
    }
}

impl EntryStore for VaultEntry<'_> {
    fn current(&self) -> Credential {
        let value = self
            .access
            .load_vault()
            .ok()
            .and_then(|v| {
                let idx = data::find_entry_index(&v, &self.query).ok()?;
                data::entries(&v)[idx]
                    .get(&self.field)?
                    .as_str()
                    .map(str::to_string)
            })
            .unwrap_or_default();
        Credential {
            id: self.token_id.clone(),
            value,
        }
    }

    fn commit(&mut self, new: &Credential, _generation: u64) -> Result<(), String> {
        self.previous = Some(self.current());
        let (field, now) = (self.field.clone(), vault_core::iso_now());
        let (value, id) = (new.value.clone(), new.id.clone());
        let token = id.clone();
        self.edit(move |e| {
            e[&field] = json!(value);
            e["rotation"] = json!({ "token_id": token });
            e["last_rotated_at"] = json!(now);
            if let Some(o) = e.as_object_mut() {
                o.remove("compromised");
            }
        })?;
        self.token_id = id;
        Ok(())
    }

    fn restore(&mut self, _old: &Credential) -> Result<(), String> {
        let prev = self
            .previous
            .clone()
            .ok_or("the previous value is not available in this process")?;
        let field = self.field.clone();
        self.edit(move |e| {
            e[&field] = json!(prev.value);
            e["rotation"] = json!({ "token_id": prev.id });
        })
    }
}

pub fn connector(o: &Opts<'_>, manager: Credential) -> CliResult<Box<dyn IssuerConnector>> {
    match o.issuer {
        "cloudflare" => Ok(Box::new(
            Cloudflare::new(o.base_url.unwrap_or(CLOUDFLARE_BASE), manager, o.allow_roll)
                .map_err(CliError::invalid)?,
        )),
        "postgres" => {
            let roles = o.pg.roles.unwrap_or("app_a,app_b");
            let (a, b) = roles
                .split_once(',')
                .filter(|(a, b)| !a.is_empty() && !b.is_empty() && a != b)
                .ok_or_else(|| {
                    CliError::invalid("--pg-roles takes two different names: app_a,app_b")
                })?;
            let admin_password = std::env::var("UNV_PG_ADMIN_PASSWORD").map_err(|_| {
                CliError::invalid("Set UNV_PG_ADMIN_PASSWORD to the admin role's password")
            })?;
            Ok(Box::new(Postgres {
                psql: o.pg.psql.unwrap_or("psql").into(),
                host: o.pg.host.unwrap_or("localhost").into(),
                port: o.pg.port.unwrap_or("5432").into(),
                database: o.pg.database.unwrap_or("postgres").into(),
                admin_user: o.pg.admin_user.unwrap_or("postgres").into(),
                admin_password,
                roles: (a.into(), b.into()),
                timeout: crate::issuer_postgres::PSQL_TIMEOUT,
            }))
        }
        other => Err(CliError::invalid(format!(
            "Unknown issuer '{other}' (available: cloudflare, postgres)"
        ))),
    }
}

fn class_of(o: &Opts<'_>) -> Class {
    if o.issuer == "postgres" {
        Class::SetValueClientGenerated
    } else if o.allow_roll || o.issuer == "oauth" {
        Class::RollProviderGenerated
    } else {
        Class::CreateOverlapping
    }
}

fn token_id(vault: &Value, idx: usize, o: &Opts<'_>) -> CliResult<String> {
    o.token_id
        .map(str::to_string)
        .or_else(|| {
            data::entries(vault)[idx]["rotation"]["token_id"]
                .as_str()
                .map(str::to_string)
        })
        .ok_or_else(|| {
            CliError::invalid(
                "The credential's id at the issuer is unknown: pass --token-id once (it is remembered)",
            )
        })
}

fn describe(run: &Run) -> Value {
    json!({
        "run": run.id,
        "entry": run.entry,
        "class": run.class,
        "step": run.step,
        "status": run.status,
        "generation": run.generation,
        "issuer": run.issuer,
        "credential_name": run.name,
        "consumers": run.consumers,
        "revoked": run.revoked,
    })
}

pub fn plan(access: &Access, o: &Opts<'_>) -> CliResult {
    let vault = access.load_vault()?;
    let idx = data::find_entry_index(&vault, o.entry)?;
    let oauth = o.issuer == "oauth";
    let id = if oauth {
        var(&data::entries(&vault)[idx], "client_id").to_string()
    } else {
        token_id(&vault, idx, o)?
    };
    let class = class_of(o);
    let provider = data::provider_of(&data::entries(&vault)[idx]).to_string();
    let mut steps = vec![
        "issue a new credential at the issuer (the old one stays valid)",
        "verify the new credential works",
        "store it in the entry as the next generation",
        "deploy to each consumer, then check each",
    ];
    if class == Class::SetValueClientGenerated {
        steps[0] = "generate a password and set it on the other role (sent as a SCRAM verifier, never as plaintext)";
        steps[1] = "verify the other role can log in with it";
    }
    steps.push(if o.revoke_now {
        "revoke the old credential (clear the old role's password)"
    } else {
        "leave the old credential valid (pass --revoke-now once nothing else uses it)"
    });
    if class == Class::RollProviderGenerated {
        steps[0] = "roll the credential in place (the old value stops working at once; not retried if the answer is lost)";
    }
    if oauth {
        steps[0] = "send the refresh token to the entry's token_url (needs --allow-roll; not retried if the answer is lost)";
        steps[1] = "check the answer holds a new access token";
        steps[4] =
            "nothing to revoke: the issuer replaces the refresh token itself, if it rotates them";
    }
    out::ok(
        "rotate.plan",
        json!({ "entry": provider, "issuer": o.issuer, "token_id": id, "class": class, "steps": steps }),
        || {
            println!("Rotating '{provider}' at {} ({class:?}):", o.issuer);
            for (n, s) in steps.iter().enumerate() {
                println!("  {}. {s}", n + 1);
            }
        },
    );
    Ok(())
}

/// Keeps a value that exists nowhere else when the vault cannot take it (locked by another
/// writer, a full disk): it goes to an owner-only file and the error says where.
struct Recovering<'a> {
    inner: SqlStore<'a>,
    entry: String,
    /// False for a client-generated value: it is stored before the issuer hears of it, so a failed
    /// write loses nothing.
    only_copy: bool,
}

impl RunStore for Recovering<'_> {
    fn save(&mut self, run: &Run) -> Result<(), String> {
        self.inner.save(run)
    }

    fn put_pending(&mut self, run_id: &str, value: &str) -> Result<(), String> {
        self.inner.put_pending(run_id, value).map_err(|e| {
            if !self.only_copy {
                return e;
            }
            match crate::oauth_cmd::save_recovery(&self.entry, value) {
                Ok(p) => format!(
                    "the vault could not store the new credential ({e}); it is in {} (0600). Put it in the entry, then delete the file",
                    p.display()
                ),
                Err(_) => format!(
                    "the new credential could not be stored or written to a recovery file ({e}); issue another at the provider"
                ),
            }
        })
    }

    fn pending(&self, run_id: &str) -> Option<String> {
        self.inner.pending(run_id)
    }

    fn clear_pending(&mut self, run_id: &str) -> Result<(), String> {
        self.inner.clear_pending(run_id)
    }
}

/// Runs or resumes a rotation and returns the run as it was left.
pub fn execute(access: &Access, o: &Opts<'_>) -> Result<Run, CliError> {
    let conn = access.conn()?;
    rotation::init_schema(&conn).map_err(CliError::from)?;
    vault_core::identity::require_active(&conn, "rotate credentials")
        .map_err(CliError::conflict)?;
    let vault = access.load_vault()?;
    let idx = data::find_entry_index(&vault, o.entry)?;
    let entry = &data::entries(&vault)[idx];
    let oauth = o.issuer == "oauth";
    // A resumed run already knows which credential it is replacing; a new one asks the entry or
    // the caller.
    let resumed = match o.resume {
        Some(rid) => Some(
            rotation::load_run(&conn, rid)
                .map_err(CliError::from)?
                .ok_or_else(|| CliError::not_found(format!("No rotation run {rid}")))?,
        ),
        None => None,
    };
    let provider = data::provider_of(entry).to_string();
    // Asked before anything else about the entry, so a missing id is the first thing reported.
    let new_old_id = match resumed {
        Some(_) => String::new(),
        None if oauth => var(entry, "client_id").to_string(),
        None => token_id(&vault, idx, o)?,
    };
    // What the consumers of an OAuth client hold is its access token.
    let field = if oauth && o.field == "api_key" {
        "access_token"
    } else {
        o.field
    };
    let value = if oauth {
        if data::secret_type_of(entry) != "oauth_client" {
            return Err(CliError::invalid(format!(
                "'{provider}' is not an oauth_client entry"
            )));
        }
        var(entry, "refresh_token").to_string()
    } else {
        entry
            .get(o.field)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    if value.is_empty() {
        return Err(CliError::invalid(format!(
            "'{provider}' has no value in {}",
            if oauth { "refresh_token" } else { o.field }
        )));
    }
    if let Some(typed) = o.override_checks {
        let pending = resumed
            .as_ref()
            .filter(|r| matches!(r.status, Status::RevocationPending(_)) && !r.revoked)
            .ok_or_else(|| {
                CliError::invalid(
                    "Only a run that is waiting to revoke can skip the checks: pass --resume",
                )
            })?;
        if pending.entry != typed {
            return Err(CliError::invalid(
                "Revoking without the checks needs the entry's name, typed exactly",
            ));
        }
    }
    let generation = entry["version_history"]
        .as_array()
        .map_or(1, |h| h.len() as u64 + 2);
    let revoke = if o.override_checks.is_some() {
        RevokeRule::Override
    } else if o.revoke_now || oauth {
        RevokeRule::AfterAllChecked
    } else {
        RevokeRule::Never
    };
    let mut run = match resumed {
        Some(mut run) => {
            run.reopen(revoke); // changes a pending revocation only
            run
        }
        None => {
            let mut run = Run::plan(
                &vault_core::new_uuid()[..8],
                &provider,
                generation,
                class_of(o),
                Policy {
                    revoke,
                    // A replaced refresh token cannot be put back.
                    rollback: if oauth {
                        RollbackRule::Stop
                    } else {
                        RollbackRule::RestoreOnFailure
                    },
                },
                &new_old_id,
            );
            run.field = field.to_string();
            run.issuer = o.issuer.to_string();
            run.base_url = o.base_url.map(String::from);
            run
        }
    };
    if run.is_finished() {
        return Err(CliError::conflict(format!(
            "Run {} already finished ({:?})",
            run.id, run.status
        )));
    }
    if !run.field.is_empty() && run.field != field {
        return Err(CliError::invalid(format!(
            "Run {} rotates the field {}: pass --field {}",
            run.id, run.field, run.field
        )));
    }
    // A resume with another --issuer would ask the wrong service to revoke the credential.
    if !run.issuer.is_empty() && run.issuer != o.issuer {
        return Err(CliError::invalid(format!(
            "Run {} was started with another issuer: pass --issuer {}",
            run.id, run.issuer
        )));
    }
    // Once a run has stored its new value, the entry holds that credential and not the old one.
    let id = if run.step > Step::Committing {
        let held = if oauth {
            Some(var(entry, "client_id"))
        } else {
            entry["rotation"]["token_id"].as_str()
        };
        if provider != run.entry || held != run.new_id.as_deref() {
            return Err(CliError::conflict(format!(
                "'{provider}' no longer holds the credential run {} created; revoke the old one at the issuer",
                run.id
            )));
        }
        held.unwrap_or_default().to_string()
    } else {
        run.old_id.clone()
    };
    let mut issuer: Box<dyn IssuerConnector> = if oauth {
        if !o.allow_roll {
            return Err(CliError::invalid(
                "A refresh can stop the old refresh token working at once: pass --allow-roll",
            ));
        }
        Box::new(OAuth::new(entry).map_err(CliError::invalid)?)
    } else {
        connector(
            o,
            Credential {
                id: id.clone(),
                value,
            },
        )?
    };
    if run.step != Step::Planned && !issuer.capabilities().contains(&run.class) {
        return Err(CliError::invalid(format!(
            "Run {} was started with another issuer or without --allow-roll: pass the same options",
            run.id
        )));
    }
    let entry_id = entry["id"].as_str().unwrap_or("");
    let mut consumers = NodeConsumers::new(
        &conn,
        entry_id,
        field,
        default_db_path().with_file_name("nodes.json"),
    );
    let mut store_entry: Box<dyn EntryStore + '_> = if oauth {
        Box::new(OAuthEntry {
            access,
            query: o.entry.to_string(),
        })
    } else {
        Box::new(VaultEntry::new(access, o.entry, o.field, &id))
    };
    let mut store = Recovering {
        inner: SqlStore { conn: &conn },
        entry: provider.clone(),
        only_copy: run.class != Class::SetValueClientGenerated,
    };
    let gen = || {
        use base64::Engine as _;
        let bytes: [u8; 32] = rand::random();
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    };
    Engine {
        issuer: issuer.as_mut(),
        consumers: &mut consumers,
        entry: store_entry.as_mut(),
        store: &mut store,
        generate: &gen,
    }
    .run(&mut run)
    .map_err(CliError::from)?;
    let _ = store.save(&run);
    Ok(run)
}

pub fn run(access: &Access, o: &Opts<'_>) -> CliResult {
    let run = execute(access, o)?;
    let summary = describe(&run);
    out::ok("rotate.run", summary, || {
        println!("Run {}: {:?}", run.id, run.status);
        println!("  step {:?}, revoked: {}", run.step, run.revoked);
        if !run.consumers.is_empty() {
            let checked = run.consumers.values().filter(|s| *s == "checked").count();
            println!(
                "  consumers checked: {checked} of {} (details: unv rotate status {})",
                run.consumers.len(),
                run.id
            );
        }
        if matches!(run.status, Status::RevocationPending(_)) && !run.revoked {
            println!("  {}", resume_hint(o, &run.id));
        }
    });
    match run.status {
        Status::Succeeded | Status::RevocationPending(_) => Ok(()),
        Status::RolledBack(m) | Status::Failed(m) | Status::NeedsAttention(m) => {
            Err(CliError::conflict(m))
        }
        Status::Running => Ok(()),
    }
}

/// The command that finishes a pending revocation, with the options that must match this run's.
fn resume_hint(o: &Opts<'_>, run: &str) -> String {
    let mut extra = String::new();
    if o.issuer != "cloudflare" {
        extra = format!(" --issuer {} (and the same --pg- options)", o.issuer);
    }
    if o.allow_roll {
        extra = format!(" --allow-roll{extra}");
    }
    if o.field != "api_key" {
        extra = format!(" --field {}{extra}", o.field);
    }
    format!(
        "Once every consumer has the new value: unv rotate run '{}' --resume {run} --revoke-now{extra}",
        o.entry
    )
}

/// One run as the review screen and `rotate status` show it. For a run waiting to revoke, the
/// checks are what the node hosts report now, not what they said when the run stopped.
fn review_run(conn: &vault_core::SqlConnection, vault: &Value, run: &Run) -> Value {
    let mut out = describe(run);
    let pending = matches!(run.status, Status::RevocationPending(_)) && !run.revoked;
    let mut checks = Vec::new();
    let mut passed = false;
    let id = data::find_entry_index(vault, &run.entry)
        .ok()
        .map(|idx| data::entries(vault)[idx]["id"].clone());
    if let Some(id) = id {
        let entry_id = id.as_str().unwrap_or("");
        let field = if run.field.is_empty() {
            "api_key"
        } else {
            &run.field
        };
        let rows = vault_core::lifecycle::deployment_state(conn, entry_id).unwrap_or_default();
        let mut consumers = NodeConsumers::new(
            conn,
            entry_id,
            field,
            default_db_path().with_file_name("nodes.json"),
        );
        passed = true;
        for target in consumers.required() {
            let check = match consumers.check(&target) {
                Outcome::Ok => "checked",
                Outcome::Offline => "waiting",
                Outcome::Failed(_) => "failed",
            };
            passed &= check == "checked";
            let generation = rows
                .iter()
                .find(|r| r["field"] == field && r["target_id"] == target.as_str())
                .map(|r| r["generation"].clone());
            checks.push(json!({ "target": target, "generation": generation, "check": check }));
        }
    }
    out["pending"] = json!(pending);
    out["checks"] = json!(checks);
    out["can_revoke"] = json!(pending && passed);
    out
}

/// The review screen's revoke: finishes a run that is waiting, with the issuer it was started
/// with. The new credential in the entry is what talks to the issuer. PostgreSQL needs the admin
/// password, which only a terminal has, so it is finished there.
pub fn finish(access: &Access, id: &str, override_checks: Option<&str>) -> Result<Value, CliError> {
    let conn = access.conn()?;
    rotation::init_schema(&conn).map_err(CliError::from)?;
    let run = rotation::load_run(&conn, id)
        .map_err(CliError::from)?
        .ok_or_else(|| CliError::not_found(format!("No rotation run {id}")))?;
    if !matches!(run.status, Status::RevocationPending(_)) || run.revoked {
        return Err(CliError::conflict(format!(
            "Run {id} is not waiting to revoke anything"
        )));
    }
    // Runs saved before the issuer was recorded: only postgres chooses its own values.
    let issuer = match (run.issuer.as_str(), run.class) {
        ("postgres", _) | ("", Class::SetValueClientGenerated) => {
            return Err(CliError::invalid(format!(
                "A PostgreSQL run is finished in a terminal: unv rotate run '{}' --issuer postgres --resume {id} --revoke-now",
                run.entry
            )))
        }
        ("", _) => "cloudflare",
        (name, _) => name,
    };
    let done = execute(
        access,
        &Opts {
            entry: &run.entry,
            issuer,
            field: if run.field.is_empty() {
                "api_key"
            } else {
                &run.field
            },
            token_id: None,
            base_url: run.base_url.as_deref(),
            allow_roll: run.class == Class::RollProviderGenerated,
            revoke_now: true,
            resume: Some(id),
            override_checks,
            pg: PgOpts::default(),
        },
    )?;
    Ok(review_run(&conn, &access.load_vault()?, &done))
}

/// Every run, or the one asked for, with its consumers' current checks.
pub fn review(access: &Access, run: Option<&str>) -> Result<Vec<Value>, CliError> {
    let conn = access.conn()?;
    rotation::init_schema(&conn).map_err(CliError::from)?;
    vault_core::lifecycle::init_schema(&conn).map_err(CliError::from)?;
    let runs = match run {
        Some(id) => vec![rotation::load_run(&conn, id)
            .map_err(CliError::from)?
            .ok_or_else(|| CliError::not_found(format!("No rotation run {id}")))?],
        None => rotation::list_runs(&conn).map_err(CliError::from)?,
    };
    let vault = access.load_vault_or_empty()?;
    Ok(runs.iter().map(|r| review_run(&conn, &vault, r)).collect())
}

pub fn status(access: &Access, run: Option<&str>) -> CliResult {
    let runs = review(access, run)?;
    out::ok("rotate.status", json!({ "runs": runs }), || {
        if runs.is_empty() {
            println!("No rotation runs.");
        }
        for r in &runs {
            let text = |v: &Value| v.as_str().unwrap_or("").to_string();
            println!(
                "{}  {}  {}  {}  {}",
                text(&r["run"]),
                text(&r["entry"]),
                text(&r["step"]),
                text(&r["status"]["status"]),
                text(&r["status"]["detail"])
            );
            for c in r["checks"].as_array().into_iter().flatten() {
                println!("  {}: {}", text(&c["target"]), text(&c["check"]));
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_resume_hint_repeats_the_options_that_must_match() {
        let mut o = Opts {
            entry: "Edge",
            issuer: "cloudflare",
            field: "api_key",
            token_id: None,
            base_url: None,
            allow_roll: false,
            revoke_now: false,
            resume: None,
            override_checks: None,
            pg: PgOpts::default(),
        };
        let hint = resume_hint(&o, "ab12");
        assert!(
            hint.ends_with("unv rotate run 'Edge' --resume ab12 --revoke-now"),
            "{hint}"
        );
        o.issuer = "postgres";
        o.field = "api_secret";
        let hint = resume_hint(&o, "ab12");
        assert!(
            hint.ends_with("--field api_secret --issuer postgres (and the same --pg- options)"),
            "{hint}"
        );
    }
}
