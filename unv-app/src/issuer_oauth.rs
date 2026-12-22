// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
//! The OAuth refresh grant as a rotation kind (R13): the issuer answers with a new access token and
//! may replace the refresh token, after which the old one is dead. So it is a roll: sent once, never
//! retried, and there is nothing to revoke afterwards. The answer is kept in the vault
//! (`rotation_pending`) before the entry is touched, as `unv oauth refresh` stores first.

use crate::access::Access;
use crate::data;
use serde_json::{json, Value};
use vault_core::oauth::{apply_grant, parse_grant};
use vault_core::rotation::{
    Class, Credential, EntryStore, IssuerConnector, IssuerError, Reconcile, StepKind,
};
use vault_core::type_emit::var;

fn only_rolls<T>() -> Result<T, IssuerError> {
    Err(IssuerError::Rejected("an OAuth refresh only rolls".into()))
}

/// The token endpoint of one `oauth_client` entry. The credential it rolls has the client id as its
/// id; its new value is the issuer's whole answer, so both tokens travel together.
pub struct OAuth {
    url: String,
    form: Vec<(String, String)>,
}

impl OAuth {
    pub fn new(entry: &Value) -> Result<Self, String> {
        let (url, form) = vault_core::oauth::refresh_request(entry)?;
        Ok(Self { url, form })
    }
}

impl IssuerConnector for OAuth {
    fn capabilities(&self) -> Vec<Class> {
        vec![Class::RollProviderGenerated]
    }

    fn verify(&mut self, c: &Credential) -> Result<(), IssuerError> {
        let body: Value = serde_json::from_str(&c.value).unwrap_or(Value::Null);
        parse_grant(&body)
            .map(|_| ())
            .map_err(IssuerError::Rejected)
    }

    fn create(&mut self, _: &str) -> Result<Credential, IssuerError> {
        only_rolls()
    }

    fn set_value(&mut self, _: &str, _: &str) -> Result<(), IssuerError> {
        only_rolls()
    }

    fn roll(&mut self, current: &Credential) -> Result<Credential, IssuerError> {
        let host = vault_core::oauth::refresh_host(&self.url).to_string();
        let resp = crate::tls::build_issuer_client(std::time::Duration::from_secs(20))
            .map_err(|e| IssuerError::Rejected(e.message))?
            .post(&self.url)
            .header("Accept", "application/json")
            .form(&self.form)
            .send()
            .map_err(|e| {
                IssuerError::Lost(format!("could not reach {host}: {}", e.without_url()))
            })?;
        let status = resp.status();
        let body: Value = resp.json().unwrap_or(Value::Null);
        match parse_grant(&body) {
            Ok(_) => Ok(Credential {
                id: current.id.clone(),
                value: body.to_string(),
            }),
            // The issuer named an error, or refused the request: nothing was rotated.
            Err(e) if body.get("error").is_some() => Err(IssuerError::Rejected(e)),
            Err(_) if status.is_client_error() => Err(IssuerError::Rejected(format!(
                "{host} answered HTTP {status}"
            ))),
            Err(e) => Err(IssuerError::Lost(format!(
                "{host} answered HTTP {status}: {e}"
            ))),
        }
    }

    fn revoke(&mut self, _: &Credential) -> Result<(), IssuerError> {
        only_rolls()
    }

    fn reconcile(&mut self, _: &StepKind, _: &str) -> Result<Reconcile, IssuerError> {
        Ok(Reconcile::Unknown)
    }
}

/// The entry an OAuth refresh writes to.
pub struct OAuthEntry<'a> {
    pub access: &'a Access,
    pub query: String,
}

impl EntryStore for OAuthEntry<'_> {
    fn current(&self) -> Credential {
        let entry = self
            .access
            .load_vault()
            .ok()
            .and_then(|v| {
                let idx = data::find_entry_index(&v, &self.query).ok()?;
                Some(data::entries(&v)[idx].clone())
            })
            .unwrap_or_default();
        Credential {
            id: var(&entry, "client_id").to_string(),
            value: var(&entry, "refresh_token").to_string(),
        }
    }

    fn commit(&mut self, new: &Credential, _generation: u64) -> Result<(), String> {
        let Ok(body) = serde_json::from_str::<Value>(&new.value) else {
            // A run resumed after the write reads the entry itself back: nothing left to do.
            return if new.value == self.current().value {
                Ok(())
            } else {
                Err("the stored answer of the issuer cannot be read".into())
            };
        };
        let grant = parse_grant(&body)?;
        let mut vault = self.access.load_vault().map_err(|e| e.message)?;
        let idx = data::find_entry_index(&vault, &self.query).map_err(|e| e.message)?;
        let entry = &mut data::entries_mut(&mut vault)[idx];
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        apply_grant(entry, &grant, now);
        entry["last_rotated_at"] = json!(vault_core::iso_now());
        if let Some(o) = entry.as_object_mut() {
            o.remove("compromised");
        }
        self.access.save(&vault).map_err(|e| e.message)
    }

    fn restore(&mut self, _: &Credential) -> Result<(), String> {
        Err("a refresh token that was replaced cannot be put back".into())
    }
}
