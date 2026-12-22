// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
//! The node targets that use a credential, as the rotation engine sees them (R27). The hub pushes by
//! itself after the vault is saved, so deploying and checking only read what each node reported.

use std::path::PathBuf;
use vault_core::nodes::NodeStore;
use vault_core::rotation::{Consumers, Credential, Outcome};
use vault_core::{lifecycle, SqlConnection};

/// Stands for every target when the rows cannot be read: it never reports, so nothing is revoked.
const UNREADABLE: &str = "deployment state (unreadable)";

pub struct NodeConsumers<'a> {
    conn: &'a SqlConnection,
    entry_id: &'a str,
    field: &'a str,
    /// The node registry, `nodes.json` beside the vault.
    registry: PathBuf,
}

impl<'a> NodeConsumers<'a> {
    pub fn new(
        conn: &'a SqlConnection,
        entry_id: &'a str,
        field: &'a str,
        registry: PathBuf,
    ) -> Self {
        Self {
            conn,
            entry_id,
            field,
            registry,
        }
    }

    fn outcome(&self, target: &str) -> Outcome {
        lifecycle::deployment_outcome(self.conn, self.entry_id, self.field, target)
            .unwrap_or(Outcome::Offline)
    }
}

impl Consumers for NodeConsumers<'_> {
    // ponytail: a target removed from a live node keeps its row, so revocation stays pending for
    // good. That fails safe; dropping rows when a node stops declaring a target would lift it.
    fn required(&self) -> Vec<String> {
        let Ok(rows) = lifecycle::deployment_state(self.conn, self.entry_id) else {
            return vec![UNREADABLE.into()];
        };
        // A target is dropped only when the registry says its node was revoked. A registry that is
        // missing or unreadable (another `--nodes-file`, a copied vault) drops nothing.
        let nodes = NodeStore::open(&self.registry)
            .map(|s| s.list())
            .unwrap_or_default();
        let revoked = |target: &str| {
            let name = target.split('/').next().unwrap_or("");
            let mut named = nodes.iter().filter(|n| n.name == name).peekable();
            named.peek().is_some() && named.all(|n| n.revoked_at.is_some())
        };
        rows.iter()
            .filter(|r| r["field"] == self.field)
            .filter_map(|r| r["target_id"].as_str())
            .filter(|t| !revoked(t))
            .map(String::from)
            .collect()
    }

    fn deploy(&mut self, id: &str, _: &Credential, _: u64) -> Outcome {
        self.outcome(id)
    }

    fn check(&mut self, id: &str) -> Outcome {
        self.outcome(id)
    }

    // Restoring the entry's value is enough: the hub pushes it like any other save.
    fn redeploy_previous(&mut self, _: &str) -> Outcome {
        Outcome::Ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_cannot_be_read_never_counts_as_done_and_only_a_revoked_node_is_dropped() {
        let dir = std::env::temp_dir().join(format!("unv-consumers-{}", vault_core::new_uuid()));
        let conn = SqlConnection::open_in_memory().unwrap();
        let mut c = NodeConsumers::new(&conn, "e1", "api_key", dir.join("nodes.json"));
        // No table to read: something is waited for, and it never reports.
        assert_eq!(c.required(), [UNREADABLE]);
        assert_eq!(c.check(UNREADABLE), Outcome::Offline);
        lifecycle::init_schema(&conn).unwrap();
        conn.execute_batch(
            "INSERT INTO deployment_state (entry_id, field, target_id, generation, result)
             VALUES ('e1', 'api_key', 'web/db', 1, 'applied'), ('e1', 'api_secret', 'web/other', 1, 'applied')",
        )
        .unwrap();
        // No registry: the target stays, and the other field's row is not this rotation's.
        assert_eq!(c.required(), ["web/db"]);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("nodes.json"), "not json").unwrap();
        assert_eq!(c.required(), ["web/db"]);
        assert_eq!(c.redeploy_previous("web/db"), Outcome::Ok);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
