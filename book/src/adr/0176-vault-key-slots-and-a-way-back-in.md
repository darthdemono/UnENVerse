# ADR-0176: Vault key slots, and a way back in

Status: proposed (no code yet). The maintainer asked for a backup way into the vault on 2026-12-22.

## Context

The database key is the Argon2id output of the master password and `vault.salt`. A forgotten password means a lost vault, and no second way in can exist. Recovery phrases, recovery codes, security keys and passkeys all need the same missing layer (R36 part B, R42).

## Decision

**A data key and slots.** A random 256-bit data key (DEK) becomes the SQLCipher key. A slot is one way to get it: the DEK encrypted under a key that one method produces.

**`vault.slots`.** A versioned JSON file beside `vault.salt`, mode 0600. Each slot holds an id, a kind, a label, a creation date, its salt, a nonce and the wrapped DEK. No password, phrase or code is stored. Wrapping is AES-256-GCM (already used for `.vaultbak`), with the version, slot id and kind as associated data, so a slot cannot be edited into another kind.

**Slot kinds.** First release: `password`, `recovery_phrase`, `recovery_code`. Later, in the same format: `key`, `password+key`, `passkey`, `device`.

| Kind            | Secret                                  | Derivation                                                                         |
| --------------- | --------------------------------------- | ---------------------------------------------------------------------------------- |
| password        | master password                         | Argon2id m=65536 t=3 p=1                                                           |
| recovery_phrase | 24 BIP39 words, 256 bits, with checksum | the same                                                                           |
| recovery_code   | 10 codes of 80 bits, each used once     | the same, one shared salt for the set, so a guess costs one derivation and not ten |

**Using a recovery slot.** It opens the vault and then requires a new master password. A used code's slot is removed. The phrase stays until revoked.

**Old vaults.** No `vault.slots` means the password-derived key is the DEK, and the vault opens as it does today. Nothing changes until the first recovery method is added. Then the vault is rekeyed once to a random DEK with the existing crash-safe rekey, and a password slot is written.

**Crash safety.** The new slot file is written as `vault.slots.pending` before the rekey and renamed after it. On start, a pending file is kept only if its password slot opens the database, otherwise it is deleted. A database whose key lives only in a missing slot file is reported as such, never given a new salt.

**Where it is allowed.** Off by default. The server refuses recovery slots from remote clients unless started with an explicit flag, and failed attempts share the unlock rate limit. Audit events: `vault.recovery.created`, `used`, `revoked`. `unv doctor` says which slots exist. `--dry-run` writes nothing.

## Not chosen

- **Shamir shares.** Splitting the phrase among people is a later slot kind; one person with one safe place does not need it.
- **A code held by a server.** There is no server we could trust with it.
- **`age` for wrapping.** It would add a second envelope format for a 32-byte key.

## Consequences

- A recovery phrase is a second master password. Whoever holds the paper holds the vault.
- A copy of `vault.slots` taken earlier, plus a code used since, still unwraps the same DEK. `unv vault rekey` changes the DEK and asks you to create the recovery methods again.
- A vault with slots does not open in releases older than the one that adds them. The changelog and `unv vault status` say so, and removing all recovery slots returns it to the old form.
- `vault.slots` must be in full-vault archives together with the salt. A `.vaultbak` has its own password and is unaffected.
