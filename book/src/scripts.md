# Use UnENVerse from scripts

Run your tools with secrets from the vault without typing the master password each time.

1. In the desktop app: Settings, Security, switch on **Allow local scripts**.
2. On each entry a script may read, tick **Let local scripts read this**. From a terminal: `unv entry set Stripe --local-scripts true`.
3. Unlock the desktop. From then on, on the same computer:

```bash
unv exec --entry Stripe_KEY -- ./deploy.sh
unv render .env.template -o .env
unv get Stripe --field KEY --out key.txt
```

These readers use the unlocked desktop when no password was given. They read only the flagged entries and cannot change the vault. If the desktop is locked or closed they stop with exit code 7 at once; add `--allow-prompt` to be asked for the password instead, or `--no-bridge` to skip the desktop altogether.

## Recipes

A tool that runs a command and reads the secret from its output:

```bash
unv --reveal get GitHub --field api_key
```

**EltePortal**, in its config file:

```toml
[secrets]
backend = "command"

[secrets.commands]
NEPTUN_PASSWORD = ["unv", "--reveal", "get", "Neptun", "--field", "api_key"]
```

**Dossify**, for any `*_command` option:

```toml
api_key_command = ["unv", "--reveal", "get", "MediaLedger", "--field", "api_key"]
```

**VS Code**, a task that needs a token:

```json
{ "label": "deploy", "type": "shell", "command": "unv exec --entry GitHub=GH_TOKEN -- ./deploy.sh" }
```

**Ansible**, on the control machine only:

```yaml
api_token: "{{ lookup('pipe', 'unv --reveal get GitHub --field api_key') }}"
```

Secret files that live on a host are the node agent's job, not Ansible's.

Any program running as your own user can do the same, which is why the switch is off by default, per entry, and goes off when you lock or quit. Windows is not supported yet. See ADR-0172.
