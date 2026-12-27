# ADR-0177: browser password manager, popup only, borrowed credentials

Status: accepted (R37, first release)

## Decision

- The extension is a client of `unv guard host`. The unlocked desktop answers it over the local bridge when "Allow the browser extension" is on; otherwise the host opens the vault itself. Policy is `unv_app::browser`, once.
- All interface is in the toolbar popup. No icon, menu or bar is put into a page.
- A field that names another service is offered that service's entry, after a confirmation, and the entry records the site in `shared_with`. Keys and other secrets are recognised by `browser_secret::detect` (prefix, shape, or what the box asks for) and go through the same save, share and fill rules as passwords. A second factor is never lent, and only the service's own page may update its entry. "Sign in with X" wording around a form is not a request for X's password. A look-alike host is refused.
- Host access is `activeTab`; "offer to save" asks for one site at a time.

## Rejected

- Inline menus in frames inside the page (the usual design): they can be covered or made invisible by the page, and need access to every site up front.
- Device pairing with its own keys (the phase file's design): native messaging already limits callers to the one extension id, and a local program that imitates the host can equally read the bridge or run `unv`. To be revisited with R43 grants.

## Not done

Per-entry consent levels, the reveal ledger, write-ahead pending entries, rate limits, passkeys, the server route and Windows.
