# UnENVerse browser extension

Fills and saves logins from your own vault, recognises when one site asks for another site's password, and stops you pasting a stored secret into an AI chat. It talks only to the UnENVerse program on this computer, or to your own server if you pick one.

## Use

Open the toolbar popup on a page with a login. It lists the accounts that fit each field; **Fill** writes into the page. `Ctrl+Shift+U` fills without the popup, but only when every field has exactly one account of the site's own. Tick **Offer to save on this site** to be asked, in the popup, after you sign in there.

## Another service's password

A tracker asks for your Last.fm password, a sync tool for your Nextcloud one. The extension reads the words on and around each field and matches them against your entry names and the sites they are used on. Such a field is offered **that** entry, never the page's own, and the first fill asks you to confirm, naming the page. The yes is stored on the entry (`shared_with`), so:

- the next fill needs no question,
- the popup shows where else the password is held, with **Forget**,
- when you change the password, you are told which sites still have the old one,
- typing a known password on a new site offers to record it, and choosing it for a new account warns you.

The popup also searches the whole vault and copies a name, secret or code: the copy is done by the local program, so the value never enters the browser, and the clipboard is cleared after 30 seconds. A borrowing site can never overwrite your stored password; only the service's own page can. With "offer to save" on for a site, it also offers to keep API keys, tokens, client secrets, webhooks, calendar feed (`.ics`) addresses, database URLs and private keys: when you save the form, leave the box, or copy a key the page shows you. Keys are filled from the popup only. An email box gets the account's email, a login that asks for the name first is filled on its own page, and a 2FA code fills one box or one box per digit. When you switch two-factor on for a site and copy its setup key, the extension offers to add it to that login. A second factor is never filled on another service's field. A page that imitates a site you have (`paypa1.com`, `paypal-login.com`) gets nothing, whatever its fields say.

## Choose a vault

The name at the top of the popup is the vault in use. Press it to switch:

- **This computer**: the unlocked desktop app.
- A server you are signed in to, from here or with `unv login`: one click.
- **Add a server**: type the address, the password, a username if you are not the owner, and a 2FA code if the account has one. The password is used once to sign in and is not stored; what is kept is the same session `unv login` keeps.

An address must be `https`, except for this computer. A server with a self-signed certificate has to be pinned once in a terminal with `unv login --tofu`. **Sign out** removes the session for the terminal too.

## What the page can see

Only the value you fill into it. Nothing of the extension is drawn inside a page, so there is nothing to cover, restyle or click through. The page's address is always taken from the browser, never from the page. A typed password waits in the background script's memory for at most five minutes and is never written to storage.

## Install

1. In the desktop app: **Settings, Allow the browser extension**. Without a desktop, `unv login` to a server, or `UNV_PASSWORD`, works too.
2. `unv guard install-host --browser firefox   # with --server URL (or UNV_SERVER_URL) the host uses that server` (or `chrome`, `chromium` or `brave` with `--extension-id <id>`).
3. Load `browser-extension/` as an unpacked extension and restart the browser.

Only `password` entries are offered to the browser. An entry with `browser_fill: false` is never offered.

## Limits

- Any program running as your user can ask the desktop what the extension can, as with local scripts. Keep the switch off on a shared account.
- Top frame only: a login form inside an embedded frame is not filled.
- Look-alike detection catches imitations of sites already on an entry, not every phishing page.
- Passkeys, cards and identities are not filled. Windows is not supported yet.
