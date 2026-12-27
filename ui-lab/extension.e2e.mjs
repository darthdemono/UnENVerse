// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
/**
 * The extension in a real Chromium, talking to the real `unv` host over native messaging, against
 * a throwaway vault. jsdom cannot see the manifest, the service worker or the host wiring.
 *
 * Run: `cargo build -p unv-cli && node ui-lab/extension.e2e.mjs`
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { chromium } from '@playwright/test';

const unv = resolve(process.env.UNV_BIN ?? 'target/debug/unv');
const root = mkdtempSync(join(tmpdir(), 'unv-ext-'));
const secret = () => randomBytes(12).toString('base64url');
const env = {
  PATH: process.env.PATH,
  HOME: join(root, 'home'),
  XDG_DATA_HOME: join(root, 'data'),
  XDG_CONFIG_HOME: join(root, 'config'),
  XDG_STATE_HOME: join(root, 'state'),
  UNV_PASSWORD: secret(),
};
for (const dir of [env.HOME, env.XDG_DATA_HOME, env.XDG_CONFIG_HOME, env.XDG_STATE_HOME])
  mkdirSync(dir, { recursive: true });
const run = (...args) => execFileSync(unv, args, { env, encoding: 'utf8' });

const form = (words) =>
  `<!doctype html><title>t</title><form onsubmit="return false">
   <label>Username <input name="username" autocomplete="username"></label>
   <label>${words} <input type="password" name="password"></label>
   <button type="submit">Sign in</button></form>`;
const server = createServer((req, res) => {
  res.setHeader('content-type', 'text/html');
  res.end(form(req.url === '/borrow' ? 'Last.fm password' : 'Password'));
});
await new Promise((done) => server.listen(0, '127.0.0.1', done));
const port = server.address().port;
const own = `http://127.0.0.1:${port}`;
const other = `http://localhost:${port}`;

const password = secret();
const lent = secret();
run('--init', 'status');
const add = (name, key, url) =>
  run('entry', 'add', name, '--key', key, '--type', 'password', '--account', 'joy', '--url', url);
add('Local Tracker', password, own);
add('Last.fm', lent, 'https://www.last.fm');

// The shipped extension, with two test-only changes: the site permission is granted up front (a
// headless browser cannot answer the prompt), and the popup may be driven from a tab.
const extension = join(root, 'extension');
cpSync('browser-extension', extension, { recursive: true });
const manifest = JSON.parse(readFileSync(join(extension, 'manifest.json'), 'utf8'));
manifest.host_permissions = ['http://127.0.0.1/*', 'http://localhost/*'];
writeFileSync(join(extension, 'manifest.json'), JSON.stringify(manifest));
const background = readFileSync(join(extension, 'background.js'), 'utf8');
const patched = background.replace(
  "message.type !== 'unv-pm' || sender.tab",
  "message.type !== 'unv-pm'",
);
assert.notEqual(patched, background, 'the popup sender check moved; update this script');
writeFileSync(join(extension, 'background.js'), patched);

const profile = join(root, 'profile');
const context = await chromium.launchPersistentContext(profile, {
  channel: 'chromium',
  env,
  args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`],
});
try {
  const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent('serviceworker'));
  const id = new URL(worker.url()).host;
  run('guard', 'install-host', '--browser', 'chromium', '--extension-id', id);
  const hosts = join(profile, 'NativeMessagingHosts');
  mkdirSync(hosts, { recursive: true });
  cpSync(join(env.HOME, '.config/chromium/NativeMessagingHosts'), hosts, { recursive: true });

  const web = await context.newPage();
  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${id}/popup.html`);
  /** The popup as if opened from the toolbar over `url`. */
  const openOn = async (url) => {
    await web.goto(url);
    await web.bringToFront();
    await popup.reload();
  };

  // Its own login: name and password.
  await openOn(`${own}/login`);
  await popup.locator('#logins').getByText('Local Tracker').first().waitFor();
  await popup.locator('#logins').getByRole('button', { name: 'Fill' }).first().click();
  await popup.getByText('Filled').waitFor();
  assert.equal(await web.locator('[name=username]').inputValue(), 'joy');
  assert.equal(await web.locator('[name=password]').inputValue(), password);

  // Another site asking for that password: named as such, and confirmed once.
  await openOn(`${other}/borrow`);
  await popup.getByText("Another service's: Last.fm").first().waitFor();
  await popup.locator('#logins').getByRole('button', { name: 'Fill' }).first().click();
  assert.equal(await web.locator('[name=password]').inputValue(), '', 'filled before the yes');
  await popup.getByRole('button', { name: 'Fill anyway' }).click();
  await popup.getByText('Filled').waitFor();
  assert.equal(await web.locator('[name=password]').inputValue(), lent);

  // A login typed for the first time is offered, and saved on a yes.
  await openOn(`${other}/login`);
  await popup.locator('#watch:not([disabled])').check();
  await popup.waitForTimeout(500);
  await web.bringToFront();
  await web.locator('[name=username]').fill('newname');
  await web.locator('[name=password]').fill(secret());
  await web.locator('button').click();
  await web.waitForTimeout(1000);
  await popup.reload();
  await popup.locator('#pending').getByRole('button', { name: 'Save' }).click();
  await popup.getByText('Done').waitFor();
  assert.match(run('entry', 'ls'), /localhost/);

  console.log('extension: fill, borrowed fill and save passed');
} catch (error) {
  // What the popup said is the only clue a runner leaves behind.
  for (const page of context.pages())
    if (page.url().startsWith('chrome-extension:'))
      console.error(await page.locator('body').innerText());
  throw error;
} finally {
  await context.close();
  server.close();
}
