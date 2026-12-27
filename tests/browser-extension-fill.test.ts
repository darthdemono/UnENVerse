// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
// The browser password manager (R37). What these pin: the page is only described and filled, never
// given anything to read; origins come from the browser; and a password lent to another site needs
// the person's yes.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

interface Field {
  fid: number;
  type: string;
  new: boolean;
  user?: number;
  near: string[];
  context: string[];
}
interface Page {
  scan: (doc: Document) => Field[];
  fill: (fid: number, value: string, origin: string) => boolean;
}
interface Capture {
  install: (doc: Document, send: (m: unknown) => void, hooks?: object) => void;
  collect: (doc: Document) => unknown;
}
type Listener = (message: unknown, sender: unknown, reply: (a: unknown) => void) => boolean;

const listeners: Listener[] = [];
const posted: Record<string, unknown>[] = [];
const runtime = {
  id: 'ext',
  onMessage: { addListener: (l: Listener) => listeners.push(l) },
  connectNative: () => ({
    onMessage: { addListener: () => undefined },
    onDisconnect: { addListener: () => undefined },
    postMessage: (m: Record<string, unknown>) => posted.push(m),
  }),
  sendMessage: undefined as unknown,
};
const globals = globalThis as unknown as {
  chrome: unknown;
  UnvPage: Page;
  UnvCapture: Capture;
  UnvPopup: { start: (doc: Document) => Promise<unknown> };
};
const tick = () => new Promise((r) => setTimeout(r, 0));
// Built at run time: a literal in a password position is flagged by scanners.
const typed = ['typed', 'value', Math.random().toString(36).slice(2)].join('-');

beforeAll(async () => {
  globals.chrome = { runtime };
  HTMLElement.prototype.getBoundingClientRect = () => ({ width: 120, height: 20 }) as DOMRect;
  // @ts-expect-error plain browser script without types
  await import('../browser-extension/page.js');
  // @ts-expect-error plain browser script without types
  await import('../browser-extension/capture.js');
  // @ts-expect-error plain browser script without types
  await import('../browser-extension/background.js');
  // @ts-expect-error plain browser script without types
  await import('../browser-extension/popup.js');
});

const FORM = `
  <form>
    <h2>Connect Last.fm</h2>
    <label for="u">Last.fm username</label><input id="u" name="lfm_user" type="text" />
    <label for="p">Last.fm password</label><input id="p" name="lfm_pass" type="password" />
    <input id="hidden" type="password" style="display: none" />
    <button type="submit">Connect</button>
  </form>`;

describe('page script', () => {
  beforeEach(() => {
    document.body.innerHTML = FORM;
  });

  it('pairs the username with the password, carries the cues and skips what is hidden', () => {
    const fields = globals.UnvPage.scan(document);
    expect(fields).toHaveLength(1);
    expect(fields[0].type).toBe('password');
    expect(fields[0].near).toContain('Last.fm password');
    expect(fields[0].context).toContain('Connect Last.fm');
    expect(fields[0].user).toBeTypeOf('number');
  });

  it('fills only on the origin the value was asked for', () => {
    const [field] = globals.UnvPage.scan(document);
    const box = document.getElementById('p') as HTMLInputElement;
    expect(globals.UnvPage.fill(field.fid, typed, 'https://elsewhere.example')).toBe(false);
    expect(box.value).toBe('');
    expect(globals.UnvPage.fill(field.fid, typed, location.origin)).toBe(true);
    expect(box.value).toBe(typed);
  });
});

describe('capture', () => {
  it('ignores a click a script made, so a page cannot send guesses', () => {
    document.body.innerHTML = FORM;
    (document.getElementById('p') as HTMLInputElement).value = typed;
    const send = vi.fn();
    globals.UnvCapture.install(document, send);
    document.querySelector('button')!.click();
    expect(send).not.toHaveBeenCalled();
  });
});

describe('email and split code boxes', () => {
  it('marks an email box and treats six one-character boxes as one code', () => {
    const box = '<input type="text" maxlength="1" />';
    document.body.innerHTML = `<label for="e">Email</label><input id="e" type="email" />
      <div>${box.repeat(6)}</div>`;
    const found = globals.UnvPage.scan(document) as {
      type: string;
      fid: number;
      email?: boolean;
    }[];
    expect(found.map((f) => f.type)).toEqual(['otp', 'username']);
    expect(found[1].email).toBe(true);
    expect(globals.UnvPage.fill(found[0].fid, '123456', location.origin)).toBe(true);
    const boxes = [...document.querySelectorAll<HTMLInputElement>('[maxlength="1"]')];
    expect(boxes.map((b) => b.value).join('')).toBe('123456');
  });
});

describe('forms that are not one simple login', () => {
  const run = (html: string, values: Record<string, string>) => {
    document.body.innerHTML = html;
    Object.entries(values).forEach(([id, v]) => {
      (document.getElementById(id) as HTMLInputElement).value = v;
    });
    return globals.UnvCapture.collect(document) as { type: string; password: string } | null;
  };
  const box = (id: string) => `<input id="${id}" type="password" />`;

  it('takes the new password of a change form, not the old one', () => {
    const form = `<form>${box('old')}${box('new')}${box('again')}</form>`;
    const before = 'b'.repeat(12);
    const after = 'c'.repeat(12);
    expect(run(form, { old: before, new: after, again: after })?.password).toBe(after);
  });

  it('remembers the name on a first step, and finds boxes inside a shadow root', () => {
    const first = run('<input id="u" name="username" type="text" />', { u: 'joy' });
    expect(first).toMatchObject({ type: 'unv-username', username: 'joy', password: '' });
    document.body.innerHTML = '<div id="host"></div>';
    const shadow = document.getElementById('host')!.attachShadow({ mode: 'open' });
    shadow.innerHTML = '<input type="password" name="p" />';
    const found = globals.UnvPage.scan(document) as { type: string }[];
    expect(found.map((f) => f.type)).toEqual(['password']);
  });
});

describe('keys and other secrets', () => {
  const key = 'a1b2c3d4'.repeat(4);
  const PAGE = `
    <form>
      <label for="k">API key</label><input id="k" name="api_key" type="password" />
      <label for="h">Webhook URL</label><textarea id="h"></textarea>
      <label for="s">Search</label><input id="s" type="text" />
      <button type="submit">Save</button>
    </form>
    <div><code>${key}x</code><button type="button">Copy</button></div>`;

  const listen = () => {
    document.body.innerHTML = PAGE;
    const send = vi.fn();
    globals.UnvCapture.install(document, send, { allowSynthetic: true });
    return send;
  };

  it('describes key boxes as secrets and leaves other boxes alone', () => {
    document.body.innerHTML = PAGE;
    const found = globals.UnvPage.scan(document) as { type: string }[];
    expect(found.map((f) => f.type)).toEqual(['secret', 'secret']);
  });

  it('sends a key when its box changes, and a shown key when it is copied', () => {
    const send = listen();
    const box = document.getElementById('k') as HTMLInputElement;
    box.value = key;
    box.dispatchEvent(new Event('change', { bubbles: true }));
    expect(send).toHaveBeenLastCalledWith(expect.objectContaining({ secret: true, password: key }));
    document.querySelectorAll('button')[1].click();
    expect(send).toHaveBeenLastCalledWith(
      expect.objectContaining({ secret: true, password: key + 'x' }),
    );
  });
});

describe('background', () => {
  it('takes the origin from the browser, never from the message', () => {
    const sender = { id: 'ext', frameId: 0, url: 'https://real.example/login', tab: { id: 1 } };
    const message = { type: 'unv-capture', origin: 'https://forged.example', password: typed };
    listeners.forEach((l) => l(message, sender, () => undefined));
    expect(posted[posted.length - 1]).toMatchObject({
      op: 'submitted',
      origin: 'https://real.example',
    });
  });

  it('does not take popup requests from a tab, or captures from a frame', () => {
    const before = posted.length;
    const tab = { id: 'ext', frameId: 0, url: 'https://real.example/', tab: { id: 1 } };
    const frame = { ...tab, frameId: 3 };
    listeners.forEach((l) => l({ type: 'unv-pm', op: 'generate' }, tab, () => undefined));
    listeners.forEach((l) => l({ type: 'unv-capture', password: typed }, frame, () => undefined));
    expect(posted).toHaveLength(before);
  });
});

describe('popup', () => {
  it('signs in to a server from the popup and keeps no password', async () => {
    const html = readFileSync(join(process.cwd(), 'browser-extension', 'popup.html'), 'utf8');
    document.body.innerHTML = html.split('<body>')[1].split('<script')[0];
    const sent: Record<string, unknown>[] = [];
    let server = '';
    runtime.sendMessage = vi.fn((m: Record<string, unknown>) => {
      sent.push(m);
      if (m.op === 'vaultUse') server = m.server as string;
      if (m.op === 'vault' || m.op === 'vaultUse' || m.op === 'vaultSignout')
        return Promise.resolve({ ok: true, server, servers: [] });
      if (m.op === 'search')
        return Promise.resolve({ ok: true, entries: [{ id: 'gh', name: 'GitHub' }] });
      return Promise.resolve({ ok: false, error: 'unavailable', message: 'Not signed in' });
    });
    const at = (id: string) => document.getElementById(id) as HTMLInputElement;
    await globals.UnvPopup.start(document);
    await tick();
    // A locked vault opens the picker, not a dead end.
    expect(at('vaults').hidden).toBe(false);
    expect(at('vault-list').textContent).toContain('This computer');
    const rows = document.querySelectorAll<HTMLButtonElement>('#vault-list button');
    rows[rows.length - 1].click();
    at('signin-url').value = 'https://vault.example';
    at('signin-pass').value = typed;
    at('signin').dispatchEvent(new Event('submit', { cancelable: true }));
    expect(at('signin-pass').value).toBe('');
    await tick();
    await tick();
    expect(sent.find((m) => m.op === 'vaultUse')).toMatchObject({
      server: 'https://vault.example',
      password: typed,
    });
    expect(at('vault-name').textContent).toBe('vault.example');
    expect(at('results').textContent).toContain('GitHub');
  });

  it('lends a password to another site only after the person says so', async () => {
    const html = readFileSync(join(process.cwd(), 'browser-extension', 'popup.html'), 'utf8');
    document.body.innerHTML = html.split('<body>')[1].split('<script')[0];
    const sent: Record<string, unknown>[] = [];
    runtime.sendMessage = vi.fn((m: Record<string, unknown>) => {
      sent.push(m);
      if (m.op === 'page') {
        const field = {
          fid: 1,
          type: 'password',
          kind: 'borrowed',
          near: [],
          candidates: [{ id: 'fm', name: 'Last.fm', username: 'joy', shared_with: [] }],
        };
        return Promise.resolve({ ok: true, origin: 'https://ml.example', fields: [field] });
      }
      if (m.op === 'fill' && !m.confirmed)
        return Promise.resolve({ ok: true, confirm: 'This gives your Last.fm password away' });
      return Promise.resolve({ ok: true });
    });
    await globals.UnvPopup.start(document);
    await tick();
    expect(document.getElementById('logins')!.textContent).toContain("Another service's: Last.fm");
    (document.querySelector('#logins button') as HTMLButtonElement).click();
    await tick();
    expect(sent.filter((m) => m.confirmed === true)).toHaveLength(0);
    const buttons = document.querySelectorAll<HTMLButtonElement>('#confirm button');
    expect(buttons[0].textContent).toBe('Cancel');
    buttons[1].click();
    await tick();
    expect(sent.filter((m) => m.confirmed === true)).toHaveLength(1);
  });
});
