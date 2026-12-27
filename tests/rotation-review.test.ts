// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
/**
 * Tools -> Operations, Rotations (R13): the revoke of an old credential cannot be undone, so it is
 * off until the checks pass, and skipping them takes the entry's name typed exactly.
 */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { loadRealIndexHtml } from './helpers';
import type { Rotation } from '../src/ts/rotation-review';

let confirmAnswer = true;
const toasts: string[] = [];
vi.mock('../src/ts/utils', async (importOriginal) => {
  const real = await importOriginal<typeof import('../src/ts/utils')>();
  return {
    ...real,
    showConfirm: async () => confirmAnswer,
    showToast: (m: string) => toasts.push(m),
  };
});

const flush = () => new Promise((r) => setTimeout(r, 0));
const list = () => document.getElementById('rotation-list')!;
const button = (selector: string) => list().querySelector<HTMLButtonElement>(selector)!;

const run = (over: Partial<Rotation> = {}): Rotation => ({
  run: 'ab12',
  entry: 'Edge',
  class: 'create_overlapping',
  status: { status: 'revocation_pending', detail: 'waiting for web/env to come back' },
  generation: 3,
  issuer: 'cloudflare',
  revoked: false,
  pending: true,
  can_revoke: false,
  checks: [{ target: 'web/env', generation: 2, check: 'waiting' }],
  ...over,
});

let calls: { cmd: string; args: unknown }[] = [];
let runs: Rotation[] = [];
let refuse: string | null = null;

async function boot(tauri = true) {
  loadRealIndexHtml();
  vi.resetModules();
  delete (window as unknown as { __TAURI__?: unknown }).__TAURI__;
  if (tauri)
    (window as unknown as { __TAURI__: unknown }).__TAURI__ = {
      core: {
        invoke: async (cmd: string, args: unknown) => {
          calls.push({ cmd, args });
          if (refuse) throw new Error(refuse);
          return cmd === 'rotation_review' ? runs : {};
        },
      },
    };
  (await import('../src/ts/tools-markup')).mountToolsPanes();
  const m = await import('../src/ts/rotation-review');
  m.initRotationReview();
  await m.refreshRotations();
  return m;
}

const revokes = () => calls.filter((c) => c.cmd === 'rotation_revoke').map((c) => c.args);

beforeEach(() => {
  calls = [];
  runs = [run()];
  refuse = null;
  confirmAnswer = true;
  toasts.length = 0;
});

describe('Rotation review', () => {
  it('shows the consumers and keeps revoke off until the checks pass', async () => {
    await boot();
    expect(list().textContent).toContain('generation 3');
    expect(list().textContent).toContain('web/env: waiting (deployed generation 2)');
    expect(button('[data-rot-revoke]').disabled).toBe(true);
    button('[data-rot-revoke]').click();
    await flush();
    expect(revokes()).toEqual([]);
  });

  it('skips the checks only when the entry name is typed exactly', async () => {
    await boot();
    const typed = list().querySelector<HTMLInputElement>('[data-rot-typed]')!;
    const override = () => button('[data-rot-override]');
    const type = (v: string) => {
      typed.value = v;
      typed.dispatchEvent(new Event('input', { bubbles: true }));
    };
    type('edge');
    expect(override().disabled).toBe(true);
    type('Edge');
    expect(override().disabled).toBe(false);
    override().click();
    await flush();
    expect(revokes()).toEqual([{ run: 'ab12', overrideChecks: 'Edge' }]);
  });

  it('asks once more before a revoke whose checks passed, and reports a refusal', async () => {
    runs = [run({ can_revoke: true })];
    await boot();
    confirmAnswer = false;
    button('[data-rot-revoke]').click();
    await flush();
    expect(revokes()).toEqual([]);
    confirmAnswer = true;
    refuse = 'the issuer said no';
    button('[data-rot-revoke]').click();
    await flush();
    expect(revokes()).toEqual([{ run: 'ab12', overrideChecks: null }]);
    expect(toasts).toEqual(['Not revoked: the issuer said no']);
    expect(list().textContent).toContain('could not be read: the issuer said no');
  });

  it('offers no revoke for a finished, a PostgreSQL or a rolled run', async () => {
    runs = [run({ pending: false, revoked: true, checks: [], status: { status: 'succeeded' } })];
    await boot();
    expect(list().querySelector('button')).toBeNull();
    expect(list().textContent).toContain('old credential revoked');
    expect(list().textContent).toContain('No node has reported');

    runs = [run({ issuer: 'postgres', class: 'set_value_client_generated' })];
    await boot();
    expect(list().querySelector('button')).toBeNull();
    expect(list().textContent).toContain('--issuer postgres --resume ab12');

    runs = [run({ issuer: 'oauth', class: 'roll_provider_generated' })];
    confirmAnswer = false; // checking again revokes nothing, so it asks nothing
    await boot();
    button('[data-rot-revoke]').click();
    await flush();
    expect(revokes()).toEqual([{ run: 'ab12', overrideChecks: null }]);
  });

  it('copes with a bare status, an unknown generation and failures that are not errors', async () => {
    runs = [
      run({
        status: { status: 'running' },
        checks: [{ target: 'web/env', generation: null, check: 'waiting' }],
      }),
    ];
    const m = await boot();
    expect(list().textContent).toContain('web/env: waiting');
    expect(list().textContent).not.toContain('deployed generation');
    expect(list().querySelector('em')).toBeNull();

    // Typing or clicking outside the controls does nothing.
    list().dispatchEvent(new Event('input', { bubbles: true }));
    list().querySelector('p')!.click();
    // An override whose text box has gone sends an empty name, which the engine refuses.
    const override = button('[data-rot-override]');
    list().querySelector('[data-rot-typed]')!.remove();
    override.disabled = false;
    override.click();
    await flush();
    expect(revokes()).toEqual([{ run: 'ab12', overrideChecks: '' }]);

    (window as unknown as { __TAURI__: { core: { invoke: () => Promise<never> } } }).__TAURI__ = {
      // IPC can reject with a bare string, so the panel has to show one.
      // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors
      core: { invoke: () => Promise.reject('plain text failure') },
    };
    await m.refreshRotations();
    expect(list().textContent).toContain('could not be read: plain text failure');

    // A revoke rejected with a bare string is shown too, and a text box whose button has gone is inert.
    (
      window as unknown as { __TAURI__: { core: { invoke: (cmd: string) => Promise<unknown> } } }
    ).__TAURI__ = {
      core: {
        invoke: async (cmd: string) => {
          if (cmd === 'rotation_review') return runs;
          // eslint-disable-next-line @typescript-eslint/only-throw-error
          throw 'bare refusal';
        },
      },
    };
    await m.refreshRotations();
    list().querySelector('[data-rot-override]')!.remove();
    list()
      .querySelector('[data-rot-typed]')!
      .dispatchEvent(new Event('input', { bubbles: true }));
    runs = [run({ can_revoke: true })];
    await m.refreshRotations();
    button('[data-rot-revoke]').click();
    await flush();
    expect(toasts).toContain('Not revoked: bare refusal');

    list().remove();
    m.initRotationReview();
    await expect(m.refreshRotations()).resolves.toBeUndefined();
  });

  it('keeps a hostile name as text, says when there are no runs, and does nothing outside the app', async () => {
    runs = [run({ entry: '<img src=x onerror=alert(1)>' })];
    await boot();
    expect(list().querySelector('img')).toBeNull();
    runs = [];
    await boot();
    expect(list().textContent).toContain('No rotation runs yet');
    calls = [];
    await boot(false);
    expect(calls).toEqual([]);
    expect(list().textContent).toBe('');
  });
});

describe('rotations on a server vault', () => {
  it('does not show the rotations of the vault on this computer', async () => {
    await boot();
    const { st } = await import('../src/ts/state');
    st.store = { isRemote: true } as typeof st.store;
    calls = [];
    const m = await import('../src/ts/rotation-review');
    await m.refreshRotations();
    expect(calls.map((c) => c.cmd)).not.toContain('rotation_review');
    expect(list().textContent).toContain('server vault');
  });
});
