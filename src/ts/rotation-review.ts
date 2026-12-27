// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
/**
 * Tools -> Operations, Rotations (R13): each rotation run, what its consumers report now, and the
 * revoke of the old credential. Revoke is off until every check passed; skipping the checks needs
 * the entry's name typed out. The engine in Rust (`rotate_cmd::finish`, the same code as
 * `unv rotate run --resume`) enforces both; the disabled buttons only say so.
 */
import { html, setHtml } from './html';
import { showConfirm, showToast } from './utils';
import { invokeTauri, isTauri } from './tauri';
import { st } from './state';

export interface Rotation {
  run: string;
  entry: string;
  class: string;
  status: { status: string; detail?: string };
  generation: number;
  issuer: string;
  revoked: boolean;
  pending: boolean;
  can_revoke: boolean;
  checks: { target: string; generation: number | null; check: string }[];
}

/** A roll or a refresh has no old credential left to revoke; it only waits for its consumers. */
const isRoll = (r: Rotation) => r.class === 'roll_provider_generated';
const needsTerminal = (r: Rotation) =>
  r.issuer === 'postgres' || r.class === 'set_value_client_generated';

function actions(r: Rotation) {
  if (!r.pending) return '';
  if (needsTerminal(r))
    return html`<p class="tool-hint">
      Finish it in a terminal:
      <span class="mono">unv rotate run '${r.entry}' --issuer postgres --resume ${r.run} --revoke-now</span>
    </p>`;
  if (isRoll(r))
    return html`<button class="btn btn-ghost btn-sm" data-rot-revoke="${r.run}">Check again</button>`;
  const gate = r.can_revoke
    ? html`<button class="btn btn-accent btn-sm" data-rot-revoke="${r.run}">Revoke old credential</button>`
    : html`<button class="btn btn-accent btn-sm" data-rot-revoke="${r.run}" disabled>Revoke old credential</button>
        <p class="tool-hint">Waiting for every consumer to pass its check.</p>
        <label class="tool-hint"
          >Type ${r.entry} to revoke without the checks
          <input type="text" class="input" data-rot-typed="${r.run}" data-entry="${r.entry}" autocomplete="off" spellcheck="false"
        /></label>
        <button class="btn btn-ghost btn-sm" data-rot-override="${r.run}" disabled>Revoke without checks</button>`;
  return html`${gate}
    <p class="tool-hint">Revoking cannot be undone.</p>`;
}

/** The section's body. Exported so the markup can be tested without the desktop. */
export function render(runs: Rotation[]) {
  return html`<section aria-labelledby="ops-h-rotations">
    <h4 id="ops-h-rotations">Rotations</h4>
    ${
      runs.length
        ? runs.map(
            (r) => html`<div class="rcp-row">
              <p>
                <strong>${r.entry}</strong> · generation ${r.generation} ·
                <strong>${r.status.status.replace(/_/g, ' ')}</strong>
                ${r.status.detail ? html` <em>(${r.status.detail})</em>` : ''}
                · old credential ${r.revoked ? 'revoked' : 'not revoked'}
              </p>
              ${
                r.checks.length
                  ? html`<ul>
                      ${r.checks.map(
                        (c) =>
                          html`<li><span class="mono">${c.target}</span>: ${c.check}${
                            c.generation === null
                              ? ''
                              : html` (deployed generation ${c.generation})`
                          }</li>`,
                      )}
                    </ul>`
                  : html`<p class="tool-hint">No node has reported using this secret.</p>`
              }
              ${actions(r)}
            </div>`,
          )
        : html`<p class="tool-hint">No rotation runs yet. Start one with: unv rotate run</p>`
    }
  </section>`;
}

export async function refreshRotations(): Promise<void> {
  const box = document.getElementById('rotation-list');
  if (!box || !isTauri()) return;
  // The command reads the vault on this computer, which is not the one on screen.
  if (st.store.isRemote) {
    setHtml(
      box,
      html`<p class="tool-hint">Rotations for a server vault are not shown in the desktop app yet.</p>`,
    );
    return;
  }
  try {
    setHtml(box, render(await invokeTauri<Rotation[]>('rotation_review')));
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    setHtml(box, html`<p class="tool-hint">Rotations could not be read: ${msg}</p>`);
  }
}

async function revoke(run: string, overrideChecks: string | null): Promise<void> {
  try {
    await invokeTauri('rotation_revoke', { run, overrideChecks });
  } catch (e) {
    showToast(`Not revoked: ${e instanceof Error ? e.message : String(e)}`, 'err', 6000);
  }
  await refreshRotations();
}

export function initRotationReview(): void {
  const box = document.getElementById('rotation-list');
  if (!box) return;
  // Assignment, not addEventListener: panes are initialised again (invariant 9).
  box.oninput = (e) => {
    const input = (e.target as HTMLElement).closest<HTMLInputElement>('[data-rot-typed]');
    if (!input) return;
    const button = box.querySelector<HTMLButtonElement>(
      `[data-rot-override="${input.dataset.rotTyped}"]`,
    );
    if (button) button.disabled = input.value !== input.dataset.entry;
  };
  box.onclick = (e) => {
    const button = (e.target as HTMLElement).closest<HTMLButtonElement>('button');
    if (!button || button.disabled) return;
    const { rotRevoke, rotOverride } = button.dataset;
    if (rotOverride) {
      const typed = box.querySelector<HTMLInputElement>(`[data-rot-typed="${rotOverride}"]`);
      void revoke(rotOverride, typed?.value ?? '');
    } else if (rotRevoke) {
      void (async () => {
        if (
          button.textContent !== 'Check again' &&
          !(await showConfirm('Revoke the old credential at the issuer? This cannot be undone.'))
        )
          return;
        await revoke(rotRevoke, null);
      })();
    }
  };
}
