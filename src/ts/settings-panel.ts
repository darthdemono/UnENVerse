// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
import type { AppSettings, VaultEntry } from './types';
import {
  Settings,
  st,
  entryId,
  triggerRender,
  applySidebarOrder,
  applyActivityBar,
  applyUsersPanelVisibility,
  type EnvNameCase,
} from './state';
import { saveFile, showConfirm, showPasswordPrompt, showToast } from './utils';
import { buildCopyText, type CopyProfile, type MetadataStyle } from './copy-profile';
import { html, setHtml } from './html';
import { inTauri, invokeTauri } from './tauri';
import { GROUP_ORDER, groupLabel, groupOrder } from './secret-types';

// ── Theme definitions ──────────────────────────────────────────────────────

const THEMES = [
  { id: 'dark', label: 'Dark', bg: '#0e0e0e', accent: '#7364c9' },
  { id: 'midnight', label: 'Midnight', bg: '#09090f', accent: '#5b8dd9' },
  { id: 'amoled', label: 'AMOLED', bg: '#000000', accent: '#7364c9' },
  { id: 'dracula', label: 'Dracula', bg: '#282a36', accent: '#bd93f9' },
  { id: 'nord', label: 'Nord', bg: '#2e3440', accent: '#88c0d0' },
  { id: 'catppuccin', label: 'Catppuccin', bg: '#1e1e2e', accent: '#cba6f7' },
  { id: 'light', label: 'Light', bg: '#f0f0f6', accent: '#6355b5' },
  {
    id: 'system',
    label: 'System',
    bg: 'linear-gradient(135deg, #0e0e0e 50%, #f0f0f6 50%)',
    accent: '#7364c9',
  },
];

export function buildThemeSwatches() {
  const wrap = document.getElementById('theme-swatches')!;
  if (!wrap) return;
  setHtml(wrap, '');
  THEMES.forEach((t) => {
    const sw = document.createElement('div');
    sw.className = `theme-swatch${Settings.get('theme') === t.id ? ' active' : ''}`;
    sw.title = t.label;
    sw.style.cssText = `background:${t.bg};box-shadow:inset 0 0 0 4px ${t.accent}55;font-size:9px;display:flex;align-items:center;justify-content:center;color:${t.accent}`;
    sw.addEventListener('click', () => {
      Settings.set('theme', t.id);
      Settings._apply();
      buildThemeSwatches();
    });
    wrap.appendChild(sw);
  });
}

// ── Sidebar order editor ──────────────────────────────────────────────────

type SidebarSection = AppSettings['sidebarSections'][number];

const SIDEBAR_SECTION_DEFS: { key: SidebarSection; label: string }[] = [
  { key: 'all', label: 'All Secrets' },
  { key: 'price', label: 'Price Types' },
  { key: 'env', label: 'Environment' },
  { key: 'category', label: 'Categories' },
  { key: 'project', label: 'Projects' },
  { key: 'tags', label: 'Tags' },
  { key: 'pools', label: 'Key Pools' },
  { key: 'prefixes', label: 'Env Prefixes' },
];
// `authenticator` removed here in A2 (2026-09-14) — see state.ts's migration note.
const DEFAULT_SIDEBAR_SECTIONS: AppSettings['sidebarSections'] = [
  'all',
  'price',
  'env',
  'category',
  'project',
  'tags',
  'pools',
  'prefixes',
];

/** Up/down editor for the order of the "Group by secret type" headings. */
export function buildTypeOrderEditor() {
  const container = document.getElementById('s-type-order');
  if (!container) return;
  const order = groupOrder(GROUP_ORDER, Settings.get('typeOrder') || []);
  setHtml(container, '');
  order.forEach((type, i) => {
    const row = document.createElement('div');
    row.className = 'sidebar-order-row';
    setHtml(
      row,
      html`<span class="sidebar-order-label">${groupLabel(type)}</span>
        <div class="sidebar-order-btns">
          <button class="btn-xs" data-type="${type}" data-dir="-1" ${i === 0 ? 'disabled' : ''}>
            ▲
          </button>
          <button
            class="btn-xs"
            data-type="${type}"
            data-dir="1"
            ${i === order.length - 1 ? 'disabled' : ''}
          >
            ▼
          </button>
        </div>`,
    );
    container.appendChild(row);
  });
  container.onclick = (e) => {
    const btn = (e.target as HTMLElement).closest<HTMLElement>('[data-dir]');
    if (!btn) return;
    const from = order.indexOf(btn.dataset.type!);
    const to = from + Number(btn.dataset.dir);
    if (from < 0 || to < 0 || to >= order.length) return;
    [order[from], order[to]] = [order[to], order[from]];
    Settings.set('typeOrder', order);
    triggerRender();
    buildTypeOrderEditor();
  };
}

export function buildSidebarOrderEditor() {
  const container = document.getElementById('s-sidebar-sections');
  if (!container) return;
  const sections = [...(Settings.get('sidebarSections') || DEFAULT_SIDEBAR_SECTIONS)];
  setHtml(container, '');

  sections.forEach((sKey, i) => {
    const def = SIDEBAR_SECTION_DEFS.find((d) => d.key === sKey);
    if (!def) return;
    const row = document.createElement('div');
    row.className = 'sidebar-order-row';
    row.dataset.key = sKey;
    // 'all' is locked visible; everything else is draggable + hideable.
    if (sKey !== 'all') row.draggable = true;
    const isFirst = i === 0,
      isLast = i === sections.length - 1;
    setHtml(
      row,
      html` <span class="sidebar-order-grip" title="Drag to reorder">⠿</span>
        <span class="sidebar-order-label">${def.label}</span>
        <div class="sidebar-order-btns">
          <button class="btn-xs" data-action="up" ${isFirst ? 'disabled' : ''}>▲</button>
          <button class="btn-xs" data-action="down" ${isLast ? 'disabled' : ''}>▼</button>
          <button
            class="btn-xs"
            data-action="${sKey === 'all' ? 'locked' : 'remove'}"
            ${sKey === 'all' ? 'disabled' : ''}
            title="${sKey === 'all' ? 'Always visible' : 'Hide'}"
          >
            ✕
          </button>
        </div>`,
    );
    container.appendChild(row);
  });

  SIDEBAR_SECTION_DEFS.filter((d) => !sections.includes(d.key)).forEach((def) => {
    const row = document.createElement('div');
    row.className = 'sidebar-order-row sidebar-order-hidden';
    row.dataset.key = def.key;
    setHtml(
      row,
      html`<span class="sidebar-order-label sidebar-order-dim">${def.label}</span
        ><button class="btn-xs" data-action="add">+ Show</button>`,
    );
    container.appendChild(row);
  });

  const commit = (secs: AppSettings['sidebarSections']) => {
    Settings.set('sidebarSections', secs);
    applySidebarOrder();
    triggerRender(); // recompute data-gated tags/prefixes visibility
    buildSidebarOrderEditor();
  };

  container.onclick = (e) => {
    const btn = (e.target as HTMLElement).closest<HTMLElement>('[data-action]');
    if (!btn) return;
    const action = btn.dataset.action!;
    const rowEl = btn.closest<HTMLElement>('[data-key]')!;
    const key = rowEl.dataset.key! as SidebarSection;
    const secs = [...(Settings.get('sidebarSections') || DEFAULT_SIDEBAR_SECTIONS)];
    const idx = secs.indexOf(key);
    if (action === 'up' && idx > 0) {
      [secs[idx - 1], secs[idx]] = [secs[idx], secs[idx - 1]];
    } else if (action === 'down' && idx < secs.length - 1) {
      [secs[idx], secs[idx + 1]] = [secs[idx + 1], secs[idx]];
    } else if (action === 'remove' && key !== 'all') {
      secs.splice(idx, 1);
    } else if (action === 'add') {
      secs.push(key);
    } else return;
    commit(secs);
  };

  // ── Drag-and-drop reorder (VSCodium-style) ──
  let dragKey: SidebarSection | null = null;
  container.ondragstart = (e) => {
    const row = (e.target as HTMLElement).closest<HTMLElement>(
      '.sidebar-order-row[draggable="true"]',
    );
    if (!row) return;
    dragKey = row.dataset.key! as SidebarSection;
    row.classList.add('dragging');
    // WebKitGTK refuses to start an HTML drag without a payload.  Chromium
    // accepts the old effectAllowed-only version, which made this look wired
    // everywhere except the shipped desktop app.
    e.dataTransfer?.setData('text/plain', dragKey);
    if (e.dataTransfer) e.dataTransfer.effectAllowed = 'move';
  };
  container.ondragend = () => {
    container
      .querySelectorAll('.sidebar-order-row')
      .forEach((r) => r.classList.remove('dragging', 'drag-over'));
    dragKey = null;
  };
  container.ondragover = (e) => {
    e.preventDefault();
    const over = (e.target as HTMLElement).closest<HTMLElement>('.sidebar-order-row');
    container.querySelectorAll('.drag-over').forEach((r) => r.classList.remove('drag-over'));
    // Can't drop onto the locked 'all' row or the hidden pool.
    if (over && over.dataset.key !== 'all' && !over.classList.contains('sidebar-order-hidden')) {
      over.classList.add('drag-over');
    }
  };
  container.ondrop = (e) => {
    e.preventDefault();
    const over = (e.target as HTMLElement).closest<HTMLElement>('.sidebar-order-row');
    if (!dragKey || !over) return;
    const targetKey = over.dataset.key! as SidebarSection;
    if (
      targetKey === dragKey ||
      targetKey === 'all' ||
      over.classList.contains('sidebar-order-hidden')
    )
      return;
    const secs = [...(Settings.get('sidebarSections') || DEFAULT_SIDEBAR_SECTIONS)];
    const from = secs.indexOf(dragKey);
    let to = secs.indexOf(targetKey);
    if (from < 0 || to < 0) return;
    secs.splice(from, 1);
    to = secs.indexOf(targetKey); // recompute after removal
    secs.splice(to, 0, dragKey); // insert before the drop target
    commit(secs);
  };
  container.onkeydown = (e) => {
    if (!e.altKey || (e.key !== 'ArrowUp' && e.key !== 'ArrowDown')) return;
    const row = (e.target as HTMLElement).closest<HTMLElement>('.sidebar-order-row[data-key]');
    const key = row?.dataset.key as SidebarSection | undefined;
    if (!key || key === 'all' || row?.classList.contains('sidebar-order-hidden')) return;
    const secs = [...(Settings.get('sidebarSections') || DEFAULT_SIDEBAR_SECTIONS)];
    const from = secs.indexOf(key);
    const to = from + (e.key === 'ArrowUp' ? -1 : 1);
    if (from < 1 || to < 1 || to >= secs.length) return;
    e.preventDefault();
    [secs[from], secs[to]] = [secs[to], secs[from]];
    commit(secs);
  };
}

// ── Panel order editor ────────────────────────────────────────────────────

export function buildPanelOrderEditor() {
  const container = document.getElementById('s-panel-order');
  if (!container) return;

  const ALL_PANELS = [
    { key: 'secrets', label: 'Secrets', removable: false },
    { key: 'tools', label: 'Tools', removable: true },
    { key: 'remote', label: 'Remote Vaults', removable: true },
    { key: 'users', label: 'Users (RBAC)', removable: true },
    { key: 'auth', label: 'Authenticator (2FA)', removable: true },
  ];

  const order = [...(Settings.get('panelOrder') || ALL_PANELS.map((p) => p.key))];
  setHtml(container, '');

  order.forEach((pKey, i) => {
    const def = ALL_PANELS.find((p) => p.key === pKey);
    if (!def) return;
    const row = document.createElement('div');
    row.className = 'sidebar-order-row';
    row.dataset.key = pKey;
    const isFirst = i === 0,
      isLast = i === order.length - 1;
    setHtml(
      row,
      html` <span class="sidebar-order-label">${def.label}</span>
        <div class="sidebar-order-btns">
          <button class="btn-xs" data-action="up" ${isFirst ? 'disabled' : ''}>▲</button>
          <button class="btn-xs" data-action="down" ${isLast ? 'disabled' : ''}>▼</button>
          <button
            class="btn-xs"
            data-action="${def.removable ? 'remove' : 'locked'}"
            ${def.removable ? '' : 'disabled'}
            title="${def.removable ? 'Hide' : 'Cannot hide'}"
          >
            ✕
          </button>
        </div>`,
    );
    container.appendChild(row);
  });

  ALL_PANELS.filter((p) => !order.includes(p.key)).forEach((def) => {
    const row = document.createElement('div');
    row.className = 'sidebar-order-row sidebar-order-hidden';
    row.dataset.key = def.key;
    setHtml(
      row,
      html`<span class="sidebar-order-label sidebar-order-dim">${def.label}</span
        ><button class="btn-xs" data-action="add">+ Show</button>`,
    );
    container.appendChild(row);
  });

  container.onclick = (e) => {
    const btn = (e.target as HTMLElement).closest<HTMLElement>('[data-action]');
    if (!btn) return;
    const action = btn.dataset.action!;
    const rowEl = btn.closest<HTMLElement>('[data-key]')!;
    const key = rowEl.dataset.key!;
    const ord = [...(Settings.get('panelOrder') || ALL_PANELS.map((p) => p.key))];
    const idx = ord.indexOf(key);
    if (action === 'up' && idx > 0) {
      [ord[idx - 1], ord[idx]] = [ord[idx], ord[idx - 1]];
    } else if (action === 'down' && idx < ord.length - 1) {
      [ord[idx], ord[idx + 1]] = [ord[idx + 1], ord[idx]];
    } else if (action === 'remove') {
      ord.splice(idx, 1);
    } else if (action === 'add') {
      ord.push(key);
    }
    Settings.set('panelOrder', ord);
    applyPanelOrder();
    buildPanelOrderEditor();
  };
}

// ── Provider catalogue (Phase 31.1) ────────────────────────────────────────
// `unv catalogue show` / `update`. The signature check, rollback refusal and
// cache are all Rust (`vault_core::catalogue`); this row only asks. Like the TOTP
// code, it cannot work in a plain browser, and says so rather than pretending.

type CatalogueStatus = {
  source: 'catalogue' | 'bundled';
  generated_at?: string;
  providers?: number;
};

function describeCatalogue(c: CatalogueStatus): string {
  return c.source === 'catalogue'
    ? `Using the downloaded catalogue from ${c.generated_at ?? '?'} (${c.providers ?? 0} providers).`
    : 'Using the issuer list built into this app. Update to fetch newer signed entries.';
}

function wireCatalogueRow(): void {
  const status = document.getElementById('s-catalogue-status');
  const btn = document.getElementById('s-catalogue-update') as HTMLButtonElement | null;
  if (!status || !btn) return;
  if (!inTauri) {
    status.textContent = 'Available in the desktop app. In a terminal: unv catalogue update.';
    btn.disabled = true;
    return;
  }
  btn.disabled = false;
  invokeTauri<CatalogueStatus>('catalogue_status')
    .then((c) => (status.textContent = describeCatalogue(c)))
    .catch((e: unknown) => (status.textContent = `Cannot read the catalogue: ${String(e)}`));
  // Assignment, not addEventListener: this pane is opened repeatedly (invariant 9).
  btn.onclick = () => {
    btn.disabled = true;
    status.textContent = 'Fetching…';
    invokeTauri<{ generated_at: string; providers: number }>('catalogue_update', {})
      .then((r) => {
        status.textContent = describeCatalogue({ source: 'catalogue', ...r });
        showToast('Catalogue updated', 'ok', 1500);
      })
      .catch((e: unknown) => {
        // The Rust side names the reason: bad signature, rollback, unreachable.
        status.textContent = `Not updated: ${String(e)}`;
        showToast('Catalogue not updated', 'err', 2500);
      })
      .finally(() => (btn.disabled = false));
  };
}

interface ForgetReport {
  history_versions: number;
  snapshots: number;
  pending_values: number;
  unreachable: string[];
}

/**
 * These act on this machine's vault file. While a server vault is open, the person would
 * believe they changed the server's, so they are off until the app is back on the local one.
 */
function gateServerVault(): void {
  const ids = [
    's-rekey',
    's-forget',
    's-autokey-show',
    's-instance-activate',
    's-archive-btn',
    's-archive-restore-btn',
    's-recovery-key',
    's-recovery-package',
    's-recovery-drill',
    's-recovery-schedule',
    's-recovery-drill-schedule',
  ];
  for (const id of ids) {
    const b = document.getElementById(id) as HTMLButtonElement | null;
    if (!b) continue;
    if (st.store.isRemote) {
      b.disabled = true;
      b.dataset.serverGated = '1';
      b.title = 'This acts on the vault on this computer. Disconnect from the server first.';
    } else if (b.dataset.serverGated) {
      b.disabled = false;
      b.title = '';
      delete b.dataset.serverGated;
    }
  }
}

/** R20: change the master password, and forget the old values of one entry. */
function wirePasswordRows(): void {
  const rekey = document.getElementById('s-rekey') as HTMLButtonElement | null;
  const pick = document.getElementById('s-forget-entry') as HTMLSelectElement | null;
  const forget = document.getElementById('s-forget') as HTMLButtonElement | null;
  const hint = document.getElementById('s-forget-hint');
  if (!rekey || !pick || !forget || !hint) return;
  rekey.hidden = pick.hidden = forget.hidden = !inTauri;
  if (!inTauri) return;
  pick.replaceChildren(
    ...st.vault.api_keys.map((e) => {
      const o = document.createElement('option');
      o.value = entryId(e);
      o.textContent = e.provider;
      return o;
    }),
  );
  forget.disabled = pick.options.length === 0;
  // Assignment, not addEventListener: this pane is opened repeatedly (invariant 9).
  rekey.onclick = () => {
    void (async () => {
      const current = await showPasswordPrompt('Current master password');
      if (!current) return;
      const next = await showPasswordPrompt('New master password (at least 12 characters)');
      if (!next) return;
      const again = await showPasswordPrompt('Repeat the new master password');
      if (again !== next) {
        showToast('The two passwords differ', 'err', 3000);
        return;
      }
      const ok = await showConfirm(
        'Change the master password? The vault locks now and opens with the new password. Backups made earlier still need the old one.',
      );
      if (!ok) return;
      try {
        await invokeTauri('change_master_password', { current, newPassword: next });
        showToast('Master password changed. Unlock with the new one.', 'ok', 3000);
        setTimeout(window.location.reload.bind(window.location), 800);
      } catch (e) {
        showToast(`Not changed: ${String(e)}`, 'err', 4000);
      }
    })();
  };
  forget.onclick = () => {
    const id = pick.value;
    const name = pick.selectedOptions[0]?.textContent ?? '';
    if (!id) return;
    void (async () => {
      const ok = await showConfirm(
        `Permanently remove the old values of '${name}' from history and stored config copies? The current value stays. This cannot be undone.`,
      );
      if (!ok) return;
      try {
        const r = await invokeTauri<ForgetReport>('forget_entry_history', { entryId: id });
        hint.textContent = `Forgot ${r.history_versions} old value(s) and ${r.snapshots} stored config copy(ies). Not reachable from here: ${r.unreachable.join('; ')}. Rotate the credential at its provider if the old value was ever exposed.`;
        showToast('Old values forgotten', 'ok', 2500);
      } catch (e) {
        showToast(`Not forgotten: ${String(e)}`, 'err', 4000);
      }
    })();
  };
}

interface PluginListing {
  installed: {
    name: string;
    version: string;
    hash: string;
    capabilities: string[];
    enabled: boolean;
  }[];
  available: { name: string; version: string }[];
  problems: string[];
}

/** R12: show the public half of the automation key, for a node's `automation_approver`. */
function wireAutomationKey(): void {
  const btn = document.getElementById('s-autokey-show') as HTMLButtonElement | null;
  const row = document.getElementById('s-autokey-row');
  const pub = document.getElementById('s-autokey-pub') as HTMLInputElement | null;
  const fp = document.getElementById('s-autokey-fp');
  if (!btn || !row || !pub || !fp) return;
  btn.hidden = !inTauri;
  row.hidden = true;
  if (!inTauri) return;
  // Assignment, not addEventListener: this pane is opened repeatedly (invariant 9).
  btn.onclick = () => {
    invokeTauri<{ public_key: string; fingerprint: string }>('hub_automation_key')
      .then((k) => {
        pub.value = k.public_key;
        fp.textContent = `fingerprint ${k.fingerprint}`;
        row.hidden = false;
      })
      .catch((e: unknown) => showToast(`Could not read the key: ${String(e)}`, 'err', 3500));
  };
}

/** R14: the read-only plugin list. Installing and enabling stay command-line acts. */
function wirePluginList(): void {
  const list = document.getElementById('s-plugin-list');
  if (!list) return;
  const row = (text: string) => {
    const li = document.createElement('li');
    li.textContent = text;
    return li;
  };
  if (!inTauri) {
    list.replaceChildren(row('Shown in the desktop app only.'));
    return;
  }
  invokeTauri<PluginListing>('plugin_list')
    .then((p) => {
      const rows = [
        ...p.installed.map(
          (i) =>
            `${i.name} ${i.version} [${i.capabilities.join(', ')}] ${i.enabled ? 'enabled' : 'disabled'} sha256:${i.hash.slice(0, 12)}`,
        ),
        ...p.available.map((a) => `${a.name} ${a.version} (not installed)`),
        ...p.problems.map((m) => `Problem: ${m}`),
      ];
      list.replaceChildren(...(rows.length ? rows : ['No plugins found.']).map(row));
    })
    .catch(() => list.replaceChildren(row('Unlock the vault to see the plugins.')));
}

interface InstanceIdentity {
  vault_id: string;
  instance_id: string;
  epoch: number;
  role: 'active' | 'standby';
}

/** R19: show which instance of the vault this is, and let a standby copy be made the live one. */
function wireInstanceRow(): void {
  const hint = document.getElementById('s-instance-hint');
  const btn = document.getElementById('s-instance-activate') as HTMLButtonElement | null;
  if (!hint || !btn) return;
  btn.hidden = true;
  if (!inTauri) return;
  const show = (id: InstanceIdentity) => {
    const standby = id.role === 'standby';
    hint.textContent = standby
      ? `Standby (epoch ${id.epoch}): this copy was restored or copied, so it will not push to nodes or run schedules.`
      : `Live (epoch ${id.epoch}): nodes obey this copy.`;
    btn.hidden = !standby;
  };
  invokeTauri<InstanceIdentity>('vault_identity')
    .then(show)
    .catch(() => (hint.textContent = 'Unlock the vault to see which copy this is.'));
  // Assignment, not addEventListener: this pane is opened repeatedly (invariant 9).
  btn.onclick = () => {
    void (async () => {
      const ok = await showConfirm(
        'Make this the live instance of the vault? Nodes will refuse any other instance from now on. Is the old one retired?',
      );
      if (!ok) return;
      try {
        const id = await invokeTauri<InstanceIdentity>('vault_activate');
        show(id);
        showToast(`Active at epoch ${id.epoch}`, 'ok', 2000);
      } catch (e) {
        showToast(`Could not activate: ${String(e)}`, 'err', 3500);
      }
    })();
  };
}

/** R25: save the support bundle the CLI would write (`unv support bundle`). */
function wireSupportRow(): void {
  const btn = document.getElementById('s-support-bundle') as HTMLButtonElement | null;
  if (!btn) return;
  btn.hidden = !inTauri;
  if (!inTauri) return;
  // Assignment, not addEventListener: this pane is opened repeatedly (invariant 9).
  btn.onclick = () => {
    void (async () => {
      try {
        const text = await invokeTauri<string>('support_bundle');
        const r = await saveFile(`${text}\n`, 'unenverse-support-bundle.json', 'application/json');
        if (r.ok) showToast('Support bundle saved. Read it before you send it.', 'ok', 3000);
        else showToast(`Not saved: ${r.error}`, 'err', 3500);
      } catch (e) {
        showToast(`Could not build the bundle: ${String(e)}`, 'err', 3500);
      }
    })();
  };
}

/** R26: Check for updates, then Install the version that was shown. Nothing runs until a click. */
function wireUpdateRow(): void {
  const check = document.getElementById('s-update-check') as HTMLButtonElement | null;
  const install = document.getElementById('s-update-install') as HTMLButtonElement | null;
  const hint = document.getElementById('s-update-hint');
  if (!check || !install || !hint) return;
  check.hidden = !inTauri;
  install.hidden = true;
  if (!inTauri) return;
  // Assignment, not addEventListener: this pane is opened repeatedly (invariant 9).
  check.onclick = () => {
    void (async () => {
      install.hidden = true;
      hint.textContent = 'Checking the release feed...';
      try {
        const u = await invokeTauri<{
          version: string;
          current: string;
          notes: string;
        } | null>('update_check');
        if (!u) {
          hint.textContent = 'You have the newest version.';
          return;
        }
        hint.textContent = `Version ${u.version} is available (you have ${u.current}). ${u.notes}`;
        install.dataset.version = u.version;
        install.hidden = false;
      } catch (e) {
        hint.textContent = `Could not check: ${String(e)}`;
      }
    })();
  };
  install.onclick = () => {
    void (async () => {
      const version = install.dataset.version ?? '';
      install.disabled = true;
      hint.textContent = `Downloading and verifying ${version}...`;
      try {
        await invokeTauri('update_install', { version });
        install.hidden = true;
        hint.textContent = `Version ${version} is installed. Restart UnENVerse to use it.`;
      } catch (e) {
        hint.textContent = `Not installed: ${String(e)}`;
      } finally {
        install.disabled = false;
      }
    })();
  };
}

/** R18: the "Allow local scripts" switch. Applies at once; it is a system setting, not a preference. */
function wireBridgeRow(): void {
  const box = document.getElementById('s-bridge') as HTMLInputElement | null;
  if (!box) return;
  if (!inTauri) {
    box.disabled = true;
    box.checked = false;
    return;
  }
  box.disabled = false;
  const asked = document.getElementById('s-bridge-recent')!;
  asked.textContent = '';
  wireBrowserRow();
  invokeTauri<{
    enabled: boolean;
    browser?: boolean;
    recent?: { at: string; pid: number | null }[];
  }>('bridge_status')
    .then((b) => {
      box.checked = b.enabled;
      const ext = document.getElementById('s-browser') as HTMLInputElement | null;
      if (ext) ext.checked = b.browser === true;
      // Newest first, five at most: enough to notice a program that should not be asking.
      const last = (b.recent ?? []).slice(-5).reverse();
      if (last.length)
        asked.textContent = `Recently asked by: ${last
          .map(
            (c) =>
              `${c.pid === null ? 'an unknown process' : `process ${c.pid}`} at ${new Date(c.at).toLocaleString()}`,
          )
          .join(', ')}`;
    })
    .catch(() => (box.checked = false));
  // Assignment, not addEventListener: this pane is opened repeatedly (invariant 9).
  box.onchange = () => {
    const want = box.checked;
    invokeTauri<{ enabled: boolean }>('bridge_set_enabled', { enabled: want })
      .then((b) => {
        box.checked = b.enabled;
        showToast(b.enabled ? 'Local scripts allowed' : 'Local scripts off', 'ok', 1500);
      })
      .catch((e: unknown) => {
        box.checked = !want;
        showToast(`Could not change it: ${String(e)}`, 'err', 3000);
      });
  };
}

/** R37: the "Allow the browser extension" switch. */
function wireBrowserRow(): void {
  const box = document.getElementById('s-browser') as HTMLInputElement | null;
  if (!box) return;
  box.onchange = () => {
    const want = box.checked;
    invokeTauri<{ browser: boolean }>('browser_set_enabled', { enabled: want })
      .then((b) => {
        box.checked = b.browser;
        showToast(b.browser ? 'Browser extension allowed' : 'Browser extension off', 'ok', 1500);
      })
      .catch((e: unknown) => {
        box.checked = !want;
        showToast(`Could not change it: ${String(e)}`, 'err', 3000);
      });
  };
}

// ── Full-fidelity archive (Phase 33.3) ──────────────────────────────────────
// `unv backup archive` / `restore-archive`. The cryptography and the checks are
// Rust (`unv_cli::backup`); this only collects a password and a file.

function pickTextFile(): Promise<string | null> {
  return new Promise((resolve) => {
    // Created and removed per use: a static file input is a ghost widget in
    // WebKitGTK (AGENTS.md, Phase 3).
    const inp = document.createElement('input');
    inp.type = 'file';
    inp.style.display = 'none';
    document.body.appendChild(inp);
    const done = (v: string | null) => {
      inp.remove();
      resolve(v);
    };
    inp.onchange = () => {
      const f = inp.files?.[0];
      if (!f) return done(null);
      f.text().then(done, () => done(null));
    };
    inp.click();
  });
}

function wireArchiveRows(): void {
  const make = document.getElementById('s-archive-btn') as HTMLButtonElement | null;
  const restore = document.getElementById('s-archive-restore-btn') as HTMLButtonElement | null;
  if (!make || !restore) return;
  if (!inTauri) {
    for (const b of [make, restore]) {
      b.disabled = true;
      b.title = 'Available in the desktop app. In a terminal: unv backup archive.';
    }
    return;
  }
  make.onclick = () => {
    void (async () => {
      const pw = await showPasswordPrompt(
        'Archive password (12+ characters). Keep it somewhere the archive is not.',
      );
      if (!pw) return;
      try {
        const text = await invokeTauri<string>('backup_archive_build', { password: pw });
        const r = await saveFile(text, 'unenverse.vaultarc', 'application/json');
        if (r.ok) showToast(`Archive written${r.path ? `: ${r.path}` : ''}`, 'ok', 3500);
        else showToast(`Could not write the archive: ${r.error}`, 'err', 4000);
      } catch (e) {
        showToast(`Archive failed: ${e instanceof Error ? e.message : String(e)}`, 'err', 4000);
      }
    })();
  };
  restore.onclick = () => {
    void (async () => {
      const text = await pickTextFile();
      if (text === null) return;
      const pw = await showPasswordPrompt('Password this archive was made with');
      if (!pw) return;
      const ok = await showConfirm(
        "Replace this machine's vault with the archive? The current vault is overwritten and cannot be recovered from here.",
      );
      if (!ok) return;
      try {
        await invokeTauri('backup_archive_restore', { text, password: pw });
        showToast("Restored. Reloading; unlock with the archive's master password.", 'ok', 3000);
        setTimeout(() => window.location.reload(), 800);
      } catch (e) {
        showToast(`Restore failed: ${e instanceof Error ? e.message : String(e)}`, 'err', 5000);
      }
    })();
  };
}

// ── Streamed recovery packages (R05/R06) ───────────────────────────────────

function wireRecoveryRows(): void {
  const key = document.getElementById('s-recovery-key') as HTMLButtonElement | null;
  const add = document.getElementById('s-recovery-dest-add') as HTMLButtonElement | null;
  const packageNow = document.getElementById('s-recovery-package') as HTMLButtonElement | null;
  const drill = document.getElementById('s-recovery-drill') as HTMLButtonElement | null;
  const schedule = document.getElementById('s-recovery-schedule') as HTMLButtonElement | null;
  const drillSchedule = document.getElementById(
    's-recovery-drill-schedule',
  ) as HTMLButtonElement | null;
  const refresh = document.getElementById('s-recovery-refresh') as HTMLButtonElement | null;
  const remove = document.getElementById('s-recovery-dest-remove') as HTMLButtonElement | null;
  const cancel = document.getElementById('s-recovery-cancel') as HTMLButtonElement | null;
  const destinationId = document.getElementById('s-recovery-dest-id') as HTMLInputElement | null;
  const destinationPath = document.getElementById(
    's-recovery-dest-path',
  ) as HTMLInputElement | null;
  const sftpHost = document.getElementById('s-recovery-sftp-host') as HTMLInputElement | null;
  const sftpPort = document.getElementById('s-recovery-sftp-port') as HTMLInputElement | null;
  const sftpUser = document.getElementById('s-recovery-sftp-user') as HTMLInputElement | null;
  const sftpPath = document.getElementById('s-recovery-sftp-path') as HTMLInputElement | null;
  const sftpCredential = document.getElementById(
    's-recovery-sftp-credential',
  ) as HTMLInputElement | null;
  const sftpAuth = document.getElementById('s-recovery-sftp-auth') as HTMLSelectElement | null;
  const sftpAdd = document.getElementById('s-recovery-sftp-add') as HTMLButtonElement | null;
  const daily = document.getElementById('s-recovery-daily') as HTMLInputElement | null;
  const interval = document.getElementById('s-recovery-interval') as HTMLInputElement | null;
  const timeZone = document.getElementById('s-recovery-time-zone') as HTMLInputElement | null;
  const runId = document.getElementById('s-recovery-run-id') as HTMLInputElement | null;
  const status = document.getElementById('s-recovery-status') as HTMLOutputElement | null;
  if (
    !key ||
    !add ||
    !packageNow ||
    !drill ||
    !schedule ||
    !drillSchedule ||
    !refresh ||
    !remove ||
    !cancel ||
    !destinationId ||
    !destinationPath ||
    !sftpHost ||
    !sftpPort ||
    !sftpUser ||
    !sftpPath ||
    !sftpCredential ||
    !sftpAuth ||
    !sftpAdd ||
    !daily ||
    !interval ||
    !timeZone ||
    !runId ||
    !status
  )
    return;
  const show = (text: string) => {
    status.textContent = text;
  };
  if (!inTauri) {
    for (const button of [
      key,
      add,
      packageNow,
      drill,
      sftpAdd,
      schedule,
      drillSchedule,
      refresh,
      remove,
      cancel,
    ]) {
      button.disabled = true;
      button.title = 'Available in the desktop app. In a terminal: unv backup --help.';
    }
    return;
  }
  // `note` is what the action just did. It leads the summary: showing it first and then reloading
  // replaced it at once, so a successful package or drill never told the person so.
  const reload = async (note?: string) => {
    const [destinations, schedules, runs] = await Promise.all([
      invokeTauri<{ id: string; path: string }[]>('backup_destination_list'),
      invokeTauri<{ id: string; target: string; next_due_at?: string }[]>('backup_schedule_list'),
      invokeTauri<
        { id: string; kind: string; state: string; outcome?: string; error_msg?: string }[]
      >('ops_list'),
    ]);
    const latest = runs[0];
    // Fetching the current run is deliberate: its record has durable error and
    // receipt detail that the abbreviated list leaves out.
    if (latest) await invokeTauri('ops_show', { id: latest.id });
    show(
      `${note ? `${note} · ` : ''}Destinations: ${destinations.map((d) => d.id).join(', ') || 'none'} · schedules: ${schedules.length} · latest: ${latest ? `${latest.kind} ${latest.state}${latest.outcome ? `: ${latest.outcome}` : latest.error_msg ? `: ${latest.error_msg}` : ''}` : 'none'}`,
    );
  };
  key.onclick = () =>
    void (async () => {
      try {
        const [recipient, identity] = await invokeTauri<[string, string]>('backup_recovery_key');
        await showConfirm(
          `Save this recovery identity now; it is shown once only.\n\nRecipient: ${recipient}\n\n${identity}`,
        );
        show(`Recovery recipient configured: ${recipient}`);
      } catch (e) {
        showToast(
          `Recovery key failed: ${e instanceof Error ? e.message : String(e)}`,
          'err',
          5000,
        );
      }
    })();
  add.onclick = () =>
    void (async () => {
      try {
        await invokeTauri('backup_destination_add', {
          id: destinationId.value,
          path: destinationPath.value,
        });
        await reload();
      } catch (e) {
        showToast(`Destination failed: ${e instanceof Error ? e.message : String(e)}`, 'err', 5000);
      }
    })();
  packageNow.onclick = () =>
    void (async () => {
      try {
        const receipt = await invokeTauri<{ package: string }>('backup_package', {
          dest: destinationId.value,
        });
        await reload(`Verified package written: ${receipt.package}`);
      } catch (e) {
        showToast(`Package failed: ${e instanceof Error ? e.message : String(e)}`, 'err', 5000);
      }
    })();
  drill.onclick = () =>
    void (async () => {
      try {
        const run = await invokeTauri<{ id: string; state: string }>('backup_drill', {
          dest: destinationId.value,
        });
        await reload(`Restore drill ${run.id}: ${run.state}`);
      } catch (e) {
        showToast(
          `Restore drill failed: ${e instanceof Error ? e.message : String(e)}`,
          'err',
          5000,
        );
      }
    })();
  sftpAdd.onclick = () =>
    void (async () => {
      try {
        const port = Number(sftpPort.value || '22');
        if (!Number.isInteger(port) || port < 1 || port > 65535)
          throw new Error('SFTP port must be between 1 and 65535.');
        const fingerprint = await invokeTauri<string>('backup_sftp_host_key', {
          host: sftpHost.value,
          port,
        });
        if (
          !(await showConfirm(
            `The SFTP server presented this host key:\n\n${fingerprint}\n\nAdd this exact key as the permanent pin? A changed key will always be refused.`,
          ))
        )
          return;
        await invokeTauri('backup_destination_add_sftp', {
          id: destinationId.value,
          host: sftpHost.value,
          port,
          user: sftpUser.value,
          path: sftpPath.value,
          credential: sftpCredential.value,
          auth: sftpAuth.value,
          hostKey: fingerprint,
        });
        await reload();
      } catch (e) {
        showToast(
          `SFTP destination failed: ${e instanceof Error ? e.message : String(e)}`,
          'err',
          5000,
        );
      }
    })();
  schedule.onclick = () =>
    void (async () => {
      try {
        const intervalValue = interval.value.trim() ? Number(interval.value) : undefined;
        const dailyValue = daily.value.trim() || undefined;
        if ((intervalValue === undefined) === (dailyValue === undefined))
          throw new Error('Enter exactly one interval or daily time.');
        await invokeTauri('backup_schedule_add', {
          dest: destinationId.value,
          interval: intervalValue,
          daily: dailyValue,
          timeZone: timeZone.value || 'UTC',
        });
        // First scheduling is the moment to warn: closing the app intentionally
        // stops the unlocked executor, so a desktop scheduler is not a daemon.
        await showConfirm(
          'Scheduled backups run only while UnENVerse remains open and unlocked. Keep it running at the scheduled time.',
        );
        await reload();
      } catch (e) {
        showToast(`Schedule failed: ${e instanceof Error ? e.message : String(e)}`, 'err', 5000);
      }
    })();
  drillSchedule.onclick = () =>
    void (async () => {
      try {
        await invokeTauri('backup_schedule_drill', {
          dest: destinationId.value,
          day: 1,
          at: '03:00',
          timeZone: timeZone.value || 'UTC',
        });
        await showConfirm(
          'A restore drill will run monthly while UnENVerse stays open and unlocked. It restores only to a temporary directory and never activates the restored vault.',
        );
        await reload();
      } catch (e) {
        showToast(
          `Drill schedule failed: ${e instanceof Error ? e.message : String(e)}`,
          'err',
          5000,
        );
      }
    })();
  refresh.onclick = () =>
    void reload().catch((e) =>
      showToast(`Could not refresh recovery runs: ${String(e)}`, 'err', 4000),
    );
  remove.onclick = () =>
    void (async () => {
      try {
        await invokeTauri('backup_destination_remove', { id: destinationId.value });
        await reload();
      } catch (e) {
        showToast(
          `Could not remove destination: ${e instanceof Error ? e.message : String(e)}`,
          'err',
          4000,
        );
      }
    })();
  cancel.onclick = () =>
    void (async () => {
      try {
        await invokeTauri('ops_cancel', { id: runId.value });
        await reload();
      } catch (e) {
        showToast(
          `Could not cancel run: ${e instanceof Error ? e.message : String(e)}`,
          'err',
          4000,
        );
      }
    })();
  void reload().catch(() => undefined);
}

// ── Entropy source (Phase 33.4) ────────────────────────────────────────────
// Options come from `entropy_sources` rather than a list here, so the dropdown
// can never offer a source the backend would refuse. Applied on Save.

async function wireEntropyRow(current: string): Promise<void> {
  const sel = document.getElementById('s-entropy-source') as HTMLSelectElement | null;
  if (!sel) return;
  if (!inTauri) {
    sel.disabled = true;
    sel.title =
      'Hardware entropy sources are available in the desktop app. In a terminal: --entropy-source.';
    return;
  }
  try {
    const sources =
      await invokeTauri<{ id: string; ready: boolean; detail: string }[]>('entropy_sources');
    sel.replaceChildren(
      ...sources.map((src) => {
        const o = document.createElement('option');
        o.value = src.id;
        o.textContent = src.id === 'os' ? 'Operating system' : src.id;
        if (!src.ready) {
          o.disabled = true;
          o.textContent += ` (unavailable: ${src.detail})`;
        }
        return o;
      }),
    );
    sel.value = current;
  } catch (e) {
    sel.title = `Cannot list entropy sources: ${String(e)}`;
  }
}

// ── The Copy section's worked example ──────────────────────────────────────

/**
 * A worked example that re-renders as the four copy options change.
 *
 * These are interacting switches — profile, metadata style, case, prefix — and
 * a list of four labels with no preview is how a settings panel becomes
 * unreadable. The example uses a fixed invented entry rather than one of the
 * user's: the panel must show the same thing on an empty vault, and a real
 * credential's name in a settings screenshot is a small leak for no gain.
 */
const COPY_PREVIEW_ENTRY = {
  provider: 'Spotify',
  label: 'game',
  version: '2',
  primary_role: 'id',
  api_key: 'djjsdjdj',
  api_secret: 'shhh',
  env_prefixes: ['ND'],
  environment: 'production',
  expires_at: '2026-12-01',
  rate_limit_count: 100,
  rate_limit_period: 'minute',
  scopes: ['playlist-read'],
  tags: ['music'],
  projectIds: ['Universal', 'jukebox'],
  rotation_days: 90,
} as unknown as VaultEntry;

function renderCopyPreview(): void {
  const out = document.getElementById('s-copy-preview');
  if (!out) return;
  const val = (id: string) =>
    (document.getElementById(id) as HTMLSelectElement | null)?.value ?? '';
  out.textContent = buildCopyText(COPY_PREVIEW_ENTRY, {
    profile: (val('s-copy-profile') || 'basic') as CopyProfile,
    metadataStyle: (val('s-metadata-style') || 'comment') as MetadataStyle,
    case: (val('s-env-copy-case') || 'upper') as EnvNameCase,
    includePrefix: !!(document.getElementById('s-env-include-prefix') as HTMLInputElement | null)
      ?.checked,
  });
}

let _copyPreviewBound = false;

/** Assignment-guarded (invariant 9): `openSettings` runs on every open. */
function wireCopyPreview(): void {
  if (_copyPreviewBound) return;
  _copyPreviewBound = true;
  for (const id of [
    's-copy-profile',
    's-metadata-style',
    's-env-copy-case',
    's-env-include-prefix',
  ]) {
    document.getElementById(id)?.addEventListener('change', renderCopyPreview);
  }
}

export function applyPanelOrder() {
  const order = Settings.get('panelOrder') || ['secrets', 'tools', 'remote', 'users', 'auth'];
  document.querySelectorAll<HTMLButtonElement>('.activity-btn[data-panel]').forEach((btn) => {
    const panel = btn.dataset.panel!;
    const idx = order.indexOf(panel);
    if (idx >= 0) {
      btn.style.display = '';
      btn.style.order = String(idx);
    } else {
      btn.style.display = 'none';
    }
  });
  // Must run last: the loop above unconditionally re-shows every ordered panel,
  // which would undo the Users gate.
  applyUsersPanelVisibility();
}

// ── Settings tabs ─────────────────────────────────────────────────────────

function initSettingsTabs() {
  const tabs = document.querySelectorAll<HTMLButtonElement>('.settings-tab');
  const panes = document.querySelectorAll<HTMLElement>('.settings-tab-pane');
  tabs.forEach((tab) => {
    tab.addEventListener('click', () => {
      tabs.forEach((t) => t.classList.remove('active'));
      panes.forEach((p) => p.classList.remove('active'));
      tab.classList.add('active');
      const pane = document.querySelector<HTMLElement>(
        `.settings-tab-pane[data-spane="${tab.dataset.stab}"]`,
      );
      if (pane) pane.classList.add('active');
    });
  });
}

// ── Remote vault section ──────────────────────────────────────────────────
//
// The legacy "Quick Connect" single-server form used to live here. It carried a
// nasty bug: `saveSettings()` unconditionally called an `applyRemoteConfig()`
// that reassigned `st.store` from the state of its (unchecked) enable toggle.
// So opening Settings while connected to a remote vault and closing it — which
// saves — silently tore down the live connection and dropped you back to the
// local vault, with no warning and no obvious cause.
//
// The Remote panel supersedes it entirely: named connections, per-server
// credentials, TLS fingerprint pinning. Settings now only links to it, and
// nothing in the settings save path touches `st.store`.

// ── Open / save / close ───────────────────────────────────────────────────

let _tabsInited = false;
/**
 * Settings as they were when the panel opened.
 *
 * Theme and accent apply live (you need to see them to choose them), which
 * previously made "Cancel" a lie — the preview had already been committed.
 * Cancel now restores this snapshot.
 */
let _settingsSnapshot: AppSettings | null = null;

export function openSettings() {
  const s = Settings.getAll();
  _settingsSnapshot = { ...s };

  if (!_tabsInited) {
    initSettingsTabs();
    _tabsInited = true;
  }

  buildThemeSwatches();
  buildSidebarOrderEditor();
  buildTypeOrderEditor();
  buildPanelOrderEditor();

  (document.getElementById('s-accent') as HTMLInputElement).value = s.accentColor;
  document.getElementById('s-accent-val')!.textContent = s.accentColor;
  (document.getElementById('s-autolock') as HTMLInputElement).value = String(s.autoLockMinutes);
  (document.getElementById('s-clipboard-clear') as HTMLSelectElement).value = String(
    s.clipboardClearSecs,
  );
  (document.getElementById('s-lock-on-hide') as HTMLInputElement).checked = s.lockOnHide;
  (document.getElementById('s-mask') as HTMLInputElement).checked = s.maskKeysByDefault;
  (document.getElementById('s-expiry-warn') as HTMLInputElement).checked = s.showExpiryWarning;
  (document.getElementById('s-expiry-days') as HTMLInputElement).value = String(
    s.expiryWarningDays,
  );
  (document.getElementById('s-default-account') as HTMLInputElement).value = s.defaultAccount || '';
  (document.getElementById('s-export-format') as HTMLSelectElement).value = s.defaultExportFormat;
  (document.getElementById('s-env-copy-field') as HTMLSelectElement).value =
    s.envCopyField || 'api_key';
  (document.getElementById('s-copy-profile') as HTMLSelectElement).value = s.copyProfile || 'basic';
  (document.getElementById('s-metadata-style') as HTMLSelectElement).value =
    s.metadataStyle || 'comment';
  (document.getElementById('s-env-copy-case') as HTMLSelectElement).value =
    s.envCopyCase || 'upper';
  (document.getElementById('s-env-include-prefix') as HTMLInputElement).checked =
    !!s.envIncludePrefix;
  wireCopyPreview();
  renderCopyPreview();
  (document.getElementById('s-custom-css') as HTMLTextAreaElement).value = s.customCss || '';
  (document.getElementById('s-group-by-type') as HTMLInputElement).checked = s.groupByType;
  (document.getElementById('s-created-precision') as HTMLSelectElement).value =
    s.createdPrecision || 'date';
  (document.getElementById('s-remember-filters') as HTMLInputElement).checked =
    s.rememberFilters !== false;
  (document.getElementById('s-experimental-ptypes') as HTMLInputElement).checked =
    !!s.experimentalProjectTypes;
  (document.getElementById('s-keep-local-unlocked') as HTMLInputElement).checked =
    !!s.keepLocalUnlocked;

  // Assignment, not addEventListener: the settings pane is opened repeatedly and
  // `{ once: true }` only detaches after a click, so every open that did not
  // click left another handler attached and they all fired together later.
  const clearRecent = document.getElementById('s-clear-recent');
  if (clearRecent)
    (clearRecent as HTMLElement).onclick = () => {
      Settings.set('recentSearches', []);
      showToast('Search history cleared', 'ok', 1500);
    };

  wireCatalogueRow();
  wireBridgeRow();
  wirePasswordRows();
  wirePluginList();
  wireAutomationKey();
  wireInstanceRow();
  wireSupportRow();
  wireUpdateRow();
  wireArchiveRows();
  wireRecoveryRows();
  gateServerVault();
  void wireEntropyRow(s.entropySource || 'os');

  const runOnboarding = document.getElementById('s-run-onboarding');
  if (runOnboarding)
    (runOnboarding as HTMLElement).onclick = async () => {
      // Closing Settings first: the wizard edits two of the settings this panel
      // is showing, and leaving the panel open behind it would display stale
      // values that overwrite the wizard's on the next Save.
      closeSettings();
      const { showOnboarding } = await import('./onboarding');
      const { openAdd } = await import('./modals');
      showOnboarding({
        onAdd: () => openAdd(),
        // Re-running the wizard from Settings has no file picker to hand it —
        // that closure lives in `init()`. Pointing at the load banner's browse
        // button is the same action by a different route.
        onImport: () => document.getElementById('load-banner-browse-btn')?.click(),
      });
    };

  ['s-card-size', 's-grid-cols', 's-activity-bar-position', 's-activity-bar-style'].forEach(
    (id) => {
      const key =
        id === 's-card-size'
          ? 'cardSize'
          : id === 's-grid-cols'
            ? 'gridColumns'
            : id === 's-activity-bar-position'
              ? 'activityBarPosition'
              : 'activityBarStyle';
      const current = Settings.get(key as keyof AppSettings);
      const currentValue =
        typeof current === 'string' || typeof current === 'number' ? String(current) : '';
      document
        .querySelectorAll<HTMLButtonElement>(`#${id} button`)
        .forEach((btn) => btn.classList.toggle('active', btn.dataset.val === currentValue));
    },
  );

  // accent reset
  const resetBtn = document.getElementById('s-accent-reset');
  if (resetBtn)
    resetBtn.onclick = () => {
      (document.getElementById('s-accent') as HTMLInputElement).value = '#7364c9';
      document.getElementById('s-accent-val')!.textContent = '#7364c9';
    };
  // accent live preview
  const accentInput = document.getElementById('s-accent') as HTMLInputElement | null;
  if (accentInput)
    accentInput.oninput = () => {
      document.getElementById('s-accent-val')!.textContent = accentInput.value;
    };

  // seg-control buttons
  document.querySelectorAll<HTMLElement>('.seg-control').forEach((ctrl) => {
    ctrl.querySelectorAll<HTMLButtonElement>('button').forEach((btn) => {
      btn.onclick = () => {
        ctrl.querySelectorAll('button').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
      };
    });
  });

  document.getElementById('settings-overlay')!.classList.add('open');

  // footer buttons
  const saveBtn = document.getElementById('settings-save');
  const cancelBtn = document.getElementById('settings-cancel')!;
  if (saveBtn)
    saveBtn.onclick = () => {
      saveSettings();
      closeSettings();
    };
  cancelBtn.onclick = cancelSettings;
}

/** Discard edits made since the panel opened, including live previews. */
export function cancelSettings() {
  if (_settingsSnapshot) {
    Settings.setAll(_settingsSnapshot);
    Settings._apply();
    applyActivityBar();
    applyPanelOrder();
    triggerRender();
  }
  closeSettings();
}

export function saveSettings() {
  const getSegVal = (id: string) =>
    document.querySelector<HTMLButtonElement>(`#${id} button.active`)?.dataset.val;

  // `parseInt(...) || 0` turned anything unreadable into 0, and 0 means
  // auto-lock OFF. The field is <input type="number">, so the browser discards
  // letters and hands back "" — meaning a typo silently switched off the
  // vault's inactivity lock. Off is spelled `0` here (the label says so), so an
  // empty box is a mistake: keep what was set. Range comes from min/max on the
  // input, which nothing enforced on save.
  const AUTOLOCK_MAX = 480;
  const autoLockRaw = (document.getElementById('s-autolock') as HTMLInputElement).value.trim();
  const autoLockParsed = parseInt(autoLockRaw, 10);
  const prevAutoLock = Settings.get('autoLockMinutes');
  const autoLockMinutes = Number.isFinite(autoLockParsed)
    ? Math.min(Math.max(autoLockParsed, 0), AUTOLOCK_MAX)
    : prevAutoLock;
  if (autoLockMinutes !== autoLockParsed) {
    showToast(
      Number.isFinite(autoLockParsed)
        ? `Auto-lock must be 0–${AUTOLOCK_MAX} min — using ${autoLockMinutes}`
        : `Auto-lock interval left blank — keeping ${autoLockMinutes} min (enter 0 for never)`,
      'err',
      4000,
    );
  }

  Settings.setAll({
    accentColor: (document.getElementById('s-accent') as HTMLInputElement).value,
    autoLockMinutes,
    clipboardClearSecs:
      Number((document.getElementById('s-clipboard-clear') as HTMLSelectElement).value) || 0,
    lockOnHide: (document.getElementById('s-lock-on-hide') as HTMLInputElement).checked,
    maskKeysByDefault: (document.getElementById('s-mask') as HTMLInputElement).checked,
    showExpiryWarning: (document.getElementById('s-expiry-warn') as HTMLInputElement).checked,
    expiryWarningDays:
      parseInt((document.getElementById('s-expiry-days') as HTMLInputElement).value) || 30,
    defaultAccount: (document.getElementById('s-default-account') as HTMLInputElement).value.trim(),
    defaultExportFormat: (document.getElementById('s-export-format') as HTMLSelectElement)
      .value as AppSettings['defaultExportFormat'],
    envCopyField: (document.getElementById('s-env-copy-field') as HTMLSelectElement)
      .value as AppSettings['envCopyField'],
    copyProfile: (document.getElementById('s-copy-profile') as HTMLSelectElement)
      .value as AppSettings['copyProfile'],
    metadataStyle: (document.getElementById('s-metadata-style') as HTMLSelectElement)
      .value as AppSettings['metadataStyle'],
    envCopyCase: (document.getElementById('s-env-copy-case') as HTMLSelectElement)
      .value as AppSettings['envCopyCase'],
    envIncludePrefix: (document.getElementById('s-env-include-prefix') as HTMLInputElement).checked,
    customCss: (document.getElementById('s-custom-css') as HTMLTextAreaElement).value,
    groupByType: (document.getElementById('s-group-by-type') as HTMLInputElement).checked,
    createdPrecision: ((document.getElementById('s-created-precision') as HTMLSelectElement)
      .value || 'date') as AppSettings['createdPrecision'],
    rememberFilters: (document.getElementById('s-remember-filters') as HTMLInputElement).checked,
    experimentalProjectTypes: (document.getElementById('s-experimental-ptypes') as HTMLInputElement)
      .checked,
    keepLocalUnlocked: (document.getElementById('s-keep-local-unlocked') as HTMLInputElement)
      .checked,
    entropySource: (document.getElementById('s-entropy-source') as HTMLSelectElement).value || 'os',
    activityBarPosition: (getSegVal('s-activity-bar-position') || 'left') as 'left' | 'right',
    activityBarStyle: (getSegVal('s-activity-bar-style') || 'icon') as 'icon' | 'icon-label',
  });
  // Switching the preference off must also drop what was already stored —
  // otherwise the last view stays on disk and comes back the moment the user
  // turns the setting on again, which reads as the toggle not having worked.
  if (!Settings.get('rememberFilters')) Settings.set('lastView', null);
  Settings._apply();
  applyActivityBar();
  applyPanelOrder();
  triggerRender();
  // Re-arm the auto-lock timer so a changed interval takes effect immediately
  // instead of on the next unlock.
  import('./lock').then((m) => m.resetLock()).catch(() => {});
  _settingsSnapshot = Settings.getAll();
  showToast('Settings saved', 'ok', 1500);
}

export function closeSettings() {
  document.getElementById('settings-overlay')!.classList.remove('open');
}
