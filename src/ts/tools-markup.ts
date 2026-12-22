// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
/**
 * @file
 * Markup for the Tools workspace panes.
 *
 * Extracted verbatim from index.html, which had grown past 1650 lines with ~420
 * of them being static tool-pane markup. Injected into #tools-workspace during
 * bootstrap, before initTools() binds any listener, so every getElementById in
 * tools.ts still resolves.
 *
 * Kept as one template literal rather than generated markup on purpose: the ids
 * here are a hard contract with tools.ts and audit.ts, and hand-rewriting them
 * is exactly how elements silently go missing.
 */

export const TOOLS_PANES_HTML = String.raw`

        <!-- Tool: Secret Generator -->
        <div id="tool-secret-gen" class="tool-pane">
          <div class="tool-header"><h3>Secret Generator</h3><p>Cryptographically secure random bytes via OS CSPRNG.</p></div>
          <div class="tool-body">
            <div class="tool-row"><label class="tool-label">Byte length</label>
              <div class="btn-group-pill">
                <button class="tool-byte-btn active" data-bytes="16">16</button>
                <button class="tool-byte-btn" data-bytes="32">32</button>
                <button class="tool-byte-btn" data-bytes="64">64</button>
                <button class="tool-byte-btn" data-bytes="128">128</button>
              </div>
            </div>
            <div class="tool-row"><label class="tool-label">Format</label>
              <select id="sg-format" class="tool-select">
                <option value="hex">Hex</option>
                <option value="base64">Base64</option>
                <option value="base64url">Base64 URL-safe</option>
              </select>
            </div>
            <textarea id="sg-output" class="tool-output mono" readonly rows="3" placeholder="Output…"></textarea>
            <div class="tool-actions">
              <button id="sg-generate" class="btn btn-accent btn-sm">Generate</button>
              <button id="sg-copy" class="btn btn-ghost btn-sm">Copy</button>
              <button id="sg-inject" class="btn btn-ghost btn-sm" title="Inject into open Add/Edit form">→ Inject</button>
            </div>
          </div>
        </div>

        <!-- Tool: Password Generator -->
        <div id="tool-password-gen" class="tool-pane" style="display:none">
          <div class="tool-header"><h3>Password Generator</h3><p>Configurable length and character sets.</p></div>
          <div class="tool-body">
            <div class="tool-row"><label class="tool-label">Length: <span id="pg-len-display">24</span></label>
              <input type="range" id="pg-length" min="8" max="128" value="24" class="tool-range">
            </div>
            <div class="tool-row"><label class="tool-label">Characters</label>
              <div class="tool-checks">
                <label><input type="checkbox" id="pg-upper" checked> A–Z</label>
                <label><input type="checkbox" id="pg-lower" checked> a–z</label>
                <label><input type="checkbox" id="pg-digits" checked> 0–9</label>
                <label><input type="checkbox" id="pg-symbols" checked> !@#…</label>
                <label><input type="checkbox" id="pg-noambig"> No ambiguous</label>
              </div>
            </div>
            <input id="pg-output" class="tool-output mono" readonly placeholder="Output…">
            <div id="pg-strength" class="strength-bar"><div id="pg-strength-fill"></div></div>
            <div class="tool-actions">
              <button id="pg-generate" class="btn btn-accent btn-sm">Generate</button>
              <button id="pg-copy" class="btn btn-ghost btn-sm">Copy</button>
              <button id="pg-inject" class="btn btn-ghost btn-sm">→ Inject</button>
            </div>
          </div>
        </div>

        <!-- Tool: Passphrase Generator -->
        <div id="tool-phrase-gen" class="tool-pane" style="display:none">
          <div class="tool-header"><h3>Passphrase Generator</h3><p>Random words, 11 bits of entropy each.</p></div>
          <div class="tool-body">
            <div class="tool-row"><label class="tool-label">Words: <span id="ph-count-display">6</span></label>
              <input type="range" id="ph-count" min="4" max="24" value="6" class="tool-range">
            </div>
            <div class="tool-row"><label class="tool-label">Separator</label>
              <input type="text" id="ph-sep" value="-" maxlength="4" class="tool-number">
              <label><input type="checkbox" id="ph-cap"> Capitalise</label>
            </div>
            <input id="ph-output" class="tool-output mono" readonly placeholder="Output…">
            <div id="ph-strength" class="strength-bar"><div id="ph-strength-fill"></div></div>
            <div class="tool-actions">
              <button id="ph-generate" class="btn btn-accent btn-sm">Generate</button>
              <button id="ph-copy" class="btn btn-ghost btn-sm">Copy</button>
              <button id="ph-inject" class="btn btn-ghost btn-sm">→ Inject</button>
            </div>
          </div>
        </div>

        <!-- Tool: UUID / ULID -->
        <div id="tool-uuid-ulid" class="tool-pane" style="display:none">
          <div class="tool-header"><h3>UUID / ULID Generator</h3><p>Universally unique identifiers.</p></div>
          <div class="tool-body">
            <div class="tool-row"><label class="tool-label">Type</label>
              <div class="btn-group-pill">
                <button class="tool-id-type-btn active" data-type="uuid">UUID v4</button>
                <button class="tool-id-type-btn" data-type="ulid">ULID</button>
              </div>
            </div>
            <div class="tool-row"><label class="tool-label">Count</label>
              <input type="number" id="uu-count" min="1" max="20" value="1" class="tool-number">
            </div>
            <textarea id="uu-output" class="tool-output mono" readonly rows="5" placeholder="Output…"></textarea>
            <div class="tool-actions">
              <button id="uu-generate" class="btn btn-accent btn-sm">Generate</button>
              <button id="uu-copy" class="btn btn-ghost btn-sm">Copy</button>
            </div>
          </div>
        </div>

        <!-- Tool: API Key Patterns -->
        <div id="tool-api-key-patterns" class="tool-pane" style="display:none">
          <div class="tool-header"><h3>API Key Patterns</h3><p>Common API key formats based on provider patterns.</p></div>
          <div class="tool-body">
            <div class="tool-row"><label class="tool-label">Pattern</label>
              <select id="ak-pattern" class="tool-select">
                <option value="jwt-secret">JWT Secret (256-bit hex)</option>
                <option value="base64-32">Base64 32 bytes</option>
                <option value="hex-32">Hex 32 bytes</option>
                <option value="hex-16">Hex 16 bytes</option>
                <option value="bearer">Bearer token (base64url)</option>
                <option value="sk-prefix">sk- prefixed (OpenAI style)</option>
              </select>
            </div>
            <input id="ak-output" class="tool-output mono" readonly placeholder="Output…">
            <div class="tool-actions">
              <button id="ak-generate" class="btn btn-accent btn-sm">Generate</button>
              <button id="ak-copy" class="btn btn-ghost btn-sm">Copy</button>
              <button id="ak-inject" class="btn btn-ghost btn-sm">→ Inject</button>
            </div>
          </div>
        </div>

        <!-- Tool: Hash Generator -->
        <div id="tool-hash-gen" class="tool-pane" style="display:none">
          <div class="tool-header"><h3>Hash / Key Derivation</h3><p>SHA hash of any input string via Web Crypto API.</p></div>
          <div class="tool-body">
            <div class="tool-row"><label class="tool-label">Algorithm</label>
              <div class="btn-group-pill">
                <button class="tool-hash-algo-btn active" data-algo="SHA-256">SHA-256</button>
                <button class="tool-hash-algo-btn" data-algo="SHA-384">SHA-384</button>
                <button class="tool-hash-algo-btn" data-algo="SHA-512">SHA-512</button>
              </div>
            </div>
            <div class="tool-row"><label class="tool-label">Format</label>
              <div class="btn-group-pill">
                <button class="tool-hash-fmt-btn active" data-fmt="hex">Hex</button>
                <button class="tool-hash-fmt-btn" data-fmt="base64">Base64</button>
              </div>
            </div>
            <textarea id="hg-input" class="tool-textarea mono" rows="3" placeholder="Input text to hash…"></textarea>
            <input id="hg-output" class="tool-output mono" readonly placeholder="Hash output…">
            <div class="tool-actions">
              <button id="hg-hash" class="btn btn-accent btn-sm">Hash</button>
              <button id="hg-copy" class="btn btn-ghost btn-sm">Copy</button>
              <button id="hg-inject" class="btn btn-ghost btn-sm">→ Inject</button>
            </div>
          </div>
        </div>

        <!-- Tool: Token Validator -->
        <div id="tool-token-validator" class="tool-pane" style="display:none">
          <div class="tool-header"><h3>Token Validator</h3><p>Decode and inspect JWT structure and expiry.</p></div>
          <div class="tool-body">
            <textarea id="tv-input" class="tool-textarea mono" rows="4" placeholder="Paste JWT token here…"></textarea>
            <div class="tool-actions" style="margin-bottom:10px">
              <button id="tv-decode" class="btn btn-accent btn-sm">Decode</button>
            </div>
            <div id="tv-status" class="tool-status" style="display:none"></div>
            <div class="tool-row-2">
              <div>
                <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:4px">
                  <div class="tool-label">Header</div>
                  <button id="tv-copy-header" class="btn btn-ghost btn-sm" style="padding:2px 8px;font-size:10px">Copy</button>
                </div>
                <pre id="tv-header" class="tool-pre"></pre>
              </div>
              <div>
                <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:4px">
                  <div class="tool-label">Payload</div>
                  <button id="tv-copy-payload" class="btn btn-ghost btn-sm" style="padding:2px 8px;font-size:10px">Copy</button>
                </div>
                <pre id="tv-payload" class="tool-pre"></pre>
              </div>
            </div>
          </div>
        </div>

        <!-- Tool: PEM Certificate Generator -->
        <div id="tool-pem-cert-gen" class="tool-pane" style="display:none">
          <div class="tool-header"><h3>PEM Certificate Generator</h3><p>Self-signed X.509 certificate via Rust <code>rcgen</code>.</p></div>
          <div class="tool-body">
            <div class="tool-row"><label class="tool-label">Common Name</label>
              <input id="pc-cn" class="tool-input" type="text" value="localhost" placeholder="e.g. localhost">
            </div>
            <div class="tool-row"><label class="tool-label">Validity (days): <span id="pc-days-display">365</span></label>
              <input type="range" id="pc-days" min="1" max="3650" value="365" class="tool-range">
            </div>
            <div class="tool-actions" style="margin-bottom:10px">
              <button id="pc-generate" class="btn btn-accent btn-sm">Generate</button>
              <span id="pc-loading" style="display:none;font-size:11px;color:var(--text3)">Generating…</span>
            </div>
            <label class="tool-label">Certificate PEM</label>
            <textarea id="pc-cert-output" class="tool-output mono" readonly rows="5" placeholder="Certificate PEM…"></textarea>
            <div style="margin-bottom:8px"><button id="pc-copy-cert" class="btn btn-ghost btn-sm">Copy Cert</button></div>
            <label class="tool-label">Private Key PEM</label>
            <textarea id="pc-key-output" class="tool-output mono" readonly rows="5" placeholder="Private Key PEM…"></textarea>
            <div><button id="pc-copy-key" class="btn btn-ghost btn-sm">Copy Key</button></div>
          </div>
        </div>

        <!-- Tool: SSH Key Generator -->
        <div id="tool-ssh-keygen" class="tool-pane" style="display:none">
          <div class="tool-header"><h3>SSH Key Generator</h3><p>Ed25519 key pair via Rust <code>ssh-key</code> crate.</p></div>
          <div class="tool-body">
            <div class="tool-row"><label class="tool-label">Comment</label>
              <input id="sk-comment" class="tool-input" type="text" placeholder="user@host">
            </div>
            <div class="tool-actions" style="margin-bottom:10px">
              <button id="sk-generate" class="btn btn-accent btn-sm">Generate</button>
              <span id="sk-loading" style="display:none;font-size:11px;color:var(--text3)">Generating…</span>
            </div>
            <label class="tool-label">Public Key</label>
            <textarea id="sk-pub-output" class="tool-output mono" readonly rows="2" placeholder="ssh-ed25519 …"></textarea>
            <div style="margin-bottom:8px"><button id="sk-copy-pub" class="btn btn-ghost btn-sm">Copy Public Key</button></div>
            <label class="tool-label">Private Key (OpenSSH)</label>
            <textarea id="sk-priv-output" class="tool-output mono" readonly rows="7" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----…"></textarea>
            <div><button id="sk-copy-priv" class="btn btn-ghost btn-sm">Copy Private Key</button></div>
          </div>
        </div>

        <!-- Tool: String Tools -->
        <div id="tool-string-tools" class="tool-pane" style="display:none">
          <div class="tool-header"><h3>String Tools</h3><p>.env escaping, URL encoding, shell quoting.</p></div>
          <div class="tool-body">
            <div class="tool-row"><label class="tool-label">Operation</label>
              <select id="st-op" class="tool-select">
                <option value="dotenv-escape">.env escape</option>
                <option value="url-encode">URL encode</option>
                <option value="url-decode">URL decode</option>
                <option value="shell-quote">Shell quote</option>
                <option value="json-escape">JSON string escape</option>
                <option value="json-unescape">JSON string unescape</option>
              </select>
            </div>
            <textarea id="st-input" class="tool-textarea mono" rows="4" placeholder="Input…"></textarea>
            <div class="tool-actions" style="margin-bottom:8px">
              <button id="st-convert" class="btn btn-accent btn-sm">Convert</button>
            </div>
            <textarea id="st-output" class="tool-output mono" readonly rows="4" placeholder="Output…"></textarea>
            <div class="tool-actions">
              <button id="st-copy" class="btn btn-ghost btn-sm">Copy</button>
            </div>
          </div>
        </div>

        <!-- Tool: Base64 -->
        <div id="tool-base64" class="tool-pane" style="display:none">
          <div class="tool-header"><h3>Base64</h3><p>Encode or decode text / binary data.</p></div>
          <div class="tool-body">
            <div class="tool-row"><label class="tool-label">Operation</label>
              <div class="btn-group-pill">
                <button class="tool-b64-op-btn active" data-op="encode">Encode</button>
                <button class="tool-b64-op-btn" data-op="decode">Decode</button>
              </div>
            </div>
            <div class="tool-row"><label class="tool-label">Variant</label>
              <div class="btn-group-pill">
                <button class="tool-b64-var-btn active" data-var="std">Standard</button>
                <button class="tool-b64-var-btn" data-var="url">URL-safe</button>
              </div>
            </div>
            <textarea id="b64-input" class="tool-textarea mono" rows="4" placeholder="Input…"></textarea>
            <div class="tool-actions" style="margin-bottom:8px">
              <button id="b64-convert" class="btn btn-accent btn-sm">Convert</button>
            </div>
            <textarea id="b64-output" class="tool-output mono" readonly rows="4" placeholder="Output…"></textarea>
            <div class="tool-actions">
              <button id="b64-copy" class="btn btn-ghost btn-sm">Copy</button>
            </div>
          </div>
        </div>

        <!-- Tool: Config history (Phase 35) -->
        <div id="tool-history" class="tool-pane" style="display:none">
          <div class="tool-header">
            <h3>Config history</h3>
            <p>A snapshot of every project's rendered config, kept whenever a save changes it. Secrets show as fingerprints, so a rotated key reads as a changed fingerprint; the real values need Reveal. Old snapshots are pruned by the policy below.</p>
          </div>
          <div class="tool-body">
            <div class="tool-row">
              <label class="tool-label" for="history-project">Project</label>
              <select id="history-project" class="tool-input" style="max-width:200px"><option value="">All projects</option></select>
              <label class="tool-label" for="history-exporter">Config</label>
              <input id="history-exporter" class="tool-input" type="text" placeholder="nginx, compose, env…" style="max-width:140px">
              <button id="history-list-btn" class="btn btn-accent btn-sm">List</button>
              <button id="history-diff-btn" class="btn btn-ghost btn-sm">Diff newest two</button>
              <button id="history-diff-file-btn" class="btn btn-ghost btn-sm" title="Compare the newest snapshot of the chosen config with a file, e.g. a node's live config fetched with Fetch file">Compare with a file…</button>
              <button id="history-snapshot-btn" class="btn btn-ghost btn-sm">Snapshot now</button>
              <button id="history-verify-btn" class="btn btn-ghost btn-sm">Verify</button>
              <label class="tool-label" for="history-reveal"><input id="history-reveal" type="checkbox"> Reveal real values</label>
            </div>
            <div class="tool-row">
              <label class="tool-label" for="history-enabled"><input id="history-enabled" type="checkbox" checked> Keep history</label>
              <label class="tool-label" for="history-keep">Newest per config</label>
              <input id="history-keep" class="tool-input" type="number" min="1" value="50" style="max-width:80px">
              <label class="tool-label" for="history-days">and the last (days)</label>
              <input id="history-days" class="tool-input" type="number" min="0" value="90" style="max-width:80px">
              <button id="history-policy-load-btn" class="btn btn-ghost btn-sm">Load policy</button>
              <button id="history-policy-btn" class="btn btn-ghost btn-sm">Save policy</button>
              <button id="history-prune-btn" class="btn btn-ghost btn-sm">Prune…</button>
            </div>
            <div id="history-status" class="tool-status" style="font-size:11px;color:var(--text3)"></div>
            <div id="history-list"></div>
            <pre id="history-output" class="tool-output mono"></pre>
          </div>
        </div>

        <!-- Tool: Glossary (R44): what every term in the app means -->
        <div id="tool-glossary" class="tool-pane" style="display:none">
          <div class="tool-section">
            <h3 class="tool-title">Glossary</h3>
            <p>What each field, setting, secret type, concept and command means in this app. The same text is on the website and in <code>unv glossary</code>.</p>
            <div class="tool-row">
              <input id="glossary-q" class="form-input" type="search" autocomplete="off" aria-label="Search the glossary" placeholder="Search: provider, api_key, rotation">
              <select id="glossary-cat" class="form-input" aria-label="Category"><option value="">All categories</option></select>
            </div>
            <div id="glossary-status" class="tool-status" style="font-size:11px;color:var(--text3)" role="status" aria-live="polite"></div>
            <div id="glossary-list"></div>
          </div>
        </div>

        <!-- Tool: Site families (R40): sets of hosts that share one sign-in -->
        <div id="tool-families" class="tool-pane" style="display:none">
          <div class="tool-section">
            <h3 class="tool-title">Site families</h3>
            <p>Sites that share one sign-in, such as MusicBrainz and its sister sites. An entry that names a family is offered on every host in it and on subdomains, never on a look-alike. A family of yours with the same name replaces the shipped one.</p>
            <div id="fam-status" class="tool-status" style="font-size:11px;color:var(--text3)" role="status" aria-live="polite"></div>
            <div id="fam-list" class="cod-list"></div>
            <div class="tool-row">
              <label class="tool-label" for="fam-name">Name</label>
              <input id="fam-name" class="form-input" type="text" autocomplete="off" placeholder="metabrainz">
            </div>
            <label class="tool-label" for="fam-hosts">Hosts (one per line, or separated by commas)</label>
            <textarea id="fam-hosts" class="form-input" rows="3" spellcheck="false" autocomplete="off"></textarea>
            <div class="tool-row"><button id="fam-add" class="btn btn-accent btn-sm">Save family</button></div>
          </div>
        </div>

        <!-- Tool: Recovery codes (R36): the single-use codes of each account -->
        <div id="tool-codes" class="tool-pane" style="display:none">
          <div class="tool-section">
            <h3 class="tool-title">Recovery codes</h3>
            <p>Single-use codes a service gives you for when your second factor is gone. A code is spent only when you say so; showing it never spends it.</p>
            <div id="cod-status" class="tool-status" style="font-size:11px;color:var(--text3)" role="status" aria-live="polite"></div>
            <div class="tool-row">
              <label class="tool-label" for="cod-entry">Account</label>
              <select id="cod-entry" class="form-input"></select>
              <label class="tool-label"><input type="checkbox" id="cod-reveal"> Show the codes</label>
            </div>
            <div id="cod-list" class="cod-list"></div>
            <div class="tool-row">
              <button id="cod-use" class="btn btn-ghost btn-sm">Mark next used</button>
              <button id="cod-print" class="btn btn-ghost btn-sm">Print sheet</button>
            </div>
            <label class="tool-label" for="cod-paste">Import codes (paste the text the service gave you)</label>
            <textarea id="cod-paste" class="form-input" rows="4" spellcheck="false" autocomplete="off"></textarea>
            <div class="tool-row"><button id="cod-import" class="btn btn-accent btn-sm">Add the codes</button></div>
            <div id="cod-sheet" class="cod-sheet" aria-hidden="true"></div>
          </div>
        </div>

        <!-- Tool: Password recipes (R41): every setting of the password generator -->
        <div id="tool-recipes" class="tool-pane" style="display:none">
          <div class="tool-section">
            <h3 class="tool-title">Password recipes</h3>
            <p>A recipe is a template such as <code>{prefix}-{list:food}-{random:12:base62}</code> that makes an ordinary password. It is stored like any password; with no recipe the generator works as before. Only the random parts add strength.</p>
            <div id="rcp-status" class="tool-status" style="font-size:11px;color:var(--text3)" role="status" aria-live="polite"></div>
            <div class="tool-row">
              <label class="tool-label" for="rcp-select">Recipe</label>
              <select id="rcp-select" class="form-input"></select>
              <label class="tool-label" for="rcp-default">Vault default</label>
              <select id="rcp-default" class="form-input"></select>
            </div>
            <div class="tool-row">
              <label class="tool-label" for="rcp-name">Name</label>
              <input id="rcp-name" class="form-input" type="text" autocomplete="off" maxlength="64">
              <label class="tool-label" for="rcp-preset">Starting point</label>
              <select id="rcp-preset" class="form-input"></select>
              <button id="rcp-use-preset" class="btn btn-ghost btn-sm">Copy into the editor</button>
            </div>
            <div class="tool-label" id="rcp-blocks-label">Blocks (each token is one block; move or remove them here)</div>
            <div id="rcp-blocks" class="rcp-blocks" role="group" aria-labelledby="rcp-blocks-label"></div>
            <label class="tool-label" for="rcp-template">Template (text view)</label>
            <textarea id="rcp-template" class="form-input mono" rows="3" spellcheck="false" autocomplete="off" placeholder="{prefix}-{list:food}-{random:12:base62}"></textarea>
            <div class="tool-row">
              <label class="tool-label" for="rcp-token">Add a part</label>
              <select id="rcp-token" class="form-input"></select>
              <button id="rcp-insert" class="btn btn-ghost btn-sm">Insert</button>
            </div>
            <h4 class="tool-title">Options</h4>
            <div class="tool-row">
              <label class="tool-label" for="rcp-min">Shortest</label><input id="rcp-min" class="tool-input" type="number" min="0" style="max-width:70px">
              <label class="tool-label" for="rcp-max">Longest</label><input id="rcp-max" class="tool-input" type="number" min="0" style="max-width:70px">
              <label class="tool-label" for="rcp-policy">When the length misses</label>
              <select id="rcp-policy" class="form-input"><option value="fit">Fit (drop marked parts, pad)</option><option value="refuse">Refuse</option></select>
              <label class="tool-label" for="rcp-floor">Strength floor (bits)</label><input id="rcp-floor" class="tool-input" type="number" min="0" placeholder="64" style="max-width:70px">
            </div>
            <div class="tool-row">
              <label class="tool-label" for="rcp-req-upper">Upper</label><input id="rcp-req-upper" class="tool-input" type="number" min="0" style="max-width:56px">
              <label class="tool-label" for="rcp-req-lower">Lower</label><input id="rcp-req-lower" class="tool-input" type="number" min="0" style="max-width:56px">
              <label class="tool-label" for="rcp-req-digit">Digits</label><input id="rcp-req-digit" class="tool-input" type="number" min="0" style="max-width:56px">
              <label class="tool-label" for="rcp-req-symbol">Symbols</label><input id="rcp-req-symbol" class="tool-input" type="number" min="0" style="max-width:56px">
              <span class="rcp-dim">at least this many of each</span>
            </div>
            <div class="tool-row">
              <label class="tool-label" for="rcp-ambig"><input id="rcp-ambig" type="checkbox"> Avoid 0 O 1 l I</label>
              <label class="tool-label" for="rcp-noseq"><input id="rcp-noseq" type="checkbox"> No sequences (abc, 123)</label>
              <label class="tool-label" for="rcp-startletter"><input id="rcp-startletter" type="checkbox"> Start with a letter</label>
              <label class="tool-label" for="rcp-noedge"><input id="rcp-noedge" type="checkbox"> No symbol at the ends</label>
            </div>
            <div class="tool-row">
              <label class="tool-label" for="rcp-forbid">Forbidden characters</label><input id="rcp-forbid" class="form-input mono" type="text" autocomplete="off">
              <label class="tool-label" for="rcp-allow">Only these characters</label><input id="rcp-allow" class="form-input mono" type="text" autocomplete="off">
              <label class="tool-label" for="rcp-maxrun">Longest run</label><input id="rcp-maxrun" class="tool-input" type="number" min="0" style="max-width:56px">
              <label class="tool-label" for="rcp-chunk">Group every</label><input id="rcp-chunk" class="tool-input" type="number" min="0" style="max-width:56px">
              <label class="tool-label" for="rcp-chunk-sep">with</label><input id="rcp-chunk-sep" class="form-input mono" type="text" maxlength="3" style="max-width:56px">
            </div>
            <h4 class="tool-title">Preview</h4>
            <div class="tool-row">
              <label class="tool-label" for="rcp-entry">For the entry (provider name, optional)</label>
              <input id="rcp-entry" class="form-input" type="text" autocomplete="off">
              <button id="rcp-preview-btn" class="btn btn-accent btn-sm">Make five samples</button>
              <label class="tool-label" for="rcp-reveal"><input id="rcp-reveal" type="checkbox"> Show them</label>
            </div>
            <div id="rcp-preview"></div>
            <div class="tool-row">
              <button id="rcp-save" class="btn btn-accent btn-sm">Save recipe</button>
              <button id="rcp-delete" class="btn btn-ghost btn-sm">Delete</button>
            </div>
            <h4 class="tool-title">Your lists</h4>
            <div class="tool-row">
              <label class="tool-label" for="rcp-list-name">Name</label><input id="rcp-list-name" class="form-input" type="text" autocomplete="off" maxlength="32">
              <label class="tool-label" for="rcp-list-words">Words (one per line or comma separated)</label>
              <textarea id="rcp-list-words" class="form-input mono" rows="2"></textarea>
              <label class="tool-label" for="rcp-list-private"><input id="rcp-list-private" type="checkbox"> Private</label>
              <button id="rcp-list-file" class="btn btn-ghost btn-sm">Read words from a file</button>
              <button id="rcp-list-add" class="btn btn-ghost btn-sm">Save list</button>
            </div>
            <div id="rcp-lists"></div>
            <h4 class="tool-title">Your facts</h4>
            <div class="tool-row">
              <label class="tool-label" for="rcp-fact-name">Name</label><input id="rcp-fact-name" class="form-input mono" type="text" autocomplete="off" maxlength="32" placeholder="pet">
              <label class="tool-label" for="rcp-fact-value">Value</label><input id="rcp-fact-value" class="form-input" type="password" autocomplete="off" maxlength="256">
              <label class="tool-label" for="rcp-fact-public"><input id="rcp-fact-public" type="checkbox"> Not private</label>
              <button id="rcp-fact-add" class="btn btn-ghost btn-sm">Save fact</button>
            </div>
            <div id="rcp-facts"></div>
            <h4 class="tool-title">Which recipe applies</h4>
            <div class="tool-row">
              <label class="tool-label" for="rcp-rule-kind">When the</label><select id="rcp-rule-kind" class="form-input"></select>
              <label class="tool-label" for="rcp-rule-value">is</label><input id="rcp-rule-value" class="form-input" type="text" autocomplete="off">
              <label class="tool-label" for="rcp-rule-recipe">use</label><select id="rcp-rule-recipe" class="form-input"></select>
              <button id="rcp-rule-add" class="btn btn-ghost btn-sm">Add rule</button>
            </div>
            <div id="rcp-rules"></div>
            <div class="tool-row">
              <label class="tool-label" for="rcp-rule-test-q">Which recipe for (provider name)</label>
              <input id="rcp-rule-test-q" class="form-input" type="text" autocomplete="off">
              <button id="rcp-rule-test" class="btn btn-ghost btn-sm">Test</button>
              <span id="rcp-rule-test-out" class="rcp-dim" role="status" aria-live="polite"></span>
            </div>
          </div>
        </div>

        <!-- Tool: Operations centre (R15) -->
        <div id="tool-operations" class="tool-pane" style="display:none">
          <div class="tool-section">
            <h3 class="tool-title">Operations</h3>
            <p>Everything the app is doing or waiting on in one place: backup and restore runs, pushes held for your approval, what each node last reported, secrets rotated but not yet redeployed, and the leases holding targets. Names and states only.</p>
            <div class="tool-row">
              <button id="ops-refresh-btn" class="btn btn-accent btn-sm">Refresh</button>
            </div>
            <div id="ops-status" class="tool-status" style="font-size:11px;color:var(--text3)" role="status" aria-live="polite"></div>
            <div id="ops-list"></div>
            <div id="rotation-list"></div>
          </div>
        </div>

        <!-- Tool: Nodes (Phase 34, hub routes /api/nodes/*) -->
        <div id="tool-nodes" class="tool-pane" style="display:none">
          <div class="tool-header">
            <h3>Nodes</h3>
            <p>Agents on other hosts that watch config files and, only where their own config says so, write what this vault renders. A node never holds a vault key. Works against the local vault in the desktop app, or a remote vault on a server started with --nodes.</p>
          </div>
          <div class="tool-body">
            <div class="tool-row">
              <label class="tool-label" for="nodes-name">Node name</label>
              <input id="nodes-name" class="tool-input" type="text" placeholder="vps-01" style="max-width:160px">
              <label class="tool-label" for="nodes-projects">Projects</label>
              <input id="nodes-projects" class="tool-input" type="text" placeholder="edge, mail" style="max-width:200px">
              <label class="tool-label" for="nodes-ttl">Token lifetime (min)</label>
              <input id="nodes-ttl" class="tool-input" type="number" min="1" max="10080" value="15" style="max-width:80px">
              <button id="nodes-token-btn" class="btn btn-accent btn-sm">New enrollment token</button>
              <button id="nodes-refresh-btn" class="btn btn-ghost btn-sm">Refresh</button>
              <button id="nodes-approver-btn" class="btn btn-ghost btn-sm" title="Register this machine's approver key with the hub, so approvals can be signed here">Use this device to approve</button>
              <label class="tool-label" for="nodes-since">Blast radius since</label>
              <input id="nodes-since" class="tool-input" type="date" style="max-width:150px">
            </div>
            <details class="tool-row" id="nodes-pair">
              <summary>Pair a node that listens (no token, no inbound connection to this app)</summary>
              <p class="tool-hint">On the node run <code>unv node pair --name NAME --listen 0.0.0.0:9443 --advertise https://HOST:9443</code>, paste what it prints here, and name the projects above. Send the reply to the node: <code>unv node pair-finish --reply -</code>.</p>
              <textarea id="nodes-pair-request" class="tool-input mono" rows="3" placeholder='{"v":1,"name":"vps-01","pubkey":"…"}' aria-label="Pairing request from the node"></textarea>
              <button id="nodes-pair-btn" class="btn btn-accent btn-sm">Pair this node</button>
            </details>
            <div id="nodes-status" class="tool-status" style="font-size:11px;color:var(--text3)"></div>
            <pre id="nodes-output" class="tool-output mono"></pre>
            <div id="nodes-list"></div>
          </div>
        </div>

        <!-- Tool: Unique IDs (Phase 33.4, server registry of Phase 24.4) -->
        <div id="tool-uid-registry" class="tool-pane" style="display:none">
          <div class="tool-header">
            <h3>Unique IDs</h3>
            <p>Mint, check and look up identifiers in the server's registry. Only a keyed hash is stored, never the value. Needs a remote vault on a server started with --uid-registry.</p>
          </div>
          <div class="tool-body" style="max-width:700px">
            <div class="tool-actions" style="margin-bottom:10px;gap:10px;flex-wrap:wrap">
              <label class="tool-label" for="uid-length">Length</label>
              <input id="uid-length" class="tool-input" type="number" min="8" max="128" value="32" style="max-width:80px">
              <label class="tool-label" for="uid-namespace">Namespace</label>
              <input id="uid-namespace" class="tool-input" type="text" placeholder="optional" style="max-width:140px">
              <button id="uid-mint-btn" class="btn btn-accent btn-sm">Mint</button>
              <button id="uid-stats-btn" class="btn btn-ghost btn-sm">Stats</button>
            </div>
            <label class="tool-label" for="uid-values">Values to check or look up (one per line)</label>
            <textarea id="uid-values" class="tool-input mono" rows="3"></textarea>
            <div class="tool-actions" style="margin:8px 0;gap:10px">
              <button id="uid-check-btn" class="btn btn-ghost btn-sm">Check</button>
              <button id="uid-lookup-btn" class="btn btn-ghost btn-sm">Look up first line</button>
            </div>
            <div class="tool-actions" style="margin:8px 0;gap:10px;flex-wrap:wrap">
              <label class="tool-label" for="uid-prune-before">Prune before</label>
              <input id="uid-prune-before" class="tool-input" type="date" style="max-width:160px">
              <button id="uid-prune-dry-btn" class="btn btn-ghost btn-sm">Count (dry run)</button>
              <button id="uid-prune-btn" class="btn btn-ghost btn-sm">Prune</button>
            </div>
            <p class="settings-hint">Pruning deletes the only evidence an ID was issued: a pruned ID can be issued again without a collision being noticed.</p>
            <div id="uid-status" class="tool-status" style="font-size:11px;color:var(--text3)"></div>
            <pre id="uid-output" class="tool-output mono"></pre>
          </div>
        </div>

        <!-- Tool: Enrich (Phase 33.1), unv enrich without --online -->
        <div id="tool-enrich" class="tool-pane" style="display:none">
          <div class="tool-header">
            <h3>Enrich</h3>
            <p>Fill missing metadata from each entry's name and its secret's public issuer prefix. Nothing is changed until you apply.</p>
          </div>
          <div class="tool-body" style="max-width:760px">
            <div class="tool-actions" style="margin-bottom:12px;flex-wrap:wrap;gap:10px">
              <button id="enrich-preview-btn" class="btn btn-accent btn-sm">Preview</button>
              <label class="tool-label" for="enrich-force"><input type="checkbox" id="enrich-force"> Replace fields that already have a value</label>
              <label class="tool-label" for="enrich-online"><input type="checkbox" id="enrich-online"> Also ask each issuer (sends the secret to the service that issued it)</label>
              <button id="enrich-apply-btn" class="btn btn-ghost btn-sm" disabled>Apply</button>
              <span id="enrich-status" class="tool-status" style="font-size:11px;color:var(--text3)"></span>
            </div>
            <div id="enrich-results"></div>
          </div>
        </div>

        <!-- Tool: Health Dashboard (item 7) -->
        <div id="tool-health" class="tool-pane" style="display:none">
          <div class="tool-header">
            <h3>Secret Health</h3>
            <p>Audit your vault for weak, stale, or risky credentials.</p>
          </div>
          <div class="tool-body" style="max-width:700px">
            <div class="tool-actions" style="margin-bottom:12px;flex-wrap:wrap;gap:10px">
              <button id="health-scan-btn" class="btn btn-accent btn-sm">Run Scan</button>
              <label class="tool-label" for="health-filter-severity" style="margin-left:8px">Severity</label>
              <select id="health-filter-severity" class="tool-input" style="max-width:130px">
                <option value="all">All</option>
                <option value="high">Critical</option>
                <option value="med">Warning</option>
                <option value="low">Info</option>
              </select>
              <label class="tool-label" for="health-filter-type">Type</label>
              <!-- The rest is populated from the secret-type registry at init
                   (tools.ts) rather than hardcoded here — see that comment. -->
              <select id="health-filter-type" class="tool-input" style="max-width:150px">
                <option value="">All types</option>
              </select>
              <span id="health-scan-time" style="font-size:11px;color:var(--text3)"></span>
            </div>
            <div id="health-results"></div>
            <div class="tool-actions" style="margin:16px 0 8px;gap:10px">
              <button id="doctor-run-btn" class="btn btn-ghost btn-sm">Diagnose vault</button>
              <span id="doctor-status" class="tool-status" style="font-size:11px;color:var(--text3)"></span>
            </div>
            <div id="doctor-results"></div>
          </div>
        </div>

        <div id="tool-pools" class="tool-pane" style="display:none">
          <div class="tool-header">
            <h3>Key Pools</h3>
            <p>Interchangeable credentials for one service, swapped when one is rate limited.</p>
          </div>
          <div class="tool-body" style="max-width:820px">
            <div class="tool-actions" style="margin-bottom:12px">
              <button id="pools-refresh-btn" class="btn btn-accent btn-sm">Refresh</button>
            </div>
            <div id="pools-body"></div>
          </div>
        </div>

        <!-- Tool: Import (item 9) -->
        <div id="tool-import-export" class="tool-pane" style="display:none">
          <div class="tool-header">
            <h3>Import</h3>
            <p>Import secrets from external formats. Existing entries are preserved.</p>
          </div>
          <div class="tool-body">
            <div class="tool-row">
              <label class="tool-label">Format</label>
              <div class="btn-group-pill">
                <button class="import-fmt-btn active" data-fmt="env">.env</button>
                <button class="import-fmt-btn" data-fmt="yaml">YAML</button>
                <button class="import-fmt-btn" data-fmt="bitwarden">Bitwarden</button>
                <button class="import-fmt-btn" data-fmt="1password">1Password</button>
                <button class="import-fmt-btn" data-fmt="json">JSON</button>
              </div>
            </div>
            <div class="tool-row">
              <label class="tool-label">File</label>
              <div style="display:flex;gap:8px;align-items:center">
                <button id="import-file-btn" class="btn btn-ghost btn-sm">Choose File</button>
                <span id="import-file-name" style="font-size:11px;color:var(--text3)">No file chosen</span>
              </div>
            </div>
            <div id="import-preview" style="display:none;margin-top:8px">
              <div class="tool-pre" id="import-preview-text" style="max-height:200px;overflow-y:auto"></div>
            </div>
            <div class="tool-actions" style="margin-top:10px">
              <button id="import-confirm-btn" class="btn btn-accent btn-sm" style="display:none">Import Entries</button>
              <span id="import-status" style="font-size:12px;color:var(--text3)"></span>
            </div>
            <div class="tool-header" style="margin-top:22px">
              <h3>From another password manager</h3>
              <p>Full-fidelity Bitwarden, 1Password and KeePass migration is currently CLI-only: it saves source identities and encrypted attachments atomically. It is implemented from published formats and awaits sanitized real-export verification.</p>
            </div>
            <div class="tool-row">
              <label class="tool-label" for="vi-vendor">Export from</label>
              <select id="vi-vendor" class="tool-select">
                <option value="bitwarden">Bitwarden (JSON or ZIP)</option>
                <option value="onepassword">1Password (.1pux or JSON)</option>
                <option value="keepass">KeePassXC or KeePass (KDBX)</option>
              </select>
              <label class="tool-label" for="vi-folders"><input type="checkbox" id="vi-folders"> Keep folders as categories</label>
            </div>
            <div class="tool-actions" style="margin-top:6px;gap:10px">
              <button id="vi-file-btn" class="btn btn-ghost btn-sm">Use CLI migration</button>
              <button id="vi-apply-btn" class="btn btn-accent btn-sm" disabled>Import</button>
              <span id="vi-status" class="tool-status" style="font-size:12px;color:var(--text3)"></span>
            </div>
            <div id="vi-preview"></div>
          </div>
        </div>

        <!-- Tool: Config migration preview -->
        <div id="tool-migrate" class="tool-pane" style="display:none">
          <div class="tool-header">
            <h3>Migrate Config</h3>
            <p>Preview and apply a local config migration. The table shows names and statuses, never copied values.</p>
          </div>
          <div class="tool-body">
            <div class="tool-row">
              <label class="tool-label" for="migrate-format">Format</label>
              <select id="migrate-format" class="tool-select">
                <option value="env">.env</option>
                <option value="compose">Docker Compose</option>
                <option value="wireguard">WireGuard</option>
                <option value="nginx">nginx</option>
              </select>
            </div>
            <div class="tool-row">
              <label class="tool-label" for="migrate-source-label">Source label</label>
              <input id="migrate-source-label" class="tool-input" value="pasted-config" maxlength="240">
            </div>
            <label class="tool-checks"><input id="migrate-template" type="checkbox"> Preserve a lossless encrypted template</label>
            <textarea id="migrate-text" class="tool-textarea mono" rows="8" placeholder="Paste a configuration file to preview its fields"></textarea>
            <div class="tool-actions">
              <button id="migrate-preview" class="btn btn-accent btn-sm">Preview migration</button>
              <button id="migrate-apply" class="btn btn-ghost btn-sm" disabled>Apply reviewed migration</button>
            </div>
            <div id="migrate-status" class="tool-status" style="display:none"></div>
            <div id="migrate-results"></div>
          </div>
        </div>

        <!-- Tool: Templates (item 23) -->
        <div id="tool-templates" class="tool-pane" style="display:none">
          <div class="tool-header">
            <h3>Secret Templates</h3>
            <p>Start from a predefined template — fields are pre-filled with hints.</p>
          </div>
          <div class="tool-body" style="max-width:700px">
            <div id="template-grid" class="template-grid"></div>
          </div>
        </div>

        <!-- Tool: Secret Diff -->
        <div id="tool-diff" class="tool-pane" style="display:none">
          <div class="tool-header"><h3>Secret Diff</h3><p>Compare two vault entries field by field.</p></div>
          <div class="tool-body wide">
            <div class="tool-row">
              <div style="flex:1;display:flex;flex-direction:column;gap:4px">
                <label class="tool-label">Entry A</label>
                <select id="diff-a" class="tool-select" style="width:100%"><option value="">Select secret…</option></select>
              </div>
              <div style="flex:1;display:flex;flex-direction:column;gap:4px">
                <label class="tool-label">Entry B</label>
                <select id="diff-b" class="tool-select" style="width:100%"><option value="">Select secret…</option></select>
              </div>
            </div>
            <div class="tool-actions"><button id="diff-run" class="btn btn-accent btn-sm">Compare</button></div>
            <div id="diff-output"></div>
          </div>
        </div>

        <!-- Tool: Secret Timeline -->
        <div id="tool-timeline" class="tool-pane" style="display:none">
          <div class="tool-header">
            <h3>Secret Timeline</h3>
            <p>Creation dates, expiries and rotation deadlines — and a calendar feed of all three.</p>
          </div>
          <div class="tool-body wide">
            <div class="tool-row" style="gap:12px;align-items:center;flex-wrap:wrap">
              <label class="tool-label" for="tl-sort">Sort</label>
              <select id="tl-sort" class="tool-input" style="max-width:220px">
                <option value="created-desc">Newest first</option>
                <option value="created-asc">Oldest first</option>
                <option value="expires-asc">Expiring soonest</option>
                <option value="provider">Name</option>
              </select>
              <button id="tl-refresh" class="btn btn-ghost btn-sm" type="button">Refresh</button>
            </div>

            <p id="tl-summary" class="tl-summary"></p>

            <div class="tl-table-wrap">
              <table class="tl-table">
                <thead>
                  <tr>
                    <th scope="col">Secret</th>
                    <th scope="col">Created</th>
                    <th scope="col">Age</th>
                    <th scope="col">Expires</th>
                    <th scope="col">Rotation due</th>
                  </tr>
                </thead>
                <tbody id="tl-rows"></tbody>
              </table>
            </div>

            <div class="tl-export">
              <h4>Calendar feed (.ics)</h4>
              <p class="tl-note">
                Import into Google Calendar, Outlook, Apple Calendar or anything else that reads
                iCalendar. Re-importing updates the existing events rather than duplicating them.
                The file carries secret <em>names</em> and dates — never values, never fingerprints.
              </p>
              <div class="tool-row" style="gap:16px;flex-wrap:wrap;align-items:center">
                <label class="tl-check"><input type="checkbox" id="tl-kind-created" checked /> Created</label>
                <label class="tl-check"><input type="checkbox" id="tl-kind-expires" checked /> Expires</label>
                <label class="tl-check"><input type="checkbox" id="tl-kind-rotation" checked /> Rotation due</label>
                <button id="tl-export-ics" class="btn btn-primary btn-sm" type="button">Export .ics</button>
              </div>
            </div>

            <div id="tl-feeds-section" class="tl-export" style="display:none">
              <h4>Subscribe (remote vaults only)</h4>
              <p class="tl-note">
                A live URL your calendar app polls, served by <code>unv-server</code>. It carries a
                bearer token — anyone holding the URL can read event names and dates until you revoke
                it. Permissions are re-applied on every fetch, so a sub-user's feed shrinks the moment
                you revoke their access.
              </p>
              <div class="tool-row" style="gap:16px;flex-wrap:wrap;align-items:center">
                <label class="tl-check"
                  ><input type="checkbox" id="tl-feed-account-names" /> Include account names</label
                >
                <button id="tl-feed-subscribe" class="btn btn-primary btn-sm" type="button">
                  Create feed URL
                </button>
              </div>
              <ul id="tl-feed-list" class="tl-feed-list"></ul>
            </div>
          </div>
        </div>

        <!-- Tool: Expiry Calendar -->
        <div id="tool-expiry-calendar" class="tool-pane" style="display:none">
          <div class="tool-header"><h3>Expiry Calendar</h3><p>Month view of secrets with expiry dates.</p></div>
          <div class="tool-body wide">
            <div class="tool-row" style="margin-bottom:16px;gap:12px">
              <button id="cal-prev" class="btn btn-ghost btn-sm">‹ Prev</button>
              <span id="cal-month-label" style="font-weight:700;font-size:14px;min-width:180px;text-align:center"></span>
              <button id="cal-next" class="btn btn-ghost btn-sm">Next ›</button>
            </div>
            <div id="cal-grid" class="calendar-grid"></div>
            <div style="display:flex;gap:16px;margin-top:12px;font-size:11px;color:var(--text3)">
              <span><span class="cal-dot expired"></span>Expired</span>
              <span><span class="cal-dot expiring-soon"></span>&lt;30 days</span>
              <span><span class="cal-dot safe"></span>Safe</span>
            </div>
          </div>
        </div>

        <!-- Tool: Cron Explainer -->
        <div id="tool-cron" class="tool-pane" style="display:none">
          <div class="tool-header"><h3>Cron Explainer</h3><p>Translate cron expressions to human language and show next fire times.</p></div>
          <div class="tool-body">
            <div class="tool-field-group">
              <label class="tool-label">Expression</label>
              <input id="cron-input" class="tool-input" style="font-family:var(--font-mono);max-width:300px" placeholder="0 2 * * 1-5  or  @daily">
            </div>
            <div class="tool-actions"><button id="cron-parse" class="btn btn-accent btn-sm">Explain</button></div>
            <div id="cron-output" style="display:none"></div>
          </div>
        </div>

        <!-- Tool: CIDR Calculator -->
        <div id="tool-cidr" class="tool-pane" style="display:none">
          <div class="tool-header"><h3>CIDR Calculator</h3><p>Network address, broadcast, host range and mask from CIDR notation.</p></div>
          <div class="tool-body">
            <div class="tool-field-group">
              <label class="tool-label">CIDR Block</label>
              <input id="cidr-input" class="tool-input" style="font-family:var(--font-mono);max-width:240px" placeholder="192.168.1.0/24">
            </div>
            <div class="tool-actions"><button id="cidr-calc" class="btn btn-accent btn-sm">Calculate</button></div>
            <div id="cidr-output" style="display:none"></div>
          </div>
        </div>

        <!-- Tool: JSON / YAML Formatter -->
        <div id="tool-formatter" class="tool-pane" style="display:none">
          <div class="tool-header"><h3>JSON / YAML Formatter</h3><p>Pretty-print, validate, and minify structured data.</p></div>
          <div class="tool-body">
            <div class="tool-row">
              <label class="tool-label">Format</label>
              <div class="btn-group-pill">
                <button class="tool-fmt-btn active" data-fmt="json">JSON</button>
                <button class="tool-fmt-btn" data-fmt="yaml">YAML</button>
              </div>
            </div>
            <textarea id="fmt-input" class="tool-textarea" rows="9" placeholder="Paste JSON or YAML here…"></textarea>
            <div class="tool-actions">
              <button id="fmt-format" class="btn btn-accent btn-sm">Format</button>
              <button id="fmt-validate" class="btn btn-ghost btn-sm">Validate</button>
              <button id="fmt-minify" class="btn btn-ghost btn-sm">Minify</button>
            </div>
            <div id="fmt-status" class="tool-status" style="display:none"></div>
            <textarea id="fmt-output" class="tool-output" readonly rows="9" placeholder="Output…" style="display:none"></textarea>
            <div class="tool-actions" id="fmt-copy-row" style="display:none">
              <button id="fmt-copy" class="btn btn-ghost btn-sm">Copy output</button>
            </div>
          </div>
        </div>

        <!-- Tool: Audit Log -->
        <div id="tool-audit" class="tool-pane" style="display:none">
          <div class="tool-header">
            <h3>Audit Log</h3>
            <p>Append-only record of every add, update, delete and read. Each row is hash-chained to the one before it, so any tampering breaks the chain.</p>
          </div>
          <div class="tool-body">
            <div class="tool-actions">
              <button id="audit-refresh" class="btn btn-accent btn-sm">Load log</button>
              <button id="audit-verify" class="btn btn-ghost btn-sm">Verify chain</button>
              <button id="audit-export" class="btn btn-ghost btn-sm">Export JSON</button>
              <span id="audit-count" style="font-size:11px;color:var(--text3);align-self:center"></span>
            </div>
            <div id="audit-status" class="tool-status" style="display:none"></div>
            <div id="audit-results"></div>
          </div>
        </div>

`;

/** Inject the tool panes. Idempotent: safe to call more than once. */
export function mountToolsPanes(): void {
  const host = document.getElementById('tools-workspace');
  if (!host || host.dataset.mounted === '1') return;
  // eslint-disable-next-line no-restricted-syntax -- TOOLS_PANES_HTML is a build-time constant with no interpolation
  host.insertAdjacentHTML('afterbegin', TOOLS_PANES_HTML);
  host.dataset.mounted = '1';
}
