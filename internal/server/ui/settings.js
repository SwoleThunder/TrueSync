(function () {
  const $ = id => document.getElementById(id);
  const ui = () => window.TrueSyncUI || {};

  const esc = s => (ui().escapeHtml ? ui().escapeHtml(s) : String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])));
  const fmtBytes = b => {
    if (ui().formatBytes) return ui().formatBytes(b);
    const n = Number(b) || 0;
    if (n < 1024) return n + ' B';
    const units = ['KB', 'MB', 'GB', 'TB'];
    let v = n / 1024, i = 0;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return v.toFixed(v >= 100 ? 0 : 1) + ' ' + units[i];
  };
  const fmtDate = d => {
    if (!d) return '—';
    if (ui().formatDate) return ui().formatDate(d);
    try { return new Date(d).toLocaleString(); } catch (_) { return String(d); }
  };

  let inSettings = false;
  let activeTab = 'general';
  let lastFilesView = 'files';
  let analyticsTimer = null;
  let providerPresets = [];

  function injectStyles() {
    if ($('ts-settings-styles')) return;
    const style = document.createElement('style');
    style.id = 'ts-settings-styles';
    style.textContent = `
      /* Ensure WebKitGTK 4.1 renders native controls, scrollbars, and dropdowns in matching dark/light theme */
      :root { color-scheme: dark; }
      [data-theme="light"] { color-scheme: light; }

      select.field-select,
      input.field-input,
      .ts-input,
      #settingsView select,
      #settingsView input[type="text"],
      #settingsView input[type="password"],
      #settingsView input[type="number"] {
        background-color: var(--bg) !important;
        color: var(--text) !important;
        border: 1px solid var(--border) !important;
      }
      select.field-select,
      #settingsView select {
        -webkit-appearance: none;
        appearance: none;
        padding: 0 28px 0 10px !important;
        height: 32px;
        border-radius: 4px;
        background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='12' viewBox='0 0 24 24' fill='none' stroke='%238b95a5' stroke-width='2.5' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpolyline points='6 9 12 15 18 9'/%3E%3C/svg%3E");
        background-repeat: no-repeat;
        background-position: right 9px center;
        cursor: pointer;
      }
      select.field-select:focus,
      input.field-input:focus,
      .ts-input:focus,
      #settingsView select:focus,
      #settingsView input:focus {
        border-color: var(--accent) !important;
        outline: none;
      }
      select.field-select option,
      #settingsView select option {
        background-color: var(--surface);
        color: var(--text);
      }

      .ts-set-sidebar { display: none; flex-direction: column; height: 100%; }
      aside.ts-in-settings > .nav-section,
      aside.ts-in-settings > .tree-wrap,
      aside.ts-in-settings > .sidebar-footer { display: none !important; }
      aside.ts-in-settings > .ts-set-sidebar { display: flex; }

      .ts-set-back-wrap {
        padding: 12px 10px 10px;
        border-bottom: 1px solid var(--border);
      }
      .ts-set-back-btn {
        width: 100%;
        display: flex;
        align-items: center;
        gap: 8px;
        padding: 7px 10px;
        border-radius: 4px;
        border: 1px solid var(--border);
        background: var(--surface);
        color: var(--text);
        font-size: 13px;
        font-weight: 500;
        cursor: pointer;
        transition: background 0.12s, border-color 0.12s;
      }
      .ts-set-back-btn:hover { background: var(--surface-hover); border-color: var(--border-strong); }
      .ts-set-back-btn svg { width: 14px; height: 14px; flex-shrink: 0; }

      .ts-set-nav { padding: 10px 8px; display: flex; flex-direction: column; gap: 2px; flex: 1; }
      .ts-set-nav-title {
        font-size: 11px;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: var(--text-dim);
        padding: 4px 10px 8px;
        font-weight: 600;
      }
      .ts-set-nav-item {
        width: 100%;
        display: flex;
        align-items: center;
        gap: 9px;
        padding: 8px 10px;
        border: none;
        border-radius: 4px;
        background: transparent;
        color: var(--text);
        font-size: 13px;
        text-align: left;
        cursor: pointer;
        transition: background 0.12s;
      }
      .ts-set-nav-item:hover { background: var(--surface-hover); }
      .ts-set-nav-item.active {
        background: var(--accent-subtle);
        color: var(--accent);
        font-weight: 600;
      }
      .ts-set-nav-item svg { width: 15px; height: 15px; flex-shrink: 0; opacity: 0.9; }

      .ts-set-panel { display: none; flex-direction: column; gap: 20px; }
      .ts-set-panel.active { display: flex; }

      .ts-metrics-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
        gap: 12px;
        width: 100%;
      }
      .ts-metric-box {
        background: var(--bg);
        border: 1px solid var(--border);
        border-radius: 4px;
        padding: 12px 14px;
      }
      .ts-metric-label { font-size: 11.5px; color: var(--text-dim); margin-bottom: 4px; }
      .ts-metric-val { font-size: 20px; font-weight: 600; font-family: var(--mono); color: var(--text); }
      .ts-metric-sub { font-size: 11px; color: var(--text-dim); margin-top: 2px; font-family: var(--mono); }

      .ts-spark-wrap {
        width: 100%;
        background: var(--bg);
        border: 1px solid var(--border);
        border-radius: 4px;
        padding: 10px 12px;
      }
      .ts-spark-head {
        display: flex;
        justify-content: space-between;
        align-items: center;
        font-size: 11.5px;
        color: var(--text-dim);
        margin-bottom: 6px;
      }
      .ts-legend { display: flex; gap: 12px; }
      .ts-legend-dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 4px; }

      .ts-form-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
        gap: 10px;
        width: 100%;
      }
      .ts-field { display: flex; flex-direction: column; gap: 4px; }
      .ts-field label { font-size: 11.5px; color: var(--text-dim); }
      .ts-input {
        height: 32px;
        padding: 0 10px;
        border-radius: 4px;
        font-size: 13px;
        font-family: inherit;
        outline: none;
      }
      .ts-badge {
        display: inline-flex;
        align-items: center;
        gap: 5px;
        padding: 2px 8px;
        border-radius: 999px;
        font-size: 11.5px;
        font-weight: 500;
        border: 1px solid var(--border);
        background: var(--bg);
        color: var(--text-dim);
      }
      .ts-badge.ok { color: var(--ok); border-color: var(--ok); }
      .ts-badge.accent { color: var(--accent); border-color: var(--accent); }
      .ts-msg { font-size: 12.5px; margin-top: 8px; }
      .ts-msg.ok { color: var(--ok); }
      .ts-msg.err { color: var(--danger); }
      .ts-qr-box {
        display: flex;
        gap: 16px;
        align-items: flex-start;
        flex-wrap: wrap;
        width: 100%;
        padding: 12px;
        border-radius: 4px;
        background: var(--bg);
        border: 1px solid var(--border);
      }
      .ts-qr-img {
        width: 180px;
        height: 180px;
        border-radius: 4px;
        background: #fff;
        padding: 6px;
        border: 1px solid var(--border);
      }
      .ts-stream-row {
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 12px;
        padding: 8px 10px;
        border: 1px solid var(--border);
        border-radius: 4px;
        background: var(--bg);
        font-size: 12.5px;
      }
    `;
    document.head.appendChild(style);
  }

  function buildSidebarNav() {
    const aside = document.querySelector('aside');
    if (!aside || $('tsSettingsSidebar')) return;

    const wrap = document.createElement('div');
    wrap.id = 'tsSettingsSidebar';
    wrap.className = 'ts-set-sidebar';
    wrap.innerHTML = `
      <div class="ts-set-back-wrap">
        <button class="ts-set-back-btn" id="tsSettingsBackBtn" type="button">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="15 18 9 12 15 6"/></svg>
          Back to Files
        </button>
      </div>
      <div class="ts-set-nav">
        <div class="ts-set-nav-title">Settings</div>
        <button class="ts-set-nav-item active" data-settings-tab="general" type="button">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/></svg>
          General &amp; WebDAV
        </button>
        <button class="ts-set-nav-item" data-settings-tab="providers" type="button">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg>
          Storage Providers
        </button>
        <button class="ts-set-nav-item" data-settings-tab="security" type="button">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>
          Key &amp; Security
        </button>
        <button class="ts-set-nav-item" data-settings-tab="devices" type="button">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>
          Paired Devices
        </button>
        <button class="ts-set-nav-item" data-settings-tab="analytics" type="button">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
          Live Analytics
        </button>
      </div>
    `;
    aside.appendChild(wrap);

    $('tsSettingsBackBtn').addEventListener('click', exitSettings);
    wrap.querySelectorAll('[data-settings-tab]').forEach(btn => {
      btn.addEventListener('click', () => switchSettingsTab(btn.dataset.settingsTab));
    });
  }

  function organizeSettingsPanels() {
    const inner = document.querySelector('#settingsView .settings-inner');
    if (!inner || $('tsPanelGeneral')) return;

    // Classify existing cards by ID / heading text so script load order never mixes tabs.
    const existingCards = Array.from(inner.querySelectorAll(':scope > .settings-card'));
    let cardInterface = null;
    let cardWebDAV = null;
    let cardSessionSec = null;
    let cardDiag = null;
    let cardMaint = null;
    const extras = [];

    existingCards.forEach(card => {
      const head = (card.querySelector('.settings-head')?.textContent || '').toLowerCase();
      if (card.id === 'sessionSecurityCard' || head.includes('session')) {
        cardSessionSec = card;
      } else if (head.includes('interface') || head.includes('upload')) {
        cardInterface = card;
      } else if (head.includes('webdav')) {
        cardWebDAV = card;
      } else if (head.includes('diagnostic') || head.includes('cli engine')) {
        cardDiag = card;
      } else if (head.includes('maintenance') || head.includes('doctor')) {
        cardMaint = card;
      } else {
        extras.push(card);
      }
    });

    const panelGeneral = document.createElement('div');
    panelGeneral.id = 'tsPanelGeneral';
    panelGeneral.className = 'ts-set-panel active';

    const panelProviders = document.createElement('div');
    panelProviders.id = 'tsPanelProviders';
    panelProviders.className = 'ts-set-panel';

    const panelSecurity = document.createElement('div');
    panelSecurity.id = 'tsPanelSecurity';
    panelSecurity.className = 'ts-set-panel';

    const panelDevices = document.createElement('div');
    panelDevices.id = 'tsPanelDevices';
    panelDevices.className = 'ts-set-panel';

    const panelAnalytics = document.createElement('div');
    panelAnalytics.id = 'tsPanelAnalytics';
    panelAnalytics.className = 'ts-set-panel';

    if (cardInterface) panelGeneral.appendChild(cardInterface);
    if (cardWebDAV) panelGeneral.appendChild(cardWebDAV);
    extras.forEach(c => panelGeneral.appendChild(c));

    // Providers panel markup
    panelProviders.innerHTML = `
      <div class="settings-card">
        <div class="settings-head">Active Storage Backend</div>
        <div class="settings-row">
          <div class="kv-grid" id="tsProviderActiveGrid" style="width:100%;"></div>
        </div>
        <div class="settings-row">
          <div class="settings-label">
            <strong>Connection Health &amp; Latency</strong>
            <span>Runs a non-destructive read-only Stat check against your active storage backend.</span>
          </div>
          <button class="btn primary" id="tsTestActiveProviderBtn" type="button">Test Active Backend</button>
        </div>
        <div class="settings-row" id="tsActiveProviderTestRow" style="display:none;">
          <div class="ts-msg" id="tsActiveProviderTestMsg" style="margin:0;"></div>
        </div>
      </div>

      <div class="settings-card">
        <div class="settings-head">Test Cloud Provider Preset (S3 / R2 / B2 / Wasabi / RustFS)</div>
        <div class="settings-row" style="flex-direction:column; align-items:stretch; gap:12px;">
          <div class="ts-form-grid">
            <div class="ts-field">
              <label>Provider Preset</label>
              <select class="field-select" id="tsProvPreset" style="width:100%;"></select>
            </div>
            <div class="ts-field">
              <label>S3 Endpoint</label>
              <input class="ts-input" id="tsProvEndpoint" placeholder="s3.us-east-1.amazonaws.com" />
            </div>
            <div class="ts-field">
              <label>Bucket</label>
              <input class="ts-input" id="tsProvBucket" placeholder="truesync-vault" />
            </div>
            <div class="ts-field">
              <label>Region</label>
              <input class="ts-input" id="tsProvRegion" placeholder="us-east-1" />
            </div>
            <div class="ts-field">
              <label>Access Key</label>
              <input class="ts-input" id="tsProvAccessKey" autocomplete="off" />
            </div>
            <div class="ts-field">
              <label>Secret Key</label>
              <input class="ts-input" id="tsProvSecretKey" type="password" autocomplete="off" />
            </div>
          </div>
          <div style="display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap;">
            <label style="display:flex; align-items:center; gap:6px; font-size:12.5px; color:var(--text-dim);">
              <input type="checkbox" id="tsProvUseSSL" checked /> Use HTTPS / TLS (S3_USE_SSL)
            </label>
            <div class="btn-group">
              <button class="btn" id="tsProvCopyEnvBtn" type="button">Copy .env Snippet</button>
              <button class="btn primary" id="tsProvTestCustomBtn" type="button">Test Connection</button>
            </div>
          </div>
          <div class="ts-msg" id="tsProvCustomMsg"></div>
        </div>
      </div>
    `;

    // Security panel markup (Session & Keyfile Security card goes first)
    panelSecurity.innerHTML = `
      <div class="settings-card">
        <div class="settings-head">Vault Key &amp; Cryptography</div>
        <div class="settings-row">
          <div class="kv-grid" id="tsKeyInfoGrid" style="width:100%;"></div>
        </div>
      </div>

      <div class="settings-card">
        <div class="settings-head">Rotate Local Keyfile Passphrase (Rekey)</div>
        <div class="settings-row" style="flex-direction:column; align-items:stretch; gap:10px;">
          <div class="settings-label">
            <span>Changes the Argon2id passphrase protecting local <code>vault.key</code> without re-encrypting remote files.</span>
          </div>
          <div class="ts-form-grid">
            <div class="ts-field">
              <label>Current Passphrase (or leave blank to use Recovery Code)</label>
              <input class="ts-input" id="tsRekeyCurrent" type="password" autocomplete="current-password" />
            </div>
            <div class="ts-field">
              <label>New Passphrase (min 8 chars)</label>
              <input class="ts-input" id="tsRekeyNew" type="password" autocomplete="new-password" />
            </div>
          </div>
          <div style="display:flex; justify-content:flex-end;">
            <button class="btn primary" id="tsRekeyBtn" type="button">Update Passphrase</button>
          </div>
          <div class="ts-msg" id="tsRekeyMsg"></div>
        </div>
      </div>

      <div class="settings-card">
        <div class="settings-head">Crash-Safe Master Key / Recovery Code Rotation</div>
        <div class="settings-row" style="flex-direction:column; align-items:stretch; gap:10px;">
          <div class="settings-label">
            <strong>Generate a brand-new 256-bit Master Key &amp; re-encrypt all remote objects</strong>
            <span>Streams every live file, archived version, and trash item under fresh keys and atomically swaps <code>manifest.zkv</code>. Pause other devices first.</span>
          </div>
          <div class="ts-form-grid">
            <div class="ts-field">
              <label>Confirm Current Passphrase</label>
              <input class="ts-input" id="tsRotatePass" type="password" autocomplete="current-password" />
            </div>
            <div class="ts-field">
              <label>Or Confirm Recovery Code</label>
              <input class="ts-input" id="tsRotateRecovery" placeholder="Optional if using passphrase" autocomplete="off" />
            </div>
          </div>
          <div style="display:flex; justify-content:flex-end;">
            <button class="btn" id="tsRotateBtn" type="button" style="color:var(--danger); border-color:var(--danger);">Rotate Master Key</button>
          </div>
          <div class="ts-msg" id="tsRotateMsg"></div>
          <div id="tsRotateResultBox" style="display:none;">
            <div class="code-box" id="tsRotateCodeOut" style="user-select:all;"></div>
          </div>
        </div>
      </div>
    `;
    if (cardSessionSec) panelSecurity.insertBefore(cardSessionSec, panelSecurity.firstChild);

    // Devices panel markup
    panelDevices.innerHTML = `
      <div class="settings-card">
        <div class="settings-head">Pair a New Device (Offline QR &amp; Link Bundle)</div>
        <div class="settings-row" style="flex-direction:column; align-items:stretch; gap:12px;">
          <div class="settings-label">
            <span>Creates a PIN-encrypted <code>truesync://link/v1/...</code> bundle containing your storage credentials and Master Key. No central server required.</span>
          </div>
          <div class="ts-form-grid">
            <div class="ts-field">
              <label>Confirm Passphrase</label>
              <input class="ts-input" id="tsPairPass" type="password" autocomplete="current-password" />
            </div>
            <div class="ts-field">
              <label>Endpoint Override (optional LAN/Tailscale IP)</label>
              <input class="ts-input" id="tsPairEndpoint" placeholder="Leave blank to use current endpoint" />
            </div>
            <div class="ts-field">
              <label>Expires In (minutes)</label>
              <input class="ts-input" id="tsPairTTL" type="number" min="1" max="1440" value="15" />
            </div>
          </div>
          <div style="display:flex; justify-content:flex-end;">
            <button class="btn primary" id="tsPairCreateBtn" type="button">Generate Pairing QR &amp; PIN</button>
          </div>
          <div class="ts-msg" id="tsPairMsg"></div>
          <div class="ts-qr-box" id="tsPairOutput" style="display:none;">
            <img id="tsPairQrImg" class="ts-qr-img" alt="Device Pairing QR Code" />
            <div style="flex:1; min-width:220px; display:flex; flex-direction:column; gap:8px;">
              <div>
                <span class="ts-metric-label">One-Time Pairing PIN</span>
                <div class="ts-metric-val" id="tsPairPinOut" style="letter-spacing:0.15em;"></div>
                <div class="ts-metric-sub" id="tsPairExpOut"></div>
              </div>
              <div>
                <span class="ts-metric-label">Pairing URI (for <code>vault link join</code>)</span>
                <div class="code-box" id="tsPairUriOut" style="word-break:break-all; max-height:74px; overflow:auto;"></div>
              </div>
              <div>
                <button class="btn" id="tsPairCopyUriBtn" type="button">Copy Pairing Link</button>
              </div>
            </div>
          </div>
        </div>
      </div>

      <div class="settings-card">
        <div class="settings-head">Paired Devices Registry</div>
        <div class="settings-row">
          <div class="settings-label">
            <strong>Synced Nodes in Encrypted Manifest</strong>
            <span>Devices that have joined this vault via <code>vault link join</code> or registered themselves.</span>
          </div>
          <div class="btn-group">
            <button class="btn" id="tsDeviceRegisterBtn" type="button">Register This Node</button>
            <button class="btn" id="tsDeviceRefreshBtn" type="button">Refresh</button>
          </div>
        </div>
        <div class="settings-row" style="padding:0;">
          <div id="tsDevicesList" style="width:100%; padding:12px 16px; display:flex; flex-direction:column; gap:8px;"></div>
        </div>
      </div>
    `;

    // Analytics panel markup (live telemetry + Diagnostics & Maintenance cards)
    panelAnalytics.innerHTML = `
      <div class="settings-card">
        <div class="settings-head" style="display:flex; justify-content:space-between; align-items:center;">
          <span>Live Encryption &amp; Streaming Telemetry</span>
          <span class="ts-badge ok" id="tsAnalyticsLiveBadge">● Live (1s)</span>
        </div>
        <div class="settings-row">
          <div class="ts-metrics-grid">
            <div class="ts-metric-box">
              <div class="ts-metric-label">Live Decrypt Speed</div>
              <div class="ts-metric-val" id="tsAnLiveDec">0.00 MB/s</div>
              <div class="ts-metric-sub" id="tsAnPeakDec">Peak: 0.00 MB/s</div>
            </div>
            <div class="ts-metric-box">
              <div class="ts-metric-label">Live Encrypt Speed</div>
              <div class="ts-metric-val" id="tsAnLiveEnc">0.00 MB/s</div>
              <div class="ts-metric-sub" id="tsAnPeakEnc">Peak: 0.00 MB/s</div>
            </div>
            <div class="ts-metric-box">
              <div class="ts-metric-label">Active Streams</div>
              <div class="ts-metric-val" id="tsAnActiveCnt">0</div>
              <div class="ts-metric-sub" id="tsAnTotals">0 streams · 0 uploads</div>
            </div>
            <div class="ts-metric-box">
              <div class="ts-metric-label">Session Volume</div>
              <div class="ts-metric-val" id="tsAnTotalDec">0 B</div>
              <div class="ts-metric-sub" id="tsAnTotalEnc">Encrypted: 0 B</div>
            </div>
          </div>
        </div>
        <div class="settings-row">
          <div class="ts-spark-wrap">
            <div class="ts-spark-head">
              <span>60-Second Throughput History</span>
              <div class="ts-legend">
                <span><span class="ts-legend-dot" style="background:var(--accent);"></span>Decrypt (MB/s)</span>
                <span><span class="ts-legend-dot" style="background:var(--ok);"></span>Encrypt (MB/s)</span>
              </div>
            </div>
            <svg id="tsAnSparkSvg" viewBox="0 0 600 90" preserveAspectRatio="none" style="width:100%; height:90px; display:block;"></svg>
          </div>
        </div>
        <div class="settings-row" style="flex-direction:column; align-items:stretch; gap:8px;">
          <div class="settings-label"><strong>Active Transfers &amp; Media Streams</strong></div>
          <div id="tsAnStreamsList" style="display:flex; flex-direction:column; gap:6px;">
            <div class="dim">No active streams right now. Play a video or stream via WebDAV to watch live decryption speed.</div>
          </div>
        </div>
        <div class="settings-row">
          <div class="kv-grid" id="tsAnEngineGrid" style="width:100%;"></div>
        </div>
      </div>
    `;

    if (cardDiag) panelAnalytics.appendChild(cardDiag);
    if (cardMaint) panelAnalytics.appendChild(cardMaint);

    inner.innerHTML = '';
    inner.appendChild(panelGeneral);
    inner.appendChild(panelProviders);
    inner.appendChild(panelSecurity);
    inner.appendChild(panelDevices);
    inner.appendChild(panelAnalytics);

    bindPanelEvents();
  }

  function adoptLateSessionCard() {
    const secPanel = $('tsPanelSecurity');
    const secCard = $('sessionSecurityCard');
    if (secPanel && secCard && secCard.parentElement !== secPanel) {
      secPanel.insertBefore(secCard, secPanel.firstChild);
    }
  }

  function enterSettings() {
    inSettings = true;
    adoptLateSessionCard();
    document.querySelector('aside')?.classList.add('ts-in-settings');
    switchSettingsTab(activeTab);
  }

  function exitSettings() {
    inSettings = false;
    stopAnalyticsPolling();
    document.querySelector('aside')?.classList.remove('ts-in-settings');
    const target = document.querySelector(`.nav-item[data-view="${lastFilesView}"]`) || document.querySelector('.nav-item[data-view="files"]');
    target?.click();
  }

  function switchSettingsTab(tab) {
    activeTab = tab || 'general';
    adoptLateSessionCard();
    document.querySelectorAll('.ts-set-nav-item').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.settingsTab === activeTab);
    });
    const map = {
      general: 'tsPanelGeneral',
      providers: 'tsPanelProviders',
      security: 'tsPanelSecurity',
      devices: 'tsPanelDevices',
      analytics: 'tsPanelAnalytics'
    };
    Object.entries(map).forEach(([k, id]) => {
      $(id)?.classList.toggle('active', k === activeTab);
    });

    if (activeTab === 'analytics' && inSettings) {
      startAnalyticsPolling();
    } else {
      stopAnalyticsPolling();
    }

    if (activeTab === 'providers') loadProviders();
    if (activeTab === 'security') loadKeyInfo();
    if (activeTab === 'devices') loadDevices();
    if (activeTab === 'analytics') {
      loadAnalytics();
      window.TrueSyncMaintenance?.loadStatus?.();
    }
  }

  // --- Providers ---
  async function loadProviders() {
    try {
      const res = await fetch('/api/providers');
      if (!res.ok) return;
      const data = await res.json();
      const a = data.active || {};
      providerPresets = data.presets || [];

      const isS3 = a.provider === 's3';
      const endpointLabel = isS3 ? (a.s3Endpoint || '—') : (a.localStoragePath || '—');
      const bucketLabel = a.s3Bucket ? a.s3Bucket : '—';
      const regionLabel = a.s3Region ? a.s3Region : 'auto';
      const bucketRegion = isS3 ? (bucketLabel + ' (' + regionLabel + ')') : 'Local Disk';
      const tlsLabel = isS3 ? ('SSL=' + (a.s3UseSSL ? 'true' : 'false') + ' · ' + (a.s3AccessKeyMask || '—')) : 'N/A';

      $('tsProviderActiveGrid').innerHTML = `
        <div class="kv-key">Backend Type</div><div class="kv-val mono">${esc(a.provider || '—')}</div>
        <div class="kv-key">Endpoint / Path</div><div class="kv-val mono">${esc(endpointLabel)}</div>
        <div class="kv-key">Bucket / Region</div><div class="kv-val mono">${esc(bucketRegion)}</div>
        <div class="kv-key">Atomic Locking</div><div class="kv-val"><span class="ts-badge ${a.supportsCAS ? 'ok' : ''}">${a.supportsCAS ? 'If-Match / ETag CAS Enabled' : 'Optimistic Verify'}</span></div>
        <div class="kv-key">Manifest Key</div><div class="kv-val mono">${esc(a.manifestKey || 'manifest.zkv')}</div>
        <div class="kv-key">TLS / Access Key</div><div class="kv-val mono">${esc(tlsLabel)}</div>
      `;

      const sel = $('tsProvPreset');
      if (sel && sel.options.length === 0) {
        sel.innerHTML = providerPresets.map(p => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join('');
        applyPreset(providerPresets[0]?.id);
      }
    } catch (_) {}
  }

  function applyPreset(id) {
    const p = providerPresets.find(x => x.id === id);
    if (!p) return;
    $('tsProvEndpoint').value = p.endpointExample || '';
    $('tsProvRegion').value = p.regionDefault || '';
    $('tsProvUseSSL').checked = !!p.useSSLDefault;
    $('tsProvCustomMsg').className = 'ts-msg';
    $('tsProvCustomMsg').textContent = p.notes || '';
  }

  // --- Key & Security ---
  async function loadKeyInfo() {
    try {
      const res = await fetch('/api/key/info');
      if (!res.ok) return;
      const k = await res.json();
      const suite = k.cipherSuite === 2 ? 'Dual-Cipher (AES-256-GCM + XChaCha20-Poly1305)' : 'AES-256-GCM (ZKV1)';
      const kdfLabel = k.hasKeyfile
        ? (String(k.kdf || '') + ' · ' + Math.round((k.memoryKiB || 0) / 1024) + ' MiB · t=' + k.time + ' · p=' + k.threads)
        : '—';
      $('tsKeyInfoGrid').innerHTML = `
        <div class="kv-key">Key Fingerprint</div><div class="kv-val mono">${esc(k.keyFingerprint || '—')}</div>
        <div class="kv-key">Cipher Suite</div><div class="kv-val">${esc(suite)}</div>
        <div class="kv-key">Local Keyfile</div><div class="kv-val mono">${k.hasKeyfile ? esc(k.keyfilePath) : 'Not created'}</div>
        <div class="kv-key">KDF Parameters</div><div class="kv-val mono">${esc(kdfLabel)}</div>
        <div class="kv-key">Headless Secret File</div><div class="kv-val">${k.hasPassphraseFile ? 'Configured (VAULT_PASSPHRASE_FILE)' : 'Interactive unlock'}</div>
        <div class="kv-key">Personal Pepper</div><div class="kv-val">${k.personalPepperSet ? 'Enabled (HKDF-mixed)' : 'Not set'}</div>
        <div class="kv-key">Keyfile Updated</div><div class="kv-val">${fmtDate(k.updatedAt)}</div>
      `;
    } catch (_) {}
  }

  // --- Paired Devices ---
  async function loadDevices() {
    const list = $('tsDevicesList');
    if (!list) return;
    list.innerHTML = '<div class="dim">Loading paired devices from manifest.zkv...</div>';
    try {
      const res = await fetch('/api/devices');
      if (!res.ok) throw new Error('Failed loading devices');
      const data = await res.json();
      const devices = data.devices || [];
      const curId = data.currentDeviceId || '';
      if (devices.length === 0) {
        list.innerHTML = '<div class="dim">No devices registered yet. Click "Register This Node" or pair a second device above.</div>';
        return;
      }
      list.innerHTML = devices.map(d => `
        <div class="ts-stream-row">
          <div>
            <strong>${esc(d.name)}</strong>
            ${d.id === curId ? '<span class="ts-badge accent" style="margin-left:6px;">This Device</span>' : ''}
            <div class="dim mono" style="font-size:11.5px; margin-top:2px;">${esc(d.id)} · ${esc(d.platform)}/${esc(d.arch)} · ${esc(d.mode)} · Last seen ${esc(fmtDate(d.last_seen))}</div>
          </div>
          <button class="btn" data-remove-device="${esc(d.id)}" style="height:26px; padding:0 9px; font-size:12px; color:var(--danger); border-color:var(--danger);">Remove</button>
        </div>
      `).join('');
    } catch (err) {
      list.innerHTML = `<div class="dim">${esc(err.message)}</div>`;
    }
  }

  // --- Live Analytics ---
  async function loadAnalytics() {
    try {
      const res = await fetch('/api/analytics');
      if (!res.ok) return;
      const a = await res.json();

      $('tsAnLiveDec').textContent = `${Number(a.liveDecryptMBps || 0).toFixed(2)} MB/s`;
      $('tsAnPeakDec').textContent = `Peak: ${Number(a.peakDecryptMBps || 0).toFixed(2)} MB/s`;
      $('tsAnLiveEnc').textContent = `${Number(a.liveEncryptMBps || 0).toFixed(2)} MB/s`;
      $('tsAnPeakEnc').textContent = `Peak: ${Number(a.peakEncryptMBps || 0).toFixed(2)} MB/s`;
      $('tsAnActiveCnt').textContent = String(a.activeStreamCount || 0);
      $('tsAnTotals').textContent = `${a.totalStreamsServed || 0} streams · ${a.totalUploadsServed || 0} uploads`;
      $('tsAnTotalDec').textContent = fmtBytes(a.totalBytesDecrypted || 0);
      $('tsAnTotalEnc').textContent = `Encrypted: ${fmtBytes(a.totalBytesEncrypted || 0)}`;

      renderSparkline(a.history || []);

      const streams = a.activeStreams || [];
      const list = $('tsAnStreamsList');
      if (streams.length === 0) {
        list.innerHTML = '<div class="dim">No active streams right now. Play a video or stream via WebDAV to watch live decryption speed.</div>';
      } else {
        list.innerHTML = streams.map(st => `
          <div class="ts-stream-row">
            <div style="min-width:0; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">
              <span class="ts-badge ${st.direction === 'encrypt' ? 'ok' : 'accent'}" style="margin-right:6px;">${esc(st.source)}</span>
              <strong title="${esc(st.path)}">${esc(st.path)}</strong>
            </div>
            <div class="mono" style="white-space:nowrap;">
              ${Number(st.rateMBps || 0).toFixed(2)} MB/s · ${fmtBytes(st.bytes)}${st.totalSize > 0 ? ' / ' + fmtBytes(st.totalSize) : ''}
            </div>
          </div>
        `).join('');
      }

      const e = a.engine || {};
      $('tsAnEngineGrid').innerHTML = `
        <div class="kv-key">Worker Pool</div><div class="kv-val mono">${e.workers || 0} threads · ${esc(e.platform || '')}</div>
        <div class="kv-key">Read-Ahead Prefetch</div><div class="kv-val mono">${e.readaheadChunks || 0} chunks</div>
        <div class="kv-key">Chunk Sizing</div><div class="kv-val mono">${fmtBytes(e.chunkSizeSmall || 0)} / ${fmtBytes(e.chunkSizeLarge || 0)}</div>
        <div class="kv-key">Process Memory</div><div class="kv-val mono">${Number(e.heapAllocMB || 0).toFixed(1)} MiB heap · ${e.goroutines || 0} goroutines</div>
      `;
    } catch (_) {}
  }

  function renderSparkline(history) {
    const svg = $('tsAnSparkSvg');
    if (!svg || history.length === 0) return;
    const W = 600, H = 90, pad = 6;
    let maxVal = 1;
    history.forEach(p => {
      if (p.decryptMBps > maxVal) maxVal = p.decryptMBps;
      if (p.encryptMBps > maxVal) maxVal = p.encryptMBps;
    });
    const toPoints = key => history.map((p, i) => {
      const x = (i / Math.max(1, history.length - 1)) * W;
      const y = H - pad - ((p[key] || 0) / maxVal) * (H - pad * 2);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    }).join(' ');

    const decPts = toPoints('decryptMBps');
    const encPts = toPoints('encryptMBps');
    svg.innerHTML = `
      <line x1="0" y1="${H - pad}" x2="${W}" y2="${H - pad}" stroke="var(--border)" stroke-width="1" />
      <polyline fill="none" stroke="var(--accent)" stroke-width="2" points="${decPts}" />
      <polyline fill="none" stroke="var(--ok)" stroke-width="2" points="${encPts}" />
    `;
  }

  function startAnalyticsPolling() {
    stopAnalyticsPolling();
    analyticsTimer = setInterval(() => {
      if (inSettings && activeTab === 'analytics' && !document.hidden) {
        loadAnalytics();
      }
    }, 1000);
  }

  function stopAnalyticsPolling() {
    if (analyticsTimer) {
      clearInterval(analyticsTimer);
      analyticsTimer = null;
    }
  }

  function bindPanelEvents() {
    $('tsProvPreset')?.addEventListener('change', e => applyPreset(e.target.value));

    $('tsTestActiveProviderBtn')?.addEventListener('click', async () => {
      const row = $('tsActiveProviderTestRow');
      const msg = $('tsActiveProviderTestMsg');
      row.style.display = 'block';
      msg.className = 'ts-msg';
      msg.textContent = 'Testing active storage backend...';
      try {
        const res = await fetch('/api/providers/test', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ useCurrent: true })
        });
        const r = await res.json();
        if (r.ok) {
          msg.className = 'ts-msg ok';
          msg.textContent = `Connected (${r.provider}) in ${r.latencyMs} ms · manifest.zkv ${r.manifestExists ? 'verified' : 'not yet initialized'}.`;
        } else {
          msg.className = 'ts-msg err';
          msg.textContent = `Connection failed (${r.latencyMs} ms): ${r.error || 'Unknown error'}`;
        }
      } catch (err) {
        msg.className = 'ts-msg err';
        msg.textContent = err.message;
      }
    });

    $('tsProvTestCustomBtn')?.addEventListener('click', async () => {
      const msg = $('tsProvCustomMsg');
      msg.className = 'ts-msg';
      msg.textContent = 'Testing custom S3 endpoint...';
      try {
        const res = await fetch('/api/providers/test', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            provider: 's3',
            endpoint: $('tsProvEndpoint').value.trim(),
            bucket: $('tsProvBucket').value.trim(),
            region: $('tsProvRegion').value.trim(),
            accessKey: $('tsProvAccessKey').value.trim(),
            secretKey: $('tsProvSecretKey').value,
            useSSL: $('tsProvUseSSL').checked
          })
        });
        const r = await res.json();
        if (r.ok) {
          msg.className = 'ts-msg ok';
          msg.textContent = `Connected in ${r.latencyMs} ms · Bucket ${r.bucketExists ? 'exists' : 'not created yet'} · Manifest ${r.manifestExists ? 'found' : 'empty'}.`;
        } else {
          msg.className = 'ts-msg err';
          msg.textContent = `Failed (${r.latencyMs || 0} ms): ${r.error || 'Unable to connect'}`;
        }
      } catch (err) {
        msg.className = 'ts-msg err';
        msg.textContent = err.message;
      }
    });

    $('tsProvCopyEnvBtn')?.addEventListener('click', async () => {
      const snippet = [
        'STORAGE_PROVIDER=s3',
        `S3_ENDPOINT=${$('tsProvEndpoint').value.trim()}`,
        `S3_BUCKET=${$('tsProvBucket').value.trim()}`,
        `S3_REGION=${$('tsProvRegion').value.trim()}`,
        `S3_ACCESS_KEY=${$('tsProvAccessKey').value.trim()}`,
        `S3_SECRET_KEY=${$('tsProvSecretKey').value}`,
        `S3_USE_SSL=${$('tsProvUseSSL').checked ? 'true' : 'false'}`
      ].join('\n');
      await navigator.clipboard.writeText(snippet);
      $('tsProvCustomMsg').className = 'ts-msg ok';
      $('tsProvCustomMsg').textContent = 'Copied .env block to clipboard.';
    });

    $('tsRekeyBtn')?.addEventListener('click', async () => {
      const msg = $('tsRekeyMsg');
      msg.className = 'ts-msg';
      msg.textContent = 'Re-sealing vault.key with Argon2id...';
      try {
        const res = await fetch('/api/key/rekey', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            currentPassphrase: $('tsRekeyCurrent').value,
            newPassphrase: $('tsRekeyNew').value
          })
        });
        const r = await res.json();
        if (!res.ok) throw new Error(r.error || 'Rekey failed');
        $('tsRekeyCurrent').value = '';
        $('tsRekeyNew').value = '';
        msg.className = 'ts-msg ok';
        msg.textContent = `Passphrase updated for ${r.path}.`;
        loadKeyInfo();
      } catch (err) {
        msg.className = 'ts-msg err';
        msg.textContent = err.message;
      }
    });

    $('tsRotateBtn')?.addEventListener('click', async () => {
      if (!confirm('Rotate the Master Key and re-encrypt all remote files? Pause other devices first.')) return;
      const msg = $('tsRotateMsg');
      msg.className = 'ts-msg';
      msg.textContent = 'Streaming re-encryption across all vault objects...';
      $('tsRotateResultBox').style.display = 'none';
      try {
        const res = await fetch('/api/key/rotate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            currentPassphrase: $('tsRotatePass').value,
            recoveryCode: $('tsRotateRecovery').value.trim()
          })
        });
        const r = await res.json();
        if (!res.ok) throw new Error(r.error || 'Rotation failed');
        $('tsRotatePass').value = '';
        $('tsRotateRecovery').value = '';
        msg.className = 'ts-msg ok';
        msg.textContent = `Rotation complete (${r.report?.objectsRotated || 0} objects rotated). Save your new Recovery Code immediately:`;
        $('tsRotateCodeOut').textContent = r.recoveryCode;
        $('tsRotateResultBox').style.display = 'block';
        loadKeyInfo();
      } catch (err) {
        msg.className = 'ts-msg err';
        msg.textContent = err.message;
      }
    });

    $('tsPairCreateBtn')?.addEventListener('click', async () => {
      const msg = $('tsPairMsg');
      msg.className = 'ts-msg';
      msg.textContent = 'Sealing PIN-encrypted pairing bundle...';
      try {
        const res = await fetch('/api/pair/create', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            passphrase: $('tsPairPass').value,
            endpoint: $('tsPairEndpoint').value.trim(),
            ttlMinutes: parseInt($('tsPairTTL').value, 10) || 15
          })
        });
        const r = await res.json();
        if (!res.ok) throw new Error(r.error || 'Failed creating pairing bundle');
        $('tsPairPass').value = '';
        msg.className = 'ts-msg ok';
        msg.textContent = 'Pairing bundle ready. Scan the QR code or copy the link on your new device.';
        $('tsPairQrImg').src = r.qrPngDataUrl;
        $('tsPairPinOut').textContent = r.pin;
        $('tsPairExpOut').textContent = `Expires ${fmtDate(r.expiresAt)} · ${r.provider} (${r.endpoint || 'local'})`;
        $('tsPairUriOut').textContent = r.uri;
        $('tsPairOutput').style.display = 'flex';
      } catch (err) {
        msg.className = 'ts-msg err';
        msg.textContent = err.message;
      }
    });

    $('tsPairCopyUriBtn')?.addEventListener('click', async () => {
      await navigator.clipboard.writeText($('tsPairUriOut').textContent);
      $('tsPairMsg').className = 'ts-msg ok';
      $('tsPairMsg').textContent = 'Pairing link copied to clipboard.';
    });

    $('tsDeviceRefreshBtn')?.addEventListener('click', loadDevices);
    $('tsDeviceRegisterBtn')?.addEventListener('click', async () => {
      await fetch('/api/devices', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'server' })
      });
      loadDevices();
    });

    $('tsDevicesList')?.addEventListener('click', async e => {
      const btn = e.target.closest('[data-remove-device]');
      if (!btn) return;
      if (!confirm('Remove this device from the vault registry?')) return;
      await fetch(`/api/devices?id=${encodeURIComponent(btn.dataset.removeDevice)}`, { method: 'DELETE' });
      loadDevices();
    });
  }

  function init() {
    try {
      injectStyles();
      buildSidebarNav();
      organizeSettingsPanels();

      document.querySelectorAll('.nav-item[data-view]').forEach(btn => {
        btn.addEventListener('click', () => {
          const v = btn.dataset.view;
          if (v === 'settings') {
            enterSettings();
          } else {
            lastFilesView = v;
            inSettings = false;
            stopAnalyticsPolling();
            document.querySelector('aside')?.classList.remove('ts-in-settings');
          }
        });
      });

      // If already on Settings when script initializes, activate sidebar takeover immediately.
      if ($('settingsView')?.classList.contains('active')) {
        enterSettings();
      }
    } catch (err) {
      console.error('TrueSync settings init failed:', err);
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
