(function () {
  const $ = id => document.getElementById(id);
  const ui = () => window.TrueSyncUI;
  const origFetch = window.fetch.bind(window);

  const sessionState = {
    locked: false,
    hasKeyfile: false,
    keyfilePath: '',
    idleLockMinutes: 0,
    canLock: false,
    mode: 'passphrase'
  };

  function injectUI() {
    if (!$('lockOverlay')) {
      const overlay = document.createElement('div');
      overlay.id = 'lockOverlay';
      overlay.style.cssText = 'position:fixed;inset:0;z-index:100;background:var(--bg);display:none;align-items:center;justify-content:center;padding:20px;';
      overlay.innerHTML = `
        <div style="width:100%;max-width:420px;background:var(--surface);border:1px solid var(--border-strong);border-radius:4px;overflow:hidden;">
          <div style="padding:14px 18px;background:var(--sidebar);border-bottom:1px solid var(--border);display:flex;align-items:center;gap:10px;font-weight:600;font-size:15px;">
            <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="var(--accent)" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
            <span id="lockBrandTitle">TrueSync</span>
            <span class="mono" style="margin-left:auto;font-size:11px;">LOCKED</span>
          </div>
          <form id="unlockForm" style="padding:18px;display:flex;flex-direction:column;gap:12px;">
            <div class="dim" id="unlockSubtitle">Enter your vault passphrase to decrypt the session in memory.</div>
            <div id="unlockPassWrap">
              <label class="field-label" for="unlockPassInput">Keyfile Passphrase</label>
              <input class="field-input" id="unlockPassInput" type="password" autocomplete="current-password" placeholder="Passphrase" />
            </div>
            <div id="unlockRecWrap" style="display:none;">
              <label class="field-label" for="unlockRecInput">Offline Recovery Code</label>
              <input class="field-input mono" id="unlockRecInput" type="password" autocomplete="off" placeholder="XXXX-XXXX-..." />
            </div>
            <div id="unlockError" style="color:var(--danger);font-size:12.5px;display:none;"></div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-top:4px;">
              <button type="button" class="btn" id="unlockModeToggle" style="font-size:12px;">Use Recovery Code</button>
              <button type="submit" class="btn primary" id="unlockSubmitBtn">Unlock Vault</button>
            </div>
          </form>
        </div>
      `;
      document.body.appendChild(overlay);
    }

    const headerRight = document.querySelector('.header-right');
    if (headerRight && !$('lockVaultBtn')) {
      const btn = document.createElement('button');
      btn.id = 'lockVaultBtn';
      btn.className = 'btn';
      btn.style.display = 'none';
      btn.title = 'Lock vault and clear key from memory';
      btn.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg> Lock';
      headerRight.insertBefore(btn, $('themeBtn'));
    }

    const settingsInner = document.querySelector('#settingsView .settings-inner');
    if (settingsInner && !$('sessionSecurityCard')) {
      const card = document.createElement('div');
      card.id = 'sessionSecurityCard';
      card.className = 'settings-card';
      card.innerHTML = `
        <div class="settings-head">Session &amp; Keyfile Security</div>
        <div class="settings-row">
          <div class="kv-grid" id="sessionSecGrid" style="width:100%;"></div>
        </div>
        <div class="settings-row">
          <div class="settings-label" style="flex:1;">
            <strong>Create or Rotate Argon2id Keyfile (vault.key)</strong>
            <span>Wrap your recovery code with a passphrase so you don't need VAULT_RECOVERY_CODE in container env vars.</span>
          </div>
          <div class="btn-group">
            <button type="button" class="btn" id="setupKeyfileBtn">Save vault.key</button>
            <button type="button" class="btn" id="settingsLockBtn" style="color:var(--danger);border-color:var(--danger);">Lock Now</button>
          </div>
        </div>
      `;
      settingsInner.insertBefore(card, settingsInner.firstChild);
    }

    if (!$('keyfileModal')) {
      const dlg = document.createElement('dialog');
      dlg.id = 'keyfileModal';
      dlg.className = 'compact';
      dlg.innerHTML = `
        <form id="keyfileForm">
          <div class="dlg-head">
            <span class="dlg-title">Save Argon2id Keyfile</span>
            <button type="button" class="btn icon-only" id="kfCloseBtn">&times;</button>
          </div>
          <div class="dlg-body" style="display:flex;flex-direction:column;gap:12px;">
            <div>
              <label class="field-label" for="kfRecoveryInput">Recovery Code</label>
              <input class="field-input mono" id="kfRecoveryInput" type="password" autocomplete="off" required />
            </div>
            <div>
              <label class="field-label" for="kfPassInput">Keyfile Passphrase (min 8 characters)</label>
              <input class="field-input" id="kfPassInput" type="password" minlength="8" autocomplete="new-password" required />
            </div>
            <div id="kfError" style="color:var(--danger);font-size:12.5px;display:none;"></div>
          </div>
          <div class="dlg-foot">
            <button type="button" class="btn" id="kfCancelBtn">Cancel</button>
            <button type="submit" class="btn primary" id="kfSaveBtn">Save vault.key</button>
          </div>
        </form>
      `;
      document.body.appendChild(dlg);
    }
  }

  function wipeVisibleDOM() {
    if ($('listingBody')) $('listingBody').innerHTML = '';
    if ($('folderTree')) $('folderTree').innerHTML = '';
    if ($('trashTableBody')) $('trashTableBody').innerHTML = '';
    if ($('previewModal')?.open) $('previewModal').close();
    if ($('detailsModal')?.open) $('detailsModal').close();
    if ($('versionsModal')?.open) $('versionsModal').close();
  }

  function updateUnlockMode(mode) {
    sessionState.mode = mode;
    const isPass = mode === 'passphrase';
    $('unlockPassWrap').style.display = isPass ? 'block' : 'none';
    $('unlockRecWrap').style.display = isPass ? 'none' : 'block';
    $('unlockSubtitle').textContent = isPass
      ? 'Enter your keyfile passphrase to unlock the vault session.'
      : 'Enter your offline recovery code to unlock the vault session.';
    $('unlockModeToggle').textContent = isPass ? 'Use Recovery Code' : 'Use Keyfile Passphrase';
    $('unlockModeToggle').style.display = sessionState.hasKeyfile ? 'inline-flex' : 'none';
    $('unlockError').style.display = 'none';
    setTimeout(() => (isPass ? $('unlockPassInput') : $('unlockRecInput')).focus(), 20);
  }

  function renderSessionUI() {
    const title = $('appTitle')?.textContent || 'TrueSync';
    $('lockBrandTitle').textContent = title;
    $('lockOverlay').style.display = sessionState.locked ? 'flex' : 'none';
    if ($('lockVaultBtn')) {
      $('lockVaultBtn').style.display = (sessionState.canLock && !sessionState.locked) ? 'inline-flex' : 'none';
    }
    if ($('settingsLockBtn')) {
      $('settingsLockBtn').style.display = sessionState.canLock ? 'inline-flex' : 'none';
    }
    if ($('sessionSecGrid')) {
      const idleLabel = sessionState.idleLockMinutes > 0 ? `${sessionState.idleLockMinutes} minutes` : 'Disabled';
      $('sessionSecGrid').innerHTML = `
        <div class="kv-key">Session State</div><div class="kv-val">${sessionState.locked ? 'Locked' : 'Unlocked (in memory)'}</div>
        <div class="kv-key">Argon2id Keyfile</div><div class="kv-val mono">${sessionState.hasKeyfile ? 'Present (' + sessionState.keyfilePath + ')' : 'Not created'}</div>
        <div class="kv-key">Idle Auto-Lock</div><div class="kv-val">${idleLabel}</div>
      `;
    }
    if (sessionState.locked) {
      wipeVisibleDOM();
      updateUnlockMode(sessionState.hasKeyfile ? 'passphrase' : 'recovery');
    }
  }

  async function refreshSession() {
    try {
      const res = await origFetch('/api/session/status');
      if (!res.ok) return;
      const d = await res.json();
      const wasLocked = sessionState.locked;
      sessionState.locked = Boolean(d.locked);
      sessionState.hasKeyfile = Boolean(d.hasKeyfile);
      sessionState.keyfilePath = d.keyfilePath || '';
      sessionState.idleLockMinutes = d.idleLockMinutes || 0;
      sessionState.canLock = Boolean(d.canLock);
      renderSessionUI();
      if (wasLocked && !sessionState.locked) {
        ui()?.loadVault();
        window.TrueSyncMaintenance?.loadStatus();
      }
    } catch (_) {}
  }

  async function lockNow() {
    await origFetch('/api/session/lock', { method: 'POST' });
    sessionState.locked = true;
    renderSessionUI();
  }

  // Intercept 423 Locked globally so idle auto-lock cleanly drops back to the Unlock screen
  window.fetch = async function (...args) {
    const res = await origFetch(...args);
    if (res.status === 423) {
      sessionState.locked = true;
      await refreshSession();
    }
    return res;
  };

  function bindEvents() {
    $('unlockModeToggle').addEventListener('click', () => {
      updateUnlockMode(sessionState.mode === 'passphrase' ? 'recovery' : 'passphrase');
    });

    $('unlockForm').addEventListener('submit', async e => {
      e.preventDefault();
      const btn = $('unlockSubmitBtn');
      const errEl = $('unlockError');
      errEl.style.display = 'none';
      btn.disabled = true;
      btn.textContent = 'Unlocking...';

      const payload = sessionState.mode === 'passphrase'
        ? { passphrase: $('unlockPassInput').value }
        : { recoveryCode: $('unlockRecInput').value.trim() };

      try {
        const res = await origFetch('/api/session/unlock', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        if (!res.ok) {
          const data = await res.json().catch(() => ({}));
          throw new Error(data.error || 'Unlock failed');
        }
        $('unlockPassInput').value = '';
        $('unlockRecInput').value = '';
        sessionState.locked = false;
        await refreshSession();
        await ui()?.loadVault();
        window.TrueSyncMaintenance?.loadStatus();
      } catch (err) {
        errEl.textContent = err.message;
        errEl.style.display = 'block';
      } finally {
        btn.disabled = false;
        btn.textContent = 'Unlock Vault';
      }
    });

    $('lockVaultBtn')?.addEventListener('click', lockNow);
    $('settingsLockBtn')?.addEventListener('click', lockNow);

    $('setupKeyfileBtn')?.addEventListener('click', () => {
      $('kfError').style.display = 'none';
      $('kfRecoveryInput').value = '';
      $('kfPassInput').value = '';
      $('keyfileModal').showModal();
    });
    const closeKf = () => $('keyfileModal').close();
    $('kfCloseBtn').addEventListener('click', closeKf);
    $('kfCancelBtn').addEventListener('click', closeKf);

    $('keyfileForm').addEventListener('submit', async e => {
      e.preventDefault();
      const errEl = $('kfError');
      errEl.style.display = 'none';
      $('kfSaveBtn').disabled = true;
      try {
        const res = await origFetch('/api/session/keyfile', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            recoveryCode: $('kfRecoveryInput').value.trim(),
            passphrase: $('kfPassInput').value
          })
        });
        if (!res.ok) {
          const data = await res.json().catch(() => ({}));
          throw new Error(data.error || 'Failed to save keyfile');
        }
        closeKf();
        await refreshSession();
      } catch (err) {
        errEl.textContent = err.message;
        errEl.style.display = 'block';
      } finally {
        $('kfSaveBtn').disabled = false;
      }
    });
  }

  injectUI();
  bindEvents();
  refreshSession();
  setInterval(() => { if (!sessionState.locked) refreshSession(); }, 30000);
})();
