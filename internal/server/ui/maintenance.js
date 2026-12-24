(function () {
  const $ = id => document.getElementById(id);
  const ui = () => window.TrueSyncUI;

  async function loadTrash() {
    const body = $('trashTableBody');
    if (!body) return;
    body.innerHTML = '<tr><td colspan="4" class="empty-state">Loading encrypted trash...</td></tr>';
    try {
      const res = await fetch('/api/trash');
      if (!res.ok) throw new Error('Failed to load trash');
      const data = await res.json();
      const items = data.items || [];
      $('trashSummary').textContent = `${items.length} item${items.length === 1 ? '' : 's'} in Trash`;
      $('emptyTrashBtn').disabled = items.length === 0;

      if (items.length === 0) {
        body.innerHTML = '<tr><td colspan="4"><div class="empty-state"><strong>Trash is empty</strong><div>Deleted files appear here until restored or permanently purged.</div></div></td></tr>';
        return;
      }

      const { escapeHtml, formatBytes, formatDate } = ui();
      body.innerHTML = items.map(t => `
        <tr>
          <td class="col-name"><span class="name-text" title="${escapeHtml(t.original_path)}">${escapeHtml(t.original_path)}</span></td>
          <td class="dim">${escapeHtml(formatBytes(t.entry.size))}</td>
          <td class="dim">${escapeHtml(formatDate(t.deleted_at))}</td>
          <td style="text-align:right; padding-right:20px; white-space:nowrap;">
            <button class="btn" data-trash-restore="${escapeHtml(t.id)}" style="height:26px; padding:0 9px; font-size:12px;">Restore</button>
            <button class="btn" data-trash-purge="${escapeHtml(t.id)}" style="height:26px; padding:0 9px; font-size:12px; color:var(--danger); border-color:var(--danger);">Delete Forever</button>
          </td>
        </tr>
      `).join('');
    } catch (err) {
      body.innerHTML = `<tr><td colspan="4" class="empty-state">${err.message}</td></tr>`;
    }
  }

  async function openVersions(filePath) {
    const { escapeHtml, formatBytes, formatDate, baseOf } = ui();
    $('versionsTitle').textContent = `Version History — ${baseOf(filePath)}`;
    $('versionsSub').textContent = `/${filePath}`;
    $('versionsBody').innerHTML = '<div class="dim">Loading archived revisions...</div>';
    $('versionsModal').showModal();

    try {
      const res = await fetch(`/api/versions?path=${encodeURIComponent(filePath)}`);
      if (!res.ok) throw new Error('Failed to load version history');
      const data = await res.json();
      const versions = data.versions || [];

      if (versions.length === 0) {
        $('versionsBody').innerHTML = '<div class="dim">No older versions archived yet. Replacing this file automatically saves previous versions here.</div>';
        return;
      }

      $('versionsBody').innerHTML = versions.map((v, idx) => `
        <div class="settings-row" style="padding:10px 4px;">
          <div class="settings-label">
            <strong>Revision #${versions.length - idx} · ${escapeHtml(formatBytes(v.size))}</strong>
            <span class="mono">Archived ${escapeHtml(formatDate(v.archived_at))} · ${escapeHtml(v.object_key)}</span>
          </div>
          <button class="btn primary" data-ver-path="${escapeHtml(filePath)}" data-ver-key="${escapeHtml(v.object_key)}">Restore</button>
        </div>
      `).join('');
    } catch (err) {
      $('versionsBody').innerHTML = `<div class="dim">${err.message}</div>`;
    }
  }

  async function runDoctor() {
    const out = $('maintOutput');
    $('maintOutputRow').style.display = 'block';
    out.textContent = 'Auditing manifest.zkv and verifying ZKV1 object headers on storage backend...';
    try {
      const res = await fetch('/api/doctor');
      if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || 'Doctor failed');
      const r = await res.json();
      const lines = [
        `Manifest Present : ${r.manifest_present}`,
        `Active Files     : ${r.active_files}`,
        `Archived Versions: ${r.archived_versions}`,
        `Trash Items      : ${r.trash_items}`,
        `Healthy ZKV1 Objs: ${r.healthy_objects} / ${r.total_remote_objects} remote objects`,
        `Missing Objects  : ${r.missing_objects.length}`,
        `Corrupt Objects  : ${r.corrupt_objects.length}`,
        `Orphan Objects   : ${r.orphan_objects.length}`
      ];
      r.missing_objects.forEach(k => lines.push(`  [MISSING] ${k}`));
      r.corrupt_objects.forEach(k => lines.push(`  [CORRUPT] ${k}`));
      r.orphan_objects.forEach(k => lines.push(`  [ORPHAN]  ${k}`));
      out.textContent = lines.join('\n');
    } catch (err) {
      out.textContent = `Error: ${err.message}`;
    }
  }

  async function runGC(apply) {
    if (apply && !confirm('Permanently delete all unreferenced orphaned objects from storage?')) return;
    const out = $('maintOutput');
    $('maintOutputRow').style.display = 'block';
    out.textContent = apply ? 'Pruning orphaned objects...' : 'Scanning for orphaned objects (dry-run)...';
    try {
      const res = await fetch('/api/gc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ apply })
      });
      if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || 'GC failed');
      const r = await res.json();
      const { formatBytes } = ui();
      const mode = r.dry_run ? 'DRY-RUN (nothing deleted)' : 'APPLIED';
      const lines = [`GC ${mode} | Orphans: ${r.orphan_count} | ${r.dry_run ? 'Reclaimable' : 'Reclaimed'}: ${formatBytes(r.reclaimed_bytes)}`];
      (r.orphan_keys || []).forEach(k => lines.push(`  ${k}`));
      out.textContent = lines.join('\n');
    } catch (err) {
      out.textContent = `Error: ${err.message}`;
    }
  }


  async function loadStatus() {
    const row = $('runDoctorBtn')?.closest('.settings-row');
    if (!row) return;
    let statusRow = $('manifestStatusRow');
    if (!statusRow) {
      statusRow = document.createElement('div');
      statusRow.id = 'manifestStatusRow';
      statusRow.className = 'settings-row';
      statusRow.innerHTML = '<div class="kv-grid" id="manifestStatusGrid" style="width:100%;"></div>';
      row.parentNode.insertBefore(statusRow, row);
    }
    try {
      const res = await fetch('/api/status');
      if (!res.ok) return;
      const st = await res.json();
      const { escapeHtml, formatDate } = ui();
      $('manifestStatusGrid').innerHTML = `
        <div class="kv-key">Manifest Revision</div><div class="kv-val mono">rev #${st.revision}</div>
        <div class="kv-key">Last Writer ID</div><div class="kv-val mono">${escapeHtml(st.writer_id || '—')}</div>
        <div class="kv-key">Last Commit</div><div class="kv-val">${escapeHtml(formatDate(st.updated_at))}</div>
        <div class="kv-key">Versions / Trash</div><div class="kv-val">${st.archived_versions} archived · ${st.trash_items} in trash</div>
      `;
    } catch (_) {}
  }

  function bindEvents() {
    $('trashRefreshBtn')?.addEventListener('click', loadTrash);

    $('emptyTrashBtn')?.addEventListener('click', async () => {
      if (!confirm('Permanently delete ALL items in Trash? This cannot be undone.')) return;
      const res = await fetch('/api/trash/empty', { method: 'POST' });
      if (!res.ok) alert('Failed to empty trash');
      await loadTrash();
      await ui().loadVault();
    });

    $('trashTableBody')?.addEventListener('click', async e => {
      const restoreBtn = e.target.closest('button[data-trash-restore]');
      if (restoreBtn) {
        const res = await fetch('/api/trash/restore', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ id: restoreBtn.dataset.trashRestore })
        });
        if (!res.ok) alert((await res.json().catch(() => ({}))).error || 'Restore failed');
        await loadTrash();
        await ui().loadVault();
        return;
      }
      const purgeBtn = e.target.closest('button[data-trash-purge]');
      if (purgeBtn) {
        if (!confirm('Permanently delete this trashed file and its encrypted cloud object?')) return;
        const res = await fetch(`/api/trash/item?id=${encodeURIComponent(purgeBtn.dataset.trashPurge)}`, { method: 'DELETE' });
        if (!res.ok) alert((await res.json().catch(() => ({}))).error || 'Purge failed');
        await loadTrash();
      }
    });

    $('versionsBody')?.addEventListener('click', async e => {
      const btn = e.target.closest('button[data-ver-key]');
      if (!btn) return;
      const path = btn.dataset.verPath;
      const objectKey = btn.dataset.verKey;
      if (!confirm(`Restore "${path}" to this previous revision? (The current version will be archived.)`)) return;
      const res = await fetch('/api/versions/restore', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path, objectKey })
      });
      if (!res.ok) {
        alert((await res.json().catch(() => ({}))).error || 'Version restore failed');
        return;
      }
      $('versionsModal').close();
      await ui().loadVault();
    });

    $('versionsCloseBtn')?.addEventListener('click', () => $('versionsModal').close());
    $('versionsDoneBtn')?.addEventListener('click', () => $('versionsModal').close());
    $('runDoctorBtn')?.addEventListener('click', runDoctor);
    $('runGCDryBtn')?.addEventListener('click', () => runGC(false));
    $('runGCApplyBtn')?.addEventListener('click', () => runGC(true));
  }

  window.TrueSyncMaintenance = { loadTrash, openVersions, runDoctor, runGC, loadStatus };
  bindEvents();
  loadStatus();
  document.querySelector('[data-view="settings"]')?.addEventListener('click', loadStatus);
})();
