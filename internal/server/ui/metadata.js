(function () {
  const $ = id => document.getElementById(id);
  const ui = () => window.TrueSyncUI || {};
  const esc = s => (ui().escapeHtml ? ui().escapeHtml(s) : String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])));

  let reqSeq = 0;
  let lastLoadedPath = '';

  function ensureMetadataSection() {
    const inspectSec = $('inspectSection');
    if (!inspectSec) return null;
    let sec = $('tsMetadataSection');
    if (!sec) {
      sec = document.createElement('div');
      sec.id = 'tsMetadataSection';
      sec.style.marginTop = '16px';
      sec.style.display = 'none';
      sec.innerHTML = `
        <div style="display:flex; align-items:center; justify-content:space-between; margin-bottom:8px;">
          <strong>File Metadata</strong>
          <span class="dim" id="tsMetaBadge" style="font-size:12px;"></span>
        </div>
        <div id="tsMetaBody" class="dim">Reading metadata...</div>
      `;
      inspectSec.parentNode.insertBefore(sec, inspectSec);
    }
    return sec;
  }

  function extractOpenedFilePath() {
    const inspectSec = $('inspectSection');
    if (!inspectSec || inspectSec.style.display === 'none') return '';
    const grid = $('detailsGrid');
    if (!grid) return '';
    const vals = grid.querySelectorAll('.kv-val.mono');
    for (const el of vals) {
      const txt = (el.textContent || '').trim();
      if (txt.startsWith('/') && txt.length > 1) {
        return txt.slice(1);
      }
    }
    return '';
  }

  function renderMetadata(meta) {
    const badge = $('tsMetaBadge');
    const body = $('tsMetaBody');
    if (!body) return;

    const rows = [];
    const add = (label, value, mono) => {
      if (value === undefined || value === null || value === '') return;
      rows.push(`<div class="kv-key">${esc(label)}</div><div class="kv-val${mono ? ' mono' : ''}">${esc(String(value))}</div>`);
    };

    if (badge) {
      badge.textContent = meta.format || (meta.category ? meta.category.toUpperCase() : '');
    }

    if (meta.width > 0 && meta.height > 0) {
      const mp = ((meta.width * meta.height) / 1000000).toFixed(1);
      add('Dimensions', meta.category === 'image' ? `${meta.width} × ${meta.height} (${mp} MP)` : `${meta.width} × ${meta.height}`, true);
    }
    add('Orientation', meta.orientation);
    add('Duration', meta.durationText, true);
    if (meta.videoCodec) add('Video Codec', meta.videoCodec);
    if (meta.audioCodec) add('Audio Codec', meta.audioCodec);
    if (meta.bitrateKbps > 0) add('Bitrate', `${meta.bitrateKbps} kbps`, true);
    if (meta.sampleRateHz > 0) {
      const ch = meta.channels === 1 ? 'Mono' : meta.channels === 2 ? 'Stereo' : (meta.channels ? `${meta.channels} ch` : '');
      add('Audio Stream', `${(meta.sampleRateHz / 1000).toFixed(1)} kHz${ch ? ' · ' + ch : ''}`, true);
    }

    add('Date Taken / Created', meta.takenAt);

    const camera = [meta.cameraMake, meta.cameraModel].filter(Boolean).join(' ').trim();
    if (camera) {
      const deduped = (meta.cameraMake && meta.cameraModel && meta.cameraModel.toLowerCase().startsWith(meta.cameraMake.toLowerCase()))
        ? meta.cameraModel
        : camera;
      add('Camera / Device', deduped);
    }
    add('Lens', meta.lensModel);

    const exposureParts = [];
    if (meta.aperture) exposureParts.push(meta.aperture);
    if (meta.exposureTime) exposureParts.push(meta.exposureTime);
    if (meta.iso > 0) exposureParts.push(`ISO ${meta.iso}`);
    if (meta.focalLength) exposureParts.push(meta.focalLength);
    if (exposureParts.length > 0) {
      add('Capture Settings', exposureParts.join(' · '), true);
    }

    if (meta.gps && typeof meta.gps.latitude === 'number' && typeof meta.gps.longitude === 'number') {
      const decimal = `${meta.gps.latitude.toFixed(6)}, ${meta.gps.longitude.toFixed(6)}`;
      const alt = typeof meta.gps.altitudeM === 'number' ? ` · ${meta.gps.altitudeM.toFixed(1)} m` : '';
      rows.push(
        `<div class="kv-key">GPS Coordinates</div>` +
        `<div class="kv-val mono" style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">` +
          `<span>${esc(meta.gps.formatted || decimal)}${esc(alt)}</span>` +
          `<button type="button" class="btn" id="tsCopyGpsBtn" data-coords="${esc(decimal)}" style="height:22px;padding:0 7px;font-size:11px;">Copy</button>` +
        `</div>`
      );
    }

    add('Title', meta.title);
    add('Artist', meta.artist);
    add('Album', meta.album);
    add('Author', meta.author);
    add('Software', meta.software);

    if (meta.extra && typeof meta.extra === 'object') {
      Object.keys(meta.extra).sort().forEach(k => add(k, meta.extra[k]));
    }

    if (rows.length === 0) {
      body.innerHTML = '<div class="dim">No embedded metadata found in this file.</div>';
      return;
    }

    body.innerHTML = `<div class="kv-grid">${rows.join('')}</div>`;
    const copyBtn = $('tsCopyGpsBtn');
    if (copyBtn) {
      copyBtn.addEventListener('click', async () => {
        try {
          await navigator.clipboard.writeText(copyBtn.dataset.coords || '');
          copyBtn.textContent = 'Copied';
          setTimeout(() => { copyBtn.textContent = 'Copy'; }, 1400);
        } catch (_) {}
      });
    }
  }

  async function loadMetadataForOpenedModal() {
    const modal = $('detailsModal');
    const sec = ensureMetadataSection();
    if (!modal || !sec) return;

    if (!modal.open) {
      lastLoadedPath = '';
      return;
    }

    const filePath = extractOpenedFilePath();
    if (!filePath) {
      sec.style.display = 'none';
      lastLoadedPath = '';
      return;
    }
    if (filePath === lastLoadedPath) return;
    lastLoadedPath = filePath;

    const seq = ++reqSeq;
    sec.style.display = 'block';
    const badge = $('tsMetaBadge');
    const body = $('tsMetaBody');
    if (badge) badge.textContent = '';
    if (body) body.innerHTML = '<div class="dim">Extracting encrypted header metadata...</div>';

    try {
      const res = await fetch(`/api/metadata?path=${encodeURIComponent(filePath)}`);
      if (seq !== reqSeq || !modal.open) return;
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        body.innerHTML = `<div class="dim">${esc(err.error || 'Unable to read metadata')}</div>`;
        return;
      }
      const data = await res.json();
      if (seq !== reqSeq || !modal.open) return;
      renderMetadata(data);
    } catch (err) {
      if (seq === reqSeq && modal.open && body) {
        body.innerHTML = `<div class="dim">${esc(err.message || 'Metadata extraction failed')}</div>`;
      }
    }
  }

  function init() {
    const modal = $('detailsModal');
    if (!modal) return;
    ensureMetadataSection();

    new MutationObserver(loadMetadataForOpenedModal).observe(modal, {
      attributes: true,
      attributeFilter: ['open']
    });

    const grid = $('detailsGrid');
    if (grid) {
      new MutationObserver(() => {
        if (modal.open) {
          lastLoadedPath = '';
          loadMetadataForOpenedModal();
        }
      }).observe(grid, { childList: true });
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
