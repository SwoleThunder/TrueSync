(function () {
  const $ = id => document.getElementById(id);
  const ui = () => window.TrueSyncUI || {};

  const esc = s => (ui().escapeHtml ? ui().escapeHtml(s) : String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])));
  const fmtBytes = b => (ui().formatBytes ? ui().formatBytes(b) : `${b || 0} B`);
  const fmtDate = d => (ui().formatDate ? ui().formatDate(d) : String(d || '—'));
  const baseOf = p => {
    if (ui().baseOf) return ui().baseOf(p);
    const i = String(p || '').lastIndexOf('/');
    return i >= 0 ? p.slice(i + 1) : String(p || '');
  };
  const parentOf = p => {
    const i = String(p || '').lastIndexOf('/');
    return i >= 0 ? p.slice(0, i) : '';
  };
  const joinPath = (dir, name) => (dir ? `${dir}/${name}` : name);

  const IMAGE_EXTS = new Set(['png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'bmp', 'avif', 'ico', 'heic']);
  const VIDEO_EXTS = new Set(['mp4', 'webm', 'mov', 'mkv', 'm4v', 'avi']);
  const AUDIO_EXTS = new Set(['mp3', 'wav', 'ogg', 'flac', 'm4a', 'aac', 'opus']);
  const TEXT_EXTS = new Set(['md', 'go', 'py', 'js', 'ts', 'tsx', 'sh', 'yml', 'yaml', 'toml', 'ini', 'conf', 'csv', 'log', 'txt', 'env', 'sql', 'html', 'css', 'json', 'xml']);

  const extOf = p => {
    const name = baseOf(p);
    const dot = name.lastIndexOf('.');
    return dot > 0 ? name.slice(dot + 1).toLowerCase() : '';
  };
  const isMediaFile = p => {
    const ext = extOf(p);
    return IMAGE_EXTS.has(ext) || VIDEO_EXTS.has(ext);
  };

  // =========================================================================
  // OFFLINE MATERIAL-STYLE COLOR FILE & FOLDER ICON PACK
  // =========================================================================

  function matBadge(bg, text, fontSize = 7.4) {
    return `<svg class="ts-mat-icon" viewBox="0 0 24 24" aria-hidden="true">` +
      `<path d="M5 2h9l5 5v15a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V3a1 1 0 0 1 1-1z" fill="${bg}" opacity="0.22"/>` +
      `<path d="M5 2h9l5 5v15a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V3a1 1 0 0 1 1-1z" fill="none" stroke="${bg}" stroke-width="1.6"/>` +
      `<path d="M14 2v5h5" fill="none" stroke="${bg}" stroke-width="1.5"/>` +
      `<text x="11.5" y="17.8" text-anchor="middle" fill="${bg}" font-family="ui-monospace,SFMono-Regular,monospace" font-weight="700" font-size="${fontSize}">${text}</text>` +
      `</svg>`;
  }

  function matGlyph(color, innerSvg) {
    return `<svg class="ts-mat-icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">${innerSvg.replace(/__C__/g, color)}</svg>`;
  }

  function materialIconForFolder(dirPath, isExpanded) {
    const name = baseOf(dirPath).toLowerCase();
    let color = '#64b5f6'; // Material blue default
    if (/^(photos?|pictures?|images?|img|gallery|camera|screenshots?)$/.test(name)) color = '#26a69a';
    else if (/^(videos?|movies?|media|films?|clips?)$/.test(name)) color = '#ef5350';
    else if (/^(music|audio|podcasts?|songs?)$/.test(name)) color = '#ab47bc';
    else if (/^(docs?|documents?|notes?|books?|papers?)$/.test(name)) color = '#42a5f5';
    else if (/^(code|src|dev|projects?|repos?|git)$/.test(name)) color = '#66bb6a';
    else if (/^(downloads?|inbox|temp|tmp)$/.test(name)) color = '#29b6f6';
    else if (/^(backups?|archives?|vault|keys?|secrets?)$/.test(name)) color = '#ffca28';

    if (isExpanded) {
      return `<svg class="ts-mat-icon" viewBox="0 0 24 24" aria-hidden="true">` +
        `<path d="M3 6a2 2 0 0 1 2-2h4.4l1.8 2H19a2 2 0 0 1 2 2v1H4.5L3 18V6z" fill="${color}" opacity="0.65"/>` +
        `<path d="M3.2 10h17.8a1.2 1.2 0 0 1 1.15 1.5l-1.9 7.2A2 2 0 0 1 18.3 20H4.5a1.5 1.5 0 0 1-1.45-1.9L4.7 11.2A1.5 1.5 0 0 1 3.2 10z" fill="${color}"/>` +
        `</svg>`;
    }
    return `<svg class="ts-mat-icon" viewBox="0 0 24 24" aria-hidden="true">` +
      `<path d="M3 6a2 2 0 0 1 2-2h4.6a2 2 0 0 1 1.4.6L12.4 6H19a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6z" fill="${color}"/>` +
      `</svg>`;
  }

  function materialIconForFile(filePath) {
    const name = baseOf(filePath).toLowerCase();
    const ext = extOf(filePath);

    // Exact filename matches (Dockerfile, Makefile, .env, go.mod, etc.)
    if (name === 'dockerfile' || name.startsWith('dockerfile.') || name.includes('docker-compose') || name === '.dockerignore') {
      return matBadge('#2496ed', 'DK', 7.2);
    }
    if (name === 'go.mod' || name === 'go.sum' || ext === 'go') return matBadge('#00add8', 'GO', 7.4);
    if (name === '.env' || name.startsWith('.env.')) return matBadge('#ffca28', 'ENV', 6.1);
    if (name === '.gitignore' || name === '.gitattributes') return matBadge('#f05032', 'GIT', 6.2);
    if (name === 'makefile' || name === 'cmakelists.txt') return matBadge('#ef5350', 'MK', 7.2);
    if (name === 'license' || name === 'license.md') return matBadge('#ffca28', 'LIC', 6.3);
    if (name === 'readme.md') return matBadge('#42a5f5', 'MD', 7.2);

    // Media
    if (IMAGE_EXTS.has(ext)) {
      return matGlyph('#26a69a',
        '<rect x="3" y="4" width="18" height="16" rx="2" fill="__C__" opacity="0.2" stroke="__C__" stroke-width="1.7"/>' +
        '<circle cx="8.5" cy="9.2" r="1.6" fill="__C__"/>' +
        '<path d="M21 16.5l-5-5.2L6.5 20" stroke="__C__" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>'
      );
    }
    if (VIDEO_EXTS.has(ext)) {
      return matGlyph('#ff7043',
        '<rect x="2.5" y="4.5" width="19" height="15" rx="2.2" fill="__C__" opacity="0.2" stroke="__C__" stroke-width="1.7"/>' +
        '<polygon points="10,8.8 16.2,12 10,15.2" fill="__C__"/>'
      );
    }
    if (AUDIO_EXTS.has(ext)) {
      return matGlyph('#ab47bc',
        '<path d="M9 17.5V6.5l10-2v11" stroke="__C__" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>' +
        '<circle cx="6.5" cy="17.5" r="2.5" fill="__C__"/>' +
        '<circle cx="16.5" cy="15.5" r="2.5" fill="__C__"/>'
      );
    }

    // Documents & Office
    if (ext === 'pdf') return matBadge('#f44336', 'PDF', 6.2);
    if (ext === 'doc' || ext === 'docx' || ext === 'odt' || ext === 'rtf') return matBadge('#42a5f5', 'DOC', 6.0);
    if (ext === 'xls' || ext === 'xlsx' || ext === 'ods' || ext === 'csv' || ext === 'tsv') return matBadge('#66bb6a', 'XLS', 6.2);
    if (ext === 'ppt' || ext === 'pptx' || ext === 'odp' || ext === 'keynote') return matBadge('#ff7043', 'PPT', 6.2);
    if (ext === 'md' || ext === 'mdx') return matBadge('#42a5f5', 'MD', 7.2);
    if (ext === 'txt' || ext === 'log') return matBadge('#90a4ae', 'TXT', 6.1);

    // Archives & Disk Images
    if (['zip', 'tar', 'gz', 'tgz', '7z', 'rar', 'bz2', 'xz', 'zst'].includes(ext)) {
      return matGlyph('#ffa726',
        '<rect x="4" y="3" width="16" height="18" rx="2" fill="__C__" opacity="0.2" stroke="__C__" stroke-width="1.7"/>' +
        '<path d="M12 3v18M10 6h4M10 9.5h4M10 13h4" stroke="__C__" stroke-width="1.6" stroke-linecap="round"/>'
      );
    }

    // Encrypted / Keys / Certificates
    if (['key', 'zkv', 'pem', 'crt', 'cer', 'pub', 'gpg', 'age', 'kdbx'].includes(ext)) {
      return matGlyph('#ffca28',
        '<circle cx="8.5" cy="12" r="3.8" fill="__C__" opacity="0.22" stroke="__C__" stroke-width="1.8"/>' +
        '<path d="M12.3 12H21m-3.2 0v3m3.2-3v2.5" stroke="__C__" stroke-width="1.8" stroke-linecap="round"/>'
      );
    }

    // Code & Config (Material Icon Theme palette)
    if (ext === 'js' || ext === 'mjs' || ext === 'cjs') return matBadge('#ffca28', 'JS', 7.6);
    if (ext === 'jsx') return matBadge('#4fc3f7', 'JSX', 6.0);
    if (ext === 'ts') return matBadge('#42a5f5', 'TS', 7.6);
    if (ext === 'tsx') return matBadge('#29b6f6', 'TSX', 6.0);
    if (ext === 'py') return matBadge('#42a5f5', 'PY', 7.4);
    if (ext === 'rs') return matBadge('#ff7043', 'RS', 7.4);
    if (ext === 'html' || ext === 'htm') return matBadge('#ff7043', 'HTM', 5.8);
    if (ext === 'css' || ext === 'scss' || ext === 'less') return matBadge('#42a5f5', 'CSS', 6.0);
    if (ext === 'json') return matBadge('#ffca28', '{}', 8.4);
    if (ext === 'yml' || ext === 'yaml') return matBadge('#ec407a', 'YML', 6.0);
    if (ext === 'toml' || ext === 'ini' || ext === 'conf' || ext === 'cfg') return matBadge('#90a4ae', 'CFG', 6.0);
    if (ext === 'xml') return matBadge('#ffa726', 'XML', 5.9);
    if (ext === 'sh' || ext === 'bash' || ext === 'zsh' || ext === 'fish' || ext === 'ps1' || ext === 'bat') {
      return matGlyph('#66bb6a',
        '<rect x="3" y="4" width="18" height="16" rx="2" fill="__C__" opacity="0.2" stroke="__C__" stroke-width="1.7"/>' +
        '<path d="M7.5 9.5l3 2.5-3 2.5M12.5 14.5h4" stroke="__C__" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>'
      );
    }
    if (ext === 'sql' || ext === 'db' || ext === 'sqlite' || ext === 'sqlite3') {
      return matGlyph('#5c6bc0',
        '<ellipse cx="12" cy="6.5" rx="7" ry="2.8" fill="__C__" opacity="0.25" stroke="__C__" stroke-width="1.6"/>' +
        '<path d="M5 6.5v11c0 1.5 3.1 2.8 7 2.8s7-1.3 7-2.8v-11M5 12c0 1.5 3.1 2.8 7 2.8s7-1.3 7-2.8" stroke="__C__" stroke-width="1.6"/>'
      );
    }
    if (['c', 'h', 'cpp', 'hpp', 'cc', 'cs', 'java', 'kt', 'swift', 'php', 'rb'].includes(ext)) {
      const tag = ext.toUpperCase().slice(0, 3);
      return matBadge('#7e57c2', tag, tag.length === 3 ? 6.0 : 7.4);
    }
    if (['exe', 'msi', 'deb', 'rpm', 'pkg', 'appimage', 'iso', 'dmg', 'apk', 'bin'].includes(ext)) {
      return matBadge('#78909c', 'BIN', 6.2);
    }

    // Default clean Material document icon
    return matGlyph('#90a4ae',
      '<path d="M6 2.5h8.5L19 7v14a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V3.5a1 1 0 0 1 1-1z" fill="__C__" opacity="0.16" stroke="__C__" stroke-width="1.6"/>' +
      '<path d="M14.5 2.5V7H19" stroke="__C__" stroke-width="1.5"/>'
    );
  }

  const UI_ICONS = {
    starFilled: '<svg class="star-mark" viewBox="0 0 24 24" fill="currentColor"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>',
    dots: '<svg viewBox="0 0 24 24" fill="currentColor" style="width:15px;height:15px;"><circle cx="12" cy="5" r="2"/><circle cx="12" cy="12" r="2"/><circle cx="12" cy="19" r="2"/></svg>',
    chevron: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><polyline points="9 6 15 12 9 18"/></svg>',
    uploadFile: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="12" y1="18" x2="12" y2="12"/><polyline points="9 15 12 12 15 15"/></svg>',
    uploadFolder: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 7v10a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-6l-2-2H5a2 2 0 0 0-2 2z"/><line x1="12" y1="16" x2="12" y2="11"/><polyline points="9.5 13.5 12 11 14.5 13.5"/></svg>',
    newFolder: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 11v6m-3-3h6M3 7v10a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-6l-2-2H5a2 2 0 0 0-2 2z"/></svg>',
    select: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="9 11 12 14 22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/></svg>',
    move: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M5 12h14m-6-6 6 6-6 6"/></svg>',
    download: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>',
    trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6m4-6v6"/></svg>'
  };

  // Explorer state
  let multiSelectMode = false;
  const selectedPaths = new Set();
  let lastSelectedPath = null;
  let lastContextKey = '';
  let bulkMoveTargetDir = '';
  let listingObserver = null;
  let treeObserver = null;
  let previewMediaList = [];
  let previewMediaIndex = -1;
  let previewRenderSeq = 0;

  // Separate expand sets for sidebar tree and main file area tree
  const expandedSidebarDirs = new Set((() => {
    try { return JSON.parse(sessionStorage.getItem('truesync_sidebar_dirs') || '[]'); } catch (_) { return []; }
  })());
  const expandedMainDirs = new Set();

  function saveSidebarDirs() {
    try { sessionStorage.setItem('truesync_sidebar_dirs', JSON.stringify(Array.from(expandedSidebarDirs))); } catch (_) {}
  }

  function injectStyles() {
    if ($('ts-explorer-styles')) return;
    const style = document.createElement('style');
    style.id = 'ts-explorer-styles';
    style.textContent = `
      /* Material-style file & folder icon sizing */
      .ts-mat-icon {
        width: 17px;
        height: 17px;
        flex-shrink: 0;
        display: inline-block;
        vertical-align: middle;
      }
      .ts-tree-row > .tree-item .ts-mat-icon {
        width: 15px;
        height: 15px;
      }

      /* Simplify top bar: collapse Upload & New Folder into the single 3-dot menu */
      #uploadMenuBtn, #newFolderBtn { display: none !important; }

      #tsTopMenuBtn {
        width: 32px;
        padding: 0;
        justify-content: center;
      }
      #tsTopMenuBtn.active {
        border-color: var(--accent);
        color: var(--accent);
        background: var(--accent-subtle);
      }

      /* Inline multi-select bar shown when Multi-Select mode is active */
      #tsSelectBar {
        display: none;
        align-items: center;
        gap: 6px;
        flex-wrap: wrap;
      }
      #tsSelectBar.active { display: inline-flex; }
      #tsSelectBar .ts-sel-count {
        font-size: 12px;
        font-family: var(--mono);
        color: var(--accent);
        background: var(--accent-subtle);
        border: 1px solid var(--accent);
        border-radius: 4px;
        padding: 0 8px;
        height: 28px;
        display: inline-flex;
        align-items: center;
        font-weight: 600;
      }
      #tsSelectBar .btn { height: 28px; font-size: 12.5px; padding: 0 9px; }

      /* Highlight-only multi-select rows (zero checkboxes) */
      #listingBody tr.ts-selected {
        background: var(--accent-subtle) !important;
        box-shadow: inset 3px 0 0 var(--accent);
      }
      #listingBody.ts-select-mode tr[data-type="file"],
      #listingBody.ts-select-mode tr[data-type="dir"] {
        user-select: none;
      }

      /* Linux-style collapsible arrows (both sidebar & main file area) */
      .ts-tree-row {
        display: flex;
        align-items: center;
        gap: 2px;
        width: 100%;
        border-radius: 4px;
        padding-right: 6px;
        min-height: 28px;
      }
      .ts-tree-row:hover { background: var(--surface-hover); }
      .ts-tree-row.active {
        background: var(--accent-subtle);
        color: var(--accent);
      }
      .ts-tree-arrow, .ts-main-arrow {
        width: 20px;
        height: 22px;
        flex-shrink: 0;
        border: none;
        background: transparent;
        color: var(--text-dim);
        display: inline-flex;
        align-items: center;
        justify-content: center;
        padding: 0;
        cursor: pointer;
        border-radius: 3px;
      }
      .ts-tree-arrow:hover, .ts-main-arrow:hover {
        background: var(--surface-hover);
        color: var(--text);
      }
      .ts-tree-arrow svg, .ts-main-arrow svg {
        width: 12px;
        height: 12px;
        transition: transform 0.14s ease;
      }
      .ts-tree-arrow.expanded svg, .ts-main-arrow.expanded svg {
        transform: rotate(90deg);
      }
      .ts-tree-spacer, .ts-main-spacer {
        width: 20px;
        height: 22px;
        flex-shrink: 0;
        display: inline-block;
      }
      .ts-tree-row > .tree-item {
        flex: 1;
        min-width: 0;
        border: none;
        background: transparent !important;
        color: inherit;
        padding: 4px 4px !important;
        display: flex;
        align-items: center;
        gap: 7px;
        font-size: 12.8px;
        text-align: left;
        cursor: pointer;
        overflow: hidden;
      }
      .ts-tree-row > .tree-item span {
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }

      /* Preview Modal Carousel Left/Right Arrows */
      #previewModal { position: relative; }
      #tsPreviewStage {
        position: relative;
        display: flex;
        align-items: center;
        justify-content: center;
        flex: 1;
        min-height: 0;
        overflow: hidden;
      }
      #tsPreviewStage > #previewBody {
        width: 100%;
        height: 100%;
        overflow: auto;
      }
      .ts-nav-arrow {
        position: absolute;
        top: 50%;
        transform: translateY(-50%);
        z-index: 10;
        width: 40px;
        height: 54px;
        border-radius: 6px;
        border: 1px solid var(--border-strong);
        background: rgba(14, 16, 20, 0.72);
        color: #fff;
        font-size: 24px;
        line-height: 1;
        display: none;
        align-items: center;
        justify-content: center;
        cursor: pointer;
        transition: background 0.14s;
        user-select: none;
      }
      .ts-nav-arrow:hover { background: var(--accent); border-color: var(--accent); }
      .ts-nav-arrow.visible { display: flex; }
      #tsPreviewPrevBtn { left: 12px; }
      #tsPreviewNextBtn { right: 12px; }
      #tsPreviewCounter {
        display: none;
        align-items: center;
        padding: 0 8px;
        height: 28px;
        border-radius: 4px;
        background: var(--bg);
        border: 1px solid var(--border);
        font-family: var(--mono);
        font-size: 12px;
        color: var(--text-dim);
      }
      #tsPreviewCounter.visible { display: inline-flex; }
    `;
    document.head.appendChild(style);
  }

  // =========================================================================
  // 1. SIMPLIFIED TOP BAR (3-DOT MENU) & HIGHLIGHT-ONLY MULTI-SELECT
  // =========================================================================

  function setupTopBarAndMultiSelect() {
    const refreshBtn = $('refreshBtn');
    const btnGroup = refreshBtn?.parentNode;
    if (!btnGroup) return;

    // Unified 3-dot top menu button (Upload Files, Upload Folder, New Folder, Multi-Select)
    if (!$('tsTopMenuBtn')) {
      const topBtn = document.createElement('button');
      topBtn.type = 'button';
      topBtn.id = 'tsTopMenuBtn';
      topBtn.className = 'btn primary';
      topBtn.title = 'Upload, New Folder & Multi-Select';
      topBtn.innerHTML = UI_ICONS.dots;
      btnGroup.insertBefore(topBtn, refreshBtn);

      topBtn.addEventListener('click', e => {
        e.stopPropagation();
        const menu = $('tsTopPopMenu');
        const wasOpen = menu.classList.contains('open');
        closeTopMenu();
        if (!wasOpen) openTopMenu(topBtn);
      });
    }

    // Inline multi-select actions bar (appears right next to Refresh when active)
    if (!$('tsSelectBar')) {
      const bar = document.createElement('div');
      bar.id = 'tsSelectBar';
      bar.innerHTML = `
        <span class="ts-sel-count" id="tsSelCountPill">0 selected</span>
        <button type="button" class="btn" id="tsSelAllBtn">Select All</button>
        <button type="button" class="btn" id="tsSelMoveBtn">${UI_ICONS.move} Move / Copy</button>
        <button type="button" class="btn" id="tsSelDownloadBtn">${UI_ICONS.download} Download</button>
        <button type="button" class="btn" id="tsSelDeleteBtn" style="color:var(--danger); border-color:var(--danger);">${UI_ICONS.trash} Delete</button>
        <button type="button" class="btn" id="tsSelDoneBtn">Done</button>
      `;
      btnGroup.insertBefore(bar, refreshBtn.nextSibling);

      $('tsSelAllBtn').addEventListener('click', toggleSelectAllVisible);
      $('tsSelMoveBtn').addEventListener('click', () => openBulkMoveModal());
      $('tsSelDownloadBtn').addEventListener('click', runBulkDownload);
      $('tsSelDeleteBtn').addEventListener('click', runBulkDelete);
      $('tsSelDoneBtn').addEventListener('click', exitMultiSelect);
    }

    // Top 3-dot dropdown menu
    if (!$('tsTopPopMenu')) {
      const menu = document.createElement('div');
      menu.id = 'tsTopPopMenu';
      menu.className = 'pop-menu';
      document.body.appendChild(menu);

      menu.addEventListener('click', e => {
        const item = e.target.closest('.menu-item');
        if (!item) return;
        const act = item.dataset.topAct;
        closeTopMenu();
        if (act === 'upload-files') $('fileInput')?.click();
        else if (act === 'upload-folder') $('folderInput')?.click();
        else if (act === 'new-folder') $('newFolderBtn')?.click();
        else if (act === 'multi-select') {
          if (multiSelectMode) exitMultiSelect();
          else enterMultiSelect();
        }
      });
    }

    // Bulk Move / Copy destination modal
    if (!$('bulkMoveModal')) {
      const dlg = document.createElement('dialog');
      dlg.id = 'bulkMoveModal';
      dlg.className = 'compact';
      dlg.innerHTML = `
        <div class="dlg-head">
          <span class="dlg-title" id="bulkMoveTitle">Move or Copy Selected</span>
          <button type="button" class="btn icon-only" id="bulkMoveCloseBtn">&times;</button>
        </div>
        <div class="dlg-body">
          <div class="dim" id="bulkMoveLabel" style="margin-bottom:8px;"></div>
          <div class="folder-picker" id="bulkMovePicker"></div>
        </div>
        <div class="dlg-foot">
          <button type="button" class="btn" id="bulkMoveCancelBtn">Cancel</button>
          <button type="button" class="btn" id="bulkCopyHereBtn">Copy Here</button>
          <button type="button" class="btn primary" id="bulkMoveHereBtn">Move Here</button>
        </div>
      `;
      document.body.appendChild(dlg);

      $('bulkMovePicker').addEventListener('click', e => {
        const btn = e.target.closest('.picker-item');
        if (!btn || btn.disabled) return;
        bulkMoveTargetDir = btn.dataset.pickDir;
        renderBulkMovePicker();
      });
      $('bulkMoveCloseBtn').addEventListener('click', () => dlg.close());
      $('bulkMoveCancelBtn').addEventListener('click', () => dlg.close());
      $('bulkMoveHereBtn').addEventListener('click', () => runBulkTransfer('move'));
      $('bulkCopyHereBtn').addEventListener('click', () => runBulkTransfer('copy'));
    }

    // Capture-phase listener on #listingBody for inline folder arrows, highlight selection, and autoplay media preview
    const tbody = $('listingBody');
    if (tbody) {
      tbody.addEventListener('click', e => {
        // 1. Main table folder expand/collapse arrow toggles inline children without navigating
        const arrow = e.target.closest('.ts-main-arrow');
        if (arrow) {
          e.preventDefault();
          e.stopPropagation();
          const dirPath = arrow.dataset.expandMain;
          if (expandedMainDirs.has(dirPath)) expandedMainDirs.delete(dirPath);
          else expandedMainDirs.add(dirPath);
          enhanceListingRows();
          return;
        }

        const row = e.target.closest('tr[data-type="file"], tr[data-type="dir"]');
        if (!row) return;
        if (e.target.closest('button[data-menu-btn]')) return;

        const path = row.dataset.path;
        if (!path) return;

        // 2. Highlight-based multi-select (either active Multi-Select mode or Ctrl/Cmd/Shift click)
        const modifierSelect = e.ctrlKey || e.metaKey || (e.shiftKey && selectedPaths.size > 0);
        if (multiSelectMode || modifierSelect) {
          e.preventDefault();
          e.stopPropagation();
          if (!multiSelectMode) multiSelectMode = true;

          if (e.shiftKey && lastSelectedPath) {
            const rows = Array.from(tbody.querySelectorAll('tr[data-type="file"], tr[data-type="dir"]'));
            const idxA = rows.findIndex(r => r.dataset.path === lastSelectedPath);
            const idxB = rows.findIndex(r => r.dataset.path === path);
            if (idxA !== -1 && idxB !== -1) {
              const [lo, hi] = idxA < idxB ? [idxA, idxB] : [idxB, idxA];
              for (let i = lo; i <= hi; i++) {
                if (rows[i].dataset.path) selectedPaths.add(rows[i].dataset.path);
              }
              lastSelectedPath = path;
              syncSelectionDOM();
              return;
            }
          }

          if (selectedPaths.has(path)) selectedPaths.delete(path);
          else {
            selectedPaths.add(path);
            lastSelectedPath = path;
          }
          syncSelectionDOM();
          return;
        }

        // 3. Intercept direct media file clicks so both photos and videos use our autoplay preview carousel
        if (row.dataset.type === 'file' && isMediaFile(path)) {
          e.preventDefault();
          e.stopPropagation();
          openMediaOrFilePreview(path);
        }
      }, true);
    }

    document.addEventListener('click', e => {
      if (!e.target.closest('#tsTopPopMenu') && !e.target.closest('#tsTopMenuBtn')) closeTopMenu();
    });
    document.addEventListener('keydown', e => {
      if (e.key === 'Escape') {
        closeTopMenu();
        const anyModalOpen = Boolean(document.querySelector('dialog[open]'));
        if (!anyModalOpen && multiSelectMode) exitMultiSelect();
      }
    });
  }

  function closeTopMenu() {
    $('tsTopPopMenu')?.classList.remove('open');
  }

  function openTopMenu(anchorBtn) {
    const menu = $('tsTopPopMenu');
    menu.innerHTML = `
      <button class="menu-item" data-top-act="upload-files">${UI_ICONS.uploadFile} Upload Files</button>
      <button class="menu-item" data-top-act="upload-folder">${UI_ICONS.uploadFolder} Upload Folder</button>
      <button class="menu-item" data-top-act="new-folder">${UI_ICONS.newFolder} New Folder</button>
      <div class="menu-sep"></div>
      <button class="menu-item" data-top-act="multi-select">${UI_ICONS.select} ${multiSelectMode ? 'Exit Multi-Select' : 'Multi-Select'}</button>
    `;
    const rect = anchorBtn.getBoundingClientRect();
    menu.style.left = `${Math.max(8, Math.min(rect.left, window.innerWidth - 200))}px`;
    menu.style.top = `${rect.bottom + 4}px`;
    menu.classList.add('open');
  }

  function enterMultiSelect() {
    multiSelectMode = true;
    syncSelectionDOM();
  }

  function exitMultiSelect() {
    multiSelectMode = false;
    selectedPaths.clear();
    lastSelectedPath = null;
    syncSelectionDOM();
  }

  function toggleSelectAllVisible() {
    const rows = Array.from(document.querySelectorAll('#listingBody tr[data-type="file"], #listingBody tr[data-type="dir"]'));
    const allSelected = rows.length > 0 && rows.every(r => selectedPaths.has(r.dataset.path));
    if (allSelected) {
      selectedPaths.clear();
    } else {
      rows.forEach(r => { if (r.dataset.path) selectedPaths.add(r.dataset.path); });
    }
    syncSelectionDOM();
  }

  function syncSelectionDOM() {
    const tbody = $('listingBody');
    const rows = tbody ? Array.from(tbody.querySelectorAll('tr[data-type="file"], tr[data-type="dir"]')) : [];
    rows.forEach(tr => {
      tr.classList.toggle('ts-selected', selectedPaths.has(tr.dataset.path));
    });
    tbody?.classList.toggle('ts-select-mode', multiSelectMode);

    const showBar = multiSelectMode || selectedPaths.size > 0;
    $('tsSelectBar')?.classList.toggle('active', showBar);
    $('tsTopMenuBtn')?.classList.toggle('active', multiSelectMode);

    const count = selectedPaths.size;
    const countPill = $('tsSelCountPill');
    if (countPill) countPill.textContent = `${count} selected`;

    const allBtn = $('tsSelAllBtn');
    if (allBtn) {
      const allSelected = rows.length > 0 && rows.every(r => selectedPaths.has(r.dataset.path));
      allBtn.textContent = allSelected ? 'Deselect All' : 'Select All';
      allBtn.disabled = rows.length === 0;
    }

    ['tsSelMoveBtn', 'tsSelDownloadBtn', 'tsSelDeleteBtn'].forEach(id => {
      const el = $(id);
      if (el) el.disabled = count === 0;
    });
  }

  function topLevelSelected() {
    const sorted = Array.from(selectedPaths).sort((a, b) => a.length - b.length);
    const out = [];
    for (const p of sorted) {
      if (!out.some(parent => p.startsWith(parent + '/'))) out.push(p);
    }
    return out;
  }

  function openBulkMoveModal() {
    const items = topLevelSelected();
    if (!items.length) return;
    bulkMoveTargetDir = ui().state?.cwd || '';
    $('bulkMoveTitle').textContent = `Move or Copy ${items.length} Item${items.length === 1 ? '' : 's'}`;
    $('bulkMoveLabel').textContent = `Choose destination folder for ${items.length} selected item${items.length === 1 ? '' : 's'}:`;
    renderBulkMovePicker();
    $('bulkMoveModal').showModal();
  }

  function renderBulkMovePicker() {
    const picker = $('bulkMovePicker');
    const st = ui().state;
    const chosen = topLevelSelected();
    const allDirs = ['', ...(st?.dirs || []).map(d => d.path).sort((a, b) => a.localeCompare(b))];
    picker.innerHTML = allDirs.map(dir => {
      const depth = dir ? dir.split('/').length : 0;
      const selected = dir === bulkMoveTargetDir ? 'selected' : '';
      const disabled = dir !== '' && chosen.some(src => dir === src || dir.startsWith(src + '/'));
      const label = dir ? baseOf(dir) : 'All Files (Root /)';
      const pad = 10 + depth * 16;
      const styleAttr = disabled
        ? `opacity:0.4;cursor:not-allowed;padding-left:${pad}px`
        : `padding-left:${pad}px`;
      return `<button type="button" class="picker-item ${selected}" data-pick-dir="${esc(dir)}" ${disabled ? 'disabled ' : ''}style="${styleAttr}">${materialIconForFolder(dir || 'root', false)}<span>${esc(label)}</span></button>`;
    }).join('');
  }

  async function runBulkTransfer(mode) {
    const items = topLevelSelected();
    const targetDir = bulkMoveTargetDir;
    $('bulkMoveModal').close();
    if (!items.length) return;

    const statusEl = $('statusLine');
    const existingSet = new Set([
      ...(ui().state?.files || []).map(f => f.path),
      ...(ui().state?.dirs || []).map(d => d.path)
    ]);

    let done = 0, failed = 0;
    for (let i = 0; i < items.length; i++) {
      const src = items[i];
      let dst = joinPath(targetDir, baseOf(src));
      if (mode === 'move' && dst === src) continue;
      if (mode === 'copy' && existingSet.has(dst)) {
        const name = baseOf(dst);
        const dot = name.lastIndexOf('.');
        const stem = dot > 0 ? name.slice(0, dot) : name;
        const ext = dot > 0 ? name.slice(dot) : '';
        let n = 1;
        while (existingSet.has(joinPath(targetDir, `${stem} (${n})${ext}`))) n++;
        dst = joinPath(targetDir, `${stem} (${n})${ext}`);
      }
      if (statusEl) statusEl.textContent = `${mode === 'move' ? 'Moving' : 'Copying'} ${i + 1} / ${items.length}…`;
      try {
        const endpoint = mode === 'move' ? '/api/rename' : '/api/copy';
        const body = mode === 'move' ? { oldPath: src, newPath: dst } : { srcPath: src, dstPath: dst };
        const res = await fetch(endpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body)
        });
        if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || `${mode} failed`);
        existingSet.add(dst);
        done++;
      } catch (err) {
        failed++;
        console.error(err);
      }
    }

    exitMultiSelect();
    await ui().loadVault?.();
    if (statusEl) {
      statusEl.textContent = failed > 0
        ? `${mode === 'move' ? 'Moved' : 'Copied'} ${done}, ${failed} failed`
        : `${mode === 'move' ? 'Moved' : 'Copied'} ${done} item${done === 1 ? '' : 's'}`;
    }
  }

  async function runBulkDownload() {
    const st = ui().state;
    const filesMap = new Set((st?.files || []).map(f => f.path));
    const downloadPaths = [];
    const seen = new Set();

    topLevelSelected().forEach(p => {
      if (filesMap.has(p)) {
        if (!seen.has(p)) { seen.add(p); downloadPaths.push(p); }
      } else {
        const prefix = p + '/';
        (st?.files || []).forEach(f => {
          if (f.path.startsWith(prefix) && !seen.has(f.path)) {
            seen.add(f.path);
            downloadPaths.push(f.path);
          }
        });
      }
    });

    if (downloadPaths.length === 0) {
      alert('No files found in the selected items to download.');
      return;
    }
    if (downloadPaths.length > 10 && !confirm(`Download ${downloadPaths.length} files?`)) return;

    const statusEl = $('statusLine');
    for (let i = 0; i < downloadPaths.length; i++) {
      const p = downloadPaths[i];
      if (statusEl) statusEl.textContent = `Downloading ${i + 1} / ${downloadPaths.length}: ${baseOf(p)}`;
      const a = document.createElement('a');
      a.href = `/api/download?path=${encodeURIComponent(p)}`;
      a.download = baseOf(p);
      document.body.appendChild(a);
      a.click();
      a.remove();
      if (i + 1 < downloadPaths.length) {
        await new Promise(r => setTimeout(r, 250));
      }
    }
    if (statusEl) statusEl.textContent = `Started download for ${downloadPaths.length} file${downloadPaths.length === 1 ? '' : 's'}`;
  }

  async function runBulkDelete() {
    const items = topLevelSelected();
    if (!items.length) return;
    if (!confirm(`Move ${items.length} selected item${items.length === 1 ? '' : 's'} to Trash?`)) return;

    const statusEl = $('statusLine');
    let deleted = 0, failed = 0;
    for (let i = 0; i < items.length; i++) {
      if (statusEl) statusEl.textContent = `Deleting ${i + 1} / ${items.length}…`;
      try {
        const res = await fetch(`/api/file?path=${encodeURIComponent(items[i])}`, { method: 'DELETE' });
        if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || 'Delete failed');
        deleted++;
      } catch (err) {
        failed++;
        console.error(err);
      }
    }

    exitMultiSelect();
    await ui().loadVault?.();
    if (statusEl) {
      statusEl.textContent = failed > 0
        ? `Moved ${deleted} to Trash, ${failed} failed`
        : `Moved ${deleted} item${deleted === 1 ? '' : 's'} to Trash`;
    }
  }

  // =========================================================================
  // 2. MAIN FILE AREA: MATERIAL ICONS + LINUX-STYLE INLINE FOLDER TREE
  // =========================================================================

  function replaceRowIcon(nameCell, svgMarkup) {
    const existing = nameCell.querySelector(':scope > svg.icon-folder, :scope > svg.icon-file, :scope > svg.ts-mat-icon');
    const tpl = document.createElement('template');
    tpl.innerHTML = svgMarkup;
    const nextSvg = tpl.content.firstElementChild;
    if (!nextSvg) return;
    if (existing) existing.replaceWith(nextSvg);
    else nameCell.insertBefore(nextSvg, nameCell.firstChild);
  }

  function folderHasAnyChild(dirPath) {
    const st = ui().state;
    if (!st) return false;
    const prefix = dirPath + '/';
    return (st.dirs || []).some(d => d.path.startsWith(prefix)) ||
      (st.files || []).some(f => f.path.startsWith(prefix));
  }

  function folderSummaryStats(dirPath) {
    const prefix = dirPath + '/';
    let count = 0, totalSize = 0;
    (ui().state?.files || []).forEach(f => {
      if (f.path.startsWith(prefix)) {
        count++;
        totalSize += f.size || 0;
      }
    });
    return { count, totalSize };
  }

  function getImmediateChildrenSorted(dirPath) {
    const st = ui().state;
    if (!st) return [];
    const dirs = (st.dirs || []).filter(d => parentOf(d.path) === dirPath).map(d => {
      const sum = folderSummaryStats(d.path);
      return { type: 'dir', name: baseOf(d.path), path: d.path, size: sum.totalSize, count: sum.count, modified: d.created_at, favorite: d.favorite };
    });
    const files = (st.files || []).filter(f => parentOf(f.path) === dirPath).map(f => ({
      type: 'file', name: baseOf(f.path), path: f.path, size: f.size, modified: f.synced_at, objectKey: f.object_key, favorite: f.favorite
    }));
    const cmp = (a, b) => {
      let res = 0;
      if (st.sortBy === 'size') res = (a.size || 0) - (b.size || 0);
      else if (st.sortBy === 'modified') res = new Date(a.modified || 0) - new Date(b.modified || 0);
      else res = a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' });
      return st.sortAsc ? res : -res;
    };
    return [...dirs.sort(cmp), ...files.sort(cmp)];
  }

  function buildNestedRowElement(item, depth) {
    const tr = document.createElement('tr');
    tr.setAttribute('draggable', 'true');
    tr.dataset.tsNested = '1';
    tr.dataset.type = item.type;
    tr.dataset.path = item.path;
    tr.dataset.fav = item.favorite ? '1' : '0';

    const isDir = item.type === 'dir';
    const hasKids = isDir && folderHasAnyChild(item.path);
    const isExp = hasKids && expandedMainDirs.has(item.path);
    const indentPx = depth * 22;

    const arrowHtml = isDir
      ? (hasKids
        ? `<button type="button" class="ts-main-arrow ${isExp ? 'expanded' : ''}" data-expand-main="${esc(item.path)}" title="${isExp ? 'Collapse folder' : 'Expand folder'}">${UI_ICONS.chevron}</button>`
        : '<span class="ts-main-spacer"></span>')
      : '<span class="ts-main-spacer"></span>';

    const icon = isDir ? materialIconForFolder(item.path, isExp) : materialIconForFile(item.path);
    const sizeLabel = isDir ? (item.count ? `${item.count} items · ${fmtBytes(item.size)}` : 'Empty') : fmtBytes(item.size);
    const objLabel = isDir ? 'folder' : (item.objectKey || '');
    const star = item.favorite ? UI_ICONS.starFilled : '';

    tr.innerHTML = `
      <td class="col-name">
        <div class="name-cell" style="padding-left:${indentPx}px">
          ${arrowHtml}
          ${icon}
          <span class="name-text" title="${esc(item.path)}">${esc(item.name)}</span>
          ${star}
        </div>
      </td>
      <td class="dim">${esc(sizeLabel)}</td>
      <td class="dim">${esc(fmtDate(item.modified))}</td>
      <td class="col-obj mono" title="${esc(objLabel)}">${esc(objLabel)}</td>
      <td class="col-act">
        <button class="dots-btn" data-menu-btn="1" title="Actions">${UI_ICONS.dots}</button>
      </td>
    `;
    return tr;
  }

  function enhanceListingRows() {
    const tbody = $('listingBody');
    if (!tbody) return;

    const st = ui().state;
    const ctxKey = st ? `${st.view}|${st.cwd}|${st.search}` : '';
    if (ctxKey !== lastContextKey) {
      lastContextKey = ctxKey;
      selectedPaths.clear();
      lastSelectedPath = null;
      expandedMainDirs.clear();
    }

    const allowTreeExpand = Boolean(st && st.view === 'files' && !(st.search || '').trim());

    // Disconnect observer around DOM mutations so nested row insertions never re-trigger loops.
    listingObserver?.disconnect();
    try {
      tbody.querySelectorAll('tr[data-ts-nested="1"]').forEach(el => el.remove());

      const parentRow = tbody.querySelector('tr[data-type="parent"] .name-cell');
      if (parentRow) {
        parentRow.querySelectorAll(':scope > .ts-main-spacer').forEach(el => el.remove());
        replaceRowIcon(parentRow, materialIconForFolder('..', true));
        if (allowTreeExpand) {
          const sp = document.createElement('span');
          sp.className = 'ts-main-spacer';
          parentRow.insertBefore(sp, parentRow.firstChild);
        }
      }

      const baseRows = Array.from(tbody.querySelectorAll('tr[data-type="dir"], tr[data-type="file"]'));
      const insertChildrenAfter = (anchorRow, dirPath, depth) => {
        const kids = getImmediateChildrenSorted(dirPath);
        let cursor = anchorRow;
        kids.forEach(item => {
          const rowEl = buildNestedRowElement(item, depth);
          cursor.parentNode.insertBefore(rowEl, cursor.nextSibling);
          cursor = rowEl;
          if (item.type === 'dir' && expandedMainDirs.has(item.path)) {
            cursor = insertChildrenAfter(cursor, item.path, depth + 1);
          }
        });
        return cursor;
      };

      baseRows.forEach(tr => {
        const nameCell = tr.querySelector('.name-cell');
        if (!nameCell) return;

        nameCell.querySelectorAll(':scope > .ts-main-arrow, :scope > .ts-main-spacer').forEach(el => el.remove());

        const isDir = tr.dataset.type === 'dir';
        const itemPath = tr.dataset.path || '';
        const isExp = allowTreeExpand && isDir && folderHasAnyChild(itemPath) && expandedMainDirs.has(itemPath);

        // Apply Material-style file or folder icon
        replaceRowIcon(nameCell, isDir ? materialIconForFolder(itemPath, isExp) : materialIconForFile(itemPath));

        if (!allowTreeExpand) return;

        if (isDir && folderHasAnyChild(itemPath)) {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = `ts-main-arrow ${isExp ? 'expanded' : ''}`;
          btn.dataset.expandMain = itemPath;
          btn.title = isExp ? 'Collapse folder' : 'Expand folder';
          btn.innerHTML = UI_ICONS.chevron;
          nameCell.insertBefore(btn, nameCell.firstChild);

          if (isExp) {
            insertChildrenAfter(tr, itemPath, 1);
          }
        } else {
          const sp = document.createElement('span');
          sp.className = 'ts-main-spacer';
          nameCell.insertBefore(sp, nameCell.firstChild);
        }
      });

      for (const p of Array.from(selectedPaths)) {
        if (!tbody.querySelector(`tr[data-path="${CSS.escape(p)}"]`)) {
          selectedPaths.delete(p);
        }
      }
    } finally {
      listingObserver?.observe(tbody, { childList: true });
    }

    syncSelectionDOM();
  }

  // =========================================================================
  // 3. SIDEBAR DIRECTORY TREE (FOLDERS ONLY, COLLAPSIBLE, MATERIAL ICONS)
  // =========================================================================

  function setupSidebarTree() {
    const treeWrap = $('folderTree');
    if (!treeWrap) return;

    treeWrap.addEventListener('click', e => {
      const arrow = e.target.closest('.ts-tree-arrow');
      if (!arrow) return;
      e.preventDefault();
      e.stopPropagation();
      const dirPath = arrow.dataset.toggleDir;
      if (expandedSidebarDirs.has(dirPath)) expandedSidebarDirs.delete(dirPath);
      else expandedSidebarDirs.add(dirPath);
      saveSidebarDirs();
      renderSidebarFolderTree();
    }, true);
  }

  function renderSidebarFolderTree() {
    const wrap = $('folderTree');
    const st = ui().state;
    if (!wrap || !st) return;

    if (st.view === 'files' && st.cwd) {
      let cur = parentOf(st.cwd);
      while (cur) {
        expandedSidebarDirs.add(cur);
        cur = parentOf(cur);
      }
    }

    const dirSet = new Set();
    (st.dirs || []).forEach(d => {
      if (!d.path) return;
      dirSet.add(d.path);
      let p = parentOf(d.path);
      while (p) { dirSet.add(p); p = parentOf(p); }
    });
    (st.files || []).forEach(f => {
      let p = parentOf(f.path);
      while (p) { dirSet.add(p); p = parentOf(p); }
    });

    treeObserver?.disconnect();
    try {
      if (dirSet.size === 0) {
        wrap.innerHTML = '<div class="tree-empty">No folders yet</div>';
        return;
      }

      const childDirs = new Map();
      Array.from(dirSet)
        .sort((a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' }))
        .forEach(d => {
          const p = parentOf(d);
          if (!childDirs.has(p)) childDirs.set(p, []);
          childDirs.get(p).push(d);
        });

      const htmlParts = [];
      function walkDir(dirPath, depth) {
        const subDirs = childDirs.get(dirPath) || [];
        const hasSubDirs = subDirs.length > 0;
        const isExpanded = hasSubDirs && expandedSidebarDirs.has(dirPath);
        const isActive = st.view === 'files' && st.cwd === dirPath;
        const indent = 4 + depth * 14;

        htmlParts.push(`
          <div class="ts-tree-row ${isActive ? 'active' : ''}" style="padding-left:${indent}px">
            ${hasSubDirs
              ? `<button type="button" class="ts-tree-arrow ${isExpanded ? 'expanded' : ''}" data-toggle-dir="${esc(dirPath)}" title="${isExpanded ? 'Collapse' : 'Expand'}">${UI_ICONS.chevron}</button>`
              : '<span class="ts-tree-spacer"></span>'}
            <button type="button" class="tree-item ${isActive ? 'active' : ''}" data-dir="${esc(dirPath)}" title="${esc(dirPath)}">
              ${materialIconForFolder(dirPath, isExpanded)}
              <span>${esc(baseOf(dirPath))}</span>
            </button>
          </div>
        `);

        if (isExpanded) {
          subDirs.forEach(sd => walkDir(sd, depth + 1));
        }
      }

      (childDirs.get('') || []).forEach(rootDir => walkDir(rootDir, 0));
      wrap.innerHTML = htmlParts.join('');
    } finally {
      treeObserver?.observe(wrap, { childList: true });
    }
  }

  // =========================================================================
  // 4. PHOTO & VIDEO PREVIEW CAROUSEL (AUTOPLAY + SAFE TEARDOWN)
  // =========================================================================

  function setupPreviewCarousel() {
    const modal = $('previewModal');
    const body = $('previewBody');
    if (!modal || !body || $('tsPreviewStage')) return;

    const stage = document.createElement('div');
    stage.id = 'tsPreviewStage';
    body.parentNode.insertBefore(stage, body);
    stage.appendChild(body);

    const prevBtn = document.createElement('button');
    prevBtn.type = 'button';
    prevBtn.id = 'tsPreviewPrevBtn';
    prevBtn.className = 'ts-nav-arrow';
    prevBtn.title = 'Previous photo/video (Left Arrow)';
    prevBtn.innerHTML = '&#8249;';

    const nextBtn = document.createElement('button');
    nextBtn.type = 'button';
    nextBtn.id = 'tsPreviewNextBtn';
    nextBtn.className = 'ts-nav-arrow';
    nextBtn.title = 'Next photo/video (Right Arrow)';
    nextBtn.innerHTML = '&#8250;';

    stage.appendChild(prevBtn);
    stage.appendChild(nextBtn);

    const btnGroup = modal.querySelector('.dlg-head .btn-group');
    if (btnGroup && !$('tsPreviewCounter')) {
      const counter = document.createElement('span');
      counter.id = 'tsPreviewCounter';
      btnGroup.insertBefore(counter, btnGroup.firstChild);
    }

    prevBtn.addEventListener('click', e => { e.stopPropagation(); stepPreview(-1); });
    nextBtn.addEventListener('click', e => { e.stopPropagation(); stepPreview(1); });

    document.addEventListener('keydown', e => {
      if (!modal.open || previewMediaList.length < 2) return;
      const tag = document.activeElement?.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
      if (e.key === 'ArrowLeft') {
        e.preventDefault();
        stepPreview(-1);
      } else if (e.key === 'ArrowRight') {
        e.preventDefault();
        stepPreview(1);
      }
    });

    modal.addEventListener('close', () => {
      previewRenderSeq++;
      teardownPreviewMedia(body);
      updatePreviewNavControls([]);
    });

    const refreshNav = () => {
      if (!modal.open) {
        updatePreviewNavControls([]);
        return;
      }
      syncPreviewMediaList($('previewTitle')?.textContent?.trim() || '');
    };
    new MutationObserver(refreshNav).observe(modal, { attributes: true, attributeFilter: ['open'] });
  }

  function teardownPreviewMedia(container) {
    if (!container) return;
    container.querySelectorAll('video, audio').forEach(el => {
      try {
        el.pause();
        el.autoplay = false;
      } catch (_) {}
    });
    container.replaceChildren();
  }

  function getOrderedMediaListFor(filePath) {
    const st = ui().state;
    if (!st || !Array.isArray(st.files)) return [];

    const sortFiles = list => {
      const cmp = (a, b) => {
        let res = 0;
        if (st.sortBy === 'size') res = (a.size || 0) - (b.size || 0);
        else if (st.sortBy === 'modified') res = new Date(a.synced_at || 0) - new Date(b.synced_at || 0);
        else res = baseOf(a.path).localeCompare(baseOf(b.path), undefined, { numeric: true, sensitivity: 'base' });
        return st.sortAsc ? res : -res;
      };
      return [...list].sort(cmp);
    };

    const q = (st.search || '').trim().toLowerCase();
    let pool = [];
    if (q) {
      pool = sortFiles(st.files.filter(f => f.path.toLowerCase().includes(q)));
    } else if (st.view === 'recent') {
      pool = [...st.files].sort((a, b) => new Date(b.synced_at) - new Date(a.synced_at));
    } else if (st.view === 'favorites') {
      pool = sortFiles(st.files.filter(f => f.favorite));
    } else {
      const dir = parentOf(filePath);
      pool = sortFiles(st.files.filter(f => parentOf(f.path) === dir));
    }

    return pool.filter(f => isMediaFile(f.path));
  }

  function syncPreviewMediaList(filePath) {
    if (!filePath || !isMediaFile(filePath)) {
      previewMediaList = [];
      previewMediaIndex = -1;
      updatePreviewNavControls([]);
      return;
    }
    previewMediaList = getOrderedMediaListFor(filePath);
    previewMediaIndex = previewMediaList.findIndex(f => f.path === filePath);
    updatePreviewNavControls(previewMediaList);
  }

  function updatePreviewNavControls(list) {
    const show = list.length > 1 && previewMediaIndex >= 0;
    $('tsPreviewPrevBtn')?.classList.toggle('visible', show);
    $('tsPreviewNextBtn')?.classList.toggle('visible', show);
    const counter = $('tsPreviewCounter');
    if (counter) {
      counter.classList.toggle('visible', show);
      if (show) counter.textContent = `${previewMediaIndex + 1} / ${list.length}`;
    }
  }

  function stepPreview(delta) {
    if (previewMediaList.length < 2 || previewMediaIndex < 0) return;
    const nextIdx = (previewMediaIndex + delta + previewMediaList.length) % previewMediaList.length;
    const nextFile = previewMediaList[nextIdx];
    if (nextFile) openMediaOrFilePreview(nextFile.path);
  }

  function openMediaOrFilePreview(filePath) {
    if (!filePath) return;
    const modal = $('previewModal');
    const body = $('previewBody');
    if (!modal || !body) return;

    const seq = ++previewRenderSeq;
    teardownPreviewMedia(body);

    const entry = (ui().state?.files || []).find(f => f.path === filePath);
    const enc = encodeURIComponent(filePath);
    const inlineUrl = `/api/download?path=${enc}&inline=1`;

    $('previewTitle').textContent = filePath;
    $('previewDownloadLink').href = `/api/download?path=${enc}`;
    $('previewMeta').innerHTML = entry
      ? `<span>Size: ${fmtBytes(entry.size)}</span><span>Object: ${esc(entry.object_key)}</span><span>Decrypted on the fly</span>`
      : '';
    if (!modal.open) modal.showModal();

    syncPreviewMediaList(filePath);

    requestAnimationFrame(() => {
      if (seq !== previewRenderSeq || !modal.open) return;

      const ext = extOf(filePath);
      if (IMAGE_EXTS.has(ext)) {
        const img = document.createElement('img');
        img.src = inlineUrl;
        img.alt = filePath;
        body.replaceChildren(img);
        return;
      }
      if (VIDEO_EXTS.has(ext)) {
        const video = document.createElement('video');
        video.controls = true;
        video.autoplay = true;
        video.playsInline = true;
        video.preload = 'auto';
        video.style.width = '100%';
        video.style.maxHeight = '64vh';
        video.style.background = '#000';
        video.src = inlineUrl;
        body.replaceChildren(video);
        const playPromise = video.play();
        if (playPromise && typeof playPromise.catch === 'function') {
          playPromise.catch(() => {});
        }
        return;
      }
      if (AUDIO_EXTS.has(ext)) {
        const audio = document.createElement('audio');
        audio.controls = true;
        audio.autoplay = true;
        audio.preload = 'auto';
        audio.style.width = '100%';
        audio.src = inlineUrl;
        body.replaceChildren(audio);
        const playPromise = audio.play();
        if (playPromise && typeof playPromise.catch === 'function') {
          playPromise.catch(() => {});
        }
        return;
      }
      if (ext === 'pdf') {
        const frame = document.createElement('iframe');
        frame.src = inlineUrl;
        frame.style.width = '100%';
        frame.style.height = '64vh';
        frame.style.border = 'none';
        body.replaceChildren(frame);
        return;
      }

      body.innerHTML = '<div class="dim">Decrypting...</div>';
      fetch(inlineUrl)
        .then(res => {
          if (!res.ok) throw new Error('Unable to preview file.');
          const ct = (res.headers.get('content-type') || '').toLowerCase();
          if (ct.startsWith('text/') || ct.includes('json') || ct.includes('xml') || ct.includes('javascript') || TEXT_EXTS.has(ext)) {
            return res.text().then(txt => ({ isText: true, txt }));
          }
          return { isText: false };
        })
        .then(r => {
          if (seq !== previewRenderSeq || !modal.open) return;
          if (r.isText) {
            const pre = document.createElement('pre');
            pre.textContent = r.txt;
            body.replaceChildren(pre);
          } else {
            body.innerHTML = '<div class="dim">Binary file — use Download above to save a decrypted copy.</div>';
          }
        })
        .catch(() => {
          if (seq === previewRenderSeq && modal.open) {
            body.innerHTML = '<div class="dim">Unable to preview file.</div>';
          }
        });
    });
  }

  // =========================================================================
  // INIT & OBSERVERS
  // =========================================================================

  function init() {
    injectStyles();
    setupTopBarAndMultiSelect();
    setupSidebarTree();
    setupPreviewCarousel();

    const tbody = $('listingBody');
    if (tbody) {
      listingObserver = new MutationObserver(enhanceListingRows);
      listingObserver.observe(tbody, { childList: true });
      enhanceListingRows();
    }

    const treeWrap = $('folderTree');
    if (treeWrap) {
      treeObserver = new MutationObserver(renderSidebarFolderTree);
      treeObserver.observe(treeWrap, { childList: true });
      renderSidebarFolderTree();
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
