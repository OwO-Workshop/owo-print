/* OwO Print — Embedded 4-Tab WebView Controller (Figma Page 06)
 * Strict-CSP compliant: DOM-only rendering, zero dynamic code evaluation, zero external network calls.
 * Routes all telemetry and safety-gated physical actions over /api/svc/print/*. */

(function initOwOPrintUI() {
  'use strict';

  const SPARK_CHARS = '▁▂▃▄▅▆▇█';
  const POLL_INTERVAL_MS = 5000;
  const TABS = ['live', 'plate', 'queue', 'ams'];

  const state = {
    activeTab: 'live',
    printers: [],
    selectedPrinterId: null,
    status: null,
    camera: null,
    slices: [],
    selectedSlice: null,
    preview: null,
    queue: null,
    ams: null,
    approvals: [],
    chamberLightOn: false,
    lastUpdatedMs: null,
    previewMode: false,
    loading: false,
  };

  function $(id) {
    return document.getElementById(id);
  }

  function clearNode(node) {
    while (node && node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function isSafeDataUrl(url, prefix) {
    if (typeof url !== 'string' || !url.startsWith(prefix)) {
      return false;
    }
    const payload = url.slice(prefix.length);
    return payload.length > 0 && payload.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(payload);
  }

  function parseSwatchRgb(raw) {
    if (typeof raw !== 'string') {
      return null;
    }
    const cleaned = raw.trim().replace(/^#/, '');
    if (!/^[0-9a-fA-F]{6}([0-9a-fA-F]{2})?$/.test(cleaned)) {
      return null;
    }
    const r = parseInt(cleaned.slice(0, 2), 16);
    const g = parseInt(cleaned.slice(2, 4), 16);
    const b = parseInt(cleaned.slice(4, 6), 16);
    return `rgb(${r}, ${g}, ${b})`;
  }

  function formatTemp(actual, target) {
    const a = typeof actual === 'number' && Number.isFinite(actual) ? `${Math.round(actual)}°` : '—';
    const t = typeof target === 'number' && Number.isFinite(target) ? `${Math.round(target)}°` : '—';
    return `${a} / ${t}`;
  }

  function formatDuration(secs) {
    if (typeof secs !== 'number' || !Number.isFinite(secs) || secs < 0) {
      return '—';
    }
    const total = Math.floor(secs);
    const h = Math.floor(total / 3600);
    const m = Math.floor((total % 3600) / 60);
    const s = total % 60;
    if (h > 0) {
      return `${h}h ${m}m`;
    }
    if (m > 0) {
      return `${m}m ${s}s`;
    }
    return `${s}s`;
  }

  function formatBytes(n) {
    if (typeof n !== 'number' || !Number.isFinite(n) || n < 0) {
      return '—';
    }
    if (n < 1024) {
      return `${n} B`;
    }
    if (n < 1024 * 1024) {
      return `${(n / 1024).toFixed(1)} KiB`;
    }
    return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
  }

  function formatSparkline(samples, key) {
    if (!Array.isArray(samples) || samples.length === 0) {
      return '—';
    }
    const vals = samples
      .map((s) => (s && typeof s[key] === 'number' && Number.isFinite(s[key]) ? s[key] : null))
      .filter((v) => v !== null);
    if (vals.length === 0) {
      return '—';
    }
    const min = Math.min(...vals);
    const max = Math.max(...vals);
    const span = max - min;
    const maxIdx = SPARK_CHARS.length - 1;
    return vals
      .map((v) => {
        if (span < 0.001) {
          return SPARK_CHARS[Math.floor(maxIdx / 2)];
        }
        const idx = Math.max(0, Math.min(maxIdx, Math.round(((v - min) / span) * maxIdx)));
        return SPARK_CHARS[idx];
      })
      .join('');
  }

  function pillClass(stateName) {
    const valid = ['idle', 'thinking', 'working', 'happy', 'alert', 'sleeping'];
    const kind = valid.includes(stateName) ? stateName : 'idle';
    return `owo-pill owo-pill--${kind}`;
  }

  function unwrapPayload(raw) {
    if (raw && typeof raw === 'object' && Array.isArray(raw.content) && raw.content[0] && typeof raw.content[0].text === 'string') {
      try {
        return JSON.parse(raw.content[0].text);
      } catch (_err) {
        return raw;
      }
    }
    return raw;
  }

  async function printRpc(action, args) {
    if (state.previewMode) {
      return previewRpc(action, args || {});
    }
    if (!window.OwOUI || typeof window.OwOUI.call !== 'function') {
      throw new Error('OwOUI runtime bridge unavailable');
    }
    const raw = await window.OwOUI.call(`/api/svc/print/${action}`, args || {});
    if (raw && raw.is_error === true) {
      const msg =
        Array.isArray(raw.content) && raw.content[0] && typeof raw.content[0].text === 'string'
          ? raw.content[0].text
          : `owo_print_${action} failed`;
      throw new Error(msg);
    }
    return unwrapPayload(raw);
  }

  function notify(msg, kind) {
    if (window.OwOUI && typeof window.OwOUI.toast === 'function') {
      window.OwOUI.toast(msg, kind || 'ok');
    }
  }

  function setActiveTab(tab) {
    const next = TABS.includes(tab) ? tab : 'live';
    state.activeTab = next;
    for (const id of TABS) {
      const btn = $(`tab-${id}`);
      const panel = $(`panel-${id}`);
      const active = id === next;
      if (btn) {
        btn.classList.toggle('is-active', active);
        btn.setAttribute('aria-selected', active ? 'true' : 'false');
      }
      if (panel) {
        panel.hidden = !active;
      }
    }
  }

  function renderPrinters() {
    const select = $('print-printer-select');
    if (!select) {
      return;
    }
    clearNode(select);
    if (state.printers.length === 0) {
      const opt = el('option', '', 'No printers');
      opt.value = '';
      select.appendChild(opt);
      select.disabled = true;
      return;
    }
    select.disabled = false;
    for (const p of state.printers) {
      const label = p.model ? `${p.id} (${p.model})` : p.id;
      const opt = el('option', '', label);
      opt.value = p.id;
      if (p.id === state.selectedPrinterId) {
        opt.selected = true;
      }
      select.appendChild(opt);
    }
  }

  function renderAlerts() {
    const host = $('print-alerts');
    if (!host) {
      return;
    }
    clearNode(host);
    const banners = state.status && Array.isArray(state.status.alert_banners) ? state.status.alert_banners : [];
    if (banners.length === 0) {
      host.hidden = true;
      return;
    }
    host.hidden = false;
    for (const b of banners) {
      const kind = b.severity === 'critical' ? 'owo-banner--error' : 'owo-banner--warn';
      const box = el('div', `owo-banner ${kind}`);
      const copy = el('div', 'owo-stack');
      copy.appendChild(el('strong', '', b.title || 'Printer alert'));
      copy.appendChild(el('span', '', b.message || ''));
      box.appendChild(copy);
      host.appendChild(box);
    }
  }

  function renderLiveTab() {
    const st = state.status;
    const pillState = (st && st.status_pill) || 'sleeping';
    for (const id of ['print-status-pill', 'print-topbar-pill', 'live-job-state']) {
      const node = $(id);
      if (node) {
        node.className = pillClass(pillState);
        node.textContent = pillState;
      }
    }

    const camImg = $('print-camera-img');
    const camEmpty = $('print-camera-empty');
    const camMeta = $('camera-meta');
    const frameUrl = state.camera && state.camera.data_url;
    if (camImg && camEmpty) {
      if (isSafeDataUrl(frameUrl, 'data:image/jpeg;base64,') || isSafeDataUrl(frameUrl, 'data:image/png;base64,')) {
        camImg.setAttribute('src', frameUrl);
        camImg.hidden = false;
        camEmpty.hidden = true;
        if (camMeta) {
          camMeta.textContent = state.selectedPrinterId ? `${state.selectedPrinterId} · live` : 'live';
        }
      } else {
        camImg.hidden = true;
        camEmpty.hidden = false;
        if (camMeta) {
          camMeta.textContent = 'offline';
        }
      }
    }

    const pct = st && typeof st.progress_percent === 'number' ? Math.max(0, Math.min(100, Math.round(st.progress_percent))) : 0;
    const jobName = (st && (st.subtask_name || st.gcode_file)) || 'No active print';
    const layerCur = st && typeof st.layer_num === 'number' ? st.layer_num : null;
    const layerTot = st && typeof st.total_layer_num === 'number' ? st.total_layer_num : null;
    const remMins = st && typeof st.remaining_time_mins === 'number' ? st.remaining_time_mins : null;

    const nameEl = $('live-job-name');
    if (nameEl) {
      nameEl.textContent = jobName;
    }
    const pctEl = $('live-job-percent');
    if (pctEl) {
      pctEl.textContent = `${pct}%`;
    }
    const bar = $('live-progress-bar');
    const fill = $('live-progress-fill');
    if (bar && fill) {
      bar.setAttribute('aria-valuenow', String(pct));
      fill.style.width = `${pct}%`;
    }
    const layerEl = $('live-job-layer');
    if (layerEl) {
      layerEl.textContent = layerCur !== null && layerTot !== null ? `${layerCur} / ${layerTot}` : '—';
    }
    const etaEl = $('live-job-eta');
    if (etaEl) {
      etaEl.textContent = remMins !== null ? formatDuration(remMins * 60) : '—';
    }
    const speedEl = $('live-job-speed');
    if (speedEl) {
      speedEl.textContent = (st && st.speed_profile) || 'standard';
    }

    const nozzles = st && Array.isArray(st.nozzles) ? st.nozzles : [];
    const activeNozzle = nozzles.find((n) => n && n.is_active) || nozzles[0] || null;
    const history = st && Array.isArray(st.thermal_history) ? st.thermal_history : [];

    const nozEl = $('thermal-nozzle');
    if (nozEl) {
      nozEl.textContent = activeNozzle ? formatTemp(activeNozzle.temp_c, activeNozzle.target_temp_c) : '— / —';
    }
    const bedEl = $('thermal-bed');
    if (bedEl) {
      bedEl.textContent = st ? formatTemp(st.bed_temp_c, st.bed_target_temp_c) : '— / —';
    }
    const chEl = $('thermal-chamber');
    if (chEl) {
      chEl.textContent = st ? formatTemp(st.chamber_temp_c, st.chamber_target_temp_c) : '— / —';
    }

    const nozSpark = $('thermal-nozzle-spark');
    if (nozSpark) {
      nozSpark.textContent = formatSparkline(history, 'nozzle_c');
    }
    const bedSpark = $('thermal-bed-spark');
    if (bedSpark) {
      bedSpark.textContent = formatSparkline(history, 'bed_c');
    }
    const chSpark = $('thermal-chamber-spark');
    if (chSpark) {
      chSpark.textContent = formatSparkline(history, 'chamber_c');
    }

    // Sync bottom bar controls from telemetry.
    const speedSelect = $('select-speed-profile');
    if (speedSelect && st && typeof st.speed_profile === 'string') {
      speedSelect.value = st.speed_profile;
    }
    const lightBtn = $('btn-chamber-light');
    if (lightBtn) {
      const lightOn = Boolean(st && st.lights && st.lights.chamber_light === 'on');
      state.chamberLightOn = lightOn;
      lightBtn.setAttribute('aria-pressed', lightOn ? 'true' : 'false');
      lightBtn.textContent = lightOn ? 'Chamber Light: On' : 'Chamber Light: Off';
    }
  }

  function renderPlateTab() {
    const pv = state.preview;
    const plate = pv && pv.plate ? pv.plate : null;
    const img = $('plate-preview-img');
    const empty = $('plate-preview-empty');

    if (img && empty) {
      if (pv && isSafeDataUrl(pv.thumbnail, 'data:image/png;base64,')) {
        img.setAttribute('src', pv.thumbnail);
        img.hidden = false;
        empty.hidden = true;
      } else {
        img.hidden = true;
        empty.hidden = false;
      }
    }

    const bedType = $('plate-bed-type');
    if (bedType) {
      bedType.textContent = (pv && pv.bed_type) || '—';
    }
    const badge = $('plate-index-badge');
    if (badge) {
      badge.textContent = plate ? `Plate ${plate.index} / ${pv.plate_count || 1}` : 'Plate —';
    }
    const sha = $('plate-sha-prefix');
    if (sha) {
      sha.textContent = pv && pv.sha256_prefix ? `sha256:${pv.sha256_prefix}` : '—';
    }
    const fileEl = $('plate-file-name');
    if (fileEl) {
      fileEl.textContent = (pv && pv.file) || '—';
    }
    const objEl = $('plate-objects');
    if (objEl) {
      objEl.textContent = plate ? `${plate.object_count || 0} object(s) · 100% scale` : '—';
    }
    const layersEl = $('plate-layers');
    if (layersEl) {
      layersEl.textContent = plate && plate.layer_count != null ? String(plate.layer_count) : '—';
    }
    const etaEl = $('plate-eta');
    if (etaEl) {
      etaEl.textContent = plate ? formatDuration(plate.prediction_secs) : '—';
    }
    const wtEl = $('plate-weight');
    if (wtEl) {
      wtEl.textContent = plate && typeof plate.weight_grams === 'number' ? `${plate.weight_grams.toFixed(1)} g` : '—';
    }
    const tempsEl = $('plate-temps');
    if (tempsEl) {
      if (plate && (plate.gcode_nozzle_temp_c != null || plate.gcode_bed_temp_c != null)) {
        const n = plate.gcode_nozzle_temp_c != null ? `${Math.round(plate.gcode_nozzle_temp_c)}°C` : '—';
        const b = plate.gcode_bed_temp_c != null ? `${Math.round(plate.gcode_bed_temp_c)}°C` : '—';
        tempsEl.textContent = `${n} / ${b}`;
      } else {
        tempsEl.textContent = '—';
      }
    }

    const chipsHost = $('plate-filaments');
    if (chipsHost) {
      clearNode(chipsHost);
      const filaments = plate && Array.isArray(plate.filaments) ? plate.filaments : [];
      for (const f of filaments) {
        const chip = el('span', 'owo-print-chip');
        const sw = el('span', 'owo-print-swatch');
        const rgb = parseSwatchRgb(f.color);
        if (rgb) {
          sw.style.backgroundColor = rgb;
        }
        chip.appendChild(sw);
        const grams = typeof f.used_g === 'number' ? ` · ${f.used_g.toFixed(1)}g` : '';
        chip.appendChild(el('span', 'owo-mono', `${f.type || 'Filament'}${grams}`));
        chipsHost.appendChild(chip);
      }
    }

    const warnHost = $('plate-warnings');
    if (warnHost) {
      clearNode(warnHost);
      const warnings = pv && Array.isArray(pv.warnings) ? pv.warnings : [];
      warnHost.hidden = warnings.length === 0;
      for (const w of warnings) {
        warnHost.appendChild(el('div', 'owo-banner owo-banner--warn', w));
      }
    }

    const countEl = $('slices-count');
    if (countEl) {
      countEl.textContent = `${state.slices.length} file${state.slices.length === 1 ? '' : 's'}`;
    }
    const listHost = $('slices-list');
    if (listHost) {
      clearNode(listHost);
      if (state.slices.length === 0) {
        listHost.appendChild(el('p', 'owo-muted', 'No sliced .gcode.3mf files found in slices/.'));
      } else {
        for (const item of state.slices) {
          const row = el('button', 'owo-print-slice-row');
          row.type = 'button';
          if (item.name === state.selectedSlice) {
            row.classList.add('is-active');
          }
          row.appendChild(el('span', 'owo-mono', item.name));
          row.appendChild(el('span', 'owo-mono owo-muted', formatBytes(item.size_bytes)));
          row.addEventListener('click', () => {
            void loadPlatePreview(item.name);
          });
          listHost.appendChild(row);
        }
      }
    }
  }

  function plateStateInfo(rawPlate) {
    if (!rawPlate) {
      return { label: 'ready', locked: false, pill: 'happy' };
    }
    if (typeof rawPlate === 'string') {
      const lower = rawPlate.toLowerCase();
      return {
        label: lower.replace(/_/g, ' '),
        locked: lower !== 'ready',
        pill: lower === 'ready' ? 'happy' : 'working',
      };
    }
    if (typeof rawPlate === 'object') {
      const keys = Object.keys(rawPlate);
      const tag = (rawPlate.state || keys[0] || 'needs_clearing').toLowerCase();
      const ready = tag === 'ready';
      return {
        label: tag.replace(/_/g, ' '),
        locked: !ready,
        pill: ready ? 'happy' : tag === 'printing' ? 'working' : 'alert',
      };
    }
    return { label: 'needs clearing', locked: true, pill: 'alert' };
  }

  function renderQueueTab() {
    const q = state.queue;
    const pid = state.selectedPrinterId;
    const rawPlate = q && q.plates && pid ? q.plates[pid] : null;
    const info = plateStateInfo(rawPlate);

    const gateCard = $('plate-gate-card');
    if (gateCard) {
      gateCard.classList.toggle('is-locked', info.locked);
    }
    const pill = $('plate-readiness-pill');
    if (pill) {
      pill.className = pillClass(info.pill);
      pill.textContent = info.label;
    }
    const msg = $('plate-gate-message');
    if (msg) {
      msg.textContent = info.locked
        ? `Build plate on ${pid || 'printer'} is ${info.label}. Visually inspect the bed and confirm Plate Cleared before starting the next queued job.`
        : `Build plate on ${pid || 'printer'} is ready for the next queued print.`;
    }

    const jobs = q && Array.isArray(q.jobs) ? q.jobs : [];
    const printerJobs = pid ? jobs.filter((j) => !j.printer_id || j.printer_id === pid) : jobs;

    const confirmBtn = $('btn-confirm-plate-cleared');
    if (confirmBtn) {
      confirmBtn.disabled = !pid || !info.locked;
    }
    const startBtn = $('btn-queue-start-next');
    if (startBtn) {
      startBtn.disabled = !pid || info.locked || printerJobs.length === 0;
    }

    const countEl = $('queue-count');
    if (countEl) {
      countEl.textContent = `${printerJobs.length} job${printerJobs.length === 1 ? '' : 's'}`;
    }

    const listBody = $('queue-list-body');
    if (listBody) {
      clearNode(listBody);
      if (printerJobs.length === 0) {
        const empty = el('div', 'owo-empty');
        empty.appendChild(el('div', 'owo-empty-title', 'Print queue is empty'));
        empty.appendChild(el('p', 'owo-empty-desc', 'Queue sliced jobs via owo_print_queue_add; queued jobs wait for the Plate-Cleared gate before starting.'));
        listBody.appendChild(empty);
      } else {
        printerJobs.forEach((job, idx) => {
          const row = el('div', 'owo-print-queue-row');
          const left = el('div', 'owo-print-queue-info');
          left.appendChild(el('span', 'owo-mono owo-print-queue-pos', `#${job.position || idx + 1}`));
          const meta = el('div', 'owo-print-queue-meta');
          meta.appendChild(el('strong', '', job.title || job.id));
          const sub = `${job.printer_id || pid || ''} · ${formatBytes(job.size_bytes)} · ${(job.sha256_hex || '').slice(0, 10)}`;
          meta.appendChild(el('span', 'owo-mono owo-muted', sub));
          left.appendChild(meta);
          row.appendChild(left);

          const actions = el('div', 'owo-row');
          const upBtn = el('button', 'owo-btn owo-btn-sm', 'Up');
          upBtn.type = 'button';
          upBtn.disabled = idx === 0;
          upBtn.addEventListener('click', () => {
            void runQueueMutation('queue_reorder', { job_id: job.id, position: Math.max(1, (job.position || idx + 1) - 1) }, 'Moved job up');
          });

          const downBtn = el('button', 'owo-btn owo-btn-sm', 'Down');
          downBtn.type = 'button';
          downBtn.disabled = idx === printerJobs.length - 1;
          downBtn.addEventListener('click', () => {
            void runQueueMutation('queue_reorder', { job_id: job.id, position: (job.position || idx + 1) + 1 }, 'Moved job down');
          });

          const rmBtn = el('button', 'owo-btn owo-btn-sm owo-btn-danger', 'Remove');
          rmBtn.type = 'button';
          rmBtn.addEventListener('click', () => {
            void runQueueMutation('queue_remove', { job_id: job.id }, `Removed ${job.title || job.id}`);
          });

          actions.appendChild(upBtn);
          actions.appendChild(downBtn);
          actions.appendChild(rmBtn);
          row.appendChild(actions);
          listBody.appendChild(row);
        });
      }
    }

    const pendingApprovals = state.approvals.filter((a) => a && a.status === 'pending');
    const apprCard = $('queue-approvals-card');
    const apprBody = $('queue-approvals-body');
    if (apprCard && apprBody) {
      clearNode(apprBody);
      apprCard.hidden = pendingApprovals.length === 0;
      for (const card of pendingApprovals) {
        const banner = el('div', 'owo-banner owo-banner--warn');
        const infoBox = el('div', 'owo-stack');
        infoBox.appendChild(el('strong', '', card.summary || card.tool));
        infoBox.appendChild(el('span', 'owo-mono owo-muted', `${card.approval_id} · ${card.remaining_secs || 0}s TTL`));
        banner.appendChild(infoBox);
        apprBody.appendChild(banner);
      }
    }
  }

  function renderTrayTile(tray, label) {
    const tile = el('div', 'owo-print-tray');
    const head = el('div', 'owo-print-tray-head');
    head.appendChild(el('span', 'owo-mono owo-muted', label));
    const sw = el('span', 'owo-print-swatch');
    const rgb = parseSwatchRgb(tray && tray.color_rgba);
    if (rgb) {
      sw.style.backgroundColor = rgb;
    }
    head.appendChild(sw);
    tile.appendChild(head);

    const material = (tray && tray.material) || 'Empty';
    tile.appendChild(el('strong', '', material));

    const pct = tray && typeof tray.remain_percent === 'number' ? Math.max(0, Math.min(100, tray.remain_percent)) : 0;
    const bar = el('div', 'owo-print-spool-bar');
    const fill = el('div', 'owo-print-spool-fill');
    fill.style.width = `${pct}%`;
    bar.appendChild(fill);
    tile.appendChild(bar);

    const meta = tray && tray.material
      ? `${pct}% · ${tray.nozzle_temp_min_c || '—'}–${tray.nozzle_temp_max_c || '—'}°C`
      : 'Unloaded';
    tile.appendChild(el('span', 'owo-mono owo-muted', meta));
    return tile;
  }

  function renderAmsTab() {
    const amsData = state.ams;
    const unitsHost = $('ams-units-grid');
    if (unitsHost) {
      clearNode(unitsHost);
      const units = amsData && Array.isArray(amsData.ams_units) ? amsData.ams_units : [];
      if (units.length === 0) {
        const empty = el('div', 'owo-empty');
        empty.appendChild(el('div', 'owo-empty-title', 'No AMS units reported'));
        empty.appendChild(el('p', 'owo-empty-desc', 'AMS filament trays will appear here when telemetry is received from the printer.'));
        unitsHost.appendChild(empty);
      } else {
        for (const unit of units) {
          const card = el('article', 'owo-card');
          const header = el('div', 'owo-card-header');
          header.appendChild(el('h2', '', `AMS ${unit.id}`));
          const metaParts = [];
          if (unit.humidity_level != null) {
            metaParts.push(`Humidity L${unit.humidity_level}`);
          }
          if (typeof unit.temp_c === 'number') {
            metaParts.push(`${unit.temp_c.toFixed(1)}°C`);
          }
          header.appendChild(el('span', 'owo-mono owo-muted', metaParts.join(' · ') || 'Connected'));
          card.appendChild(header);

          const body = el('div', 'owo-card-body');
          const grid = el('div', 'owo-print-tray-grid');
          const trays = Array.isArray(unit.trays) ? unit.trays : [];
          for (let i = 0; i < 4; i += 1) {
            const tray = trays.find((t) => t && t.id === i) || trays[i] || null;
            grid.appendChild(renderTrayTile(tray, `Slot ${i + 1}`));
          }
          body.appendChild(grid);
          card.appendChild(body);
          unitsHost.appendChild(card);
        }
      }
    }

    const extBody = $('external-spool-body');
    if (extBody) {
      clearNode(extBody);
      const vt = amsData && amsData.vt_tray ? amsData.vt_tray : null;
      if (vt && vt.material) {
        extBody.appendChild(renderTrayTile(vt, 'External'));
      } else {
        extBody.appendChild(el('p', 'owo-muted', 'No external spool loaded.'));
      }
    }

    const vortekBadge = $('vortek-extruder-badge');
    if (vortekBadge) {
      const extIdx = amsData && amsData.active_extruder != null ? `Extruder ${amsData.active_extruder}` : 'Single nozzle';
      vortekBadge.textContent = extIdx;
    }
    const vortekBody = $('vortek-rack-body');
    if (vortekBody) {
      clearNode(vortekBody);
      const slots = amsData && amsData.vortek && Array.isArray(amsData.vortek.slots) ? amsData.vortek.slots : [];
      if (slots.length === 0) {
        vortekBody.appendChild(el('p', 'owo-muted', 'No Vortek toolchanger rack detected.'));
      } else {
        const list = el('dl', 'owo-kv-list');
        for (const s of slots) {
          const row = el('div', 'owo-kv-row');
          row.appendChild(el('dt', 'owo-kv-key', `Slot ${s.slot_id != null ? s.slot_id : '?'}`));
          const desc = `${s.nozzle_diameter_mm || '?'} mm · ${s.state || 'docked'}`;
          row.appendChild(el('dd', 'owo-kv-val', desc));
          list.appendChild(row);
        }
        vortekBody.appendChild(list);
      }
    }
  }

  function renderFooterTimestamp() {
    const node = $('print-last-updated');
    if (!node) {
      return;
    }
    if (!state.lastUpdatedMs) {
      node.textContent = 'Last updated —';
      return;
    }
    const d = new Date(state.lastUpdatedMs);
    const hh = String(d.getHours()).padStart(2, '0');
    const mm = String(d.getMinutes()).padStart(2, '0');
    const ss = String(d.getSeconds()).padStart(2, '0');
    node.textContent = `Last updated ${hh}:${mm}:${ss}`;
  }

  function renderAll() {
    renderPrinters();
    renderAlerts();
    renderLiveTab();
    renderPlateTab();
    renderQueueTab();
    renderAmsTab();
    renderFooterTimestamp();
  }

  async function loadPlatePreview(sliceName) {
    if (!sliceName) {
      return;
    }
    state.selectedSlice = sliceName;
    try {
      const args = { slice_name: sliceName };
      if (state.selectedPrinterId) {
        args.printer_id = state.selectedPrinterId;
      }
      state.preview = await printRpc('get_plate_preview', args);
    } catch (err) {
      notify(err.message, 'error');
    }
    renderPlateTab();
  }

  async function refreshCameraOnly() {
    if (!state.selectedPrinterId) {
      return;
    }
    try {
      state.camera = await printRpc('get_camera_frame', { printer_id: state.selectedPrinterId });
      state.lastUpdatedMs = Date.now();
      renderLiveTab();
      renderFooterTimestamp();
    } catch (err) {
      notify(err.message, 'error');
    }
  }

  async function refreshAll() {
    if (state.loading) {
      return;
    }
    state.loading = true;
    try {
      const fleet = await printRpc('list_printers', {});
      state.printers = fleet && Array.isArray(fleet.printers) ? fleet.printers : [];
      if (!state.selectedPrinterId || !state.printers.some((p) => p.id === state.selectedPrinterId)) {
        const def = state.printers.find((p) => p.default === true);
        state.selectedPrinterId = def ? def.id : state.printers[0] ? state.printers[0].id : null;
      }

      const pid = state.selectedPrinterId;
      const calls = [
        ['slices', printRpc('list_slices', {})],
        ['queue', printRpc('queue_list', pid ? { printer_id: pid } : {})],
        ['approvals', printRpc('list_approvals', {})],
      ];
      if (pid) {
        calls.push(['status', printRpc('get_status', { printer_id: pid })]);
        calls.push(['camera', printRpc('get_camera_frame', { printer_id: pid })]);
        calls.push(['ams', printRpc('get_ams_vortek', { printer_id: pid })]);
      }

      const settled = await Promise.allSettled(calls.map(([, p]) => p));
      calls.forEach(([key], idx) => {
        const res = settled[idx];
        if (res.status !== 'fulfilled') {
          return;
        }
        if (key === 'slices') {
          state.slices = res.value && Array.isArray(res.value.slices) ? res.value.slices : [];
        } else if (key === 'approvals') {
          state.approvals = res.value && Array.isArray(res.value.approvals) ? res.value.approvals : [];
        } else {
          state[key] = res.value;
        }
      });

      if (!state.selectedSlice && state.slices.length > 0) {
        await loadPlatePreview(state.slices[0].name);
      }

      state.lastUpdatedMs = Date.now();
    } catch (_err) {
      // Offline or daemon stopped: keep calm empty state without crashing.
    } finally {
      state.loading = false;
      renderAll();
    }
  }

  async function runHardwareAction(action, args, label) {
    if (!state.selectedPrinterId) {
      notify('Select a printer first', 'warn');
      return;
    }
    try {
      const res = await printRpc(action, Object.assign({ printer_id: state.selectedPrinterId }, args || {}));
      const suffix = res && res.approval_id ? ` (approval ${res.approval_id})` : '';
      notify(`${label}${suffix}`, 'ok');
      await refreshAll();
    } catch (err) {
      notify(err.message, 'error');
    }
  }

  async function runQueueMutation(action, args, label) {
    try {
      const res = await printRpc(action, args || {});
      const suffix = res && res.approval_id ? ` (approval ${res.approval_id})` : '';
      notify(`${label}${suffix}`, 'ok');
      await refreshAll();
    } catch (err) {
      notify(err.message, 'error');
    }
  }

  function previewRpc(action, args) {
    const pid = args.printer_id || 'h2c-desk';
    if (action === 'list_printers') {
      return Promise.resolve({
        printers: [
          { id: 'h2c-desk', model: 'H2C', default: true },
          { id: 'x1c-shop', model: 'X1C', default: false },
        ],
      });
    }
    if (action === 'get_status') {
      return Promise.resolve({
        status_pill: 'working',
        subtask_name: 'cable_clip_v4.gcode.3mf',
        progress_percent: 64,
        layer_num: 115,
        total_layer_num: 180,
        remaining_time_mins: 42,
        speed_profile: 'standard',
        nozzles: [{ index: 0, is_active: true, temp_c: 220.4, target_temp_c: 220 }],
        bed_temp_c: 60.1,
        bed_target_temp_c: 60,
        chamber_temp_c: 34.5,
        chamber_target_temp_c: 35,
        lights: { chamber_light: state.chamberLightOn ? 'on' : 'off' },
        thermal_history: [
          { nozzle_c: 218.0, bed_c: 59.5, chamber_c: 33.2 },
          { nozzle_c: 219.4, bed_c: 59.8, chamber_c: 33.8 },
          { nozzle_c: 220.1, bed_c: 60.0, chamber_c: 34.1 },
          { nozzle_c: 220.4, bed_c: 60.1, chamber_c: 34.5 },
        ],
        alert_banners: [],
      });
    }
    if (action === 'get_camera_frame') {
      return Promise.resolve({ printer_id: pid, content_type: 'image/jpeg', data_url: null });
    }
    if (action === 'list_slices') {
      return Promise.resolve({
        slices: [
          { name: 'cable_clip_v4.gcode.3mf', size_bytes: 1843200 },
          { name: 'enclosure_hinge_set.gcode.3mf', size_bytes: 3294120 },
        ],
      });
    }
    if (action === 'get_plate_preview') {
      return Promise.resolve({
        file: args.slice_name || 'cable_clip_v4.gcode.3mf',
        sha256_prefix: 'a4f9c210e8b3',
        bed_type: 'Textured PEI Plate',
        plate_count: 1,
        plate: {
          index: 1,
          layer_count: 180,
          prediction_secs: 6420,
          weight_grams: 48.6,
          object_count: 4,
          gcode_nozzle_temp_c: 220,
          gcode_bed_temp_c: 60,
          filaments: [
            { id: 1, type: 'PLA', color: 'C8A86BFF', used_g: 36.2 },
            { id: 2, type: 'PETG', color: '2F3542FF', used_g: 12.4 },
          ],
        },
        thumbnail: null,
        warnings: [],
      });
    }
    if (action === 'queue_list') {
      return Promise.resolve({
        plates: { [pid]: 'needs_clearing' },
        jobs: [
          { id: 'job-1', position: 1, printer_id: pid, title: 'enclosure_hinge_set.gcode.3mf', size_bytes: 3294120, sha256_hex: '9bc1028ef412' },
          { id: 'job-2', position: 2, printer_id: pid, title: 'spool_holder_bracket.gcode.3mf', size_bytes: 1411008, sha256_hex: '44d819ae7701' },
        ],
      });
    }
    if (action === 'get_ams_vortek') {
      return Promise.resolve({
        printer_id: pid,
        active_extruder: 0,
        ams_units: [
          {
            id: 0,
            humidity_level: 2,
            temp_c: 26.4,
            trays: [
              { id: 0, material: 'PLA', color_rgba: 'C8A86BFF', remain_percent: 82, nozzle_temp_min_c: 190, nozzle_temp_max_c: 230 },
              { id: 1, material: 'PETG', color_rgba: '2F3542FF', remain_percent: 54, nozzle_temp_min_c: 230, nozzle_temp_max_c: 260 },
              { id: 2, material: 'PLA', color_rgba: 'ECEAE4FF', remain_percent: 91, nozzle_temp_min_c: 190, nozzle_temp_max_c: 230 },
              { id: 3, material: 'ABS', color_rgba: 'FF6A5CFF', remain_percent: 28, nozzle_temp_min_c: 240, nozzle_temp_max_c: 270 },
            ],
          },
        ],
        vt_tray: { id: 254, material: 'TPU', color_rgba: '56D364FF', remain_percent: 65, nozzle_temp_min_c: 210, nozzle_temp_max_c: 235 },
        vortek: {
          slots: [
            { slot_id: 1, nozzle_diameter_mm: 0.4, state: 'active' },
            { slot_id: 2, nozzle_diameter_mm: 0.6, state: 'docked' },
          ],
        },
      });
    }
    if (action === 'list_approvals') {
      return Promise.resolve({ approvals: [] });
    }
    return Promise.resolve({ status: 'staged', approval_id: 'apr-preview' });
  }

  function wireEvents() {
    for (const tab of TABS) {
      const btn = $(`tab-${tab}`);
      if (btn) {
        btn.addEventListener('click', () => setActiveTab(tab));
      }
    }

    const printerSelect = $('print-printer-select');
    if (printerSelect) {
      printerSelect.addEventListener('change', () => {
        state.selectedPrinterId = printerSelect.value || null;
        void refreshAll();
      });
    }

    const refreshTop = $('btn-refresh-top');
    if (refreshTop) {
      refreshTop.addEventListener('click', () => {
        void refreshAll();
      });
    }

    const refreshCam = $('btn-refresh-camera');
    if (refreshCam) {
      refreshCam.addEventListener('click', () => {
        void refreshCameraOnly();
      });
    }

    const pauseBtn = $('btn-pause');
    if (pauseBtn) {
      pauseBtn.addEventListener('click', () => {
        void runHardwareAction('pause_print', {}, 'Pause requested');
      });
    }

    const resumeBtn = $('btn-resume');
    if (resumeBtn) {
      resumeBtn.addEventListener('click', () => {
        void runHardwareAction('resume_print', {}, 'Resume requested');
      });
    }

    const stopBtn = $('btn-stop');
    if (stopBtn) {
      stopBtn.addEventListener('click', () => {
        void runHardwareAction('stop_print', {}, 'Stop requested');
      });
    }

    const speedSelect = $('select-speed-profile');
    if (speedSelect) {
      speedSelect.addEventListener('change', () => {
        void runHardwareAction('set_speed_profile', { profile: speedSelect.value }, `Speed set to ${speedSelect.value}`);
      });
    }

    const lightBtn = $('btn-chamber-light');
    if (lightBtn) {
      lightBtn.addEventListener('click', () => {
        const nextMode = state.chamberLightOn ? 'off' : 'on';
        void runHardwareAction('set_chamber_light', { mode: nextMode }, `Chamber light ${nextMode}`);
      });
    }

    const plateClearBtn = $('btn-confirm-plate-cleared');
    if (plateClearBtn) {
      plateClearBtn.addEventListener('click', () => {
        if (!state.selectedPrinterId) {
          return;
        }
        void runQueueMutation(
          'queue_confirm_plate_cleared',
          { printer_id: state.selectedPrinterId },
          'Plate-Cleared gate staged'
        );
      });
    }

    const startNextBtn = $('btn-queue-start-next');
    if (startNextBtn) {
      startNextBtn.addEventListener('click', () => {
        if (!state.selectedPrinterId) {
          return;
        }
        void runQueueMutation(
          'queue_start_next',
          { printer_id: state.selectedPrinterId },
          'Next queued job staged'
        );
      });
    }

    const monitorBtn = $('btn-open-monitor');
    if (monitorBtn) {
      monitorBtn.addEventListener('click', () => {
        if (window.parent && window.parent !== window) {
          window.parent.postMessage({ type: 'owo:open-surface', surface: 'monitor' }, '*');
        }
        notify('Requested OwO Monitor', 'ok');
      });
    }
  }

  function boot() {
    if (window.OwOUI && typeof window.OwOUI.syncEmbeddedMode === 'function') {
      window.OwOUI.syncEmbeddedMode();
    }
    const params = new URLSearchParams(window.location.search || '');
    if (params.get('preview') === '1' && window.OwOUI && window.OwOUI.transport() === 'offline') {
      state.previewMode = true;
    }
    const initialTab = params.get('tab');
    if (initialTab && TABS.includes(initialTab)) {
      setActiveTab(initialTab);
    } else {
      setActiveTab('live');
    }

    wireEvents();
    void refreshAll();
    if (!state.previewMode) {
      setInterval(() => {
        void refreshAll();
      }, POLL_INTERVAL_MS);
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
