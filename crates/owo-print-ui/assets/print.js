/* OwO Print dashboard controller (`owo ui print`).
 * Strict CSP: DOM is built with createElement + textContent only, and dynamic colour and
 * size live on <canvas> and <progress>, never inline styles. Every request goes through
 * OwOUI.call (or the same token rules for camera bytes). */

(function initPrintDashboard() {
  'use strict';

  const TOKEN_KEY = 'owo-print-token';
  const TELEMETRY_MS = 2000;
  const CAMERA_MS = 1000;
  const APPROVALS_MS = 2000;
  const PILLS = ['idle', 'thinking', 'working', 'happy', 'alert', 'sleeping'];

  const $ = (id) => document.getElementById(id);
  let cameraPaused = false;
  const shownCards = new Map();

  // The loopback token arrives in the URL fragment once; keep it per tab and scrub the URL.
  function bootstrapToken() {
    const match = /^#t=([0-9a-f]{32,128})$/i.exec(location.hash);
    if (match) {
      sessionStorage.setItem(TOKEN_KEY, match[1]);
      history.replaceState(null, '', location.pathname + location.search);
    }
    const token = sessionStorage.getItem(TOKEN_KEY);
    if (token) {
      OwOUI.setToken(token);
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

  function setPill(node, state, label) {
    const safe = PILLS.includes(state) ? state : 'idle';
    node.className = `owo-pill owo-pill--${safe}`;
    node.textContent = label;
  }

  function kv(list, pairs) {
    list.replaceChildren();
    for (const [key, value] of pairs) {
      list.appendChild(el('dt', null, key));
      list.appendChild(el('dd', null, value));
    }
  }

  const fmt = {
    temp(actual, target) {
      if (actual === null || actual === undefined) {
        return '–';
      }
      const t = target === null || target === undefined ? '' : ` / ${Number(target).toFixed(0)} °C`;
      return `${Number(actual).toFixed(1)} °C${t}`;
    },
    minutes(total) {
      if (total === null || total === undefined) {
        return '–';
      }
      const h = Math.floor(total / 60);
      const m = String(total % 60).padStart(2, '0');
      return `${h}:${m}`;
    },
    pct(v) {
      return v === null || v === undefined ? '–' : `${v}%`;
    },
  };

  // Bytes that need the token header too, drawn without data: URLs or object URLs in the DOM.
  async function fetchBlob(path) {
    const headers = {};
    if (OwOUI.transport() === 'loopback') {
      const token = OwOUI.getToken();
      if (!token) {
        throw new Error('missing session token');
      }
      headers['X-OwO-Token'] = token;
    }
    const response = await fetch(path, { headers, credentials: 'same-origin', cache: 'no-store' });
    if (!response.ok) {
      throw new Error(`camera ${response.status}`);
    }
    return response.blob();
  }

  async function drawJpeg(canvas, path) {
    const bitmap = await createImageBitmap(await fetchBlob(path));
    canvas.width = bitmap.width;
    canvas.height = bitmap.height;
    canvas.getContext('2d').drawImage(bitmap, 0, 0);
    bitmap.close();
  }

  function swatch(rgba) {
    const canvas = el('canvas', 'print-swatch');
    canvas.width = 96;
    canvas.height = 12;
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = /^[0-9a-f]{6}/i.test(rgba || '') ? `#${rgba.slice(0, 6)}` : '#808080';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    return canvas;
  }

  // ---- Telemetry, Vortek and AMS --------------------------------------------------------

  function renderTelemetry(data) {
    $('printer-name').textContent = data.printer ? `${data.printer.name} (${data.printer.model})` : 'No printer configured';
    setPill($('status-pill'), data.status, data.connected ? data.status : 'offline');
    const errorNode = $('telemetry-error');
    errorNode.textContent = data.error || '';
    errorNode.classList.toggle('print-hidden', !data.error);

    const t = data.telemetry || {};
    const temps = (t.nozzles || []).map((n) => [
      `Nozzle ${n.index}${n.is_active ? ' ●' : ''}`,
      fmt.temp(n.temp_c, n.target_temp_c),
    ]);
    temps.push(['Bed', fmt.temp(t.bed_temp_c, t.bed_target_temp_c)]);
    temps.push(['Chamber', fmt.temp(t.chamber_temp_c, t.chamber_target_temp_c)]);
    kv($('temps'), temps);

    const progress = $('layer-progress');
    progress.value = typeof t.print_percent === 'number' ? t.print_percent : 0;
    $('layer-label').textContent =
      t.layer_num !== undefined && t.layer_num !== null
        ? `Layer ${t.layer_num} / ${t.total_layer_num ?? '?'} · ${fmt.pct(t.print_percent)}`
        : '–';
    kv($('job'), [
      ['Job', t.subtask_name || t.gcode_file || '–'],
      ['ETA', fmt.minutes(t.remaining_minutes)],
      ['Speed', t.speed_profile || '–'],
      ['Part fan', fmt.pct(t.cooling_fan_percent)],
      ['Aux fan', fmt.pct(t.aux_fan_percent)],
      ['Chamber fan', fmt.pct(t.chamber_fan_percent)],
    ]);

    const alerts = $('alerts');
    alerts.replaceChildren();
    for (const alert of t.hms_alerts || []) {
      alerts.appendChild(
        el('div', 'print-banner', `HMS ${alert.severity}: ${alert.message || `code ${alert.code}`}`)
      );
    }

    renderVortek(t);
    renderAms(t);
  }

  function renderVortek(t) {
    const box = $('vortek');
    box.replaceChildren();
    const slots = t.vortek && Array.isArray(t.vortek.slots) ? t.vortek.slots : [];
    for (const n of t.nozzles || []) {
      const slot = el('div', 'print-slot');
      slot.appendChild(el('strong', null, `Hotend ${n.index}`));
      const pill = el('span');
      setPill(pill, n.is_active ? 'working' : 'idle', n.is_active ? 'active' : 'parked');
      slot.appendChild(pill);
      slot.appendChild(el('span', 'owo-mono', `${n.nozzle_diameter_mm} mm ${n.nozzle_type}`));
      slot.appendChild(el('span', 'owo-mono', fmt.temp(n.temp_c, n.target_temp_c)));
      box.appendChild(slot);
    }
    for (const s of slots) {
      const slot = el('div', 'print-slot');
      slot.appendChild(el('strong', null, `Vortek ${s.slot}`));
      slot.appendChild(el('span', 'owo-mono', `${s.nozzle_diameter_mm} mm ${s.nozzle_type}`));
      slot.appendChild(el('span', 'owo-muted', s.filament_name || s.status || ''));
      box.appendChild(slot);
    }
    if (!box.hasChildNodes()) {
      box.appendChild(el('p', 'owo-muted', 'No hotend data.'));
    }
  }

  function renderAms(t) {
    const box = $('ams');
    box.replaceChildren();
    for (const unit of t.ams_units || []) {
      for (const tray of unit.trays || []) {
        const slot = el('div', 'print-slot');
        slot.appendChild(el('strong', null, `AMS ${String.fromCharCode(65 + unit.id)}${tray.id + 1}`));
        slot.appendChild(swatch(tray.color_rgba));
        slot.appendChild(el('span', 'owo-mono', tray.material || 'empty'));
        slot.appendChild(el('span', 'owo-muted', `${fmt.pct(tray.remain_percent)} left · humidity ${unit.humidity_level ?? '?'}`));
        box.appendChild(slot);
      }
    }
    if (t.vt_tray) {
      const slot = el('div', 'print-slot');
      slot.appendChild(el('strong', null, 'External spool'));
      slot.appendChild(swatch(t.vt_tray.color_rgba));
      slot.appendChild(el('span', 'owo-mono', t.vt_tray.material || 'empty'));
      box.appendChild(slot);
    }
    if (!box.hasChildNodes()) {
      box.appendChild(el('p', 'owo-muted', 'No AMS data.'));
    }
  }

  async function pollTelemetry() {
    try {
      renderTelemetry(await OwOUI.call('/api/print/telemetry'));
    } catch (err) {
      setPill($('status-pill'), 'sleeping', 'offline');
      $('telemetry-error').textContent = err.message;
      $('telemetry-error').classList.remove('print-hidden');
    }
  }

  // ---- Camera ---------------------------------------------------------------------------

  async function pollCamera() {
    if (cameraPaused) {
      return;
    }
    const canvas = $('camera-canvas');
    try {
      await drawJpeg(canvas, '/api/print/camera/frame');
      canvas.classList.remove('print-hidden');
      $('camera-empty').classList.add('print-hidden');
      setPill($('camera-age'), 'working', 'live');
    } catch (_err) {
      const status = await OwOUI.call('/api/print/camera/status').catch(() => null);
      canvas.classList.add('print-hidden');
      const empty = $('camera-empty');
      empty.textContent = status && status.error ? `Camera offline: ${status.error}` : 'Camera offline.';
      empty.classList.remove('print-hidden');
      setPill($('camera-age'), 'sleeping', 'offline');
    }
  }

  function toggleCamera() {
    cameraPaused = !cameraPaused;
    $('camera-toggle').textContent = cameraPaused ? 'Resume' : 'Pause';
    if (cameraPaused) {
      setPill($('camera-age'), 'idle', 'paused');
    }
  }

  // ---- Approvals ------------------------------------------------------------------------

  function commandLines(card) {
    return (card.commands || []).map((cmd) => `+ ${JSON.stringify(cmd)}`);
  }

  async function renderPlate(card, box) {
    if (!card.upload) {
      return;
    }
    try {
      const plate = await OwOUI.call(`/api/print/plate?job_id=${card.approval_id}`);
      if (plate.thumbnail) {
        const img = el('img', 'print-thumb');
        img.alt = `Plate preview for ${plate.file}`;
        img.src = plate.thumbnail;
        box.appendChild(img);
      }
      const p = plate.plate || {};
      const facts = el('dl', 'print-kv owo-mono');
      kv(facts, [
        ['File', plate.file],
        ['SHA-256', `${plate.sha256_prefix}…`],
        ['Bed', plate.bed_type || '–'],
        ['Layers', p.layer_count ?? '–'],
        ['Filament', p.weight_grams ? `${Number(p.weight_grams).toFixed(1)} g` : '–'],
        ['ETA', p.prediction_secs ? fmt.minutes(Math.round(p.prediction_secs / 60)) : '–'],
        ['Objects', p.object_count ?? '–'],
      ]);
      box.appendChild(facts);
      for (const w of plate.warnings || []) {
        box.appendChild(el('div', 'print-banner', w));
      }
    } catch (err) {
      box.appendChild(el('p', 'owo-muted', `Plate preview unavailable: ${err.message}`));
    }
  }

  async function decide(card, decision, checked) {
    try {
      const updated = await OwOUI.call('/api/print/approve/confirm', {
        id: card.approval_id,
        decision,
        manual_plate_checked: checked,
      });
      OwOUI.toast(`${card.approval_id}: ${updated.status}${updated.outcome ? ` — ${updated.outcome}` : ''}`, decision === 'approve' ? 'ok' : 'warn');
    } catch (err) {
      OwOUI.toast(err.message, 'error', 6000);
    }
    pollApprovals();
  }

  function renderCard(card) {
    const section = el('article', card.danger ? 'owo-card owo-approval--danger' : 'owo-card');
    const header = el('div', 'owo-card-header');
    header.appendChild(el('h3', null, card.summary || card.tool));
    const badge = el('span');
    setPill(badge, card.danger ? 'alert' : 'thinking', card.tool);
    header.appendChild(badge);
    section.appendChild(header);

    const body = el('div', 'owo-card-body owo-stack');
    if (card.camera && card.camera.banner) {
      body.appendChild(el('div', 'print-banner', card.camera.banner));
    }
    const grid = el('div', 'print-card-grid');
    const left = el('div', 'owo-stack');
    const facts = el('dl', 'print-kv owo-mono');
    const caps = card.temp_caps || {};
    kv(facts, [
      ['Printer', card.printer ? `${card.printer.name} (${card.printer.model})` : '–'],
      ['Serial', card.printer ? card.printer.serial : '–'],
      ['Caps', `nozzle ${caps.nozzle_c ?? '?'} · bed ${caps.bed_c ?? '?'} · chamber ${caps.chamber_c ?? '?'} °C`],
      ['Expires', card.expires_at],
    ]);
    left.appendChild(facts);
    left.appendChild(el('p', 'owo-muted', 'Confirm the build plate is clear before energizing heaters and motion.'));
    grid.appendChild(left);

    if (card.camera && card.camera.snapshot) {
      const shot = el('canvas', 'print-camera-canvas');
      shot.setAttribute('aria-label', 'Bed snapshot taken at staging');
      drawJpeg(shot, `/api/print/camera/frame?approval_id=${card.approval_id}`).catch(() => shot.classList.add('print-hidden'));
      grid.appendChild(shot);
    }
    const plateBox = el('div', 'owo-stack');
    grid.appendChild(plateBox);
    body.appendChild(grid);
    renderPlate(card, plateBox);

    let checked = false;
    const actions = el('div', 'owo-approval-actions');
    const deny = el('button', 'owo-btn', 'Deny');
    deny.type = 'button';
    const review = el('button', card.danger ? 'owo-btn owo-btn-danger' : 'owo-btn owo-btn-primary', 'Review & approve…');
    review.type = 'button';
    if (card.requires_manual_plate_check) {
      const label = el('label', 'print-check');
      const box = el('input');
      box.type = 'checkbox';
      label.appendChild(box);
      label.appendChild(el('span', null, 'I physically inspected the build plate'));
      body.appendChild(label);
      review.disabled = true;
      box.addEventListener('change', () => {
        checked = box.checked;
        review.disabled = !checked;
      });
    }
    deny.addEventListener('click', () => decide(card, 'deny', false));
    review.addEventListener('click', async () => {
      const approved = await OwOUI.confirmApproval({
        title: card.danger ? 'Approve dangerous printer action' : 'Approve & print',
        badge: card.tool,
        summary: card.summary,
        scope: card.printer ? `${card.printer.name} · ${card.printer.serial}` : '',
        diffLines: commandLines(card),
        danger: Boolean(card.danger),
        container: body,
      });
      // Deny and Escape resolve false: the card stays pending and nothing is sent.
      if (approved) {
        decide(card, 'approve', checked);
      }
    });
    actions.appendChild(deny);
    actions.appendChild(review);
    body.appendChild(actions);
    section.appendChild(body);
    return section;
  }

  async function pollApprovals() {
    let data;
    try {
      data = await OwOUI.call('/api/print/approvals');
    } catch (err) {
      $('approvals-count').textContent = 'unavailable';
      return;
    }
    const pending = (data.approvals || []).filter((c) => c.status === 'pending');
    setPill($('approvals-count'), pending.length ? 'thinking' : 'idle', `${pending.length} pending`);
    const box = $('approvals');
    const ids = new Set(pending.map((c) => c.approval_id));
    for (const [id, node] of shownCards) {
      if (!ids.has(id)) {
        node.remove();
        shownCards.delete(id);
      }
    }
    // Existing cards stay mounted, so a half-done review or a ticked checkbox survives a poll.
    for (const card of pending) {
      if (!shownCards.has(card.approval_id)) {
        const node = renderCard(card);
        shownCards.set(card.approval_id, node);
        box.appendChild(node);
      }
    }
    const empty = box.querySelector('.print-empty');
    if (pending.length === 0 && !empty) {
      box.appendChild(el('p', 'owo-muted print-empty', 'No pending approvals.'));
    } else if (pending.length > 0 && empty) {
      empty.remove();
    }
  }

  // ---- Boot -----------------------------------------------------------------------------

  async function boot() {
    bootstrapToken();
    $('approvals').replaceChildren();
    $('camera-toggle').addEventListener('click', toggleCamera);
    try {
      const theme = await OwOUI.call('/api/print/theme');
      OwOUI.applyTheme(theme.preset);
    } catch (_err) {
      OwOUI.applyTheme('owo_brass');
    }
    pollTelemetry();
    pollApprovals();
    pollCamera();
    setInterval(pollTelemetry, TELEMETRY_MS);
    setInterval(pollApprovals, APPROVALS_MS);
    setInterval(pollCamera, CAMERA_MS);
    window.addEventListener('pagehide', () => {
      if (OwOUI.transport() === 'loopback' && OwOUI.getToken()) {
        fetch('/api/bye', {
          method: 'POST',
          keepalive: true,
          credentials: 'same-origin',
          headers: { 'X-OwO-Token': OwOUI.getToken() },
        }).catch(() => {});
      }
    });
  }

  document.addEventListener('DOMContentLoaded', boot);
})();
