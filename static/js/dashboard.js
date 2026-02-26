/**
 * dashboard.js  –  Network Threat Intelligence  –  SOC Dashboard JavaScript
 * Handles: 5-second live polling, Chart.js rendering (pie/bar/gauge),
 *          packet & incident tables, analyze modal, traffic toggle,
 *          incident status updates, refresh progress bar animation.
 */

'use strict';

// ─── Config ──────────────────────────────────────────────────────────
const REFRESH_MS = 1000;
const MAX_PACKETS = 30;
const MAX_INCIDENTS = 15;
const CHART_COLORS = ['#3b82f6', '#ef4444', '#f59e0b', '#10b981', '#8b5cf6', '#06b6d4', '#ec4899', '#f97316'];
const SEVERITY_COLOR = { Critical: '#ef4444', High: '#f59e0b', Medium: '#3b82f6', Low: '#10b981' };

// ─── Chart instances (singletons) ────────────────────────────────────
let attackChart = null;
let ipsChart = null;
let gaugeChart = null;
let trafficOn = true;

// ══════════════════════════════════════════════════════════════════════
// UTILITY HELPERS
// ══════════════════════════════════════════════════════════════════════

// Capture Control Logic
let isCaptureRunning = false;

async function fetchInterfaces() {
  const data = await apiFetch('/api/interfaces');
  const select = document.getElementById('interfaceSelect');
  if (data && data.status === 'ok' && select) {
    select.innerHTML = '<option value="">Auto-Detect</option>';
    data.interfaces.forEach(iface => {
      const opt = document.createElement('option');
      opt.value = iface.name;
      opt.textContent = `${iface.name} (${iface.ip})`;
      if (!iface.is_up) opt.style.color = '#ef4444';
      select.appendChild(opt);
    });
  }
}

function toggleInterfaceSelect() {
  const modeEl = document.querySelector('input[name="captureMode"]:checked');
  const mode = modeEl ? modeEl.value : 'REAL';
  const select = document.getElementById('interfaceSelect');
  if (select) {
    select.style.display = (mode === 'REAL') ? 'block' : 'none';
  }
}

async function toggleCapture(action) {
  // Get selected mode
  const modeEl = document.querySelector('input[name="captureMode"]:checked');
  const mode = modeEl ? modeEl.value : 'REAL';
  const select = document.getElementById('interfaceSelect');
  const iface = select ? select.value : '';

  const btnStart = document.getElementById('startCaptureBtn');
  const btnStop = document.getElementById('stopCaptureBtn');

  // Optimistic UI update
  if (btnStart) btnStart.disabled = true;
  if (btnStop) btnStop.disabled = true;

  try {
    const r = await fetch('/api/system/control', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify({
        action: action,
        mode: mode,
        interface: iface
      })
    });
    const res = await r.json();
    if (res.status !== 'ok') {
      alert('Error: ' + res.message);
    } else {
      if (action === 'start_traffic') alert('Scanning Started');
      if (action === 'stop_traffic') alert('Scanning Stopped');
    }

    // Refresh to sync state
    await refresh();
  } catch (e) {
    alert('Control Error: ' + e.message);
  } finally {
    if (btnStart) btnStart.disabled = false;
    if (btnStop) btnStop.disabled = false;
  }
}

function updateCaptureStatus(statusInfo) {
  const ind = document.getElementById('statusIndicator');
  const btnStart = document.getElementById('startCaptureBtn');
  const btnStop = document.getElementById('stopCaptureBtn');

  if (!statusInfo) return;

  const isActive = statusInfo.real_capture || statusInfo.synthetic_capture;
  const mode = statusInfo.active_mode; // REAL, SYNTHETIC, STOPPED

  if (ind) {
    ind.textContent = isActive ? `RUNNING (${mode})` : "STOPPED";
    ind.style.color = isActive ? "#10b981" : "#ef4444";
  }

  if (btnStart) {
    btnStart.disabled = isActive;
    btnStart.classList.toggle('btn-disabled', isActive);
    btnStart.style.opacity = isActive ? "0.5" : "1";
  }

  if (btnStop) {
    btnStop.disabled = !isActive;
    btnStop.classList.toggle('btn-disabled', !isActive);
    btnStop.style.opacity = !isActive ? "0.5" : "1";
  }
}


function esc(s) {
  return String(s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#039;');
}

function fmtTime(ts) {
  if (!ts) return '—';
  try {
    // include the user's local timezone abbreviation/offset
    return new Date(ts).toLocaleTimeString([], {
      hour: '2-digit', minute: '2-digit', second: '2-digit',
      timeZoneName: 'short'
    });
  } catch {
    return String(ts).substring(11, 19) || '—';
  }
}

function fmtDatetime(ts) {
  if (!ts) return '—';
  try {
    // show full date/time including local timezone
    return new Date(ts).toLocaleString([], {
      year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit',
      timeZoneName: 'short'
    }).replace(',', '');
  } catch {
    return String(ts).replace('T', ' ').substring(0, 19);
  }
}

function ipBadge(ip) {
  return ip ? `<span class="ip-badge">${esc(ip)}</span>` : '<span style="color:#64748b">—</span>';
}

function severityBadge(sev) {
  const cls = { Critical: 'badge-critical', High: 'badge-high', Medium: 'badge-medium', Low: 'badge-low' }[sev] || 'badge-info';
  return `<span class="severity-badge ${cls}">${esc(sev) || '—'}</span>`;
}

function statusBadge(status) {
  const cls = {
    Open: 'badge-status-open', Investigating: 'badge-status-inv',
    Resolved: 'badge-status-res', False_Positive: 'badge-status-fp'
  }[status] || 'badge-status-open';
  return `<span class="severity-badge ${cls}">${esc(status) || 'Open'}</span>`;
}

function labelBadge(label) {
  const cls = { Malicious: 'badge-malicious', Suspicious: 'badge-suspicious', Normal: 'badge-normal' }[label] || 'badge-info';
  return `<span class="severity-badge ${cls}">${esc(label) || '—'}</span>`;
}

function protoBadge(proto) {
  const cls = `proto-${(proto || '').toLowerCase()}`;
  return `<span class="${cls}">${esc(proto) || '—'}</span>`;
}

function attackBadge(atype) {
  return `<span class="attack-badge">${esc(atype || '—')}</span>`;
}

function mitreBadge(id) {
  return `<span class="mitre-badge">${esc(id || '—')}</span>`;
}

function riskBar(value, pct100 = false) {
  const pct = pct100 ? Math.min(Number(value) || 0, 100) : Math.min((Number(value) || 0) * 100, 100);
  const color = pct >= 75 ? '#ef4444' : pct >= 50 ? '#f59e0b' : pct >= 25 ? '#3b82f6' : '#10b981';
  return `<div style="display:flex;align-items:center;gap:6px">
    <div class="mini-bar"><div class="mini-bar-fill" style="width:${pct.toFixed(1)}%;background:${color}"></div></div>
    <span style="color:${color};font-weight:700;font-size:0.8rem;min-width:32px;font-variant-numeric:tabular-nums">${pct.toFixed(pct100 ? 0 : 3)}</span>
  </div>`;
}

// ══════════════════════════════════════════════════════════════════════
// API FETCH
// ══════════════════════════════════════════════════════════════════════

async function apiFetch(url, options = {}) {
  try {
    const fetchOptions = { credentials: 'same-origin', ...options };
    const r = await fetch(url, fetchOptions);
    if (r.status === 401) { window.location.href = '/login'; return null; }
    if (!r.ok) return null;
    return await r.json();
  } catch (e) {
    console.warn('[API]', url, e.message);
    return null;
  }
}

// ══════════════════════════════════════════════════════════════════════
// STAT CARDS
// ══════════════════════════════════════════════════════════════════════

function updateStats(d) {
  const set = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
  set('statTotalPackets', Number(d.total_packets || 0).toLocaleString());
  set('statTotalAnomalies', Number(d.total_anomalies || 0).toLocaleString());
  set('statOpenIncidents', Number(d.open_incidents || 0).toLocaleString());
  set('statAvgRisk', Number(d.avg_risk_score || 0).toFixed(1));
  set('lastUpdate', new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', timeZoneName: 'short' }));

  // Sidebar system stats
  const cs = d.capture_stats || {};
  const ps = d.processing_stats || {};
  set('sidebarPPS', Number(cs.packets_per_second || 0).toFixed(1));
  set('sidebarQueue', Number(cs.queue_size || 0).toLocaleString());
  set('sidebarProcessed', Number(ps.processed || 0).toLocaleString());
  set('sidebarIncidents', Number(ps.incidents || 0).toLocaleString());
}

// ══════════════════════════════════════════════════════════════════════
// CHARTS
// ══════════════════════════════════════════════════════════════════════

function buildAttackChart(dist) {
  const labels = Object.keys(dist || {});
  const values = Object.values(dist || {});
  const ctx = document.getElementById('attackPieChart');
  if (!ctx) return;

  if (!attackChart) {
    attackChart = new Chart(ctx.getContext('2d'), {
      type: 'doughnut',
      data: { labels, datasets: [{ data: values, backgroundColor: CHART_COLORS, borderWidth: 0, hoverOffset: 6 }] },
      options: {
        responsive: true, maintainAspectRatio: false, cutout: '65%',
        plugins: {
          legend: { position: 'right', labels: { color: '#94a3b8', boxWidth: 10, padding: 12, font: { size: 11 } } },
          tooltip: { callbacks: { label: ctx => ` ${ctx.label}: ${ctx.parsed}` } }
        }
      }
    });
  } else {
    attackChart.data.labels = labels;
    attackChart.data.datasets[0].data = values;
    attackChart.update('none');
  }
}

function buildIpsChart(topIps) {
  const labels = (topIps || []).map(x => x.ip || 'unknown');
  const values = (topIps || []).map(x => x.count || 0);
  const ctx = document.getElementById('topIpsChart');
  if (!ctx) return;

  if (!ipsChart) {
    ipsChart = new Chart(ctx.getContext('2d'), {
      type: 'bar',
      data: { labels, datasets: [{ label: 'Packets', data: values, backgroundColor: 'rgba(59,130,246,0.7)', borderRadius: 5, borderSkipped: false }] },
      options: {
        responsive: true, maintainAspectRatio: false, indexAxis: 'y',
        plugins: { legend: { display: false } },
        scales: {
          x: { ticks: { color: '#64748b', font: { size: 10 } }, grid: { color: 'rgba(31,45,69,0.6)' } },
          y: { ticks: { color: '#94a3b8', font: { size: 10, family: 'monospace' } }, grid: { display: false } }
        }
      }
    });
  } else {
    ipsChart.data.labels = labels;
    ipsChart.data.datasets[0].data = values;
    ipsChart.update('none');
  }
}

function buildGauge(avg) {
  const risk = Number(avg || 0);
  const color = risk >= 75 ? '#ef4444' : risk >= 50 ? '#f59e0b' : risk >= 25 ? '#3b82f6' : '#10b981';
  const label = risk >= 75 ? 'Critical' : risk >= 50 ? 'High' : risk >= 25 ? 'Medium' : 'Low';

  const valEl = document.getElementById('riskGaugeValue');
  const lblEl = document.getElementById('riskGaugeLabel');
  if (valEl) { valEl.textContent = risk.toFixed(1); valEl.style.color = color; }
  if (lblEl) {
    lblEl.textContent = label;
    lblEl.className = `severity-badge badge-${label.toLowerCase()}`;
  }

  const ctx = document.getElementById('riskGauge');
  if (!ctx) return;
  if (!gaugeChart) {
    gaugeChart = new Chart(ctx.getContext('2d'), {
      type: 'doughnut',
      data: { datasets: [{ data: [risk, 100 - risk], backgroundColor: [color, '#1f2d45'], borderWidth: 0, circumference: 270, rotation: 225 }] },
      options: {
        responsive: true, maintainAspectRatio: false, cutout: '78%',
        plugins: { legend: { display: false }, tooltip: { enabled: false } }
      }
    });
  } else {
    gaugeChart.data.datasets[0].data = [risk, 100 - risk];
    gaugeChart.data.datasets[0].backgroundColor[0] = color;
    gaugeChart.update('none');
  }
}

// ══════════════════════════════════════════════════════════════════════
// PACKET TABLE
// ══════════════════════════════════════════════════════════════════════

function renderPackets(packets) {
  const tbody = document.getElementById('packetTableBody');
  const cnt = document.getElementById('packetCount');
  if (!tbody) return;

  if (cnt) cnt.textContent = `${packets.length} packets`;

  if (!packets.length) {
    tbody.innerHTML = '<tr><td colspan="8" class="empty-row"><span class="soc-spinner"></span>&nbsp;Waiting for traffic...</td></tr>';
    return;
  }

  tbody.innerHTML = packets.slice(0, MAX_PACKETS).map(p => `
    <tr>
      <td style="color:#64748b;font-variant-numeric:tabular-nums;white-space:nowrap">${fmtTime(p.timestamp)}</td>
      <td>${ipBadge(p.source_ip)}</td>
      <td>${ipBadge(p.destination_ip)}</td>
      <td style="font-family:monospace;color:#94a3b8">${p.destination_port || '—'}</td>
      <td>${protoBadge(p.protocol)}</td>
      <td style="color:#64748b">${Number(p.packet_size || 0).toLocaleString()}B</td>
      <td>${labelBadge(p.label || 'Normal')}</td>
      <td>${riskBar(p.anomaly_score || 0, false)}</td>
    </tr>`
  ).join('');
}

// ══════════════════════════════════════════════════════════════════════
// INCIDENT TABLE
// ══════════════════════════════════════════════════════════════════════

function renderIncidents(incidents) {
  const tbody = document.getElementById('incidentTableBody');
  if (!tbody) return;

  if (!incidents.length) {
    tbody.innerHTML = '<tr><td colspan="9" class="empty-row">No incidents detected — system is monitoring...</td></tr>';
    return;
  }

  tbody.innerHTML = incidents.slice(0, MAX_INCIDENTS).map(i => `
    <tr>
      <td><a href="/incident/${esc(i.incident_id)}" style="font-family:monospace;font-size:0.79rem;color:#06b6d4">${esc(i.incident_id)}</a></td>
      <td style="color:#64748b;font-size:0.79rem;white-space:nowrap">${fmtDatetime(i.timestamp)}</td>
      <td>${ipBadge(i.source_ip)}</td>
      <td>${attackBadge(i.attack_type)}</td>
      <td>${mitreBadge(i.mitre_id)}</td>
      <td>${riskBar(i.risk_score || 0, true)}</td>
      <td>${severityBadge(i.severity)}</td>
      <td>${statusBadge(i.status)}</td>
      <td>
        <div style="display:flex;gap:4px">
          <a href="/incident/${esc(i.incident_id)}" class="action-btn action-view" title="View"><i class="fas fa-eye"></i></a>
          <a href="/report/${esc(i.incident_id)}/pdf" class="action-btn action-pdf" title="PDF"><i class="fas fa-file-pdf"></i></a>
        </div>
      </td>
    </tr>`
  ).join('');
}

// ══════════════════════════════════════════════════════════════════════
// MAIN REFRESH CYCLE
// ══════════════════════════════════════════════════════════════════════

async function refresh() {
  // Stats + charts
  const s = await apiFetch('/api/stats');
  if (s && s.status === 'ok') {
    const d = s.dashboard || {};
    updateStats(d);
    updateCaptureStatus(s.system_status);
    buildAttackChart(d.attack_distribution || {});
    buildIpsChart(d.top_attacking_ips || []);
    buildGauge(d.avg_risk_score || 0);

    // Live packets - ONLY if capture is running
    if (s.system_status && (s.system_status.real_capture || s.system_status.synthetic_capture)) {
      const startTime = s.capture ? s.capture.start_time : '';
      const encodedStartTime = startTime ? encodeURIComponent(startTime) : '';
      const p = await apiFetch(`/api/packets?limit=${MAX_PACKETS}&since=${encodedStartTime}`);
      if (p && p.status === 'ok') renderPackets(p.data || []);
    } else {
      // If stopped, clear the table or show placeholder
      const tbody = document.getElementById('packetTableBody');
      if (tbody) tbody.innerHTML = '<tr><td colspan="8" class="empty-row" style="color:#ef4444">Monitoring stopped. Click Start to resume.</td></tr>';
    }
  }

  // Incidents
  const inc = await apiFetch(`/api/incidents?limit=${MAX_INCIDENTS}`);
  if (inc && inc.status === 'ok') renderIncidents(inc.data || []);

  // Handle Real-time Alerts
  if (s && s.alert) {
    handleAlert(s.alert);
  }
}

let lastAlertId = null;
function handleAlert(alertData) {
  if (lastAlertId === alertData.id) return; // Prevent duplicate alerts
  lastAlertId = alertData.id;

  // Play alert sound if available
  const audio = new Audio('/static/sounds/siren.mp3');
  audio.play().catch(e => console.log('Audio play failed', e));

  Swal.fire({
    title: `⚠️ ${alertData.type} DETECTED!`,
    html: `
            <div style="text-align:left; font-size: 0.95rem;">
                <p><strong>Severity:</strong> <span style="color:#ef4444">${alertData.severity}</span></p>
                <p><strong>Source IP:</strong> <span style="font-family:monospace">${alertData.source_ip}</span></p>
                <p><strong>Time:</strong> ${fmtTime(alertData.timestamp)}</p>
                <br>
                <p>Immediate action required!</p>
            </div>
        `,
    icon: 'warning',
    background: '#1f2937',
    color: '#f3f4f6',
    confirmButtonColor: '#ef4444',
    confirmButtonText: 'View Incident',
    showCancelButton: true,
    cancelButtonColor: '#374151',
    cancelButtonText: 'Dismiss'
  }).then((result) => {
    if (result.isConfirmed) {
      window.location.href = `/incident/${alertData.id}`;
    }
  });
}

// ══════════════════════════════════════════════════════════════════════
// REFRESH BAR ANIMATION
// ══════════════════════════════════════════════════════════════════════

function animateBar() {
  const bar = document.getElementById('refreshBar');
  if (!bar) return;
  bar.style.transition = 'none';
  bar.style.width = '100%';
  requestAnimationFrame(() => requestAnimationFrame(() => {
    bar.style.transition = `width ${REFRESH_MS / 1000}s linear`;
    bar.style.width = '0%';
  }));
}

// ══════════════════════════════════════════════════════════════════════
// ANALYZE PACKET MODAL
// ══════════════════════════════════════════════════════════════════════

async function analyzePacket() {
  const resultEl = document.getElementById('analyzeResult');
  if (!resultEl) return;

  resultEl.innerHTML = '<div style="color:#64748b;margin-top:12px"><span class="soc-spinner"></span>&nbsp;Analyzing packet...</div>';

  const payload = {
    source_ip: (document.getElementById('srcIp') || {}).value || '192.168.1.100',
    destination_ip: (document.getElementById('dstIp') || {}).value || '10.0.0.1',
    protocol: (document.getElementById('analyzeProtocol') || {}).value || 'TCP',
    flags: (document.getElementById('pktFlags') || {}).value || '',
    source_port: parseInt((document.getElementById('srcPort') || {}).value || 0),
    destination_port: parseInt((document.getElementById('dstPort') || {}).value || 80),
    packet_size: parseInt((document.getElementById('pktSize') || {}).value || 512),
    payload_size: parseInt((document.getElementById('payloadSize') || {}).value || 0),
  };

  try {
    const r = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify(payload)
    });
    const data = await r.json();

    const alertCls = data.label === 'Normal' ? 'soc-alert-success'
      : data.label === 'Suspicious' ? 'soc-alert-warning'
        : 'soc-alert-danger';

    const incLink = data.incident_id
      ? `<br><small style="margin-top:4px;display:block">Incident: <a href="/incident/${esc(data.incident_id)}" style="color:#06b6d4">${esc(data.incident_id)}</a></small>`
      : '';

    resultEl.innerHTML = `
      <div class="soc-alert ${alertCls}">
        <strong>${esc(data.label || 'Unknown')}</strong>
        &nbsp;·&nbsp; Attack: <strong>${esc(data.attack_type || 'N/A')}</strong>
        &nbsp;·&nbsp; Anomaly: <strong>${Number(data.anomaly_score || 0).toFixed(4)}</strong>
        &nbsp;·&nbsp; Risk: <strong>${Number(data.risk_score || 0).toFixed(1)}/100</strong>
        ${incLink}
      </div>`;
  } catch (e) {
    resultEl.innerHTML = `<div class="soc-alert soc-alert-danger">Error: ${esc(e.message)}</div>`;
  }
}

// Alert styles (injected once)
const alertStyle = document.createElement('style');
alertStyle.textContent = `
  .soc-alert { margin-top:12px; padding:12px 15px; border-radius:8px; font-size:0.86rem; border:1px solid; line-height:1.5; }
  .soc-alert-success { background:rgba(16,185,129,0.08); color:#6ee7b7; border-color:rgba(16,185,129,0.3); }
  .soc-alert-warning { background:rgba(245,158,11,0.08); color:#fcd34d; border-color:rgba(245,158,11,0.3); }
  .soc-alert-danger  { background:rgba(239,68,68,0.08);  color:#fca5a5; border-color:rgba(239,68,68,0.3); }
`;
document.head.appendChild(alertStyle);



// ══════════════════════════════════════════════════════════════════════
// MODEL RETRAINING
// ══════════════════════════════════════════════════════════════════════

async function retrainModels(btnElement) {
  if (!confirm("Are you sure you want to retrain the ML models using the database history? This may take a moment.")) {
    return;
  }

  const originalInnerHTML = btnElement.innerHTML;
  btnElement.innerHTML = `<span class="soc-spinner" style="width:12px;height:12px;border-width:2px;margin-right:6px"></span>Retraining...`;
  btnElement.style.pointerEvents = "none";
  btnElement.style.opacity = "0.7";

  try {
    const res = await apiFetch('/api/system/retrain', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' }
    });

    if (res && res.status === 'success') {
      alert(`Model retraining successful! Trained on ${res.samples} packets.`);
    } else {
      alert(`Retraining failed: ${res?.message || 'Unknown error'}`);
    }
  } catch (err) {
    alert(`Error during retraining: ${err.message}`);
  } finally {
    btnElement.innerHTML = originalInnerHTML;
    btnElement.style.pointerEvents = "auto";
    btnElement.style.opacity = "1";
  }
}

// ══════════════════════════════════════════════════════════════════════
// INCIDENT STATUS UPDATE (for detail page)
// ══════════════════════════════════════════════════════════════════════

async function updateStatus(incidentId, status) {
  try {
    const r = await fetch(`/api/incident/${encodeURIComponent(incidentId)}/status`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify({ status })
    });
    if (r.ok) window.location.reload();
    else alert('Failed to update status');
  } catch (e) { alert('Error: ' + e.message); }
}

// ══════════════════════════════════════════════════════════════════════
// INIT
// ══════════════════════════════════════════════════════════════════════

document.addEventListener('DOMContentLoaded', () => {
  // Wire up Capture Control
  const btnStart = document.getElementById('startCaptureBtn');
  const btnStop = document.getElementById('stopCaptureBtn');
  if (btnStart) btnStart.addEventListener('click', () => { console.log('scanning started'); toggleCapture('start_traffic'); });
  if (btnStop) btnStop.addEventListener('click', () => { console.log('scanning stopped'); toggleCapture('stop_traffic'); });
  // Fetch interfaces
  fetchInterfaces();

  // Only run dashboard refresh if we're on the dashboard page
  if (document.getElementById('packetTableBody') || document.getElementById('attackPieChart')) {
    refresh();
    animateBar();
    setInterval(() => { refresh(); animateBar(); }, REFRESH_MS);
  }

  // Initialize UI state
  if (document.querySelector('input[name="captureMode"]')) {
    toggleInterfaceSelect();
  }
});
