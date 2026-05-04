// ═══════════════════════════════════════════════
//  STATE
// ═══════════════════════════════════════════════
const MAX_LOGS = 200;
const state = {
  logs: [],
  threats: [],
  blocklist: [],
  stats: { total: 0, threats: 0, blocked: 0, critical: 0 },
  volumeData: new Array(60).fill(0),
  sevFilter: '',
  wsConnected: false,
};

// ═══════════════════════════════════════════════
//  CLOCK
// ═══════════════════════════════════════════════
function updateClock() {
  document.getElementById('live-clock').textContent =
    new Date().toLocaleTimeString('en-US', { hour12: false });
}
setInterval(updateClock, 1000);
updateClock();

// ═══════════════════════════════════════════════
//  CHARTS
// ═══════════════════════════════════════════════
const chartDefaults = {
  color: '#3d6b82',
  borderColor: '#0d3a52',
  font: { family: "'Share Tech Mono', monospace", size: 10 },
};
Chart.defaults.color = chartDefaults.color;
Chart.defaults.font  = chartDefaults.font;

// Volume Line Chart
const volumeCtx = document.getElementById('chart-volume').getContext('2d');
const volumeChart = new Chart(volumeCtx, {
  type: 'line',
  data: {
    labels: Array.from({length:60}, (_,i) => i === 59 ? 'now' : `-${59-i}m`),
    datasets: [{
      data: [...state.volumeData],
      borderColor: '#00d4ff',
      borderWidth: 1.5,
      backgroundColor: 'rgba(0,212,255,0.06)',
      pointRadius: 0,
      tension: 0.4,
      fill: true,
    }]
  },
  options: {
    responsive: true, maintainAspectRatio: false,
    animation: { duration: 400 },
    plugins: { legend: { display: false } },
    scales: {
      x: { grid: { color: 'rgba(13,58,82,0.5)' }, ticks: { maxTicksLimit: 8 } },
      y: { grid: { color: 'rgba(13,58,82,0.5)' }, beginAtZero: true, ticks: { precision: 0 } }
    }
  }
});

// Events Bar Chart
const eventsCtx = document.getElementById('chart-events').getContext('2d');
const eventsChart = new Chart(eventsCtx, {
  type: 'bar',
  data: {
    labels: ['Firewall', 'Auth', 'Network', 'Intrusion', 'Anomaly'],
    datasets: [{
      data: [0, 0, 0, 0, 0],
      backgroundColor: ['#00d4ff44','#ff2d5544','#ffb80044','#ff7c1f44','#00ff9d44'],
      borderColor:     ['#00d4ff',  '#ff2d55',  '#ffb800',  '#ff7c1f',  '#00ff9d'],
      borderWidth: 1,
      borderRadius: 3,
    }]
  },
  options: {
    responsive: true, maintainAspectRatio: false,
    animation: { duration: 400 },
    plugins: { legend: { display: false } },
    scales: {
      x: { grid: { color: 'rgba(13,58,82,0.5)' } },
      y: { grid: { color: 'rgba(13,58,82,0.5)' }, beginAtZero: true, ticks: { precision: 0 } }
    }
  }
});

// Severity Doughnut
const sevCtx = document.getElementById('chart-severity').getContext('2d');
const sevChart = new Chart(sevCtx, {
  type: 'doughnut',
  data: {
    labels: ['Critical','High','Medium','Low','Info'],
    datasets: [{
      data: [0,0,0,0,0],
      backgroundColor: ['#ff2d5566','#ff7c1f66','#ffb80066','#00ff9d55','#00d4ff44'],
      borderColor:     ['#ff2d55',  '#ff7c1f',  '#ffb800',  '#00ff9d',  '#00d4ff'],
      borderWidth: 1,
    }]
  },
  options: {
    responsive: true, maintainAspectRatio: false,
    animation: { duration: 400 },
    cutout: '65%',
    plugins: {
      legend: {
        position: 'right',
        labels: { boxWidth: 10, padding: 8, font: { size: 9 } }
      }
    }
  }
});

// ═══════════════════════════════════════════════
//  WEBSOCKET  ← FIX: connect to /logs namespace
// ═══════════════════════════════════════════════
let socket;
function connectSocket() {
  try {
    // FIX 1: must specify '/logs' namespace to match app.py
    socket = io('/logs', { transports: ['websocket'], reconnectionDelay: 2000 });

    socket.on('connect', () => {
      state.wsConnected = true;
      document.getElementById('ws-dot').className = 'ws-dot';
      document.getElementById('ws-label').textContent = 'LIVE';
      document.getElementById('ws-label').style.color = 'var(--accent2)';
      console.log('Connected to /logs namespace');

      // Load recent logs from REST API on connect
      fetch('/api/logs/recent')
        .then(r => r.json())
        .then(logs => {
          logs.reverse().forEach(log => ingestLog(log));
        })
        .catch(err => console.warn('Could not fetch recent logs:', err));
    });

    socket.on('disconnect', () => {
      state.wsConnected = false;
      document.getElementById('ws-dot').className = 'ws-dot disconnected';
      document.getElementById('ws-label').textContent = 'OFFLINE';
      document.getElementById('ws-label').style.color = 'var(--danger)';
    });

    socket.on('new_log', (log) => {
      console.log('new_log received:', log);
      ingestLog(log);
    });

    socket.on('threat_alert', (alert) => ingestThreat(alert));

  } catch(e) {
    console.log('SocketIO not available — using demo mode', e);
  }
}
connectSocket();

// ═══════════════════════════════════════════════
//  INGEST
// ═══════════════════════════════════════════════
let ingestCount = 0;
setInterval(() => {
  document.getElementById('ingest-rate').textContent = ingestCount;
  ingestCount = 0;
}, 1000);

function ingestLog(log) {
  ingestCount++;
  state.logs.unshift(log);
  if (state.logs.length > MAX_LOGS) state.logs.pop();

  // stats
  state.stats.total++;
  if ((log.severity || '').toLowerCase() === 'critical') state.stats.critical++;

  // volume
  state.volumeData[59]++;
  volumeChart.data.datasets[0].data = [...state.volumeData];
  volumeChart.update('none');

  // events chart
  const typeMap = { firewall:0, auth:1, network:2, intrusion:3, anomaly:4 };
  const idx = typeMap[(log.event_type||'').toLowerCase()];
  if (idx !== undefined) eventsChart.data.datasets[0].data[idx]++;
  eventsChart.update('none');

  // severity chart
  const sevMap = { critical:0, high:1, medium:2, low:3, info:4 };
  const si = sevMap[(log.severity||'info').toLowerCase()];
  if (si !== undefined) sevChart.data.datasets[0].data[si]++;
  sevChart.update('none');

  updateStatsUI();
  renderLogs();
}

function ingestThreat(alert) {
  state.threats.unshift(alert);
  state.stats.threats = state.threats.filter(t => !t.resolved).length;

  // auto-block
  if (alert.threat_score >= 80 && alert.source_ip) {
    const exists = state.blocklist.find(b => b.ip === alert.source_ip);
    if (!exists) {
      state.blocklist.unshift({
        ip: alert.source_ip,
        reason: alert.threat_type,
        score: alert.threat_score,
        firstSeen: alert.timestamp || new Date().toISOString(),
        lastSeen: alert.timestamp || new Date().toISOString(),
        status: 'blocked'
      });
      state.stats.blocked++;
    }
  }

  showFlash(`⚠ THREAT: ${alert.threat_type} from ${alert.source_ip} (score: ${alert.threat_score})`);
  updateStatsUI();
  renderThreats();
  renderBlocklist();
}

// ═══════════════════════════════════════════════
//  RENDER
// ═══════════════════════════════════════════════
function updateStatsUI() {
  document.getElementById('stat-total').textContent    = fmt(state.stats.total);
  document.getElementById('stat-threats').textContent  = fmt(state.stats.threats);
  document.getElementById('stat-blocked').textContent  = fmt(state.stats.blocked);
  document.getElementById('stat-critical').textContent = fmt(state.stats.critical);
}

function fmt(n) {
  return n >= 1000 ? (n/1000).toFixed(1)+'k' : n;
}

function renderLogs() {
  const tbody = document.getElementById('log-tbody');
  const empty = document.getElementById('log-empty');
  const badge = document.getElementById('log-count-badge');
  const filter = state.sevFilter;

  const filtered = filter ? state.logs.filter(l => l.severity === filter) : state.logs;
  badge.textContent = `${filtered.length} entries`;

  if (filtered.length === 0) {
    empty.style.display = 'flex';
    tbody.innerHTML = '';
    return;
  }
  empty.style.display = 'none';

  // Only re-render top row for performance (prepend)
  const existing = tbody.rows.length;
  const newLogs = filtered.slice(0, filtered.length - existing);

  newLogs.reverse().forEach(log => {
    const tr = document.createElement('tr');
    const sev = (log.severity || 'info').toLowerCase();
    tr.innerHTML = `
      <td>${formatTime(log.timestamp)}</td>
      <td><span class="ip-tag">${esc(log.source_ip||'—')}</span></td>
      <td><span class="ip-tag">${esc(log.destination_ip||'—')}</span></td>
      <td style="color:var(--text);text-transform:capitalize">${esc(log.event_type||'—')}</td>
      <td><span class="sev-badge sev-${sev}">${sev}</span></td>
      <td style="color:var(--muted);max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap"
          title="${esc(log.raw_message||'')}">
        ${esc((log.raw_message||'').substring(0,80))}
      </td>`;
    tbody.insertBefore(tr, tbody.firstChild);
  });

  // trim
  while (tbody.rows.length > 100) tbody.deleteRow(tbody.rows.length-1);
}

function renderThreats() {
  const list = document.getElementById('threats-list');
  const badge = document.getElementById('threat-count-badge');
  const active = state.threats.filter(t => !t.resolved);
  badge.textContent = `${active.length} active`;

  if (state.threats.length === 0) {
    list.innerHTML = `<div class="empty-state"><span class="icon">🛡️</span><span>No active threats</span></div>`;
    return;
  }

  list.innerHTML = state.threats.slice(0,30).map((t,i) => `
    <div class="threat-card ${t.resolved ? 'resolved' : ''}" id="threat-${i}">
      <div class="threat-top">
        <span class="threat-type">${esc(t.threat_type||'UNKNOWN')}</span>
        <span class="threat-score">${t.threat_score||'?'}</span>
      </div>
      <div class="threat-ip">📍 ${esc(t.source_ip||'unknown')}</div>
      <div class="threat-desc">${esc(t.description||'No description')}</div>
      <div class="threat-footer">
        <span class="threat-time">${formatTime(t.timestamp)}</span>
        ${!t.resolved
          ? `<button class="btn-resolve" onclick="resolveAlert(${i})">✓ RESOLVE</button>`
          : `<span style="font-family:'Share Tech Mono',monospace;font-size:10px;color:var(--accent2)">✓ RESOLVED</span>`
        }
      </div>
    </div>`).join('');
}

function renderBlocklist() {
  const tbody = document.getElementById('blocklist-tbody');
  const empty = document.getElementById('block-empty');
  const badge = document.getElementById('block-count-badge');
  badge.textContent = `${state.blocklist.length} IPs`;

  if (state.blocklist.length === 0) {
    empty.style.display = 'flex';
    tbody.innerHTML = '';
    return;
  }
  empty.style.display = 'none';

  tbody.innerHTML = state.blocklist.map((b,i) => `
    <tr>
      <td><span class="ip-tag">${esc(b.ip)}</span></td>
      <td style="color:var(--warn)">${esc(b.reason)}</td>
      <td>
        <span style="font-family:'Orbitron',monospace;font-size:12px;color:${b.score>=80?'var(--danger)':b.score>=60?'var(--warn)':'var(--low)'}">
          ${b.score}
        </span>
      </td>
      <td style="color:var(--muted);font-family:'Share Tech Mono',monospace;font-size:10px">
        ${formatTime(b.firstSeen)}
      </td>
      <td style="color:var(--muted);font-family:'Share Tech Mono',monospace;font-size:10px">
        ${formatTime(b.lastSeen)}
      </td>
      <td><span class="sev-badge sev-critical">BLOCKED</span></td>
      <td>
        <button class="btn-resolve" onclick="unblockIP(${i})" style="border-color:var(--danger);color:var(--danger)">
          UNBLOCK
        </button>
      </td>
    </tr>`).join('');
}

// ═══════════════════════════════════════════════
//  ACTIONS
// ═══════════════════════════════════════════════
function resolveAlert(idx) {
  state.threats[idx].resolved = true;
  state.stats.threats = state.threats.filter(t => !t.resolved).length;
  updateStatsUI();
  renderThreats();
}

function unblockIP(idx) {
  state.blocklist.splice(idx, 1);
  state.stats.blocked = state.blocklist.length;
  updateStatsUI();
  renderBlocklist();
}

// Filter
document.getElementById('sev-filter').addEventListener('change', function() {
  state.sevFilter = this.value;
  renderLogs();
});

// ═══════════════════════════════════════════════
//  FLASH NOTIFICATION
// ═══════════════════════════════════════════════
function showFlash(msg) {
  const container = document.getElementById('alert-flash');
  const div = document.createElement('div');
  div.className = 'flash-msg';
  div.textContent = msg;
  container.appendChild(div);
  setTimeout(() => div.remove(), 3600);
}

// ═══════════════════════════════════════════════
//  VOLUME TICKER (shift every minute)
// ═══════════════════════════════════════════════
setInterval(() => {
  state.volumeData.shift();
  state.volumeData.push(0);
  volumeChart.data.datasets[0].data = [...state.volumeData];
  volumeChart.update('none');
}, 60000);

// ═══════════════════════════════════════════════
//  DEMO MODE — simulated data when no backend
// ═══════════════════════════════════════════════
const DEMO_IPS  = ['192.168.1.105','10.0.0.23','172.16.4.88','45.33.32.156','185.220.101.47','203.0.113.42'];
const DEMO_EVTS = ['firewall','auth','network','intrusion','anomaly'];
const DEMO_SEVS = ['critical','high','medium','low','info'];
const DEMO_MSGS = [
  'SSH brute force detected — 312 attempts in 60s',
  'Firewall blocked inbound TCP:22 from unknown host',
  'Multiple failed login attempts — account lockout triggered',
  'Unusual outbound traffic spike detected on port 443',
  'Port scan detected — 1024 ports in 2s',
  'DNS query flood from internal subnet',
  'SQL injection pattern detected in HTTP request',
  'Successful auth from new geolocation',
  'Connection attempt to known C2 server',
  'ICMP flood — 10,000 pkt/s from external',
];
const DEMO_THREATS = [
  { threat_type: 'SSH Brute Force',   description: 'Over 300 failed SSH attempts from single IP in 60 seconds.' },
  { threat_type: 'Port Scan',         description: 'Sequential port scan across full range detected.' },
  { threat_type: 'C2 Beacon',         description: 'Periodic outbound connection to known C2 endpoint.' },
  { threat_type: 'Data Exfiltration', description: 'Abnormally large outbound transfer on port 443.' },
  { threat_type: 'SQL Injection',     description: 'Injection pattern detected in web request parameters.' },
];

function rnd(arr) { return arr[Math.floor(Math.random() * arr.length)]; }
function randInt(a,b) { return Math.floor(Math.random()*(b-a+1))+a; }

function demoLog() {
  const sev = Math.random() < 0.08 ? 'critical'
            : Math.random() < 0.15 ? 'high'
            : Math.random() < 0.3  ? 'medium'
            : Math.random() < 0.5  ? 'low'
            : 'info';
  return {
    timestamp: new Date().toISOString(),
    source_ip: rnd(DEMO_IPS),
    destination_ip: `10.0.0.${randInt(1,254)}`,
    event_type: rnd(DEMO_EVTS),
    severity: sev,
    raw_message: rnd(DEMO_MSGS),
  };
}

function demoThreat() {
  const t = rnd(DEMO_THREATS);
  return {
    ...t,
    source_ip: rnd(DEMO_IPS),
    threat_score: randInt(65,99),
    timestamp: new Date().toISOString(),
    resolved: false,
  };
}

// FIX 2: increased from 1500ms → 4000ms so real WS has time to connect
// before demo mode kicks in
setTimeout(() => {
  if (!state.wsConnected) {
    console.log('Demo mode active — no backend connection detected');
    document.getElementById('ws-label').textContent = 'DEMO';
    document.getElementById('ws-label').style.color = 'var(--warn)';
    document.getElementById('ws-dot').style.background = 'var(--warn)';
    document.getElementById('ws-dot').style.boxShadow = '0 0 10px var(--warn)';

    // Seed some initial data
    for(let i=0;i<25;i++) ingestLog({...demoLog(), timestamp: new Date(Date.now()-i*15000).toISOString()});
    ingestThreat(demoThreat());

    // Stream logs
    setInterval(() => {
      ingestLog(demoLog());
      if(Math.random()<0.04) ingestThreat(demoThreat());
    }, 800);
  }
}, 4000);

// ═══════════════════════════════════════════════
//  HELPERS
// ═══════════════════════════════════════════════
function formatTime(ts) {
  if (!ts) return '—';
  try {
    return new Date(ts).toLocaleTimeString('en-US', { hour12:false });
  } catch { return ts; }
}

function esc(str) {
  return String(str||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}