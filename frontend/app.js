const API = 'http://localhost:8000';

const state = {
  token: localStorage.getItem('securescan_token') || null,
  username: localStorage.getItem('securescan_username') || null,
  currentReport: null,
};

// ─── UTILS ────────────────────────────────────────────────────────────────────

function showToast(msg, type = 'info', duration = 4000) {
  const container = document.getElementById('toastContainer');
  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  toast.textContent = msg;
  container.appendChild(toast);
  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateX(20px)';
    toast.style.transition = 'all 0.3s ease';
    setTimeout(() => toast.remove(), 300);
  }, duration);
}

function setStatus(elId, msg, type) {
  const el = document.getElementById(elId);
  if (!el) return;
  el.textContent = msg;
  el.className = `status-msg ${type} show`;
}

function clearStatus(elId) {
  const el = document.getElementById(elId);
  if (el) el.className = 'status-msg';
}

async function apiCall(endpoint, options = {}) {
  const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
  if (state.token) headers['Authorization'] = `Bearer ${state.token}`;

  const res = await fetch(`${API}${endpoint}`, { ...options, headers });
  const data = await res.json();

  if (!res.ok) {
    const msg = data.detail || `Error ${res.status}`;
    throw new Error(Array.isArray(msg) ? msg[0]?.msg || JSON.stringify(msg) : msg);
  }
  return data;
}

function formatDate(iso) {
  const d = new Date(iso);
  return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })
    + ' at ' + d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' });
}

function getGrade(score) {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

function getScoreColor(score) {
  if (score >= 75) return '#2ed573';
  if (score >= 50) return '#00d4ff';
  if (score >= 30) return '#ffa502';
  return '#ff4757';
}

// ─── AUTH ─────────────────────────────────────────────────────────────────────

function updateAuthUI() {
  const loggedIn = !!state.token;
  document.getElementById('authStatusBar').style.display = loggedIn ? 'flex' : 'none';
  document.getElementById('authForms').style.display = loggedIn ? 'none' : 'block';
  document.getElementById('usernameDisplay').textContent = state.username || '';

  const scanTab = document.querySelector('[data-tab="scan"]');
  const historyTab = document.querySelector('[data-tab="history"]');
  if (loggedIn) {
    scanTab.style.opacity = '1';
    historyTab.style.opacity = '1';
  } else {
    scanTab.style.opacity = '0.4';
    historyTab.style.opacity = '0.4';
  }
}

async function handleRegister(e) {
  e.preventDefault();
  clearStatus('registerStatus');
  const email = document.getElementById('regEmail').value.trim();
  const username = document.getElementById('regUsername').value.trim();
  const password = document.getElementById('regPassword').value;
  const btn = document.getElementById('registerBtn');

  if (!email || !username || !password) {
    setStatus('registerStatus', 'All fields are required.', 'error');
    return;
  }

  btn.disabled = true;
  btn.textContent = 'Creating...';

  try {
    await apiCall('/auth/register', {
      method: 'POST',
      body: JSON.stringify({ email, username, password }),
    });
    setStatus('registerStatus', '✓ Account created. You can now log in.', 'success');
    document.getElementById('loginUsername').value = username;
    document.getElementById('loginPassword').focus();
    showToast('Account created successfully!', 'success');
  } catch (err) {
    setStatus('registerStatus', err.message, 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Create Account';
  }
}

async function handleLogin(e) {
  e.preventDefault();
  clearStatus('loginStatus');
  const username = document.getElementById('loginUsername').value.trim();
  const password = document.getElementById('loginPassword').value;
  const btn = document.getElementById('loginBtn');

  if (!username || !password) {
    setStatus('loginStatus', 'Username and password required.', 'error');
    return;
  }

  btn.disabled = true;
  btn.textContent = 'Authenticating...';

  try {
    const data = await apiCall('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    });
    state.token = data.access_token;
    state.username = username;
    localStorage.setItem('securescan_token', data.access_token);
    localStorage.setItem('securescan_username', username);
    updateAuthUI();
    showToast(`Welcome back, ${username}!`, 'success');
    switchTab('scan');
  } catch (err) {
    setStatus('loginStatus', err.message, 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Login';
  }
}

function handleLogout() {
  state.token = null;
  state.username = null;
  localStorage.removeItem('securescan_token');
  localStorage.removeItem('securescan_username');
  updateAuthUI();
  document.getElementById('reportContainer').classList.remove('show');
  showToast('Logged out successfully.', 'info');
  switchTab('auth');
}

// ─── SCANNER ──────────────────────────────────────────────────────────────────

async function handleScan() {
  if (!state.token) {
    showToast('Please log in first.', 'error');
    switchTab('auth');
    return;
  }

  const urlInput = document.getElementById('scanUrl');
  const url = urlInput.value.trim();
  if (!url) {
    showToast('Please enter a URL to scan.', 'error');
    urlInput.focus();
    return;
  }

  const btn = document.getElementById('scanBtn');
  const loader = document.getElementById('scanLoader');
  const reportContainer = document.getElementById('reportContainer');

  btn.disabled = true;
  loader.classList.add('show');
  reportContainer.classList.remove('show');

  const loadingMessages = [
    'Checking connectivity...',
    'Analyzing HTTPS...',
    'Scanning security headers...',
    'Calculating risk score...',
  ];
  let msgIdx = 0;
  const loaderSub = document.getElementById('loaderSubtext');
  const msgInterval = setInterval(() => {
    msgIdx = (msgIdx + 1) % loadingMessages.length;
    loaderSub.textContent = loadingMessages[msgIdx];
  }, 1200);

  try {
    const report = await apiCall('/scan', {
      method: 'POST',
      body: JSON.stringify({ url }),
    });
    clearInterval(msgInterval);
    loader.classList.remove('show');
    renderReport(report);
    reportContainer.classList.add('show');
    reportContainer.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    showToast(`Scan complete — Score: ${report.score}/100`, report.score >= 70 ? 'success' : 'error');
  } catch (err) {
    clearInterval(msgInterval);
    loader.classList.remove('show');
    showToast('Scan failed: ' + err.message, 'error');
    if (err.message.includes('credentials') || err.message.includes('401')) {
      handleLogout();
    }
  } finally {
    btn.disabled = false;
  }
}

function renderReport(report) {
  const score = Math.round(report.score);
  const grade = getGrade(score);
  const color = getScoreColor(score);

  // Score ring
  const circumference = 283;
  const offset = circumference - (score / 100) * circumference;
  const ring = document.getElementById('scoreRingFill');
  ring.style.stroke = color;
  setTimeout(() => { ring.style.strokeDashoffset = offset; }, 50);

  document.getElementById('scoreNumber').textContent = score;
  document.getElementById('scoreNumber').style.color = color;

  // Grade badge
  const gradeEl = document.getElementById('reportGrade');
  gradeEl.textContent = `Grade ${grade}`;
  gradeEl.className = `report-grade grade-${grade}`;

  // URL & timestamp
  document.getElementById('reportUrl').textContent = report.url;
  document.getElementById('reportTimestamp').textContent = formatDate(report.created_at);
  document.getElementById('reportId').textContent = `#${report.id}`;

  // Issues
  const issuesList = document.getElementById('issuesList');
  issuesList.innerHTML = report.issues.map(issue => `
    <div class="issue-item">
      <span class="issue-icon">⚠</span>
      <span>${issue}</span>
    </div>
  `).join('');

  // Recommendations
  const recList = document.getElementById('recList');
  recList.innerHTML = report.recommendations.map(rec => `
    <div class="issue-item">
      <span class="issue-icon">→</span>
      <span>${rec}</span>
    </div>
  `).join('');

  // Headers check
  const raw = report.raw_data;
  const headers = raw.headers || {};
  const headerChecks = [
    { name: 'HTTPS', pass: raw.https },
    { name: 'CSP', pass: headers['Content-Security-Policy'] },
    { name: 'HSTS', pass: headers['Strict-Transport-Security'] },
    { name: 'X-Frame', pass: headers['X-Frame-Options'] },
    { name: 'X-Content-Type', pass: headers['X-Content-Type-Options'] },
    { name: 'Referrer-Policy', pass: headers['Referrer-Policy'] },
    { name: 'Permissions', pass: headers['Permissions-Policy'] },
    { name: 'Reachable', pass: raw.reachable },
  ];

  document.getElementById('headersGrid').innerHTML = headerChecks.map(h => `
    <div class="header-check">
      <div class="header-check-dot ${h.pass ? 'pass' : 'fail'}"></div>
      <span class="header-check-name">${h.name}</span>
      <span style="font-size:11px;color:${h.pass ? 'var(--success)' : 'var(--danger)'}">${h.pass ? '✓' : '✗'}</span>
    </div>
  `).join('');

  // Raw data
  document.getElementById('rawData').textContent = JSON.stringify(raw, null, 2);
}

function toggleRawData() {
  const raw = document.getElementById('rawData');
  const btn = document.getElementById('rawToggleBtn');
  const visible = raw.classList.toggle('show');
  btn.textContent = visible ? '▲ Hide Raw Data' : '▼ Show Raw Data';
}

// ─── HISTORY ──────────────────────────────────────────────────────────────────

async function loadHistory() {
  if (!state.token) {
    document.getElementById('historyList').innerHTML = `
      <div class="history-empty">
        <div class="empty-icon">🔒</div>
        <div>Login to view your scan history</div>
      </div>`;
    return;
  }

  document.getElementById('historyList').innerHTML = `
    <div class="history-empty">
      <div class="empty-icon">⟳</div>
      <div>Loading...</div>
    </div>`;

  try {
    const reports = await apiCall('/reports');
    const list = document.getElementById('historyList');

    if (!reports.length) {
      list.innerHTML = `
        <div class="history-empty">
          <div class="empty-icon">📭</div>
          <div>No scans yet. Run your first scan!</div>
        </div>`;
      return;
    }

    list.innerHTML = reports.map(r => {
      const score = Math.round(r.score);
      const color = getScoreColor(score);
      return `
        <div class="history-item" onclick="loadReportById(${r.id})">
          <div class="history-score" style="color:${color}">${score}</div>
          <div class="history-info">
            <div class="history-url">${r.url}</div>
            <div class="history-time">${formatDate(r.created_at)}</div>
          </div>
          <div class="history-issues">${r.issues.length} issue${r.issues.length !== 1 ? 's' : ''}</div>
        </div>
      `;
    }).join('');
  } catch (err) {
    showToast('Failed to load history: ' + err.message, 'error');
  }
}

async function loadReportById(id) {
  try {
    const report = await apiCall(`/report/${id}`);
    switchTab('scan');
    renderReport(report);
    document.getElementById('reportContainer').classList.add('show');
    document.getElementById('reportContainer').scrollIntoView({ behavior: 'smooth' });
  } catch (err) {
    showToast('Failed to load report: ' + err.message, 'error');
  }
}

// ─── TABS ─────────────────────────────────────────────────────────────────────

function switchTab(tab) {
  document.querySelectorAll('.tab-btn').forEach(b => {
    b.classList.toggle('active', b.dataset.tab === tab);
  });
  document.querySelectorAll('.panel').forEach(p => {
    p.classList.toggle('active', p.id === `panel-${tab}`);
  });

  if (tab === 'history') loadHistory();
}

// ─── INIT ─────────────────────────────────────────────────────────────────────

document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  document.getElementById('registerForm').addEventListener('submit', handleRegister);
  document.getElementById('loginForm').addEventListener('submit', handleLogin);
  document.getElementById('logoutBtn').addEventListener('click', handleLogout);
  document.getElementById('scanBtn').addEventListener('click', handleScan);
  document.getElementById('rawToggleBtn').addEventListener('click', toggleRawData);

  document.getElementById('scanUrl').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') handleScan();
  });

  updateAuthUI();

  if (state.token) {
    switchTab('scan');
  } else {
    switchTab('auth');
  }
});
