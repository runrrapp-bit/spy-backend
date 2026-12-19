'use strict';

let authToken = localStorage.getItem('fc_token') || '';
let parentEmail = localStorage.getItem('fc_email') || '';
let devicesCache = [];

const authSection = document.getElementById('authSection');
const dashboardSection = document.getElementById('dashboardSection');
const userBar = document.getElementById('userBar');
const parentEmailLabel = document.getElementById('parentEmailLabel');
const authError = document.getElementById('authError');
const deviceSelect = document.getElementById('deviceSelect');
const dateSelect = document.getElementById('dateSelect');
const statusNotice = document.getElementById('statusNotice');

function showNotice(msg) {
  statusNotice.textContent = msg;
  statusNotice.classList.remove('hidden');
  setTimeout(() => statusNotice.classList.add('hidden'), 5000);
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

async function apiFetch(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (authToken) headers.Authorization = `Bearer ${authToken}`;
  if (options.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  const res = await fetch(path, { ...options, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

async function authenticate(endpoint) {
  authError.textContent = '';
  const email = document.getElementById('emailInput').value.trim();
  const password = document.getElementById('passwordInput').value;
  try {
    const data = await apiFetch(endpoint, {
      method: 'POST',
      body: JSON.stringify({ email, password })
    });
    authToken = data.token;
    parentEmail = data.email;
    localStorage.setItem('fc_token', authToken);
    localStorage.setItem('fc_email', parentEmail);
    renderAuthState();
    await loadDevices();
  } catch (err) {
    authError.textContent = err.message;
  }
}

document.getElementById('authForm').addEventListener('submit', (e) => {
  e.preventDefault();
  authenticate('/api/auth/login');
});

document.getElementById('btnRegister').addEventListener('click', () => {
  authenticate('/api/auth/register');
});

document.getElementById('btnLogout').addEventListener('click', () => {
  authToken = '';
  parentEmail = '';
  localStorage.removeItem('fc_token');
  localStorage.removeItem('fc_email');
  renderAuthState();
});

document.getElementById('btnRefresh').addEventListener('click', loadDevices);
deviceSelect.addEventListener('change', onDeviceChanged);
dateSelect.addEventListener('change', loadDayReport);

document.getElementById('btnRequestPhoto').addEventListener('click', async () => {
  const deviceId = deviceSelect.value;
  if (!deviceId) return;
  try {
    await apiFetch(`/api/parent/devices/${encodeURIComponent(deviceId)}/request-photo`, {
      method: 'POST',
      body: JSON.stringify({ reason: 'Parent dashboard check-in' })
    });
    showNotice('Transparent status photo request queued. The device will display a visible notification.');
  } catch (err) {
    showNotice(`Error: ${err.message}`);
  }
});

document.getElementById('btnSaveConfig').addEventListener('click', async () => {
  const deviceId = deviceSelect.value;
  if (!deviceId) return;
  const alertKeywords = document.getElementById('keywordsInput').value
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const approvedContacts = document.getElementById('approvedInput').value
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  try {
    await apiFetch(`/api/parent/devices/${encodeURIComponent(deviceId)}/config`, {
      method: 'POST',
      body: JSON.stringify({ alertKeywords, approvedContacts })
    });
    showNotice('Alert keywords and approved contacts updated for next device sync.');
    await loadDevices();
  } catch (err) {
    showNotice(`Error: ${err.message}`);
  }
});

function renderAuthState() {
  const loggedIn = Boolean(authToken);
  authSection.classList.toggle('hidden', loggedIn);
  dashboardSection.classList.toggle('hidden', !loggedIn);
  userBar.classList.toggle('hidden', !loggedIn);
  parentEmailLabel.textContent = parentEmail;
}

async function loadDevices() {
  try {
    const data = await apiFetch('/api/parent/devices');
    devicesCache = data.devices || [];
    const prevDevice = deviceSelect.value;
    deviceSelect.innerHTML = '';

    if (devicesCache.length === 0) {
      deviceSelect.innerHTML = '<option value="">No linked devices yet</option>';
      dateSelect.innerHTML = '<option value="">—</option>';
      return;
    }

    for (const d of devicesCache) {
      const opt = document.createElement('option');
      opt.value = d.deviceId;
      opt.textContent = `${d.deviceName} (${d.deviceId})`;
      deviceSelect.appendChild(opt);
    }

    if (prevDevice && devicesCache.some((d) => d.deviceId === prevDevice)) {
      deviceSelect.value = prevDevice;
    }
    onDeviceChanged();
  } catch (err) {
    if (err.message === 'Unauthorized') {
      document.getElementById('btnLogout').click();
    } else {
      showNotice(`Error loading devices: ${err.message}`);
    }
  }
}

function onDeviceChanged() {
  const device = devicesCache.find((d) => d.deviceId === deviceSelect.value);
  if (!device) return;

  document.getElementById('keywordsInput').value = (device.alertKeywords || []).join(', ');
  document.getElementById('approvedInput').value = (device.approvedContacts || []).join(', ');

  dateSelect.innerHTML = '';
  const dates = device.dates || [];
  if (dates.length === 0) {
    dateSelect.innerHTML = '<option value="">No synced dates</option>';
    return;
  }
  for (const dt of dates) {
    const opt = document.createElement('option');
    opt.value = dt;
    opt.textContent = dt;
    dateSelect.appendChild(opt);
  }
  loadDayReport();
}

async function loadDayReport() {
  const deviceId = deviceSelect.value;
  const date = dateSelect.value;
  if (!deviceId || !date) return;

  const data = await apiFetch(
    `/api/parent/devices/${encodeURIComponent(deviceId)}/dates/${encodeURIComponent(date)}`
  );

  // Stats
  document.getElementById('statScreenOn').textContent =
    `${data.usageReport?.totalScreenOnMinutes ?? 0} min`;
  document.getElementById('statCalls').textContent = String((data.callLogs || []).length);
  document.getElementById('statSms').textContent = String((data.smsSummaries || []).length);
  document.getElementById('statPhotos').textContent = String((data.photos || []).length);

  // Download links
  const baseDl = `/api/parent/devices/${encodeURIComponent(deviceId)}/dates/${encodeURIComponent(date)}/download`;
  const tokenQ = `?token=${encodeURIComponent(authToken)}`;
  setDownloadLink('dlUsage', Boolean(data.usageReport), `${baseDl}/usage_report.txt${tokenQ}`);
  setDownloadLink('dlCalls', (data.callLogs || []).length > 0, `${baseDl}/call_logs.csv${tokenQ}`);
  setDownloadLink('dlSms', (data.smsSummaries || []).length > 0, `${baseDl}/sms_summary.csv${tokenQ}`);
  setDownloadLink('dlLocations', (data.locations || []).length > 0, `${baseDl}/location_history.csv${tokenQ}`);

  // Usage bars
  const usageEl = document.getElementById('usageContainer');
  const apps = data.usageReport?.apps || [];
  if (apps.length === 0) {
    usageEl.innerHTML = '<div class="muted">No app usage data for this date.</div>';
  } else {
    const maxMin = Math.max(1, ...apps.map((a) => Number(a.foregroundTimeMinutes || 0)));
    usageEl.innerHTML = apps
      .map((a) => {
        const mins = Number(a.foregroundTimeMinutes || 0);
        const pct = Math.round((mins / maxMin) * 100);
        return `
          <div class="usage-row">
            <div class="usage-meta">
              <span><strong>${escapeHtml(a.appName)}</strong> <span class="muted">(${escapeHtml(a.packageName)})</span></span>
              <span>${mins} min</span>
            </div>
            <div class="usage-bar-track"><div class="usage-bar-fill" style="width:${pct}%"></div></div>
          </div>`;
      })
      .join('');
  }

  // Calls table
  const callsBody = document.getElementById('callsTableBody');
  if (!data.callLogs || data.callLogs.length === 0) {
    callsBody.innerHTML = '<tr><td colspan="5" class="muted">No call logs for this date.</td></tr>';
  } else {
    callsBody.innerHTML = data.callLogs
      .map(
        (c) => `
        <tr>
          <td>${escapeHtml(c.date_time)}</td>
          <td>${escapeHtml(c.contact_name)}</td>
          <td>${escapeHtml(c.phone_number)}</td>
          <td>${escapeHtml(c.call_type)}</td>
          <td>${escapeHtml(c.duration_seconds)}</td>
        </tr>`
      )
      .join('');
  }

  // SMS table
  const smsBody = document.getElementById('smsTableBody');
  if (!data.smsSummaries || data.smsSummaries.length === 0) {
    smsBody.innerHTML = '<tr><td colspan="6" class="muted">No SMS summaries for this date.</td></tr>';
  } else {
    smsBody.innerHTML = data.smsSummaries
      .map((s) => {
        const keywords = s.matched_keywords
          ? s.matched_keywords
              .split('|')
              .map((k) => `<span class="pill pill-alert">${escapeHtml(k)}</span>`)
              .join(' ')
          : '<span class="muted">None</span>';
        const approved =
          s.is_approved_contact === 'true'
            ? '<span class="pill pill-ok">Approved</span>'
            : '<span class="muted">Not listed</span>';
        return `
          <tr>
            <td>${escapeHtml(s.date_time)}</td>
            <td>${escapeHtml(s.contact_name)} (${escapeHtml(s.address)})</td>
            <td>${escapeHtml(s.direction)}</td>
            <td>${approved}</td>
            <td>${keywords}</td>
            <td>${escapeHtml(s.preview_or_note)}</td>
          </tr>`;
      })
      .join('');
  }

  // Photos gallery
  const photosGrid = document.getElementById('photosGrid');
  if (!data.photos || data.photos.length === 0) {
    photosGrid.innerHTML = '<div class="muted">No status photos for this date.</div>';
  } else {
    photosGrid.innerHTML = data.photos
      .map((file) => {
        const src = `/api/parent/devices/${encodeURIComponent(deviceId)}/dates/${encodeURIComponent(date)}/photos/${encodeURIComponent(file)}${tokenQ}`;
        return `
          <div class="photo-card">
            <img src="${src}" alt="${escapeHtml(file)}" loading="lazy" />
            <div class="photo-caption">${escapeHtml(file)}</div>
          </div>`;
      })
      .join('');
  }

  // Locations table
  const locBody = document.getElementById('locationsTableBody');
  if (!data.locations || data.locations.length === 0) {
    locBody.innerHTML = '<tr><td colspan="5" class="muted">No location entries for this date.</td></tr>';
  } else {
    locBody.innerHTML = data.locations
      .map(
        (l) => `
        <tr>
          <td>${escapeHtml(l.date_time)}</td>
          <td>${escapeHtml(l.latitude)}</td>
          <td>${escapeHtml(l.longitude)}</td>
          <td>${escapeHtml(l.accuracy_meters)}</td>
          <td>${escapeHtml(l.provider)}</td>
        </tr>`
      )
      .join('');
  }
}

function setDownloadLink(id, visible, href) {
  const el = document.getElementById(id);
  el.classList.toggle('hidden', !visible);
  if (visible) el.href = href;
}

renderAuthState();
if (authToken) {
  loadDevices();
}
