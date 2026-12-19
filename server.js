'use strict';

const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { URL } = require('node:url');

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';
const DATA_DIR = process.env.DATA_DIR ? path.resolve(process.env.DATA_DIR) : path.join(__dirname, 'data');
const PUBLIC_DIR = path.join(__dirname, 'public');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const SECRET_FILE = path.join(DATA_DIR, '.secret');

fs.mkdirSync(DATA_DIR, { recursive: true });

const AUTH_SECRET = process.env.AUTH_SECRET || loadOrCreateSecret();

function loadOrCreateSecret() {
  if (fs.existsSync(SECRET_FILE)) {
    return fs.readFileSync(SECRET_FILE, 'utf8').trim();
  }
  const secret = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(SECRET_FILE, secret, { mode: 0o600 });
  return secret;
}

// --- Security & Helpers ---

function sanitizeSegment(value, fallback = 'unknown') {
  const cleaned = String(value || '')
    .trim()
    .replace(/[^a-zA-Z0-9._-]/g, '_')
    .replace(/\.{2,}/g, '_');
  return cleaned || fallback;
}

function sanitizeDate(value) {
  const str = String(value || '').trim();
  if (/^\d{4}-\d{2}-\d{2}$/.test(str)) return str;
  return new Date().toISOString().slice(0, 10);
}

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  const [salt, keyHex] = String(storedHash || '').split(':');
  if (!salt || !keyHex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(keyHex, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function createToken(user) {
  const payload = Buffer.from(
    JSON.stringify({
      parentId: user.parentId,
      email: user.email,
      iat: Date.now()
    })
  ).toString('base64url');
  const sig = crypto
    .createHmac('sha256', AUTH_SECRET)
    .update(payload)
    .digest('base64url');
  return `${payload}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [payload, sig] = token.split('.');
  const expectedSig = crypto
    .createHmac('sha256', AUTH_SECRET)
    .update(payload)
    .digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    return JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

function getAuthUser(req, parsedUrl) {
  const header = req.headers.authorization || '';
  let token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
  if (!token && parsedUrl.searchParams.has('token')) {
    token = parsedUrl.searchParams.get('token').trim();
  }
  return verifyToken(token);
}

function readJsonFile(filePath, fallback) {
  if (!fs.existsSync(filePath)) return fallback;
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return fallback;
  }
}

function writeJsonFile(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf8');
}

function csvEscape(val) {
  const s = String(val ?? '');
  if (/[",\n\r]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function parseCsvLine(line) {
  const result = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"' && line[i + 1] === '"') {
        current += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        current += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      result.push(current);
      current = '';
    } else {
      current += ch;
    }
  }
  result.push(current);
  return result;
}

function readCsvAsObjects(filePath) {
  if (!fs.existsSync(filePath)) return [];
  const lines = fs
    .readFileSync(filePath, 'utf8')
    .split(/\r?\n/)
    .filter((l) => l.trim().length > 0);
  if (lines.length < 2) return [];
  const headers = parseCsvLine(lines[0]);
  return lines.slice(1).map((line) => {
    const values = parseCsvLine(line);
    const obj = {};
    headers.forEach((h, idx) => {
      obj[h] = values[idx] ?? '';
    });
    return obj;
  });
}

function mergeCsvRows(filePath, headers, newRows, keyFn) {
  const existing = readCsvAsObjects(filePath);
  const map = new Map();
  for (const row of existing) {
    map.set(keyFn(row), row);
  }
  for (const row of newRows) {
    map.set(keyFn(row), row);
  }
  const allRows = Array.from(map.values()).sort(
    (a, b) => Number(b.timestamp || 0) - Number(a.timestamp || 0)
  );
  const lines = [
    headers.join(','),
    ...allRows.map((row) => headers.map((h) => csvEscape(row[h])).join(','))
  ];
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, lines.join('\n') + '\n', 'utf8');
}

function sendJson(res, statusCode, body) {
  const data = JSON.stringify(body);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(data)
  });
  res.end(data);
}

function readBodyBuffer(req, maxBytes = 15 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('Payload too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function parseMultipart(buffer, contentType) {
  const match = /boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(contentType || '');
  if (!match) return { fields: {}, files: {} };
  const boundary = `--${match[1] || match[2]}`;
  const boundaryBuf = Buffer.from(boundary);
  const fields = {};
  const files = {};

  let pos = buffer.indexOf(boundaryBuf);
  while (pos !== -1) {
    const start = pos + boundaryBuf.length;
    if (buffer.slice(start, start + 2).toString() === '--') break;
    const partStart = start + 2; // skip \r\n
    const nextBoundary = buffer.indexOf(boundaryBuf, partStart);
    if (nextBoundary === -1) break;
    const partBuf = buffer.slice(partStart, nextBoundary - 2); // strip trailing \r\n
    const headerEnd = partBuf.indexOf(Buffer.from('\r\n\r\n'));
    if (headerEnd !== -1) {
      const headerStr = partBuf.slice(0, headerEnd).toString('utf8');
      const bodyBuf = partBuf.slice(headerEnd + 4);
      const nameMatch = /name="([^"]+)"/i.exec(headerStr);
      const filenameMatch = /filename="([^"]+)"/i.exec(headerStr);
      if (nameMatch) {
        const fieldName = nameMatch[1];
        if (filenameMatch) {
          files[fieldName] = {
            filename: filenameMatch[1],
            data: bodyBuf
          };
        } else {
          fields[fieldName] = bodyBuf.toString('utf8');
        }
      }
    }
    pos = nextBoundary;
  }
  return { fields, files };
}

function getParentDevicesFile(parentId) {
  return path.join(DATA_DIR, sanitizeSegment(parentId), 'devices.json');
}

function upsertDevice(parentId, deviceId, deviceName) {
  const file = getParentDevicesFile(parentId);
  const devices = readJsonFile(file, {});
  const safeId = sanitizeSegment(deviceId);
  const existing = devices[safeId] || {
    deviceId: safeId,
    deviceName: deviceName || safeId,
    photoRequested: false,
    photoRequestReason: '',
    alertKeywords: ['meet', 'address', 'password', 'secret', 'urgent'],
    approvedContacts: []
  };
  if (deviceName) existing.deviceName = deviceName;
  existing.lastSeen = new Date().toISOString();
  devices[safeId] = existing;
  writeJsonFile(file, devices);
  return existing;
}

function listDeviceDates(parentId, deviceId) {
  const dir = path.join(DATA_DIR, sanitizeSegment(parentId), sanitizeSegment(deviceId));
  if (!fs.existsSync(dir)) return [];
  return fs
    .readdirSync(dir, { withFileTypes: true })
    .filter((d) => d.isDirectory() && /^\d{4}-\d{2}-\d{2}$/.test(d.name))
    .map((d) => d.name)
    .sort()
    .reverse();
}

// --- Static File Serving ---

function serveStatic(res, reqPath) {
  const relPath = reqPath === '/' ? 'index.html' : reqPath.replace(/^\/+/, '');
  const fullPath = path.normalize(path.join(PUBLIC_DIR, relPath));
  if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath)) {
    return false;
  }
  const ext = path.extname(fullPath).toLowerCase();
  const mimeTypes = {
    '.html': 'text/html; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.svg': 'image/svg+xml'
  };
  const content = fs.readFileSync(fullPath);
  res.writeHead(200, {
    'Content-Type': mimeTypes[ext] || 'application/octet-stream',
    'Content-Length': content.length
  });
  res.end(content);
  return true;
}

// --- HTTP Request Router ---

const server = http.createServer(async (req, res) => {
  try {
    const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = parsedUrl.pathname;

    // 0. Health check (for Render / cloud hosting)
    if (req.method === 'GET' && pathname === '/health') {
      return sendJson(res, 200, { ok: true, status: 'healthy' });
    }

    // 1. Auth: Register
    if (req.method === 'POST' && pathname === '/api/auth/register') {
      const body = JSON.parse((await readBodyBuffer(req)).toString('utf8') || '{}');
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (!email || !email.includes('@') || password.length < 6) {
        return sendJson(res, 400, { error: 'Valid email and password (6+ chars) required.' });
      }
      const users = readJsonFile(USERS_FILE, {});
      if (users[email]) {
        return sendJson(res, 409, { error: 'Account already exists. Please sign in.' });
      }
      const parentId = `parent_${crypto.randomBytes(6).toString('hex')}`;
      users[email] = {
        parentId,
        email,
        passwordHash: hashPassword(password),
        createdAt: new Date().toISOString()
      };
      writeJsonFile(USERS_FILE, users);
      const token = createToken(users[email]);
      return sendJson(res, 201, { token, email, parentId });
    }

    // 2. Auth: Login
    if (req.method === 'POST' && pathname === '/api/auth/login') {
      const body = JSON.parse((await readBodyBuffer(req)).toString('utf8') || '{}');
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      const users = readJsonFile(USERS_FILE, {});
      const user = users[email];
      if (!user || !verifyPassword(password, user.passwordHash)) {
        return sendJson(res, 401, { error: 'Invalid email or password.' });
      }
      const token = createToken(user);
      return sendJson(res, 200, { token, email: user.email, parentId: user.parentId });
    }

    // 3. Authenticated Sync Report Upload (Call logs, SMS summaries, Usage, Location)
    if (req.method === 'POST' && pathname === '/api/sync/report') {
      const auth = getAuthUser(req, parsedUrl);
      if (!auth) return sendJson(res, 401, { error: 'Unauthorized' });

      const payload = JSON.parse((await readBodyBuffer(req)).toString('utf8') || '{}');
      const deviceId = sanitizeSegment(payload.deviceId);
      const deviceName = String(payload.deviceName || deviceId);
      const date = sanitizeDate(payload.date);

      upsertDevice(auth.parentId, deviceId, deviceName);

      const dayDir = path.join(DATA_DIR, sanitizeSegment(auth.parentId), deviceId, date);
      fs.mkdirSync(dayDir, { recursive: true });

      // Save Call Logs as CSV
      const callLogs = Array.isArray(payload.callLogs) ? payload.callLogs : [];
      if (callLogs.length > 0) {
        const callRows = callLogs.map((c) => ({
          timestamp: String(c.timestampMs || 0),
          date_time: String(c.dateTime || ''),
          phone_number: String(c.phoneNumber || ''),
          contact_name: String(c.contactName || 'Unknown'),
          duration_seconds: String(c.durationSeconds || 0),
          call_type: String(c.callType || 'UNKNOWN')
        }));
        mergeCsvRows(
          path.join(dayDir, 'call_logs.csv'),
          ['timestamp', 'date_time', 'phone_number', 'contact_name', 'duration_seconds', 'call_type'],
          callRows,
          (r) => `${r.timestamp}_${r.phone_number}_${r.call_type}`
        );
      }

      // Save SMS Summaries as CSV
      const smsList = Array.isArray(payload.smsSummaries) ? payload.smsSummaries : [];
      if (smsList.length > 0) {
        const smsRows = smsList.map((s) => ({
          timestamp: String(s.timestampMs || 0),
          date_time: String(s.dateTime || ''),
          address: String(s.address || ''),
          contact_name: String(s.contactName || 'Unknown'),
          direction: String(s.direction || 'INCOMING'),
          is_approved_contact: String(Boolean(s.isApprovedContact)),
          matched_keywords: Array.isArray(s.matchedKeywords) ? s.matchedKeywords.join('|') : '',
          preview_or_note: String(s.previewOrNote || '')
        }));
        mergeCsvRows(
          path.join(dayDir, 'sms_summary.csv'),
          [
            'timestamp',
            'date_time',
            'address',
            'contact_name',
            'direction',
            'is_approved_contact',
            'matched_keywords',
            'preview_or_note'
          ],
          smsRows,
          (r) => `${r.timestamp}_${r.address}_${r.direction}`
        );
      }

      // Save Usage Report as both plain text (.txt) and JSON (.json)
      if (payload.usageReport && typeof payload.usageReport === 'object') {
        const usage = payload.usageReport;
        writeJsonFile(path.join(dayDir, 'usage_report.json'), usage);
        const apps = Array.isArray(usage.apps) ? usage.apps : [];
        const txtLines = [
          `Usage & Activity Report — ${deviceName} (${date})`,
          `Total Screen-On Time: ${usage.totalScreenOnMinutes || 0} minutes`,
          '--------------------------------------------------',
          ...apps.map(
            (a, i) =>
              `${i + 1}. ${a.appName} (${a.packageName}): ${a.foregroundTimeMinutes} min (last used: ${a.lastTimeUsed || 'N/A'})`
          )
        ];
        fs.writeFileSync(path.join(dayDir, 'usage_report.txt'), txtLines.join('\n') + '\n', 'utf8');
      }

      // Save Optional Location History as CSV
      const locations = Array.isArray(payload.locations) ? payload.locations : [];
      if (locations.length > 0) {
        const locRows = locations.map((l) => ({
          timestamp: String(l.timestampMs || 0),
          date_time: String(l.dateTime || ''),
          latitude: String(l.latitude ?? ''),
          longitude: String(l.longitude ?? ''),
          accuracy_meters: String(l.accuracyMeters ?? ''),
          provider: String(l.provider || '')
        }));
        mergeCsvRows(
          path.join(dayDir, 'location_history.csv'),
          ['timestamp', 'date_time', 'latitude', 'longitude', 'accuracy_meters', 'provider'],
          locRows,
          (r) => `${r.timestamp}_${r.latitude}_${r.longitude}`
        );
      }

      return sendJson(res, 200, {
        ok: true,
        date,
        saved: {
          callLogs: callLogs.length,
          smsSummaries: smsList.length,
          hasUsageReport: Boolean(payload.usageReport),
          locations: locations.length
        }
      });
    }

    // 4. Authenticated Transparent Status Photo Upload
    if (req.method === 'POST' && pathname === '/api/sync/photo') {
      const auth = getAuthUser(req, parsedUrl);
      if (!auth) return sendJson(res, 401, { error: 'Unauthorized' });

      const raw = await readBodyBuffer(req);
      const { fields, files } = parseMultipart(raw, req.headers['content-type']);
      const photoFile = files.photo;
      if (!photoFile || !photoFile.data || photoFile.data.length === 0) {
        return sendJson(res, 400, { error: 'Missing photo upload' });
      }

      const deviceId = sanitizeSegment(fields.deviceId);
      const deviceName = String(fields.deviceName || deviceId);
      const reason = sanitizeSegment(fields.reason || 'checkin', 'checkin');
      const date = sanitizeDate(fields.date);

      upsertDevice(auth.parentId, deviceId, deviceName);

      // Clear pending photo request flag
      const devFile = getParentDevicesFile(auth.parentId);
      const devices = readJsonFile(devFile, {});
      if (devices[deviceId]) {
        devices[deviceId].photoRequested = false;
        devices[deviceId].photoRequestReason = '';
        writeJsonFile(devFile, devices);
      }

      const photosDir = path.join(DATA_DIR, sanitizeSegment(auth.parentId), deviceId, date, 'photos');
      fs.mkdirSync(photosDir, { recursive: true });
      const timeTag = new Date().toISOString().slice(11, 19).replace(/:/g, '-');
      const filename = `${timeTag}_${reason}.jpg`;
      fs.writeFileSync(path.join(photosDir, filename), photoFile.data);

      return sendJson(res, 200, { ok: true, date, filename });
    }

    // 5. Device Commands Poll (photo requests + keyword/approved-contact sync)
    const cmdMatch = /^\/api\/device\/([^/]+)\/commands$/.exec(pathname);
    if (req.method === 'GET' && cmdMatch) {
      const auth = getAuthUser(req, parsedUrl);
      if (!auth) return sendJson(res, 401, { error: 'Unauthorized' });

      const deviceId = sanitizeSegment(cmdMatch[1]);
      const devices = readJsonFile(getParentDevicesFile(auth.parentId), {});
      const device = devices[deviceId] || {
        photoRequested: false,
        photoRequestReason: '',
        alertKeywords: [],
        approvedContacts: []
      };
      return sendJson(res, 200, {
        photoRequested: Boolean(device.photoRequested),
        photoRequestReason: device.photoRequestReason || '',
        alertKeywords: device.alertKeywords || [],
        approvedContacts: device.approvedContacts || []
      });
    }

    // 6. Parent Dashboard: List Devices & Dates
    if (req.method === 'GET' && pathname === '/api/parent/devices') {
      const auth = getAuthUser(req, parsedUrl);
      if (!auth) return sendJson(res, 401, { error: 'Unauthorized' });

      const devicesMap = readJsonFile(getParentDevicesFile(auth.parentId), {});
      const list = Object.values(devicesMap).map((d) => ({
        ...d,
        dates: listDeviceDates(auth.parentId, d.deviceId)
      }));
      return sendJson(res, 200, { email: auth.email, devices: list });
    }

    // 7. Parent Dashboard: Get Data for a Device & Date
    const dateMatch = /^\/api\/parent\/devices\/([^/]+)\/dates\/(\d{4}-\d{2}-\d{2})$/.exec(pathname);
    if (req.method === 'GET' && dateMatch) {
      const auth = getAuthUser(req, parsedUrl);
      if (!auth) return sendJson(res, 401, { error: 'Unauthorized' });

      const deviceId = sanitizeSegment(dateMatch[1]);
      const date = sanitizeDate(dateMatch[2]);
      const dayDir = path.join(DATA_DIR, sanitizeSegment(auth.parentId), deviceId, date);
      const photosDir = path.join(dayDir, 'photos');

      const photos = fs.existsSync(photosDir)
        ? fs
            .readdirSync(photosDir)
            .filter((f) => /\.(jpe?g|png|webp)$/i.test(f))
            .sort()
            .reverse()
        : [];

      return sendJson(res, 200, {
        deviceId,
        date,
        callLogs: readCsvAsObjects(path.join(dayDir, 'call_logs.csv')),
        smsSummaries: readCsvAsObjects(path.join(dayDir, 'sms_summary.csv')),
        usageReport: readJsonFile(path.join(dayDir, 'usage_report.json'), null),
        locations: readCsvAsObjects(path.join(dayDir, 'location_history.csv')),
        photos
      });
    }

    // 8. Parent Dashboard: Serve Photo Image
    const photoMatch =
      /^\/api\/parent\/devices\/([^/]+)\/dates\/(\d{4}-\d{2}-\d{2})\/photos\/([^/]+)$/.exec(pathname);
    if (req.method === 'GET' && photoMatch) {
      const auth = getAuthUser(req, parsedUrl);
      if (!auth) return sendJson(res, 401, { error: 'Unauthorized' });

      const deviceId = sanitizeSegment(photoMatch[1]);
      const date = sanitizeDate(photoMatch[2]);
      const filename = sanitizeSegment(photoMatch[3]);
      const filePath = path.join(DATA_DIR, sanitizeSegment(auth.parentId), deviceId, date, 'photos', filename);
      if (!fs.existsSync(filePath)) return sendJson(res, 404, { error: 'Photo not found' });

      const img = fs.readFileSync(filePath);
      res.writeHead(200, { 'Content-Type': 'image/jpeg', 'Content-Length': img.length });
      return res.end(img);
    }

    // 9. Parent Dashboard: Download Raw CSV/TXT File
    const dlMatch =
      /^\/api\/parent\/devices\/([^/]+)\/dates\/(\d{4}-\d{2}-\d{2})\/download\/([^/]+)$/.exec(pathname);
    if (req.method === 'GET' && dlMatch) {
      const auth = getAuthUser(req, parsedUrl);
      if (!auth) return sendJson(res, 401, { error: 'Unauthorized' });

      const allowedFiles = new Set([
        'call_logs.csv',
        'sms_summary.csv',
        'usage_report.txt',
        'location_history.csv'
      ]);
      const filename = dlMatch[3];
      if (!allowedFiles.has(filename)) return sendJson(res, 400, { error: 'Invalid file' });

      const deviceId = sanitizeSegment(dlMatch[1]);
      const date = sanitizeDate(dlMatch[2]);
      const filePath = path.join(DATA_DIR, sanitizeSegment(auth.parentId), deviceId, date, filename);
      if (!fs.existsSync(filePath)) return sendJson(res, 404, { error: 'File not found' });

      const content = fs.readFileSync(filePath);
      res.writeHead(200, {
        'Content-Type': filename.endsWith('.csv') ? 'text/csv; charset=utf-8' : 'text/plain; charset=utf-8',
        'Content-Disposition': `attachment; filename="${deviceId}_${date}_${filename}"`,
        'Content-Length': content.length
      });
      return res.end(content);
    }

    // 10. Parent Dashboard: Request Transparent Status Photo
    const reqPhotoMatch = /^\/api\/parent\/devices\/([^/]+)\/request-photo$/.exec(pathname);
    if (req.method === 'POST' && reqPhotoMatch) {
      const auth = getAuthUser(req, parsedUrl);
      if (!auth) return sendJson(res, 401, { error: 'Unauthorized' });

      const deviceId = sanitizeSegment(reqPhotoMatch[1]);
      const body = JSON.parse((await readBodyBuffer(req)).toString('utf8') || '{}');
      const devFile = getParentDevicesFile(auth.parentId);
      const devices = readJsonFile(devFile, {});
      if (!devices[deviceId]) return sendJson(res, 404, { error: 'Device not found' });

      devices[deviceId].photoRequested = true;
      devices[deviceId].photoRequestReason = String(body.reason || 'Parent on-demand check-in');
      writeJsonFile(devFile, devices);
      return sendJson(res, 200, { ok: true, message: 'Transparent photo request queued for device.' });
    }

    // 11. Parent Dashboard: Update Alert Keywords & Approved Contacts
    const cfgMatch = /^\/api\/parent\/devices\/([^/]+)\/config$/.exec(pathname);
    if (req.method === 'POST' && cfgMatch) {
      const auth = getAuthUser(req, parsedUrl);
      if (!auth) return sendJson(res, 401, { error: 'Unauthorized' });

      const deviceId = sanitizeSegment(cfgMatch[1]);
      const body = JSON.parse((await readBodyBuffer(req)).toString('utf8') || '{}');
      const devFile = getParentDevicesFile(auth.parentId);
      const devices = readJsonFile(devFile, {});
      if (!devices[deviceId]) return sendJson(res, 404, { error: 'Device not found' });

      if (Array.isArray(body.alertKeywords)) {
        devices[deviceId].alertKeywords = body.alertKeywords.map((s) => String(s).trim()).filter(Boolean);
      }
      if (Array.isArray(body.approvedContacts)) {
        devices[deviceId].approvedContacts = body.approvedContacts.map((s) => String(s).trim()).filter(Boolean);
      }
      writeJsonFile(devFile, devices);
      return sendJson(res, 200, { ok: true, device: devices[deviceId] });
    }

    // Static web dashboard files
    if (req.method === 'GET' && serveStatic(res, pathname)) {
      return;
    }

    sendJson(res, 404, { error: 'Not found' });
  } catch (err) {
    sendJson(res, 500, { error: err.message || 'Internal server error' });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`FamilyCare Transparent Parental Control server listening on ${HOST}:${PORT}`);
  console.log(`  Local:   http://localhost:${PORT}`);
  const nets = os.networkInterfaces();
  for (const name of Object.keys(nets)) {
    for (const net of nets[name] || []) {
      if (net.family === 'IPv4' && !net.internal) {
        console.log(`  Network: http://${net.address}:${PORT} (${name})`);
      }
    }
  }

  // Optional keep-alive ping on Render free tier (pings external /health every 14 min)
  const externalUrl = (process.env.RENDER_EXTERNAL_URL || '').trim().replace(/\/+$/, '');
  if (externalUrl && process.env.DISABLE_KEEPALIVE !== 'true') {
    const intervalMs = 14 * 60 * 1000;
    setInterval(async () => {
      try {
        const r = await fetch(`${externalUrl}/health`);
        console.log(`[keep-alive] ${externalUrl}/health -> ${r.status}`);
      } catch (err) {
        console.log(`[keep-alive] ping failed: ${err.message}`);
      }
    }, intervalMs).unref();
    console.log(`  Keep-Alive enabled: pinging ${externalUrl}/health every 14 min`);
  }
});
