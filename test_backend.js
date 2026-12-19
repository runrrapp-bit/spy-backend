'use strict';

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const port = 3456;
const base = `http://127.0.0.1:${port}`;
const serverPath = path.join(__dirname, 'server.js');
const dataDir = path.join(__dirname, 'data');

const srv = spawn(process.execPath, [serverPath], {
  env: { ...process.env, PORT: String(port) }
});

async function waitReady() {
  for (let i = 0; i < 30; i++) {
    try {
      const r = await fetch(`${base}/`);
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error('Server did not start in time');
}

(async () => {
  try {
    await waitReady();

    // 1. Register Parent A
    let res = await fetch(`${base}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'parentA@example.com', password: 'password123' })
    });
    const authA = await res.json();
    if (!res.ok || !authA.token) throw new Error(`Register A failed: ${JSON.stringify(authA)}`);

    // 2. Upload sync report
    res = await fetch(`${base}/api/sync/report`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${authA.token}`
      },
      body: JSON.stringify({
        deviceId: 'android-test1',
        deviceName: 'Alex Phone',
        date: '2026-12-19',
        callLogs: [
          {
            timestampMs: 1700000000000,
            dateTime: '2026-12-19T10:00:00',
            phoneNumber: '+15551112222',
            contactName: 'Mom',
            durationSeconds: 95,
            callType: 'INCOMING'
          }
        ],
        smsSummaries: [
          {
            timestampMs: 1700000100000,
            dateTime: '2026-12-19T10:05:00',
            address: '+15553334444',
            contactName: 'Unknown',
            direction: 'INCOMING',
            isApprovedContact: false,
            matchedKeywords: ['meet'],
            previewOrNote: 'Keyword alert triggered (meet)'
          }
        ],
        usageReport: {
          date: '2026-12-19',
          totalScreenOnMinutes: 120,
          apps: [
            {
              packageName: 'com.android.chrome',
              appName: 'Chrome',
              foregroundTimeMinutes: 45,
              lastTimeUsed: '2026-12-19T11:00:00'
            }
          ]
        },
        locations: [
          {
            timestampMs: 1700000200000,
            dateTime: '2026-12-19T10:10:00',
            latitude: 37.422,
            longitude: -122.084,
            accuracyMeters: 12.5,
            provider: 'gps'
          }
        ]
      })
    });
    const syncRes = await res.json();
    if (!res.ok || !syncRes.ok) throw new Error(`Sync failed: ${JSON.stringify(syncRes)}`);

    // 3. Upload transparent status photo (multipart)
    const boundary = '----TestBoundary123';
    const bodyParts = [
      `--${boundary}\r\nContent-Disposition: form-data; name="deviceId"\r\n\r\nandroid-test1\r\n`,
      `--${boundary}\r\nContent-Disposition: form-data; name="deviceName"\r\n\r\nAlex Phone\r\n`,
      `--${boundary}\r\nContent-Disposition: form-data; name="reason"\r\n\r\ncheckin\r\n`,
      `--${boundary}\r\nContent-Disposition: form-data; name="date"\r\n\r\n2026-12-19\r\n`,
      `--${boundary}\r\nContent-Disposition: form-data; name="photo"; filename="test.jpg"\r\nContent-Type: image/jpeg\r\n\r\nFAKEJPEGDATA\r\n`,
      `--${boundary}--\r\n`
    ].join('');

    res = await fetch(`${base}/api/sync/photo`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${authA.token}`,
        'Content-Type': `multipart/form-data; boundary=${boundary}`
      },
      body: bodyParts
    });
    const photoRes = await res.json();
    if (!res.ok || !photoRes.ok) throw new Error(`Photo upload failed: ${JSON.stringify(photoRes)}`);

    // 4. Verify Parent A can read data
    res = await fetch(`${base}/api/parent/devices/android-test1/dates/2026-12-19`, {
      headers: { Authorization: `Bearer ${authA.token}` }
    });
    const dayData = await res.json();
    if (dayData.callLogs.length !== 1 || dayData.smsSummaries.length !== 1 || dayData.photos.length !== 1) {
      throw new Error(`Unexpected day data: ${JSON.stringify(dayData)}`);
    }

    // 5. Verify Parent B isolation
    res = await fetch(`${base}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'parentB@example.com', password: 'password123' })
    });
    const authB = await res.json();
    res = await fetch(`${base}/api/parent/devices`, {
      headers: { Authorization: `Bearer ${authB.token}` }
    });
    const devB = await res.json();
    if (devB.devices.length !== 0) throw new Error('Tenant isolation violated!');

    // 6. Verify transparent photo request command flow
    await fetch(`${base}/api/parent/devices/android-test1/request-photo`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${authA.token}`
      },
      body: JSON.stringify({ reason: 'After school check-in' })
    });
    res = await fetch(`${base}/api/device/android-test1/commands`, {
      headers: { Authorization: `Bearer ${authA.token}` }
    });
    const cmd = await res.json();
    if (!cmd.photoRequested) throw new Error('Photo request flag not set');

    // 7. Verify CSV/TXT/photo files exist on disk
    const dayDir = path.join(dataDir, authA.parentId, 'android-test1', '2026-12-19');
    for (const f of ['call_logs.csv', 'sms_summary.csv', 'usage_report.txt', 'location_history.csv']) {
      if (!fs.existsSync(path.join(dayDir, f))) throw new Error(`Missing file: ${f}`);
    }
    const photoFiles = fs.readdirSync(path.join(dayDir, 'photos'));
    if (photoFiles.length !== 1) throw new Error('Photo file not saved in date folder');

    console.log('ALL BACKEND TESTS PASSED:', {
      parentId: authA.parentId,
      calls: dayData.callLogs.length,
      sms: dayData.smsSummaries.length,
      photos: dayData.photos.length,
      usageScreenOnMin: dayData.usageReport.totalScreenOnMinutes,
      photoCommandQueued: cmd.photoRequested
    });
  } finally {
    srv.kill();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
