// Device approval tests: desktop register -> pending -> approve ->
// sync allowed; reject/block -> denied; grandfathering for pre-epoch
// tenants; device limit; web auto-approve; legacy no-header pass.
// Fake query layer, no Postgres needed.
process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-secret-that-is-at-least-32-chars-long!!';
process.env.DATABASE_URL = 'postgres://fake';
process.env.MBA_ADMIN_SECRET = 'test-master-secret';

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import jwt from 'jsonwebtoken';
import { __setQueryForTests } from '../src/db.js';

const store = {
  domains: new Map(),
  devices: [],
  settings: new Map(),
  audits: [],
  seq: 0,
};

function seedDomain(domain, over = {}) {
  store.domains.set(domain, {
    domain, client_name: 'QA Rice', product_code: 'RICE', status: 'trial',
    license_key: 'MBA-SAAS-RICE-QAKEY', plan_tier: 'partner_enterprise',
    max_branches: 50, max_counters: 20,
    expires_at: new Date(Date.now() + 20 * 86400000).toISOString(),
    created_at: new Date().toISOString(), ...over,
  });
}
// New tenant (created after the 2026-12-21 epoch) -> approval ON.
seedDomain('new-rice.humraz.mbasofthub.com');
// Pre-epoch tenants -> grandfathered OFF (incl. a school-style client).
seedDomain('old-rice.humraz.mbasofthub.com', { created_at: '2026-12-01T00:00:00.000Z' });
seedDomain('old-school.school.mbasofthub.com', { product_code: 'SCH', created_at: '2026-11-15T00:00:00.000Z' });

function fakeQuery(sql, params = []) {
  const q = sql.replace(/\s+/g, ' ');
  if (q.includes('INSERT INTO mba_activity_logs')) { store.audits.push([...params]); return { rows: [] }; }
  if (q.includes('FROM tenant_device_settings')) {
    const row = store.settings.get(String(params[0]).toLowerCase());
    return { rows: row ? [{ approval_mode: row.approval_mode, device_limit: row.device_limit }] : [] };
  }
  if (q.includes('INSERT INTO tenant_device_settings')) {
    const domain = String(params[0]).toLowerCase();
    store.settings.set(domain, { approval_mode: params[1], device_limit: params[2] });
    return { rows: [] };
  }
  if (q.includes('SELECT created_at FROM saas_domains')) {
    const row = store.domains.get(String(params[0]).toLowerCase());
    return { rows: row ? [{ created_at: row.created_at }] : [] };
  }
  if (q.includes('SELECT created_at FROM mba_demo_requests')) return { rows: [] };
  if (q.includes('SELECT client_name, product_code, status FROM saas_domains')) {
    const row = store.domains.get(String(params[0]).toLowerCase());
    return { rows: row ? [{ client_name: row.client_name, product_code: row.product_code, status: row.status }] : [] };
  }
  if (q.includes('SELECT client_name, product_code FROM saas_domains')) {
    const row = store.domains.get(String(params[0]).toLowerCase());
    return { rows: row ? [{ client_name: row.client_name, product_code: row.product_code }] : [] };
  }
  if (q.includes('SELECT license_key FROM saas_domains')) {
    const row = store.domains.get(String(params[0]).toLowerCase());
    return { rows: row ? [{ license_key: row.license_key }] : [] };
  }
  if (q.includes('FROM saas_domains WHERE domain = $1')) {
    const row = store.domains.get(String(params[0]).toLowerCase());
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes("status = 'approved' AND platform <> 'web'")) {
    const n = store.devices.filter((d) => d.domain === params[0] && d.status === 'approved' && d.platform !== 'web').length;
    return { rows: [{ n }] };
  }
  if (q.includes("SELECT COUNT(*)::int AS n FROM saas_devices WHERE status = 'pending'")) {
    return { rows: [{ n: store.devices.filter((d) => d.status === 'pending').length }] };
  }
  if (q.includes('GROUP BY status')) {
    const by = {};
    for (const d of store.devices.filter((x) => x.domain === params[0])) by[d.status] = (by[d.status] || 0) + 1;
    return { rows: Object.entries(by).map(([status, n]) => ({ status, n })) };
  }
  if (q.includes('SELECT * FROM saas_devices WHERE domain = $1 AND device_id = $2')) {
    const row = store.devices.find((d) => d.domain === params[0] && d.device_id === params[1]);
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes('SELECT * FROM saas_devices WHERE id = $1')) {
    const row = store.devices.find((d) => d.id === params[0]);
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes('INSERT INTO saas_devices')) {
    const [domain, product_code, device_id, device_name, platform, status, last_ip, user_agent, decided_by] = params;
    let row = store.devices.find((d) => d.domain === domain && d.device_id === device_id);
    if (!row) {
      row = {
        id: ++store.seq, domain, product_code, device_id, device_name, platform, status,
        first_seen: new Date().toISOString(), last_seen: new Date().toISOString(),
        last_ip, user_agent, decided_by: decided_by || '',
        decided_at: decided_by ? new Date().toISOString() : null,
        approved_at: status === 'approved' ? new Date().toISOString() : null,
      };
      store.devices.push(row);
    } else {
      row.last_seen = new Date().toISOString();
    }
    return { rows: [{ ...row }] };
  }
  if (q.includes('UPDATE saas_devices SET device_name = CASE')) {
    const [domain, device_id, device_name, platform, product_code, status, decided_by, last_ip, user_agent] = params;
    const row = store.devices.find((d) => d.domain === domain && d.device_id === device_id);
    if (row) {
      if (device_name) row.device_name = device_name;
      row.platform = platform;
      if (product_code) row.product_code = product_code;
      if (status !== row.status) { row.decided_by = decided_by; row.decided_at = new Date().toISOString(); }
      row.status = status;
      if (status === 'approved' && !row.approved_at) row.approved_at = new Date().toISOString();
      row.last_ip = last_ip;
      if (user_agent) row.user_agent = user_agent;
      row.last_seen = new Date().toISOString();
    }
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes('UPDATE saas_devices SET status = $2')) {
    const row = store.devices.find((d) => d.id === params[0]);
    if (row) {
      row.status = params[1];
      row.decided_by = params[2];
      row.decided_at = new Date().toISOString();
      if (params[1] === 'approved') row.approved_at = new Date().toISOString();
    }
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes('FROM saas_devices dv')) {
    const [status, domainLike, product] = params;
    const rows = store.devices
      .filter((d) => status === 'all' || d.status === status)
      .filter((d) => !domainLike || d.domain.includes(domainLike))
      .filter((d) => !product || d.product_code === product)
      .map((d) => ({ ...d, client_name: store.domains.get(d.domain)?.client_name || '' }));
    return { rows };
  }
  if (q.includes('FROM rice_sync_store')) {
    return { rows: [{ table_key: 'settings', data: { shopName: 'QA' }, updated_at: new Date().toISOString() }] };
  }
  if (q.includes('FROM tenants')) return { rows: [] };
  return { rows: [] };
}

__setQueryForTests(fakeQuery);
const { app } = await import('../src/index.js');

let server;
let base;
before(async () => {
  await new Promise((resolve) => { server = app.listen(0, resolve); });
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server?.close());

function tenantToken(domain) {
  return jwt.sign(
    { purpose: 'tenant_session', domain, tenant: domain, user: 'admin', role: 'admin' },
    process.env.JWT_SECRET,
    { expiresIn: '1d' }
  );
}

async function call(method, path, { domain, headers = {}, body } = {}) {
  const h = { 'Content-Type': 'application/json', ...headers };
  if (domain) h.Authorization = `Bearer ${tenantToken(domain)}`;
  const res = await fetch(`${base}${path}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const data = await res.json().catch(() => ({}));
  return { status: res.status, data };
}

const MASTER = { 'x-mba-secret': 'test-master-secret' };
const NEW = 'new-rice.humraz.mbasofthub.com';
const OLD = 'old-rice.humraz.mbasofthub.com';

function desktopHeaders(deviceId, name = 'QA-PC') {
  return { 'x-mba-device-id': deviceId, 'x-mba-device-platform': 'windows', 'x-mba-device-name': name, 'x-mba-product': 'RICE' };
}

async function syncAs(domain, headers = {}) {
  return call('GET', `/api/rice/sync?tenant=${encodeURIComponent(domain)}`, { domain, headers });
}

test('new tenant: desktop register -> pending, sync denied DEVICE_PENDING', async () => {
  const reg = await call('POST', '/api/devices/register', {
    domain: NEW,
    body: { deviceId: 'dev-pc-1', deviceName: 'Counter-PC', platform: 'windows', productCode: 'RICE' },
  });
  assert.equal(reg.status, 200);
  assert.equal(reg.data.status, 'pending');
  assert.equal(reg.data.approvalMode, true);

  const sync = await syncAs(NEW, desktopHeaders('dev-pc-1'));
  assert.equal(sync.status, 403);
  assert.equal(sync.data.code, 'DEVICE_PENDING');
});

test('admin approve -> sync allowed; block -> denied; unblock -> allowed', async () => {
  const list = await call('GET', '/api/saas/admin/devices?status=pending', { headers: MASTER });
  assert.equal(list.status, 200);
  const dev = list.data.devices.find((d) => d.deviceId === 'dev-pc-1');
  assert.ok(dev, 'pending device listed');

  const app1 = await call('POST', `/api/saas/admin/devices/${dev.id}/approve`, { headers: MASTER, body: {} });
  assert.equal(app1.status, 200);
  assert.equal(app1.data.device.status, 'approved');

  const ok = await syncAs(NEW, desktopHeaders('dev-pc-1'));
  assert.equal(ok.status, 200);

  const blk = await call('POST', `/api/saas/admin/devices/${dev.id}/block`, { headers: MASTER, body: {} });
  assert.equal(blk.data.device.status, 'blocked');
  const denied = await syncAs(NEW, desktopHeaders('dev-pc-1'));
  assert.equal(denied.status, 403);
  assert.equal(denied.data.code, 'DEVICE_BLOCKED');

  const unb = await call('POST', `/api/saas/admin/devices/${dev.id}/unblock`, { headers: MASTER, body: {} });
  assert.equal(unb.data.device.status, 'approved');
  const ok2 = await syncAs(NEW, desktopHeaders('dev-pc-1'));
  assert.equal(ok2.status, 200);
});

test('reject -> DEVICE_REJECTED on sync', async () => {
  await call('POST', '/api/devices/register', { domain: NEW, body: { deviceId: 'dev-pc-2', deviceName: 'Other-PC', platform: 'windows', productCode: 'RICE' } });
  const list = await call('GET', '/api/saas/admin/devices?status=pending', { headers: MASTER });
  const dev = list.data.devices.find((d) => d.deviceId === 'dev-pc-2');
  assert.ok(dev);
  const rej = await call('POST', `/api/saas/admin/devices/${dev.id}/reject`, { headers: MASTER, body: {} });
  assert.equal(rej.data.device.status, 'rejected');
  const denied = await syncAs(NEW, desktopHeaders('dev-pc-2'));
  assert.equal(denied.status, 403);
  assert.equal(denied.data.code, 'DEVICE_REJECTED');
});

test('device limit: approve over limit -> 409, raise limit -> ok', async () => {
  // Limit 1 while dev-pc-1 already approved.
  const set1 = await call('POST', '/api/saas/admin/device-settings', { headers: MASTER, body: { domain: NEW, approvalMode: true, deviceLimit: 1 } });
  assert.equal(set1.status, 200);
  assert.equal(set1.data.deviceLimit, 1);

  await call('POST', '/api/devices/register', { domain: NEW, body: { deviceId: 'dev-pc-3', deviceName: 'Third-PC', platform: 'windows', productCode: 'RICE' } });
  const list = await call('GET', '/api/saas/admin/devices?status=pending', { headers: MASTER });
  const dev3 = list.data.devices.find((d) => d.deviceId === 'dev-pc-3');
  assert.ok(dev3);
  const over = await call('POST', `/api/saas/admin/devices/${dev3.id}/approve`, { headers: MASTER, body: {} });
  assert.equal(over.status, 409);
  assert.equal(over.data.code, 'DEVICE_LIMIT_REACHED');

  await call('POST', '/api/saas/admin/device-settings', { headers: MASTER, body: { domain: NEW, approvalMode: true, deviceLimit: 3 } });
  const okApp = await call('POST', `/api/saas/admin/devices/${dev3.id}/approve`, { headers: MASTER, body: {} });
  assert.equal(okApp.status, 200);
  assert.equal(okApp.data.device.status, 'approved');
});

test('grandfathered tenant: desktop auto-approved, sync works with no admin action', async () => {
  const reg = await call('POST', '/api/devices/register', {
    domain: OLD,
    body: { deviceId: 'dev-old-1', deviceName: 'Old-PC', platform: 'windows', productCode: 'RICE' },
  });
  assert.equal(reg.data.status, 'approved');
  assert.equal(reg.data.approvalMode, false);
  const sync = await syncAs(OLD, desktopHeaders('dev-old-1'));
  assert.equal(sync.status, 200);

  const st = await call('GET', '/api/saas/admin/device-settings?domain=' + encodeURIComponent(OLD), { headers: MASTER });
  assert.equal(st.data.grandfathered, true);
  assert.equal(st.data.approvalMode, false);
});

test('web device auto-approved; blocked web device denied; legacy no-header sync passes', async () => {
  const reg = await call('POST', '/api/devices/register', {
    domain: NEW,
    body: { deviceId: 'web-abc', deviceName: 'Chrome', platform: 'web', productCode: 'RICE' },
  });
  assert.equal(reg.data.status, 'approved');

  const webSync = await syncAs(NEW, { 'x-mba-device-id': 'web-abc', 'x-mba-device-platform': 'web' });
  assert.equal(webSync.status, 200);

  const legacy = await syncAs(NEW, {});
  assert.equal(legacy.status, 200);

  const list = await call('GET', '/api/saas/admin/devices?status=all&domain=' + encodeURIComponent(NEW), { headers: MASTER });
  const web = list.data.devices.find((d) => d.deviceId === 'web-abc');
  assert.ok(web);
  await call('POST', `/api/saas/admin/devices/${web.id}/block`, { headers: MASTER, body: {} });
  const blockedWeb = await syncAs(NEW, { 'x-mba-device-id': 'web-abc', 'x-mba-device-platform': 'web' });
  assert.equal(blockedWeb.status, 403);
  assert.equal(blockedWeb.data.code, 'DEVICE_BLOCKED');
});

test('desktop platform without device id -> DEVICE_ID_REQUIRED', async () => {
  const r = await syncAs(NEW, { 'x-mba-device-platform': 'windows' });
  assert.equal(r.status, 403);
  assert.equal(r.data.code, 'DEVICE_ID_REQUIRED');
});

test('admin device endpoints require master secret', async () => {
  const r = await call('GET', '/api/saas/admin/devices?status=all', {});
  assert.equal(r.status, 401);
  const r2 = await call('POST', '/api/saas/admin/device-settings', { body: { domain: NEW, approvalMode: false, deviceLimit: 5 } });
  assert.equal(r2.status, 401);
});

test('mode toggled off: pending device auto-approves on next sync; status endpoint reports settings', async () => {
  await call('POST', '/api/devices/register', { domain: NEW, body: { deviceId: 'dev-pc-4', deviceName: 'Fourth-PC', platform: 'windows', productCode: 'RICE' } });
  const before = await syncAs(NEW, desktopHeaders('dev-pc-4'));
  assert.equal(before.status, 403);

  await call('POST', '/api/saas/admin/device-settings', { headers: MASTER, body: { domain: NEW, approvalMode: false, deviceLimit: 3 } });
  const after = await syncAs(NEW, desktopHeaders('dev-pc-4'));
  assert.equal(after.status, 200);

  const st = await call('GET', '/api/devices/status?deviceId=dev-pc-4', { domain: NEW });
  assert.equal(st.status, 200);
  assert.equal(st.data.status, 'approved');
  assert.equal(st.data.approvalMode, false);
  assert.ok(st.data.approvedCount >= 3);
});

test('register without tenant token is rejected', async () => {
  const r = await call('POST', '/api/devices/register', { body: { deviceId: 'x', platform: 'windows' } });
  assert.equal(r.status, 401);
});

// --- 2026-12-21 defect: pending web rows stuck at "Approval Pending" ---
test('fix(a): web register on ON-mode tenant -> approved on register + status', async () => {
  await call('POST', '/api/saas/admin/device-settings', { headers: MASTER, body: { domain: NEW, approvalMode: true, deviceLimit: 5 } });
  const reg = await call('POST', '/api/devices/register', {
    domain: NEW,
    body: { deviceId: 'web-fix-a', deviceName: 'Chrome - Linux', platform: 'web', productCode: 'RICE' },
  });
  assert.equal(reg.status, 200);
  assert.equal(reg.data.status, 'approved');
  assert.equal(reg.data.approvalMode, true);
  const st = await call('GET', '/api/devices/status?deviceId=web-fix-a', { domain: NEW });
  assert.equal(st.data.status, 'approved');
  assert.equal(st.data.device.platform, 'web');
});

test('fix(b): desktop register on admin OFF-mode tenant -> approved', async () => {
  seedDomain('off-rice.humraz.mbasofthub.com');
  const OFF = 'off-rice.humraz.mbasofthub.com';
  await call('POST', '/api/saas/admin/device-settings', { headers: MASTER, body: { domain: OFF, approvalMode: false, deviceLimit: 2 } });
  const reg = await call('POST', '/api/devices/register', {
    domain: OFF,
    body: { deviceId: 'pc-off-1', deviceName: 'Off-PC', platform: 'windows', productCode: 'RICE' },
  });
  assert.equal(reg.data.status, 'approved');
  assert.equal(reg.data.approvalMode, false);
  const sync = await syncAs(OFF, desktopHeaders('pc-off-1'));
  assert.equal(sync.status, 200);
});

test('fix(c): admin-blocked web device stays blocked after re-register + status', async () => {
  await call('POST', '/api/saas/admin/device-settings', { headers: MASTER, body: { domain: NEW, approvalMode: true, deviceLimit: 5 } });
  await call('POST', '/api/devices/register', { domain: NEW, body: { deviceId: 'web-fix-c', deviceName: 'Chrome', platform: 'web', productCode: 'RICE' } });
  const list = await call('GET', '/api/saas/admin/devices?status=all&domain=' + encodeURIComponent(NEW), { headers: MASTER });
  const dev = list.data.devices.find((d) => d.deviceId === 'web-fix-c');
  assert.ok(dev);
  await call('POST', `/api/saas/admin/devices/${dev.id}/block`, { headers: MASTER, body: {} });
  const re = await call('POST', '/api/devices/register', { domain: NEW, body: { deviceId: 'web-fix-c', deviceName: 'Chrome', platform: 'web', productCode: 'RICE' } });
  assert.equal(re.data.status, 'blocked');
  const st = await call('GET', '/api/devices/status?deviceId=web-fix-c', { domain: NEW });
  assert.equal(st.data.status, 'blocked');
  const sync = await syncAs(NEW, { 'x-mba-device-id': 'web-fix-c', 'x-mba-device-platform': 'web' });
  assert.equal(sync.status, 403);
  assert.equal(sync.data.code, 'DEVICE_BLOCKED');
});

test('fix(d): pre-fix pending web row corrected to approved on status + register', async () => {
  await call('POST', '/api/saas/admin/device-settings', { headers: MASTER, body: { domain: NEW, approvalMode: true, deviceLimit: 5 } });
  // Seed rows exactly as the defect left them: platform web, status pending.
  store.devices.push({
    id: ++store.seq, domain: NEW, product_code: 'RICE', device_id: 'web-stuck-1', device_name: 'Chrome - Linux',
    platform: 'web', status: 'pending', first_seen: new Date().toISOString(), last_seen: new Date().toISOString(),
    last_ip: '', user_agent: '', decided_by: '', decided_at: null, approved_at: null,
  });
  const st = await call('GET', '/api/devices/status?deviceId=web-stuck-1', { domain: NEW });
  assert.equal(st.data.status, 'approved');
  assert.equal(st.data.device.decidedBy, 'auto-web');

  store.devices.push({
    id: ++store.seq, domain: NEW, product_code: 'RICE', device_id: 'web-stuck-2', device_name: 'Chrome - Linux',
    platform: 'web', status: 'pending', first_seen: new Date().toISOString(), last_seen: new Date().toISOString(),
    last_ip: '', user_agent: '', decided_by: '', decided_at: null, approved_at: null,
  });
  const reg = await call('POST', '/api/devices/register', { domain: NEW, body: { deviceId: 'web-stuck-2', deviceName: 'Chrome - Linux', platform: 'web', productCode: 'RICE' } });
  assert.equal(reg.data.status, 'approved');
});

test('fix(d2): pending desktop row is NOT auto-approved by a web platform flip', async () => {
  await call('POST', '/api/saas/admin/device-settings', { headers: MASTER, body: { domain: NEW, approvalMode: true, deviceLimit: 5 } });
  const reg = await call('POST', '/api/devices/register', { domain: NEW, body: { deviceId: 'pc-flip-1', deviceName: 'Flip-PC', platform: 'windows', productCode: 'RICE' } });
  assert.equal(reg.data.status, 'pending');
  const flip = await call('POST', '/api/devices/register', { domain: NEW, body: { deviceId: 'pc-flip-1', deviceName: 'Chrome - Linux', platform: 'web', productCode: 'RICE' } });
  assert.equal(flip.data.status, 'pending');
  assert.equal(flip.data.device.platform, 'windows');
  const st = await call('GET', '/api/devices/status?deviceId=pc-flip-1', { domain: NEW });
  assert.equal(st.data.status, 'pending');
  const sync = await syncAs(NEW, desktopHeaders('pc-flip-1'));
  assert.equal(sync.status, 403);
  assert.equal(sync.data.code, 'DEVICE_PENDING');
});

test('fix(e): sync with corrected/approved web device header -> 200', async () => {
  const sync = await syncAs(NEW, { 'x-mba-device-id': 'web-stuck-1', 'x-mba-device-platform': 'web', 'x-mba-device-name': 'Chrome - Linux', 'x-mba-product': 'RICE' });
  assert.equal(sync.status, 200);
  const sync2 = await syncAs(NEW, { 'x-mba-device-id': 'web-fix-a', 'x-mba-device-platform': 'web' });
  assert.equal(sync2.status, 200);
});
