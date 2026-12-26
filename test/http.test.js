// HTTP integration tests with an in-memory query fake (no Postgres needed).
process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-secret-that-is-at-least-32-chars-long!!';
process.env.DATABASE_URL = 'postgres://dummy:dummy@localhost:5432/dummy';

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import jwt from 'jsonwebtoken';
import { __setQueryForTests } from '../src/db.js';
import { hashTenantSecret } from '../src/auth.js';

const DOMAIN = 'test-school.school.mbasofthub.com';
const RECOVERY_KEY = 'MBA-REC-SCH-TEST1234';

const store = {
  domains: new Map(),
  demoRequests: [],
  syncStore: new Map(),
  otps: new Map(),
};
store.domains.set(DOMAIN, {
  domain: DOMAIN, client_name: 'Test School', product_code: 'SCH', status: 'trial',
  license_key: '', plan_tier: 'demo_trial_30d', max_branches: 10, max_counters: 5,
  expires_at: new Date(Date.now() + 86400000 * 20).toISOString(), last_seen_at: new Date().toISOString(),
});
store.demoRequests.push({
  id: 1, product_code: 'SCH', demo_domain: DOMAIN, shop_name: 'Test School', owner_name: 'Owner',
  phone: '03001234567', email: 'owner@example.com', city: 'Quetta',
  admin_user: 'principal', admin_pass_hash: hashTenantSecret(DOMAIN, 'OldPass#123'),
  recovery_key_hash: hashTenantSecret(DOMAIN, RECOVERY_KEY),
  status: 'trial_active', created_at: new Date().toISOString(),
});
store.syncStore.set(`${DOMAIN}|pharmigo_employees`, [
  { name: 'Cashier', password: 'plaintext-should-strip', passwordHash: 'keep-me' },
]);

function fakeQuery(sql, params = []) {
  const q = sql.replace(/\s+/g, ' ');
  if (q.includes('INSERT INTO mba_activity_logs')) return { rows: [] };
  if (q.includes('FROM saas_domains WHERE domain = $1')) {
    const row = store.domains.get(String(params[0]).toLowerCase());
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes('UPDATE saas_domains SET last_ip')) {
    const row = store.domains.get(String(params[0]).toLowerCase());
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes('FROM mba_demo_requests') && q.includes('recovery_key_hash')) {
    return { rows: store.demoRequests.filter((r) => r.demo_domain === String(params[0]).toLowerCase()).map((r) => ({ id: r.id, recovery_key_hash: r.recovery_key_hash })) };
  }
  if (q.includes('FROM mba_demo_requests') && q.includes('admin_pass_hash')) {
    const rows = store.demoRequests.filter((r) => r.demo_domain === String(params[0]).toLowerCase());
    return { rows: rows.map((r) => ({ ...r })) };
  }
  if (q.includes('FROM mba_demo_requests')) {
    const rows = store.demoRequests.filter((r) => r.demo_domain === String(params[0] || '').toLowerCase());
    return { rows: rows.map((r) => ({ ...r })) };
  }
  if (q.includes('UPDATE mba_demo_requests SET admin_user')) {
    const row = store.demoRequests.find((r) => r.id === params[params.length - 1]);
    if (row) {
      row.admin_user = params[0];
      row.admin_pass_hash = params[1];
      if (params.length === 4) row.recovery_key_hash = params[2];
    }
    return { rows: [] };
  }
  if (q.includes('SELECT product_code FROM mba_demo_requests')) {
    const row = store.demoRequests.find((r) => r.id === params[0]);
    return { rows: row ? [{ product_code: row.product_code }] : [] };
  }
  if (q.includes('FROM saas_ip_trials')) return { rows: [] };
  if (q.includes('FROM pharmigo_sync_store')) {
    const rows = [];
    for (const [k, v] of store.syncStore.entries()) {
      const [tenant, table] = k.split('|');
      if (tenant === params[0]) rows.push({ table_key: table, data: v });
    }
    return { rows };
  }
  if (q.includes('FROM saas_recovery_otps')) {
    const rec = store.otps.get(`${params[0]}:${params[1]}`);
    return { rows: rec ? [rec] : [] };
  }
  if (q.includes('DELETE FROM saas_recovery_otps')) { store.otps.delete(`${params[0]}:${params[1]}`); return { rows: [] }; }
  if (q.includes('UPDATE saas_recovery_otps')) {
    const rec = store.otps.get(`${params[0]}:${params[1]}`); if (rec) rec.attempts += 1; return { rows: [] };
  }
  return { rows: [] };
}

__setQueryForTests(fakeQuery);
const { app } = await import('../src/index.js');

let server; let base;
before(async () => {
  await new Promise((resolve) => { server = app.listen(0, resolve); });
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

async function call(method, path, body, headers = {}) {
  const res = await fetch(`${base}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...headers },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, json: await res.json().catch(() => null) };
}

test('health ok', async () => {
  const r = await call('GET', '/api/health');
  assert.equal(r.status, 200);
});

test('status: fake tenant -> exists:false (no branded portal data)', async () => {
  const r = await call('GET', '/api/saas/status?domain=totally-fake-school-xyz.school.mbasofthub.com&product=SCH');
  assert.equal(r.status, 200);
  assert.equal(r.json.exists, false);
  assert.equal(r.json.status, 'not_found');
  assert.equal(r.json.licenseKey, undefined);
});

test('status: real tenant -> exists:true, no license key leaked', async () => {
  const r = await call('GET', `/api/saas/status?domain=${DOMAIN}&product=SCH`);
  assert.equal(r.json.exists, true);
  assert.equal(r.json.licenseKey, undefined);
});

test('db/sync: no token 401, wrong-tenant token 403, right token 200 + stripped', async () => {
  let r = await call('GET', `/api/db/sync?tenant=${DOMAIN}`);
  assert.equal(r.status, 401);

  const wrong = jwt.sign({ purpose: 'tenant_session', domain: 'other.school.mbasofthub.com' }, process.env.JWT_SECRET);
  r = await call('GET', `/api/db/sync?tenant=${DOMAIN}`, null, { Authorization: `Bearer ${wrong}` });
  assert.equal(r.status, 403);

  const right = jwt.sign({ purpose: 'tenant_session', domain: DOMAIN }, process.env.JWT_SECRET);
  r = await call('GET', `/api/db/sync?tenant=${DOMAIN}`, null, { Authorization: `Bearer ${right}` });
  assert.equal(r.status, 200);
  const emps = r.json.data.pharmigo_employees;
  assert.equal(emps[0].password, undefined);
  assert.equal(emps[0].passwordHash, 'keep-me');
});

test('tenant-profile hides phone/email from public', async () => {
  const r = await call('GET', `/api/saas/tenant-profile?domain=${DOMAIN}`);
  assert.equal(r.json.exists, true);
  assert.equal(r.json.phone, '');
  assert.equal(r.json.email, '');
});

test('recovery key is single-use: rotates after password reset', async () => {
  let r = await call('POST', '/api/saas/verify-recovery', { domain: DOMAIN, recoveryKey: RECOVERY_KEY, productCode: 'SCH' });
  assert.equal(r.status, 200);
  assert.equal(r.json.verified, true);
  const token = r.json.recoveryToken;

  r = await call('POST', '/api/saas/update-tenant-password', { domain: DOMAIN, recoveryToken: token, newPassword: 'NewPass#456' });
  assert.equal(r.status, 200);
  assert.equal(r.json.updated, true);
  assert.equal(r.json.recoveryKeyRotated, true);
  const newKey = r.json.recoveryKey;
  assert.ok(newKey && newKey !== RECOVERY_KEY);

  // Old key now dead
  r = await call('POST', '/api/saas/verify-recovery', { domain: DOMAIN, recoveryKey: RECOVERY_KEY, productCode: 'SCH' });
  assert.equal(r.status, 403);
  // New key works
  r = await call('POST', '/api/saas/verify-recovery', { domain: DOMAIN, recoveryKey: newKey, productCode: 'SCH' });
  assert.equal(r.status, 200);

  // Regression (2026-12-26 live QA): reset WITHOUT username must keep the
  // custom signup username ('principal'), not rename it to 'admin'.
  assert.equal(store.demoRequests[0].admin_user, 'principal');
  r = await call('POST', '/api/saas/verify-tenant-login', { domain: DOMAIN, username: 'admin', password: 'NewPass#456' });
  assert.equal(r.json.authenticated, false);
  // New password logs in with the original username and returns a tenant token
  r = await call('POST', '/api/saas/verify-tenant-login', { domain: DOMAIN, username: 'principal', password: 'NewPass#456' });
  assert.equal(r.json.authenticated, true);
  assert.ok(r.json.token);
  assert.equal(r.json.token, r.json.tenantToken);
});

test('update-tenant-password rejects short passwords', async () => {
  const r = await call('POST', '/api/saas/update-tenant-password', { domain: DOMAIN, newPassword: 'abc' });
  assert.equal(r.status, 400);
});

test('licenses list requires master auth', async () => {
  const r = await call('GET', '/api/licenses');
  assert.equal(r.status, 401);
});
