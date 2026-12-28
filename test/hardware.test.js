// Hardware-bound license + desktop CORS tests (2026-12-28).
// Fake query layer, no Postgres needed.
process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-jwt-secret-hardware-0123456789';
process.env.DATABASE_URL = 'postgres://invalid:invalid@127.0.0.1:1/none';
process.env.MBA_ADMIN_SECRET = 'test-master-secret-hardware';
process.env.MBA_SAAS_SALT = 'test-saas-salt-hardware';

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { __setQueryForTests } from '../src/db.js';
import { buildSaasLicenseKey } from '../src/auth.js';
import {
  cleanHardwareId, checkAndBindLicenseHardware, checkHardwareTrial, recordHardwareTrial,
  HARDWARE_REJECT_MESSAGE, HARDWARE_TRIAL_REJECT_MESSAGE,
} from '../src/hardware.js';

const HW_A = crypto.createHash('sha256').update('pc-a').digest('hex');
const HW_B = crypto.createHash('sha256').update('pc-b').digest('hex');
const DOMAIN = 'hw-rice.humraz.mbasofthub.com';

const store = {
  domains: new Map(),
  bindings: [], // {domain, hardware_id, device_name}
  settings: new Map(),
  trials: [], // {hardware_id, product_code, domain, status, expires_at}
  audits: [],
};
store.domains.set(DOMAIN, {
  domain: DOMAIN, client_name: 'HW Rice', product_code: 'RICE', status: 'trial',
  license_key: '', plan_tier: 'demo_trial_30d', max_branches: 10, max_counters: 5,
  expires_at: new Date(Date.now() + 20 * 86400000).toISOString(),
});

async function fakeQuery(sql, params = []) {
  const q = sql.replace(/\s+/g, ' ');
  if (q.includes('INSERT INTO mba_activity_logs')) { store.audits.push([...params]); return { rows: [] }; }
  // hardware settings
  if (q.includes('SELECT hardware_limit FROM saas_hardware_settings')) {
    const v = store.settings.get(String(params[0]).toLowerCase());
    return { rows: v ? [{ hardware_limit: v }] : [] };
  }
  if (q.includes('INSERT INTO saas_hardware_settings')) {
    store.settings.set(String(params[0]).toLowerCase(), params[1]);
    return { rows: [] };
  }
  if (q.includes('FROM saas_hardware_settings ORDER BY')) {
    return { rows: [...store.settings.entries()].map(([domain, hardware_limit]) => ({ domain, hardware_limit })) };
  }
  // license bindings
  if (q.includes('SELECT domain, hardware_id, device_name, bound_at')) {
    const rows = store.bindings.filter((b) => !params[0] || b.domain.includes(String(params[0]).replace(/%/g, '')));
    return { rows: rows.map((b) => ({ ...b, bound_at: new Date().toISOString(), last_seen_at: new Date().toISOString() })) };
  }
  if (q.includes('SELECT hardware_id FROM saas_license_hardware')) {
    return { rows: store.bindings.filter((b) => b.domain === params[0]).map((b) => ({ hardware_id: b.hardware_id })) };
  }
  if (q.includes('INSERT INTO saas_license_hardware')) {
    if (!store.bindings.some((b) => b.domain === params[0] && b.hardware_id === params[1])) {
      store.bindings.push({ domain: params[0], hardware_id: params[1], device_name: params[2] || '' });
    }
    return { rows: [] };
  }
  if (q.includes('UPDATE saas_license_hardware')) return { rows: [] };
  if (q.includes('DELETE FROM saas_license_hardware')) {
    store.bindings = store.bindings.filter((b) => b.domain !== params[0]);
    return { rows: [] };
  }
  // hardware trials
  if (q.includes('FROM saas_hardware_trials WHERE hardware_id')) {
    const row = store.trials.find((t) => t.hardware_id === params[0] && t.product_code === params[1]);
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes('FROM saas_hardware_trials WHERE domain LIKE') || q.includes('FROM saas_hardware_trials ORDER BY')) {
    return { rows: store.trials.map((t) => ({ ...t, created_at: new Date().toISOString() })) };
  }
  if (q.includes('INSERT INTO saas_hardware_trials')) {
    if (!store.trials.some((t) => t.hardware_id === params[0] && t.product_code === params[1])) {
      store.trials.push({ hardware_id: params[0], product_code: params[1], domain: params[2], status: 'trial', expires_at: params[3] });
    }
    return { rows: [] };
  }
  // domains
  if (q.includes('INSERT INTO saas_domains')) {
    const row = {
      domain: params[0], client_name: params[1], product_code: params[2], status: 'active',
      license_key: params[3], plan_tier: params[4], max_branches: params[5], max_counters: params[6],
      expires_at: params[7],
    };
    store.domains.set(params[0], row);
    return { rows: [{ ...row }] };
  }
  if (q.includes('UPDATE saas_ip_trials')) return { rows: [] };
  if (q.includes('FROM saas_domains WHERE domain = $1')) {
    const row = store.domains.get(String(params[0]).toLowerCase());
    return { rows: row ? [{ ...row }] : [] };
  }
  return { rows: [] };
}
__setQueryForTests(fakeQuery);

let server;
let base;
before(async () => {
  const { app } = await import('../src/index.js');
  server = app.listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server?.close());

async function call(method, path, body, headers = {}) {
  const res = await fetch(`${base}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const json = await res.json().catch(() => ({}));
  return { status: res.status, headers: res.headers, json };
}
const master = { 'x-mba-secret': 'test-master-secret-hardware' };

test('cleanHardwareId accepts only 64-hex hashes', () => {
  assert.equal(cleanHardwareId(HW_A), HW_A);
  assert.equal(cleanHardwareId(HW_A.toUpperCase()), HW_A);
  assert.equal(cleanHardwareId('not-a-hash'), '');
  assert.equal(cleanHardwareId(''), '');
  assert.equal(cleanHardwareId(undefined), '');
});

test('CORS preflight: app://humraz allowed exact, evil origin not reflected', async () => {
  const ok = await fetch(`${base}/api/saas/demo-request`, {
    method: 'OPTIONS',
    headers: { Origin: 'app://humraz', 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'content-type' },
  });
  assert.equal(ok.headers.get('access-control-allow-origin'), 'app://humraz');
  const evil = await fetch(`${base}/api/saas/demo-request`, {
    method: 'OPTIONS',
    headers: { Origin: 'app://evil', 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'content-type' },
  });
  assert.notEqual(evil.headers.get('access-control-allow-origin'), 'app://evil');
  const web = await fetch(`${base}/api/saas/demo-request`, {
    method: 'OPTIONS',
    headers: { Origin: 'https://humraz.pages.dev', 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'content-type' },
  });
  assert.equal(web.headers.get('access-control-allow-origin'), 'https://humraz.pages.dev');
});

test('license hardware: first PC binds, same PC OK, other PC rejected Roman Urdu', async () => {
  const key = buildSaasLicenseKey({
    productCode: 'RICE', expiresAt: new Date(Date.now() + 365 * 86400000).toISOString(),
    maxBranches: 10, maxCounters: 5, domain: DOMAIN,
    normalizeTenant: (d) => String(d).toLowerCase(),
  });
  const first = await call('POST', '/api/saas/activate-key', { domain: DOMAIN, key, productCode: 'RICE', hardwareId: HW_A, deviceName: 'SHOP-PC' });
  assert.equal(first.status, 200, JSON.stringify(first.json));
  assert.equal(first.json.ok, true);
  const same = await call('POST', '/api/saas/activate-key', { domain: DOMAIN, key, productCode: 'RICE', hardwareId: HW_A, deviceName: 'SHOP-PC' });
  assert.equal(same.json.ok, true);
  const other = await call('POST', '/api/saas/activate-key', { domain: DOMAIN, key, productCode: 'RICE', hardwareId: HW_B, deviceName: 'OTHER-PC' });
  assert.equal(other.status, 403);
  assert.equal(other.json.message, HARDWARE_REJECT_MESSAGE);
  // Web activation (no hardwareId) grandfathered — never blocked.
  const web = await call('POST', '/api/saas/activate-key', { domain: DOMAIN, key, productCode: 'RICE' });
  assert.equal(web.json.ok, true);
});

test('admin: list shows short hash only, reset clears, new PC binds, limit 2 works', async () => {
  const list = await call('GET', `/api/saas/admin/hardware?domain=${encodeURIComponent(DOMAIN)}`, undefined, master);
  assert.equal(list.json.ok, true);
  assert.equal(list.json.bindings.length, 1);
  assert.equal(list.json.bindings[0].hardwareShort, HW_A.slice(0, 8));
  assert.equal(JSON.stringify(list.json).includes(HW_A), false);
  const unauth = await call('GET', '/api/saas/admin/hardware');
  assert.equal(unauth.status, 401);

  const reset = await call('POST', '/api/saas/admin/hardware/reset', { domain: DOMAIN }, master);
  assert.equal(reset.json.ok, true);
  assert.equal(reset.json.clearedCount, 1);
  assert.ok(store.audits.some((a) => a.includes('hardware_reset')));

  // After reset the other PC can bind; then limit raised to 2 lets HW_A back too.
  const bindB = await checkAndBindLicenseHardware(fakeQuery, { domain: DOMAIN, hardwareId: HW_B, deviceName: 'OTHER-PC' });
  assert.equal(bindB.ok, true);
  const blockedA = await checkAndBindLicenseHardware(fakeQuery, { domain: DOMAIN, hardwareId: HW_A });
  assert.equal(blockedA.ok, false);
  const lim = await call('POST', '/api/saas/admin/hardware/limit', { domain: DOMAIN, hardwareLimit: 2 }, master);
  assert.equal(lim.json.hardwareLimit, 2);
  const bindA = await checkAndBindLicenseHardware(fakeQuery, { domain: DOMAIN, hardwareId: HW_A });
  assert.equal(bindA.ok, true);
  const limClamp = await call('POST', '/api/saas/admin/hardware/limit', { domain: DOMAIN, hardwareLimit: 99 }, master);
  assert.equal(limClamp.json.hardwareLimit, 2);
});

test('trial hardware: same PC second shop rejected, same shop OK, web grandfathered', async () => {
  await recordHardwareTrial(fakeQuery, { hardwareId: HW_A, productCode: 'RICE', domain: DOMAIN, expiresAt: new Date().toISOString() });
  const second = await checkHardwareTrial(fakeQuery, { hardwareId: HW_A, productCode: 'RICE', domain: 'doosri.humraz.mbasofthub.com' });
  assert.equal(second.ok, false);
  assert.equal(second.message, HARDWARE_TRIAL_REJECT_MESSAGE);
  const sameShop = await checkHardwareTrial(fakeQuery, { hardwareId: HW_A, productCode: 'RICE', domain: DOMAIN });
  assert.equal(sameShop.ok, true);
  const web = await checkHardwareTrial(fakeQuery, { hardwareId: '', productCode: 'RICE', domain: 'koi.humraz.mbasofthub.com' });
  assert.equal(web.ok, true);
  const otherProduct = await checkHardwareTrial(fakeQuery, { hardwareId: HW_A, productCode: 'PHM', domain: 'koi.pharmigo.mbasofthub.com' });
  assert.equal(otherProduct.ok, true);
});

test('grandfather: no binding + no hardwareId stays OK', async () => {
  const r = await checkAndBindLicenseHardware(fakeQuery, { domain: 'purana.humraz.mbasofthub.com', hardwareId: '' });
  assert.equal(r.ok, true);
  assert.equal(r.grandfathered, true);
});
