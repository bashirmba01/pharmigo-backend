// License key se shop auto-pehchan tests (2026-12-28 UX defect):
// client ne sahi key + ghalat domain diya, error "key ghalat hai" aya.
// Ab: sirf key se shop milti hai, domain optional hai, ghalat domain par
// key wali shop auto-detect hoti hai, invalid key par generic Roman Urdu
// error (koi info leak nahi), recovery key par domain lazmi + saaf hint,
// login username+password se jab ek hi shop match kare.
// Fake query layer, no Postgres needed.
process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-secret-key-resolve';
process.env.DATABASE_URL = 'postgres://fake';
process.env.MBA_ADMIN_SECRET = 'test-master';
process.env.MBA_SAAS_SALT = 'test-saas-salt-keyresolve';

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { __setQueryForTests } from '../src/db.js';
import { buildSaasLicenseKey, hashTenantSecret } from '../src/auth.js';

const norm = (d) => String(d || '').trim().toLowerCase();
const SHOP_A = 'humraz-rice-test.humraz.mbasofthub.com';
const SHOP_B = 'awais-rice-test.humraz.mbasofthub.com';
const KEY_A = buildSaasLicenseKey({
  productCode: 'RICE', expiresAt: new Date(Date.now() + 365 * 86400000),
  domain: SHOP_A, normalizeTenant: norm,
});
const HW_A = crypto.createHash('sha256').update('pc-a').digest('hex');
const HW_B = crypto.createHash('sha256').update('pc-b').digest('hex');

const store = { domains: new Map(), demoRequests: [], bindings: [], settings: new Map(), audits: [] };
let nextId = 1;
function seedShop(domain, shopName, username, password) {
  store.domains.set(domain, {
    domain, client_name: shopName, product_code: 'RICE', status: 'trial',
    license_key: '', plan_tier: 'demo_trial_30d', max_branches: 10, max_counters: 5,
    expires_at: new Date(Date.now() + 20 * 86400000).toISOString(),
  });
  store.demoRequests.push({
    id: nextId++, demo_domain: domain, shop_name: shopName, owner_name: 'Test Malik',
    admin_user: username, admin_pass_hash: hashTenantSecret(domain, password),
    recovery_key_hash: '', product_code: 'RICE', phone: '', email: '', city: '',
    created_at: new Date().toISOString(),
  });
}
seedShop(SHOP_A, 'Humraz Rice Test', 'malik-a', 'password-a-123');
seedShop(SHOP_B, 'Awais Rice Test', 'admin', 'password-b-123');
// Admin ne key issue ki: shop A ki row par stored hai.
store.domains.get(SHOP_A).license_key = KEY_A;

async function fakeQuery(sql, params = []) {
  const q = sql.replace(/\s+/g, ' ');
  if (q.includes('INSERT INTO mba_activity_logs')) { store.audits.push([...params]); return { rows: [] }; }
  // hardware
  if (q.includes('SELECT hardware_limit FROM saas_hardware_settings')) {
    const v = store.settings.get(norm(params[0]));
    return { rows: v ? [{ hardware_limit: v }] : [] };
  }
  if (q.includes('INSERT INTO saas_hardware_settings')) { store.settings.set(norm(params[0]), params[1]); return { rows: [] }; }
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
  // saas_domains
  if (q.includes('INSERT INTO saas_domains')) {
    const row = {
      domain: params[0], client_name: params[1], product_code: params[2], status: 'active',
      license_key: params[3], plan_tier: params[4], max_branches: params[5], max_counters: params[6],
      expires_at: params[7],
    };
    store.domains.set(norm(params[0]), row);
    return { rows: [{ ...row }] };
  }
  if (q.includes('UPDATE saas_ip_trials')) return { rows: [] };
  if (q.includes('FROM saas_domains') && q.includes('UPPER(COALESCE(license_key')) {
    const row = [...store.domains.values()].find((d) => String(d.license_key || '').toUpperCase() === String(params[0]).toUpperCase());
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes('FROM saas_domains WHERE domain = $1')) {
    const row = store.domains.get(norm(params[0]));
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes('FROM saas_domains')) return { rows: [] };
  // demo requests
  if (q.includes('FROM mba_demo_requests') && q.includes('LOWER(admin_user) = $1')) {
    const rows = store.demoRequests.filter((r) => norm(r.admin_user) === norm(params[0]));
    return { rows: rows.map((r) => ({ ...r })) };
  }
  if (q.includes('FROM mba_demo_requests')) {
    let rows = store.demoRequests.filter((r) => norm(r.demo_domain) === norm(params[0]));
    if (q.includes("recovery_key_hash <> ''")) rows = rows.filter((r) => r.recovery_key_hash);
    rows.sort((a, b) => b.id - a.id);
    return { rows: rows.slice(0, q.includes('LIMIT 5') ? 5 : 1).map((r) => ({ ...r })) };
  }
  return { rows: [] };
}
__setQueryForTests(fakeQuery);

let server; let base;
before(async () => {
  const { app } = await import('../src/index.js');
  server = app.listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server?.close());

async function call(path, body) {
  const res = await fetch(`${base}${path}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  return { status: res.status, json: await res.json().catch(() => ({})) };
}

test('resolve-key: sirf key se shop milti hai', async () => {
  const r = await call('/api/saas/resolve-key', { key: KEY_A, productCode: 'RICE' });
  assert.equal(r.status, 200);
  assert.equal(r.json.found, true);
  assert.equal(r.json.domain, SHOP_A);
  assert.equal(r.json.shopName, 'Humraz Rice Test');
});

test('resolve-key: ghalat key par generic Roman Urdu, koi shop leak nahi', async () => {
  const r = await call('/api/saas/resolve-key', { key: 'MBA-SAAS-RICE-0000-0000-00000000-000000', productCode: 'RICE' });
  assert.equal(r.json.found, false);
  assert.equal(r.json.domain, undefined);
  assert.match(r.json.message, /License key ghalat hai/);
});

test('activate-key: domain ke baghair, sirf key + hardware bind', async () => {
  const r = await call('/api/saas/activate-key', { key: KEY_A, productCode: 'RICE', hardwareId: HW_A, deviceName: 'Test PC' });
  assert.equal(r.status, 200);
  assert.equal(r.json.ok, true);
  assert.equal(r.json.domain, SHOP_A);
  assert.equal(r.json.shopName, 'Humraz Rice Test');
  assert.ok(store.bindings.some((b) => b.domain === SHOP_A && b.hardware_id === HW_A));
});

test('activate-key: ghalat domain diya to key wali shop auto-detect (بشیر wala case)', async () => {
  const r = await call('/api/saas/activate-key', { domain: SHOP_B, key: KEY_A, productCode: 'RICE', hardwareId: HW_A });
  assert.equal(r.status, 200);
  assert.equal(r.json.domain, SHOP_A);
  assert.equal(r.json.autoDetected, true);
});

test('activate-key: doosra PC reject, Roman Urdu wajah', async () => {
  const r = await call('/api/saas/activate-key', { key: KEY_A, productCode: 'RICE', hardwareId: HW_B });
  assert.equal(r.status, 403);
  assert.match(r.json.message, /doosre computer|admin se transfer/);
});

test('activate-key: invalid key + no domain generic error', async () => {
  const r = await call('/api/saas/activate-key', { key: 'MBA-SAAS-RICE-FFFF-FFFF-12345678-ABCDEF', productCode: 'RICE' });
  assert.equal(r.json.ok, false);
  assert.match(r.json.message, /License key ghalat hai|Domain Mismatch|Signature|Format/);
  assert.equal(r.json.domain, undefined);
});

test('verify-recovery: license key, domain ke baghair verify + shop naam', async () => {
  const r = await call('/api/saas/verify-recovery', { key: KEY_A, productCode: 'RICE' });
  assert.equal(r.status, 200);
  assert.equal(r.json.verified, true);
  assert.equal(r.json.domain, SHOP_A);
  assert.equal(r.json.shopName, 'Humraz Rice Test');
  assert.ok(r.json.recoveryToken);
});

test('verify-recovery: license key + ghalat domain auto-detect', async () => {
  const r = await call('/api/saas/verify-recovery', { domain: SHOP_B, key: KEY_A, productCode: 'RICE' });
  assert.equal(r.json.verified, true);
  assert.equal(r.json.domain, SHOP_A);
  assert.equal(r.json.autoDetected, true);
});

test('verify-recovery: recovery key baghair domain — saaf hint, needsDomain', async () => {
  const r = await call('/api/saas/verify-recovery', { key: 'MBA-REC-RICE-XXXX-XXXX', productCode: 'RICE' });
  assert.equal(r.status, 400);
  assert.equal(r.json.needsDomain, true);
  assert.match(r.json.message, /domain lazmi hai/);
});

test('verify-recovery: ghalat key generic Roman Urdu', async () => {
  const r = await call('/api/saas/verify-recovery', { domain: SHOP_A, key: 'MBA-REC-RICE-GHALAT', productCode: 'RICE' });
  assert.equal(r.status, 403);
  assert.match(r.json.message, /Key verify nahi hui/);
});

test('login: domain ke baghair username+password se shop pehchan', async () => {
  const r = await call('/api/saas/verify-tenant-login', { username: 'malik-a', password: 'password-a-123', productCode: 'RICE' });
  assert.equal(r.json.authenticated, true);
  assert.equal(r.json.domain, SHOP_A);
  assert.ok(r.json.tenantToken);
});

test('login: domain ke baghair ghalat password Roman Urdu', async () => {
  const r = await call('/api/saas/verify-tenant-login', { username: 'malik-a', password: 'ghalat-password', productCode: 'RICE' });
  assert.equal(r.json.authenticated, false);
  assert.match(r.json.message, /Username ya password ghalat hai/);
});

test('login: do shops same username+password hon to domain manga jata hai', async () => {
  seedShop('doosri-rice.humraz.mbasofthub.com', 'Doosri Rice', 'admin', 'password-b-123');
  const r = await call('/api/saas/verify-tenant-login', { username: 'admin', password: 'password-b-123', productCode: 'RICE' });
  assert.equal(r.json.authenticated, false);
  assert.equal(r.json.needsDomain, true);
  // domain ke sath wahi login chal jata hai
  const r2 = await call('/api/saas/verify-tenant-login', { domain: SHOP_B, username: 'admin', password: 'password-b-123', productCode: 'RICE' });
  assert.equal(r2.json.authenticated, true);
  assert.equal(r2.json.domain, SHOP_B);
});
