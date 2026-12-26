// Round 13 tests: signup requestId/id contract, recoveryKeyAvailable flag,
// admin Recovery Key reissue (auth, old-key invalidation, new key verifies,
// single-use rotation). Fake query layer, no Postgres needed.
process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-jwt-secret-at-least-32-characters-long';
process.env.DATABASE_URL = 'postgres://fake';
process.env.MBA_ADMIN_SECRET = 'test-master-secret';

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import jwt from 'jsonwebtoken';
import { __setQueryForTests } from '../src/db.js';
import { hashTenantSecret } from '../src/auth.js';

const DOMAIN = 'qa-pharmacy.pharma.mbasofthub.com';
const OLD_KEY = 'MBA-REC-PHM-OLDKEY01';
const store = { domains: new Map(), demoRequests: [], activity: [], ipTrial: null };
let nextId = 1;

store.domains.set(DOMAIN, {
  domain: DOMAIN, client_name: 'QA Pharmacy', product_code: 'PHM', status: 'trial',
  license_key: '', plan_tier: 'demo_trial_30d', max_branches: 10, max_counters: 5,
  expires_at: new Date(Date.now() + 86400000 * 20).toISOString(),
});
store.demoRequests.push({
  id: nextId++, request_code: 'REQ-PHM-AAAA11', demo_domain: DOMAIN, demo_url: `https://pharma.mbasofthub.com/?tenant=${DOMAIN}`,
  status: 'trial_active', trial_expires_at: new Date(Date.now() + 86400000 * 20).toISOString(),
  phone: '03001234567', admin_user: 'admin', admin_pass_hash: 'x',
  recovery_key_hash: hashTenantSecret(DOMAIN, OLD_KEY),
  created_at: new Date().toISOString(),
});

function fakeQuery(sql, params = []) {
  const q = sql.replace(/\s+/g, ' ');
  if (q.includes('INSERT INTO mba_activity_logs')) {
    store.activity.push({ sql: q, params });
    return { rows: [] };
  }
  if (q.includes('FROM saas_ip_trials')) return { rows: store.ipTrial ? [{ ...store.ipTrial }] : [] };
  if (q.includes('INSERT INTO saas_ip_trials')) {
    store.ipTrial = { id: 1, ip_address: params[0], product_code: params[1], domain: params[2], client_name: params[3], status: 'trial', expires_at: params[7], city: params[5], country: params[4] };
    return { rows: [{ ...store.ipTrial }] };
  }
  if (q.includes('INSERT INTO saas_domains')) {
    const expParam = [params[3], params[4]].find((p) => typeof p === 'string' && /^\d{4}-\d{2}-\d{2}/.test(p));
    const row = { domain: params[0], client_name: params[1], product_code: params[2], status: 'trial', license_key: '', expires_at: expParam || new Date(Date.now() + 86400000 * 30).toISOString() };
    store.domains.set(String(params[0]).toLowerCase(), row);
    return { rows: [{ ...row }] };
  }
  if (q.includes('UPDATE saas_domains SET license_key')) return { rows: [] };
  if (q.includes('UPDATE saas_domains SET')) {
    const row = store.domains.get(String(params[0]).toLowerCase());
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes('FROM saas_domains') && q.includes('ANY($1::text[])')) {
    const cands = (params[0] || []).map((d) => String(d).toLowerCase());
    const pref = String(params[1] || '').toLowerCase();
    const rows = cands.map((d) => store.domains.get(d)).filter(Boolean);
    rows.sort((a, b) => (b.domain.toLowerCase() === pref) - (a.domain.toLowerCase() === pref));
    return { rows: rows.slice(0, 1).map((r) => ({ ...r })) };
  }
  if (q.includes('FROM saas_domains') && q.includes('LIKE')) {
    const slug = String(params[0]).toLowerCase();
    const row = [...store.domains.values()].find((d) => d.domain.toLowerCase() === slug || d.domain.toLowerCase().startsWith(`${slug}.`));
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes('FROM saas_domains WHERE domain = $1') || q.includes('FROM saas_domains WHERE domain=$1')) {
    const row = store.domains.get(String(params[0]).toLowerCase());
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes('INSERT INTO mba_demo_requests')) {
    // Signup insert: params[5]=demoDomain, [10]=adminPassHash, [11]=recoveryKeyHash.
    // Reissue provisioning insert: params[5]=domain, [8]=admin_user, [9]=recoveryKeyHash.
    const isProvision = q.includes('Recovery Reissue') || q.includes('Recovery Provisioned');
    const row = {
      id: nextId++, request_code: params[0], product_code: params[1], demo_domain: params[5],
      demo_url: params[6], status: isProvision ? 'trial_active' : params[20],
      trial_expires_at: isProvision ? null : params[19], phone: params[7] || '',
      admin_user: isProvision ? params[8] : params[9],
      admin_pass_hash: isProvision ? '' : params[10],
      recovery_key_hash: isProvision ? params[9] : params[11],
      created_at: new Date().toISOString(),
    };
    store.demoRequests.push(row);
    return { rows: [{ ...row }] };
  }
  if (q.includes("UPDATE mba_demo_requests SET recovery_key_hash = ''")) {
    for (const r of store.demoRequests) {
      if (r.demo_domain.toLowerCase() === String(params[0]).toLowerCase() && r.id !== params[1]) r.recovery_key_hash = '';
    }
    return { rows: [] };
  }
  if (q.includes('UPDATE mba_demo_requests SET recovery_key_hash')) {
    const row = store.demoRequests.find((r) => r.id === params[1]);
    if (row) row.recovery_key_hash = params[0];
    return { rows: [] };
  }
  if (q.includes('FROM mba_demo_requests WHERE id = $1')) {
    const row = store.demoRequests.find((r) => r.id === Number(params[0]));
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes('FROM mba_demo_requests ORDER BY created_at DESC LIMIT 300')) {
    return { rows: store.demoRequests.map((r) => ({ ...r })) };
  }
  if (q.includes('UPDATE mba_demo_requests SET admin_user')) {
    const row = store.demoRequests.find((r) => r.id === params[params.length - 1]);
    if (row) {
      row.admin_user = params[0]; row.admin_pass_hash = params[1];
      if (params.length === 4) row.recovery_key_hash = params[2];
    }
    return { rows: [] };
  }
  if (q.includes('FROM mba_demo_requests') && q.includes('ANY($1::text[])')) {
    const cands = (params[0] || []).map((d) => String(d).toLowerCase());
    const pref = String(params[1] || '').toLowerCase();
    const rows = store.demoRequests.filter((r) => cands.includes(r.demo_domain.toLowerCase()));
    rows.sort((a, b) => ((b.demo_domain.toLowerCase() === pref) - (a.demo_domain.toLowerCase() === pref)) || (b.id - a.id));
    return { rows: rows.slice(0, 1).map((r) => ({ ...r })) };
  }
  if (q.includes('FROM mba_demo_requests') && q.includes('LIKE')) {
    const slug = String(params[0]).toLowerCase();
    const rows = store.demoRequests.filter((r) => r.demo_domain.toLowerCase() === slug || r.demo_domain.toLowerCase().startsWith(`${slug}.`));
    rows.sort((a, b) => b.id - a.id);
    return { rows: rows.slice(0, 1).map((r) => ({ ...r })) };
  }
  if (q.includes('FROM mba_demo_requests')) {
    const dom = String(params[0] || '').toLowerCase();
    let rows = store.demoRequests.filter((r) => r.demo_domain.toLowerCase() === dom);
    if (q.includes("recovery_key_hash <> ''")) rows = rows.filter((r) => r.recovery_key_hash);
    rows.sort((a, b) => b.id - a.id);
    const limit = q.includes('LIMIT 5') ? 5 : 1;
    return { rows: rows.slice(0, limit).map((r) => ({ ...r })) };
  }
  return { rows: [] };
}

__setQueryForTests(fakeQuery);
const { app } = await import('../src/index.js');
let server; let base;
before(async () => { await new Promise((r) => { server = app.listen(0, r); }); base = `http://127.0.0.1:${server.address().port}`; });
after(() => server.close());

async function call(method, path, body, headers = {}) {
  const res = await fetch(`${base}${path}`, { method, headers: { 'Content-Type': 'application/json', ...headers }, body: body ? JSON.stringify(body) : undefined });
  return { status: res.status, json: await res.json().catch(() => null) };
}
const GEO = { 'cf-ipcountry': 'PK', 'cf-ipcity': 'Quetta', 'cf-iplatitude': '30.18', 'cf-iplongitude': '66.99' };
const MASTER = { 'x-mba-secret': 'test-master-secret' };

test('signup fresh activation: requestId === id === requestCode, status + portalReady, recoveryKey issued', async () => {
  const r = await call('POST', '/api/saas/demo-request', {
    productCode: 'PHM', ownerName: 'QA Tester', shopName: 'Fresh Pharmacy', phone: '03009998888',
    email: 'fresh@example.com', city: 'Quetta', adminUsername: 'admin', adminPassword: 'DummyPass#123',
  }, GEO);
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.equal(r.json.status, 'trial_active');
  assert.equal(r.json.portalReady, true);
  assert.ok(r.json.requestId, 'requestId present');
  assert.equal(r.json.id, r.json.requestId);
  assert.equal(r.json.requestCode, r.json.requestId);
  assert.ok(r.json.recoveryKey, 'fresh activation returns recoveryKey');
  assert.equal(r.json.recoveryKeyAvailable, true);
  // Portal-host migration: new Pharmigo tenants mint under pharmigo host.
  assert.equal(r.json.demoDomain, 'fresh-pharmacy.pharmigo.mbasofthub.com');
  assert.equal(r.json.demoUrl, 'https://pharmigo.mbasofthub.com/?tenant=fresh-pharmacy.pharmigo.mbasofthub.com');
});

test('signup IP-claimed: requestId/id present, recoveryKeyAvailable true, key never re-sent', async () => {
  // IP trial now claimed by Fresh Pharmacy (set by previous test's insert).
  const r = await call('POST', '/api/saas/demo-request', {
    productCode: 'PHM', ownerName: 'QA Tester', shopName: 'Second Pharmacy', phone: '03007776666',
    email: 'second@example.com', city: 'Quetta', adminUsername: 'admin', adminPassword: 'DummyPass#123',
  }, GEO);
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.equal(r.json.status, 'ip_trial_claimed');
  assert.equal(r.json.portalReady, false);
  assert.ok(r.json.requestId, 'requestId present on ip-claimed path');
  assert.equal(r.json.id, r.json.requestId);
  assert.equal(r.json.recoveryKey, undefined);
  assert.equal(r.json.recoveryKeyAvailable, true);
});

test('signup reuse-existing: requestId/id/status/portalReady + recoveryKeyAvailable, no key value', async () => {
  const r = await call('POST', '/api/saas/demo-request', {
    productCode: 'PHM', ownerName: 'QA Tester', shopName: 'QA Pharmacy', phone: '03001234567',
    email: 'qa@example.com', city: 'Quetta', adminUsername: 'admin', adminPassword: 'DummyPass#123',
  }, GEO);
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.equal(r.json.alreadyRegistered, true);
  assert.equal(r.json.requestId, 'REQ-PHM-AAAA11');
  assert.equal(r.json.id, 'REQ-PHM-AAAA11');
  assert.equal(r.json.status, 'trial_active');
  assert.equal(r.json.portalReady, true);
  assert.equal(r.json.recoveryKeyAvailable, true);
  assert.equal(r.json.recoveryKey, undefined);
  // Legacy pharma-domain tenant: domain stays legacy, URL canonicalized to
  // the pharmigo host with the legacy tenant param preserved.
  assert.equal(r.json.demoDomain, DOMAIN);
  assert.equal(r.json.demoUrl, `https://pharmigo.mbasofthub.com/?tenant=${DOMAIN}`);
});

test('signup repeat matching legacy pharma trial: no duplicate tenant/trial minted', async () => {
  const reqCountBefore = store.demoRequests.length;
  const r = await call('POST', '/api/saas/demo-request', {
    productCode: 'PHM', ownerName: 'QA Tester', shopName: 'QA Pharmacy', phone: '03001234567',
    email: 'qa@example.com', city: 'Quetta', adminUsername: 'admin', adminPassword: 'DummyPass#123',
  }, GEO);
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.equal(r.json.alreadyRegistered, true);
  assert.equal(r.json.demoDomain, DOMAIN);
  assert.equal(store.demoRequests.length, reqCountBefore, 'no new demo request row');
  assert.equal(store.domains.has('qa-pharmacy.pharmigo.mbasofthub.com'), false, 'no pharmigo-base twin minted');
});

test('signup same slug, different owner vs legacy tenant: suffixed under pharmigo host, no takeover', async () => {
  const r = await call('POST', '/api/saas/demo-request', {
    productCode: 'PHM', ownerName: 'Other Owner', shopName: 'QA Pharmacy', phone: '03005554444',
    email: 'other@example.com', city: 'Quetta', adminUsername: 'admin', adminPassword: 'DummyPass#123',
  }, GEO);
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.match(r.json.demoDomain, /^qa-pharmacy-[0-9a-f]{4}\.pharmigo\.mbasofthub\.com$/);
  assert.notEqual(r.json.demoDomain, DOMAIN);
  assert.equal(r.json.alreadyRegistered, undefined);
});

test('signup IP trial claimed on legacy pharma base: same shop keeps original trial window', async () => {
  const ipExpiry = new Date(Date.now() + 86400000 * 10).toISOString();
  store.ipTrial = {
    id: 7, ip_address: '127.0.0.1', product_code: 'PHM', domain: 'legacy-shop.pharma.mbasofthub.com',
    client_name: 'Legacy Shop', status: 'trial', expires_at: ipExpiry, city: 'Quetta', country: 'PK',
  };
  const r = await call('POST', '/api/saas/demo-request', {
    productCode: 'PHM', ownerName: 'Legacy Owner', shopName: 'Legacy Shop', phone: '03001112222',
    email: 'legacy@example.com', city: 'Quetta', adminUsername: 'admin', adminPassword: 'DummyPass#123',
  }, GEO);
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.equal(r.json.status, 'trial_active');
  assert.equal(r.json.trialGranted, true);
  assert.equal(r.json.demoDomain, 'legacy-shop.pharmigo.mbasofthub.com');
  assert.equal(r.json.expiresAt, ipExpiry.slice(0, 10), 'original IP trial expiry preserved, not a fresh 30d');
});

test('status: legacy pharma tenant resolves by exact domain and by pharmigo alias', async () => {
  const exact = await call('GET', `/api/saas/status?domain=${DOMAIN}&product=PHM`);
  assert.equal(exact.status, 200, JSON.stringify(exact.json));
  assert.equal(exact.json.exists, true);
  assert.equal(exact.json.domain, DOMAIN);
  const alias = await call('GET', '/api/saas/status?domain=qa-pharmacy.pharmigo.mbasofthub.com&product=PHM');
  assert.equal(alias.status, 200, JSON.stringify(alias.json));
  assert.equal(alias.json.exists, true, 'pharmigo-base twin resolves the legacy tenant');
  assert.equal(alias.json.domain, DOMAIN, 'stored legacy domain is canonical');
  assert.notEqual(alias.json.status, 'not_found');
});

test('reissue-recovery-key: 401 without master secret', async () => {
  const r = await call('POST', '/api/saas/admin/reissue-recovery-key', { tenantSlug: 'qa-pharmacy' });
  assert.equal(r.status, 401);
});

test('reissue-recovery-key: 404 unknown tenant', async () => {
  const r = await call('POST', '/api/saas/admin/reissue-recovery-key', { tenantSlug: 'no-such-tenant-zz' }, MASTER);
  assert.equal(r.status, 404);
});

test('reissue: new key returned once, old key invalidated, new key verifies, audit has no key value', async () => {
  const beforeOld = await call('POST', '/api/saas/verify-recovery', { domain: DOMAIN, recoveryKey: OLD_KEY, productCode: 'PHM' });
  assert.equal(beforeOld.json.verified, true, 'old key verifies before reissue');

  const r = await call('POST', '/api/saas/admin/reissue-recovery-key', { tenantSlug: 'qa-pharmacy' }, MASTER);
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.equal(r.json.ok, true);
  assert.equal(r.json.domain, DOMAIN);
  const newKey = r.json.recoveryKey;
  assert.ok(newKey && newKey.startsWith('MBA-REC-PHM-'));
  assert.notEqual(newKey, OLD_KEY);

  const stored = store.demoRequests.find((x) => x.demo_domain === DOMAIN);
  assert.ok(stored.recovery_key_hash && !stored.recovery_key_hash.includes(newKey), 'only hash stored');

  const afterOld = await call('POST', '/api/saas/verify-recovery', { domain: DOMAIN, recoveryKey: OLD_KEY, productCode: 'PHM' });
  assert.equal(afterOld.json.verified, false, 'old key invalidated');

  const afterNew = await call('POST', '/api/saas/verify-recovery', { domain: DOMAIN, recoveryKey: newKey, productCode: 'PHM' });
  assert.equal(afterNew.json.verified, true, 'new key verifies');
  assert.equal(afterNew.json.method, 'recovery_key');

  // Single-use: password reset with the recovery token rotates the key.
  const reset = await call('POST', '/api/saas/update-tenant-password', {
    domain: DOMAIN, username: 'admin', recoveryToken: afterNew.json.recoveryToken, newPassword: 'NewDummyPass#9',
  });
  assert.equal(reset.json.ok, true);
  assert.equal(reset.json.recoveryKeyRotated, true);
  const reused = await call('POST', '/api/saas/verify-recovery', { domain: DOMAIN, recoveryKey: newKey, productCode: 'PHM' });
  assert.equal(reused.json.verified, false, 'reissued key is single-use after reset');

  const auditBlob = JSON.stringify(store.activity);
  assert.ok(auditBlob.includes('recovery_key_reissued'));
  assert.ok(!auditBlob.includes(newKey), 'audit log never contains key value');
});

const ADMIN = { Authorization: `Bearer ${jwt.sign({ role: 'mba_super_admin' }, process.env.JWT_SECRET, { expiresIn: '1h' })}` };

test('admin demo-requests list: hashes stripped, recoveryKeyAvailable present', async () => {
  const noAuth = await call('GET', '/api/v2/admin/demo-requests');
  assert.equal(noAuth.status, 401);
  const r = await call('GET', '/api/v2/admin/demo-requests', null, ADMIN);
  assert.equal(r.status, 200, JSON.stringify(r.json));
  const row = r.json.requests.find((x) => x.demo_domain === DOMAIN);
  assert.ok(row);
  assert.equal(row.admin_pass_hash, undefined);
  assert.equal(row.recovery_key_hash, undefined);
  assert.equal(row.recoveryKeyAvailable, true);
});

test('admin action reissue_recovery_key: auth required, key verifies, old dies', async () => {
  const noAuth = await call('POST', '/api/v2/admin/demo-requests/action', { action: 'reissue_recovery_key', id: 1 });
  assert.equal(noAuth.status, 401);
  const r = await call('POST', '/api/v2/admin/demo-requests/action', { action: 'reissue_recovery_key', id: 1 }, ADMIN);
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.ok(r.json.recoveryKey && r.json.recoveryKey.startsWith('MBA-REC-PHM-'));
  const v = await call('POST', '/api/saas/verify-recovery', { domain: DOMAIN, recoveryKey: r.json.recoveryKey, productCode: 'PHM' });
  assert.equal(v.json.verified, true);
  const auditBlob = JSON.stringify(store.activity);
  assert.ok(auditBlob.includes('admin_demo_requests_action'));
  assert.ok(!auditBlob.includes(r.json.recoveryKey), 'audit never contains key value');
});

// ── Self-service rotate-recovery-key (tenant-authenticated) ──────────────
const ROT_DOMAIN = 'qa-rotate.pharma.mbasofthub.com';
const ROT_OLD_KEY = 'MBA-REC-PHM-ROTOLD01';
const ROT_PASS = 'RotateDummy#42';
// Older row for the same domain still holding a key hash — rotation must clear it.
store.demoRequests.push({
  id: nextId++, request_code: 'REQ-PHM-ROT000', product_code: 'PHM', demo_domain: ROT_DOMAIN,
  demo_url: '', status: 'trial_active', phone: '', admin_user: 'malik',
  admin_pass_hash: '', recovery_key_hash: hashTenantSecret(ROT_DOMAIN, 'MBA-REC-PHM-ROTOLD02'),
  created_at: new Date(Date.now() - 86400000).toISOString(),
});
store.demoRequests.push({
  id: nextId++, request_code: 'REQ-PHM-ROT001', product_code: 'PHM', demo_domain: ROT_DOMAIN,
  demo_url: `https://pharma.mbasofthub.com/?tenant=${ROT_DOMAIN}`, status: 'trial_active',
  phone: '03001112222', admin_user: 'malik', admin_pass_hash: hashTenantSecret(ROT_DOMAIN, ROT_PASS),
  recovery_key_hash: hashTenantSecret(ROT_DOMAIN, ROT_OLD_KEY), created_at: new Date().toISOString(),
});


test('rotate-recovery-key: wrong password rejected, old key still valid, no key minted', async () => {
  const r = await call('POST', '/api/saas/rotate-recovery-key', { domain: ROT_DOMAIN, username: 'malik', password: 'WrongPass#1' });
  assert.equal(r.status, 401);
  assert.equal(r.json.ok, false);
  assert.equal(r.json.recoveryKey, undefined);
  const v = await call('POST', '/api/saas/verify-recovery', { domain: ROT_DOMAIN, recoveryKey: ROT_OLD_KEY, productCode: 'PHM' });
  assert.equal(v.json.verified, true, 'old key untouched after failed rotation');
});

test('rotate-recovery-key: unknown domain and missing credentials rejected generically', async () => {
  const unknown = await call('POST', '/api/saas/rotate-recovery-key', { domain: 'no-such-tenant-zz.pharma.mbasofthub.com', username: 'malik', password: ROT_PASS });
  assert.equal(unknown.status, 401);
  assert.equal(unknown.json.recoveryKey, undefined);
  const missing = await call('POST', '/api/saas/rotate-recovery-key', { domain: ROT_DOMAIN });
  assert.equal(missing.status, 401);
  const wrongUser = await call('POST', '/api/saas/rotate-recovery-key', { domain: ROT_DOMAIN, username: 'notmalik', password: ROT_PASS });
  assert.equal(wrongUser.status, 401);
});

test('rotate-recovery-key: correct password mints new key, old keys rejected, audit has no key/password', async () => {
  const r = await call('POST', '/api/saas/rotate-recovery-key', { domain: ROT_DOMAIN, username: 'malik', password: ROT_PASS });
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.equal(r.json.ok, true);
  assert.equal(r.json.domain, ROT_DOMAIN);
  const newKey = r.json.recoveryKey;
  assert.ok(newKey && newKey.startsWith('MBA-REC-PHM-'));
  assert.notEqual(newKey, ROT_OLD_KEY);

  const rows = store.demoRequests.filter((x) => x.demo_domain === ROT_DOMAIN);
  assert.ok(rows.every((x) => !x.recovery_key_hash || !x.recovery_key_hash.includes(newKey)), 'only hash stored');
  assert.equal(rows.filter((x) => x.recovery_key_hash).length, 1, 'exactly one live key hash, older rows cleared');

  const vNew = await call('POST', '/api/saas/verify-recovery', { domain: ROT_DOMAIN, recoveryKey: newKey, productCode: 'PHM' });
  assert.equal(vNew.json.verified, true, 'new key verifies');
  assert.equal(vNew.json.method, 'recovery_key');
  const vOld = await call('POST', '/api/saas/verify-recovery', { domain: ROT_DOMAIN, recoveryKey: ROT_OLD_KEY, productCode: 'PHM' });
  assert.equal(vOld.json.verified, false, 'old key rejected after rotation');
  const vOlder = await call('POST', '/api/saas/verify-recovery', { domain: ROT_DOMAIN, recoveryKey: 'MBA-REC-PHM-ROTOLD02', productCode: 'PHM' });
  assert.equal(vOlder.json.verified, false, 'older-row key rejected after rotation');

  const auditBlob = JSON.stringify(store.activity);
  assert.ok(auditBlob.includes('recovery_key_rotated'));
  assert.ok(!auditBlob.includes(newKey), 'audit never contains key value');
  assert.ok(!auditBlob.includes(ROT_PASS), 'audit never contains password');
});
