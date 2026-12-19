// Round 8 tests: OTP diagnostics, signup IP-block state, license-key gating,
// placeholder cleanup dry-run. Fake query layer, no Postgres needed.
process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-jwt-secret-at-least-32-characters-long';
process.env.DATABASE_URL = 'postgres://fake';
process.env.MBA_ADMIN_SECRET = 'test-master-secret';

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import jwt from 'jsonwebtoken';
import { __setQueryForTests } from '../src/db.js';
import { sendOtpEmail, validateResendConfig } from '../src/otpMail.js';

// ── OTP mail unit tests (mocked Resend) ──────────────────────────────
test('otp: not configured -> reason not_configured, key never logged', async () => {
  const logs = [];
  const log = { log: (m) => logs.push(m), warn: (m) => logs.push(m), error: (m) => logs.push(m) };
  const r = await sendOtpEmail({ env: {}, domain: 'x.school.mbasofthub.com', email: 'a@b.com', otp: '123456', log });
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'not_configured');
  assert.ok(logs.join(' ').includes('RESEND_API_KEY'));
});

test('otp: Resend success -> ok', async () => {
  const fetchImpl = async () => ({ ok: true, status: 200, json: async () => ({ id: 'x' }) });
  const r = await sendOtpEmail({
    env: { RESEND_API_KEY: 're_test_dummy', RESEND_FROM: 'MBA <noreply@mbasofthub.com>' },
    fetchImpl, domain: 'x.school.mbasofthub.com', email: 'a@b.com', otp: '123456',
    log: { log() {}, warn() {}, error() {} },
  });
  assert.equal(r.ok, true);
});

test('otp: Resend 403 (unverified domain) -> resend_rejected + server log has reason, no key', async () => {
  const logs = [];
  const log = { log: (m) => logs.push(m), warn: (m) => logs.push(m), error: (m) => logs.push(m) };
  const fetchImpl = async () => ({ ok: false, status: 403, json: async () => ({ name: 'validation_error', message: 'The mbasofthub.com domain is not verified' }) });
  const r = await sendOtpEmail({
    env: { RESEND_API_KEY: 're_secret_dummy_value', RESEND_FROM: 'MBA <noreply@mbasofthub.com>' },
    fetchImpl, domain: 'x.school.mbasofthub.com', email: 'a@b.com', otp: '123456', log,
  });
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'resend_rejected');
  assert.equal(r.status, 403);
  const joined = logs.join(' ');
  assert.ok(joined.includes('403') && joined.includes('not verified'));
  assert.ok(!joined.includes('re_secret_dummy_value'));
  assert.ok(!joined.includes('123456'));
});

test('otp: RESEND_FROM format validation', () => {
  assert.equal(validateResendConfig({ RESEND_API_KEY: 'k', RESEND_FROM: 'MBA <noreply@mbasofthub.com>' }).configured, true);
  assert.equal(validateResendConfig({ RESEND_API_KEY: 'k', RESEND_FROM: 'not-an-email' }).configured, false);
  assert.equal(validateResendConfig({}).configured, false);
});

// ── HTTP tests ───────────────────────────────────────────────────────
const IP_TRIAL_DOMAIN = 'first-school.school.mbasofthub.com';
const store = { domains: new Map(), demoRequests: [], otps: new Map() };
store.domains.set('unactivated-school.school.mbasofthub.com', {
  domain: 'unactivated-school.school.mbasofthub.com', client_name: 'Pending School', product_code: 'SCH',
  status: 'unactivated', license_key: 'MBA-SAAS-SCH-SECRETKEY', plan_tier: 'demo_pending',
  max_branches: 10, max_counters: 5, expires_at: null, last_seen_at: new Date().toISOString(),
});
store.domains.set('placeholder-fake.school.mbasofthub.com', {
  domain: 'placeholder-fake.school.mbasofthub.com', client_name: 'PLACEHOLDER-FAKE Institute', product_code: 'SCH',
  status: 'unactivated', license_key: '', plan_tier: 'partner_enterprise',
  max_branches: 50, max_counters: 20, expires_at: null, created_at: new Date().toISOString(),
});

function fakeQuery(sql, params = []) {
  const q = sql.replace(/\s+/g, ' ');
  if (q.includes('INSERT INTO mba_activity_logs')) return { rows: [] };
  if (q.includes('cleanup') || q.includes("d.status = 'unactivated'")) {
    return { rows: [...store.domains.values()].filter((d) => d.status === 'unactivated' && !d.license_key).map((d) => ({ domain: d.domain, client_name: d.client_name, product_code: d.product_code, status: d.status, created_at: d.created_at })) };
  }
  if (q.includes('DELETE FROM saas_domains')) {
    const deleted = params[0].filter((d) => store.domains.delete(d));
    return { rows: deleted.map((domain) => ({ domain })) };
  }
  if (q.includes('FROM saas_ip_trials')) {
    return { rows: [{ id: 1, ip_address: '127.0.0.1', product_code: 'SCH', domain: IP_TRIAL_DOMAIN, client_name: 'First School', status: 'trial', expires_at: new Date(Date.now() + 86400000 * 10).toISOString(), city: 'Quetta', country: 'PK' }] };
  }
  if (q.includes('INSERT INTO saas_domains')) return { rows: [{ domain: params[0], status: 'unactivated', expires_at: null }] };
  if (q.includes('INSERT INTO mba_demo_requests')) {
    const row = { id: 99, admin_pass_hash: 'hash', recovery_key_hash: 'rhash', demo_domain: params[5] };
    store.demoRequests.push(row);
    return { rows: [row] };
  }
  if (q.includes('UPDATE saas_domains SET')) {
    const row = store.domains.get(String(params[0]).toLowerCase());
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes('FROM saas_domains WHERE domain = $1')) {
    const row = store.domains.get(String(params[0]).toLowerCase());
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes('FROM mba_demo_requests')) return { rows: [] };
  if (q.includes('INSERT INTO saas_recovery_otps')) { store.otps.set(`${params[0]}:${params[1]}`, { otp_hash: params[2], attempts: 0, expires_at: new Date(Date.now() + 600000).toISOString() }); return { rows: [] }; }
  if (q.includes('DELETE FROM saas_recovery_otps')) { store.otps.delete(`${params[0]}:${params[1]}`); return { rows: [] }; }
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

test('demo-request IP-blocked: status ip_trial_claimed, no recovery key, no portalReady', async () => {
  const r = await call('POST', '/api/saas/demo-request', {
    productCode: 'SCH', ownerName: 'Test Owner', shopName: 'Second School', phone: '03001234567',
    email: 'owner@example.com', city: 'Quetta', adminUsername: 'admin', adminPassword: 'DummyPass#123',
  }, GEO);
  assert.equal(r.status, 200);
  assert.equal(r.json.status, 'ip_trial_claimed');
  assert.equal(r.json.portalReady, false);
  assert.equal(r.json.approvalRequired, true);
  assert.equal(r.json.trialGranted, false);
  assert.equal(r.json.recoveryKey, undefined);
  assert.equal(r.json.recoveryKeyStatus, 'pending_activation');
  assert.equal(r.json.licenseKey, undefined);
  assert.equal(r.json.tenantToken, undefined);
  assert.equal(r.json.existingTrial.domain, IP_TRIAL_DOMAIN);
  assert.ok(r.json.existingTrial.expiresAt);
});

test('start-trial IP-blocked: 403 with status + existingTrial', async () => {
  const r = await call('POST', '/api/saas/start-trial', { domain: 'another-school.school.mbasofthub.com', productCode: 'SCH' }, GEO);
  assert.equal(r.status, 403);
  assert.equal(r.json.status, 'ip_trial_claimed');
  assert.equal(r.json.approvalRequired, true);
  assert.equal(r.json.existingTrial.domain, IP_TRIAL_DOMAIN);
});

test('status: licenseKey hidden without token, shown to tenant token holder', async () => {
  const dom = 'unactivated-school.school.mbasofthub.com';
  const anon = await call('GET', `/api/saas/status?domain=${dom}&product=SCH`);
  assert.equal(anon.json.licenseKey, undefined);
  const token = jwt.sign({ purpose: 'tenant_session', domain: dom, tenant: dom, user: 'admin', role: 'admin' }, process.env.JWT_SECRET, { expiresIn: '1h' });
  const auth = await call('GET', `/api/saas/status?domain=${dom}&product=SCH`, null, { Authorization: `Bearer ${token}` });
  assert.equal(auth.json.licenseKey, 'MBA-SAAS-SCH-SECRETKEY');
});

test('status: fake tenant shape stable (exists:false, not_found)', async () => {
  const r = await call('GET', '/api/saas/status?domain=never-existed-zz99.school.mbasofthub.com&product=SCH');
  assert.equal(r.json.exists, false);
  assert.equal(r.json.status, 'not_found');
  assert.equal(r.json.isLocked, true);
  assert.equal(r.json.licenseKey, undefined);
});

test('cleanup-placeholders: master-only, dry-run default lists placeholder, deletes nothing', async () => {
  const noAuth = await call('POST', '/api/saas/admin/cleanup-placeholders', {});
  assert.equal(noAuth.status, 401);
  const r = await call('POST', '/api/saas/admin/cleanup-placeholders', {}, { 'x-mba-secret': 'test-master-secret' });
  assert.equal(r.status, 200);
  assert.equal(r.json.dryRun, true);
  assert.equal(r.json.candidateCount, 1);
  assert.equal(r.json.candidates[0].domain, 'placeholder-fake.school.mbasofthub.com');
  assert.deepEqual(r.json.deleted, []);
  assert.ok(store.domains.has('placeholder-fake.school.mbasofthub.com'));
});

test('health reports emailOtp not_configured without leaking secrets', async () => {
  const r = await call('GET', '/api/health');
  assert.equal(r.status, 200);
  assert.equal(r.json.emailOtp, 'not_configured');
});
