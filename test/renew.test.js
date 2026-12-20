// Renewal request tests: tenant files pending request (subscription
// untouched), master approves (extends) / rejects. Plus placeholder
// cleanup guard verification (dry-run logic, no live calls).
// Fake query layer, no Postgres needed.
process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-jwt-secret-at-least-32-characters-long';
process.env.DATABASE_URL = 'postgres://fake';
process.env.MBA_ADMIN_SECRET = 'test-master-secret';

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import jwt from 'jsonwebtoken';
import { __setQueryForTests } from '../src/db.js';

const DAY = 86400000;
const store = { domains: new Map(), renewals: [], audits: [], demoRequests: [], seq: 0 };

function seedDomain(domain, over = {}) {
  store.domains.set(domain, {
    domain, client_name: 'QA Store', product_code: 'SHP', status: 'trial',
    license_key: 'MBA-SAAS-SHP-QAKEY', plan_tier: 'partner_enterprise',
    max_branches: 50, max_counters: 20,
    expires_at: new Date(Date.now() + 10 * DAY).toISOString(),
    created_at: new Date().toISOString(), ...over,
  });
}
seedDomain('qa-shop.shopigo.mbasofthub.com');
seedDomain('expired-shop.shopigo.mbasofthub.com', { status: 'active', expires_at: new Date(Date.now() - 5 * DAY).toISOString() });
seedDomain('revoked-shop.shopigo.mbasofthub.com', { status: 'revoked' });
seedDomain('clamp-shop.shopigo.mbasofthub.com', { status: 'active', expires_at: '2027-01-31T00:00:00.000Z' });
seedDomain('ratelimit-shop.shopigo.mbasofthub.com');
// Placeholder-cleanup fixtures: only the first row passes every guard.
seedDomain('totally-fake-school-xyz.school.mbasofthub.com', { status: 'unactivated', license_key: '', product_code: 'SCH' });
seedDomain('unactivated-with-key.school.mbasofthub.com', { status: 'unactivated', license_key: 'MBA-SAAS-SCH-KEY', product_code: 'SCH' });
seedDomain('unactivated-with-demo.school.mbasofthub.com', { status: 'unactivated', license_key: '', product_code: 'SCH' });
seedDomain('unactivated-with-data.school.mbasofthub.com', { status: 'unactivated', license_key: '', product_code: 'SCH' });
store.demoRequests.push({ id: 7, demo_domain: 'unactivated-with-demo.school.mbasofthub.com', product_code: 'SCH' });
const syncDataDomains = new Set(['unactivated-with-data.school.mbasofthub.com']);

function fakeQuery(sql, params = []) {
  const q = sql.replace(/\s+/g, ' ');
  if (q.includes('INSERT INTO mba_activity_logs')) { store.audits.push([...params, q]); return { rows: [] }; }
  // Placeholder cleanup candidate scan — mirrors the SQL guards:
  // unactivated + no license + no demo request + no sync/tenant data.
  if (q.includes("d.status = 'unactivated'")) {
    const rows = [...store.domains.values()]
      .filter((d) => d.status === 'unactivated' && !d.license_key)
      .filter((d) => !store.demoRequests.some((r) => r.demo_domain.toLowerCase() === d.domain.toLowerCase()))
      .filter((d) => !syncDataDomains.has(d.domain))
      .map((d) => ({ domain: d.domain, client_name: d.client_name, product_code: d.product_code, status: d.status, created_at: d.created_at }));
    return { rows };
  }
  if (q.includes('DELETE FROM saas_domains WHERE domain = ANY')) {
    const deleted = params[0].filter((d) => store.domains.delete(d));
    return { rows: deleted.map((domain) => ({ domain })) };
  }
  if (q.includes('SELECT license_key FROM saas_domains')) {
    const row = store.domains.get(String(params[0]).toLowerCase());
    return { rows: row ? [{ license_key: row.license_key }] : [] };
  }
  if (q.includes('FROM saas_domains WHERE domain = $1')) {
    const row = store.domains.get(String(params[0]).toLowerCase());
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes('INSERT INTO saas_domains')) {
    // Approve upsert: [domain, clientName, productCode, expiresIso, notes]
    const domain = String(params[0]).toLowerCase();
    const prev = store.domains.get(domain) || {};
    const row = { ...prev, domain, client_name: params[1], product_code: params[2], status: 'active', expires_at: params[3], notes: params[4] };
    store.domains.set(domain, row);
    return { rows: [{ ...row }] };
  }
  if (q.includes('FROM mba_demo_requests')) {
    const dom = String(params[0] || '').toLowerCase();
    return { rows: store.demoRequests.filter((r) => r.demo_domain.toLowerCase() === dom) };
  }
  if (q.includes('INSERT INTO saas_renewal_requests')) {
    const row = {
      id: ++store.seq, domain: params[0], product_code: params[1], months: params[2],
      payment_ref: params[3], status: 'pending', requested_by: params[4], ip_address: params[5],
      decided_by: '', decided_at: null, new_expires_at: null, created_at: new Date().toISOString(),
    };
    store.renewals.push(row);
    return { rows: [{ id: row.id, domain: row.domain, months: row.months, status: row.status, created_at: row.created_at }] };
  }
  if (q.includes('FROM saas_renewal_requests WHERE domain = $1 AND months = $2')) {
    const row = store.renewals.find((r) => r.domain === params[0] && r.months === params[1] && r.status === 'pending');
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes('FROM saas_renewal_requests rr')) {
    const status = params[0];
    const rows = store.renewals
      .filter((r) => status === 'all' || r.status === status)
      .map((r) => {
        const d = store.domains.get(r.domain);
        return { ...r, domain_status: d?.status ?? null, domain_expires_at: d?.expires_at ?? null, client_name: d?.client_name ?? '' };
      });
    return { rows };
  }
  if (q.includes('FROM saas_renewal_requests WHERE id = $1')) {
    const row = store.renewals.find((r) => r.id === params[0]);
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes("SET status = 'approved'")) {
    const row = store.renewals.find((r) => r.id === params[1]);
    if (row) { row.status = 'approved'; row.decided_by = 'master'; row.decided_at = new Date().toISOString(); row.new_expires_at = params[0]; }
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes("SET status = 'rejected'")) {
    const row = store.renewals.find((r) => r.id === params[0]);
    if (row) { row.status = 'rejected'; row.decided_by = 'master'; row.decided_at = new Date().toISOString(); }
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes('UPDATE mba_demo_requests') || q.includes('UPDATE saas_ip_trials')) return { rows: [] };
  if (q.includes('FROM tenants')) return { rows: [] };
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
const tenantToken = (domain) => jwt.sign({ purpose: 'tenant_session', domain, tenant: domain, user: 'admin', role: 'admin' }, process.env.JWT_SECRET, { expiresIn: '1h' });
const MASTER = { 'x-mba-secret': 'test-master-secret' };
const QA = 'qa-shop.shopigo.mbasofthub.com';

test('renew-request: no auth -> 401', async () => {
  const r = await call('POST', '/api/saas/renew-request', { domain: QA, months: 3 });
  assert.equal(r.status, 401);
});

test('renew-request: invalid months -> 400', async () => {
  const r = await call('POST', '/api/saas/renew-request', { domain: QA, months: 2 }, { Authorization: `Bearer ${tenantToken(QA)}` });
  assert.equal(r.status, 400);
});

test('renew-request: numeric user token -> 403', async () => {
  const userToken = jwt.sign({ id: 5, tenant_id: 3, role: 'admin' }, process.env.JWT_SECRET, { expiresIn: '1h' });
  const r = await call('POST', '/api/saas/renew-request', { domain: QA, months: 3 }, { Authorization: `Bearer ${userToken}` });
  assert.equal(r.status, 403);
});

test('renew-request: cross-tenant token -> 403', async () => {
  const r = await call('POST', '/api/saas/renew-request', { domain: QA, months: 3 }, { Authorization: `Bearer ${tenantToken('other-shop.shopigo.mbasofthub.com')}` });
  assert.equal(r.status, 403);
});

test('renew-request: unknown tenant -> 404', async () => {
  const ghost = 'ghost-shop.shopigo.mbasofthub.com';
  const r = await call('POST', '/api/saas/renew-request', { domain: ghost, months: 3 }, { Authorization: `Bearer ${tenantToken(ghost)}` });
  assert.equal(r.status, 404);
});

test('renew-request: tenant token files pending request, subscription untouched', async () => {
  const before = store.domains.get(QA).expires_at;
  const r = await call('POST', '/api/saas/renew-request', { domain: QA, months: 3, paymentRef: 'JC-12345' }, { Authorization: `Bearer ${tenantToken(QA)}` });
  assert.equal(r.status, 201);
  assert.equal(r.json.status, 'pending');
  assert.ok(r.json.requestId > 0);
  assert.equal(store.domains.get(QA).expires_at, before, 'filing a request must not extend the subscription');
  assert.equal(store.domains.get(QA).status, 'trial');
  assert.ok(store.audits.some((p) => p.includes('renewal_requested')), 'audit logged');
});

test('renew-request: duplicate pending (same months) returns existing, no new row', async () => {
  const count = store.renewals.length;
  const r = await call('POST', '/api/saas/renew-request', { domain: QA, months: 3, paymentRef: 'JC-999' }, { Authorization: `Bearer ${tenantToken(QA)}` });
  assert.equal(r.status, 200);
  assert.equal(r.json.alreadyPending, true);
  assert.equal(store.renewals.length, count);
});

test('renew-request: license-key auth accepted', async () => {
  const dom = 'expired-shop.shopigo.mbasofthub.com';
  const r = await call('POST', '/api/saas/renew-request', { domain: dom, months: 1 }, { Authorization: 'Bearer MBA-SAAS-SHP-QAKEY' });
  assert.equal(r.status, 201);
  assert.equal(r.json.status, 'pending');
});

test('admin list: master-only, pending listed with domain state', async () => {
  const noAuth = await call('GET', '/api/saas/admin/renew-requests');
  assert.equal(noAuth.status, 401);
  const r = await call('GET', '/api/saas/admin/renew-requests', null, MASTER);
  assert.equal(r.status, 200);
  assert.ok(r.json.count >= 2);
  const qaRow = r.json.requests.find((x) => x.domain === QA);
  assert.equal(qaRow.months, 3);
  assert.equal(qaRow.paymentRef, 'JC-12345');
  assert.equal(qaRow.domainStatus, 'trial');
  assert.ok(qaRow.domainExpiresAt);
});

test('approve: extends from current expiry, activates, marks approved; second approve 409', async () => {
  const req = store.renewals.find((x) => x.domain === QA && x.status === 'pending');
  const oldExp = new Date(store.domains.get(QA).expires_at).getTime();
  const r = await call('POST', `/api/saas/admin/renew-requests/${req.id}/approve`, {}, MASTER);
  assert.equal(r.status, 200);
  assert.equal(r.json.request.status, 'approved');
  const newExp = new Date(store.domains.get(QA).expires_at).getTime();
  assert.ok(newExp > oldExp + 80 * DAY && newExp < oldExp + 100 * DAY, `3 months added to current expiry (got ${(newExp - oldExp) / DAY}d)`);
  assert.equal(store.domains.get(QA).status, 'active');
  assert.equal(r.json.record.effectiveStatus, 'active');
  assert.ok(store.audits.some((p) => p.includes('renewal_approved')), 'audit logged');
  const again = await call('POST', `/api/saas/admin/renew-requests/${req.id}/approve`, {}, MASTER);
  assert.equal(again.status, 409);
});

test('approve: expired tenant extends from now', async () => {
  const dom = 'expired-shop.shopigo.mbasofthub.com';
  const req = store.renewals.find((x) => x.domain === dom && x.status === 'pending');
  const r = await call('POST', `/api/saas/admin/renew-requests/${req.id}/approve`, {}, MASTER);
  assert.equal(r.status, 200);
  const newExp = new Date(store.domains.get(dom).expires_at).getTime();
  const days = (newExp - Date.now()) / DAY;
  assert.ok(days > 25 && days < 35, `1 month from now (got ${days.toFixed(1)}d)`);
  assert.equal(store.domains.get(dom).status, 'active');
});

test('approve: month-end clamp (Jan 31 + 1 month = Feb 28)', async () => {
  const dom = 'clamp-shop.shopigo.mbasofthub.com';
  const created = await call('POST', '/api/saas/renew-request', { domain: dom, months: 1 }, { Authorization: `Bearer ${tenantToken(dom)}` });
  assert.equal(created.status, 201);
  const r = await call('POST', `/api/saas/admin/renew-requests/${created.json.requestId}/approve`, {}, MASTER);
  assert.equal(r.status, 200);
  assert.equal(store.domains.get(dom).expires_at, '2027-02-28T00:00:00.000Z');
});

test('reject: marks rejected, later approve 409, subscription untouched', async () => {
  const created = await call('POST', '/api/saas/renew-request', { domain: QA, months: 6 }, { Authorization: `Bearer ${tenantToken(QA)}` });
  assert.equal(created.status, 201);
  const expBefore = store.domains.get(QA).expires_at;
  const r = await call('POST', `/api/saas/admin/renew-requests/${created.json.requestId}/reject`, {}, MASTER);
  assert.equal(r.status, 200);
  assert.equal(r.json.request.status, 'rejected');
  assert.equal(store.domains.get(QA).expires_at, expBefore);
  const approve = await call('POST', `/api/saas/admin/renew-requests/${created.json.requestId}/approve`, {}, MASTER);
  assert.equal(approve.status, 409);
});

test('approve: revoked tenant -> 409, request stays pending', async () => {
  const dom = 'revoked-shop.shopigo.mbasofthub.com';
  const created = await call('POST', '/api/saas/renew-request', { domain: dom, months: 12 }, { Authorization: `Bearer ${tenantToken(dom)}` });
  assert.equal(created.status, 201);
  const r = await call('POST', `/api/saas/admin/renew-requests/${created.json.requestId}/approve`, {}, MASTER);
  assert.equal(r.status, 409);
  assert.equal(store.renewals.find((x) => x.id === created.json.requestId).status, 'pending');
});

test('approve/reject: unknown id -> 404, bad id -> 400, no master -> 401', async () => {
  assert.equal((await call('POST', '/api/saas/admin/renew-requests/99999/approve', {}, MASTER)).status, 404);
  assert.equal((await call('POST', '/api/saas/admin/renew-requests/abc/approve', {}, MASTER)).status, 400);
  assert.equal((await call('POST', '/api/saas/admin/renew-requests/1/approve', {})).status, 401);
  assert.equal((await call('POST', '/api/saas/admin/renew-requests/1/reject', {})).status, 401);
});

test('renew-request: rate limited after 10/hour per ip+domain', async () => {
  const dom = 'ratelimit-shop.shopigo.mbasofthub.com';
  const auth = { Authorization: `Bearer ${tenantToken(dom)}` };
  let last;
  for (let i = 0; i < 11; i += 1) {
    last = await call('POST', '/api/saas/renew-request', { domain: dom, months: [1, 3, 6, 12][i % 4], paymentRef: `RL-${i}` }, auth);
  }
  assert.equal(last.status, 429);
});

// ── Placeholder cleanup guard verification (dry-run logic) ───────────
test('cleanup-placeholders: dry-run lists ONLY the totally-fake placeholder', async () => {
  const noAuth = await call('POST', '/api/saas/admin/cleanup-placeholders', {});
  assert.equal(noAuth.status, 401);
  const r = await call('POST', '/api/saas/admin/cleanup-placeholders', {}, MASTER);
  assert.equal(r.status, 200);
  assert.equal(r.json.dryRun, true);
  assert.deepEqual(r.json.candidates.map((c) => c.domain), ['totally-fake-school-xyz.school.mbasofthub.com']);
  assert.deepEqual(r.json.deleted, []);
  assert.ok(store.domains.has('totally-fake-school-xyz.school.mbasofthub.com'), 'dry-run deletes nothing');
  // Guard exclusions stay: license key / demo request / sync data / active.
  for (const d of ['unactivated-with-key.school.mbasofthub.com', 'unactivated-with-demo.school.mbasofthub.com', 'unactivated-with-data.school.mbasofthub.com', QA]) {
    assert.ok(!r.json.candidates.some((c) => c.domain === d), `${d} must not be a candidate`);
  }
});

test('cleanup-placeholders: explicit dryRun:false deletes only candidates + audit', async () => {
  const r = await call('POST', '/api/saas/admin/cleanup-placeholders', { dryRun: false }, MASTER);
  assert.equal(r.status, 200);
  assert.deepEqual(r.json.deleted, ['totally-fake-school-xyz.school.mbasofthub.com']);
  assert.ok(!store.domains.has('totally-fake-school-xyz.school.mbasofthub.com'));
  assert.ok(store.domains.has('unactivated-with-key.school.mbasofthub.com'));
  assert.ok(store.domains.has('unactivated-with-demo.school.mbasofthub.com'));
  assert.ok(store.domains.has('unactivated-with-data.school.mbasofthub.com'));
  assert.ok(store.audits.some((p) => JSON.stringify(p).includes('placeholder_cleanup')), 'audit logged');
});
