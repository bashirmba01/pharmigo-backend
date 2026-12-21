// Humraz Rice (RICE) product tests: signup/demo-request on the humraz
// portal host, tenant status, tenant-token auth, rice cloud sync
// (update/sync-batch/sync round-trip, credential stripping, cross-tenant
// isolation), renew + admin approval, recovery rotation, admin display
// compatibility, RICE license keys, and rice snapshot coverage.
// Fake query layer for HTTP tests (no Postgres needed) + PGlite for the
// snapshot round-trip against the real snapshot engine.
process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-jwt-secret-at-least-32-characters-long';
process.env.DATABASE_URL = 'postgres://fake';
process.env.MBA_ADMIN_SECRET = 'test-master-secret';
process.env.MBA_SAAS_SALT = 'test-saas-salt';

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import jwt from 'jsonwebtoken';
import { __setQueryForTests } from '../src/db.js';
import {
  buildSaasLicenseKey, verifySaasLicenseKey, isProductCodeCompatible,
} from '../src/auth.js';
import { SNAPSHOT_STORES, TENANT_SNAPSHOTS_SQL, snapshotTenant, restoreSnapshot, runDailySnapshots } from '../src/snapshots.js';

const store = {
  domains: new Map(), demoRequests: [], activity: [], ipTrials: new Map(),
  riceStore: new Map(), renewals: [],
};
let nextId = 1;
let nextRenewId = 1;

const norm = (d) => String(d || '').trim().toLowerCase();

function fakeQuery(sql, params = []) {
  const q = sql.replace(/\s+/g, ' ');
  if (q.includes('INSERT INTO mba_activity_logs')) {
    store.activity.push({ sql: q, params });
    return { rows: [] };
  }
  // ── rice sync store ──
  if (q.includes('INSERT INTO rice_sync_store')) {
    const key = `${params[0]}|${params[1]}`;
    if (q.includes('DO NOTHING') && store.riceStore.has(key)) return { rows: [] };
    store.riceStore.set(key, { tenant_id: params[0], table_key: params[1], data: JSON.parse(params[2]), updated_at: new Date().toISOString() });
    return { rows: q.includes('RETURNING') ? [{ table_key: params[1] }] : [] };
  }
  if (q.includes('DELETE FROM rice_sync_store')) {
    store.riceStore.delete(`${params[0]}|${params[1]}`);
    return { rows: [] };
  }
  if (q.includes('FROM rice_sync_store')) {
    const rows = [...store.riceStore.values()].filter((r) => r.tenant_id === params[0]);
    return { rows: rows.map((r) => ({ ...r })) };
  }
  // ── IP trials ──
  if (q.includes('INSERT INTO saas_ip_trials')) {
    const row = { id: 1, ip_address: params[0], product_code: params[1], domain: params[2], client_name: params[3], status: 'trial', expires_at: params[7], city: params[5], country: params[4] };
    store.ipTrials.set(`${params[0]}|${params[1]}`, row);
    return { rows: [{ ...row }] };
  }
  if (q.includes('UPDATE saas_ip_trials')) return { rows: [] };
  if (q.includes('FROM saas_ip_trials')) {
    const row = store.ipTrials.get(`${params[0]}|${params[1]}`);
    return { rows: row ? [{ ...row }] : [] };
  }
  // ── saas_domains ──
  if (q.includes('INSERT INTO saas_domains')) {
    const domain = norm(params[0]);
    const existing = store.domains.get(domain);
    if (q.includes("'active'") && q.includes('Renewal approved')) {
      // renew approve upsert: [domain, client, product, expiry, notes]
      const row = { ...(existing || {}), domain, client_name: params[1], product_code: params[2], status: 'active', expires_at: params[3] };
      store.domains.set(domain, row);
      return { rows: [{ ...row }] };
    }
    if (q.includes("'trial'") && q.includes('demo_trial_30d')) {
      const row = { domain, client_name: params[1], product_code: params[2], status: 'trial', license_key: existing?.license_key || '', expires_at: params[3] };
      store.domains.set(domain, row);
      return { rows: [{ ...row }] };
    }
    // generic insert (approve trial / issue key / status register)
    const expParam = params.find((p) => typeof p === 'string' && /^\d{4}-\d{2}-\d{2}/.test(p));
    const row = {
      ...(existing || {}), domain, client_name: params[1], product_code: params[2],
      status: q.includes("'active'") ? 'active' : (existing?.status || 'trial'),
      license_key: q.includes('license_key') && typeof params[3] === 'string' && params[3].startsWith('MBA-') ? params[3] : (existing?.license_key || ''),
      expires_at: expParam || existing?.expires_at || new Date(Date.now() + 86400000 * 30).toISOString(),
    };
    store.domains.set(domain, row);
    return { rows: [{ ...row }] };
  }
  if (q.includes('UPDATE saas_domains SET license_key')) {
    const row = store.domains.get(norm(params[0]));
    if (row && !row.license_key) row.license_key = params[1];
    return { rows: [] };
  }
  if (q.includes('UPDATE saas_domains SET')) {
    const row = store.domains.get(norm(params[0]));
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes('SELECT license_key FROM saas_domains')) {
    const row = store.domains.get(norm(params[0]));
    return { rows: row ? [{ license_key: row.license_key || '' }] : [] };
  }
  if (q.includes('FROM saas_domains') && q.includes('ANY($1::text[])')) {
    const cands = (params[0] || []).map(norm);
    const pref = norm(params[1]);
    const rows = cands.map((d) => store.domains.get(d)).filter(Boolean);
    rows.sort((a, b) => (b.domain === pref) - (a.domain === pref));
    return { rows: rows.slice(0, 1).map((r) => ({ ...r })) };
  }
  if (q.includes('FROM saas_domains ORDER BY')) {
    return { rows: [...store.domains.values()].map((r) => ({ ...r })) };
  }
  if (q.includes('FROM saas_domains')) {
    const row = store.domains.get(norm(params[0]));
    return { rows: row ? [{ ...row }] : [] };
  }
  // ── demo requests ──
  if (q.includes('INSERT INTO mba_demo_requests')) {
    const row = {
      id: nextId++, request_code: params[0], product_code: params[1], owner_name: params[2], shop_name: params[3],
      demo_domain: params[5], demo_url: params[6], phone: params[7] || '', email: params[8] || '',
      admin_user: params[9], admin_pass_hash: params[10], recovery_key_hash: params[11],
      city: params[12] || '', status: params[20], trial_expires_at: params[19],
      created_at: new Date().toISOString(),
    };
    store.demoRequests.push(row);
    return { rows: [{ ...row }] };
  }
  if (q.includes("UPDATE mba_demo_requests SET recovery_key_hash = ''")) {
    for (const r of store.demoRequests) if (norm(r.demo_domain) === norm(params[0]) && r.id !== params[1]) r.recovery_key_hash = '';
    return { rows: [] };
  }
  if (q.includes('UPDATE mba_demo_requests SET recovery_key_hash')) {
    const row = store.demoRequests.find((r) => r.id === params[1]);
    if (row) row.recovery_key_hash = params[0];
    return { rows: [] };
  }
  if (q.includes('UPDATE mba_demo_requests SET status')) {
    const row = store.demoRequests.find((r) => r.id === params[0]);
    if (row) { row.status = q.includes("'trial_active'") ? 'trial_active' : row.status; row.trial_expires_at = params[1] || row.trial_expires_at; }
    return { rows: [] };
  }
  if (q.includes('UPDATE mba_demo_requests SET trial_expires_at')) {
    for (const r of store.demoRequests) if (norm(r.demo_domain) === norm(params[1])) r.trial_expires_at = params[0];
    return { rows: [] };
  }
  if (q.includes('UPDATE mba_demo_requests SET admin_user')) {
    const row = store.demoRequests.find((r) => r.id === params[params.length - 1]);
    if (row) {
      row.admin_user = params[0]; row.admin_pass_hash = params[1];
      if (params.length === 4) row.recovery_key_hash = params[2];
    }
    return { rows: [] };
  }
  if (q.includes('UPDATE mba_demo_requests SET admin_pass_hash')) {
    const row = store.demoRequests.find((r) => r.id === params[1]);
    if (row) row.admin_pass_hash = params[0];
    return { rows: [] };
  }
  if (q.includes('FROM mba_demo_requests WHERE id = $1')) {
    const row = store.demoRequests.find((r) => r.id === Number(params[0]));
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes('FROM mba_demo_requests ORDER BY created_at DESC LIMIT 300')) {
    return { rows: store.demoRequests.map((r) => ({ ...r })) };
  }
  if (q.includes('FROM mba_demo_requests') && q.includes('ANY($1::text[])')) {
    const cands = (params[0] || []).map(norm);
    const pref = norm(params[1]);
    const rows = store.demoRequests.filter((r) => cands.includes(norm(r.demo_domain)));
    rows.sort((a, b) => ((norm(b.demo_domain) === pref) - (norm(a.demo_domain) === pref)) || (b.id - a.id));
    return { rows: rows.slice(0, 1).map((r) => ({ ...r })) };
  }
  if (q.includes('FROM mba_demo_requests')) {
    const dom = norm(params[0]);
    let rows = store.demoRequests.filter((r) => norm(r.demo_domain) === dom);
    if (q.includes("recovery_key_hash <> ''")) rows = rows.filter((r) => r.recovery_key_hash);
    rows.sort((a, b) => b.id - a.id);
    return { rows: rows.slice(0, q.includes('LIMIT 5') ? 5 : 1).map((r) => ({ ...r })) };
  }
  // ── renewals ──
  if (q.includes('INSERT INTO saas_renewal_requests')) {
    const row = { id: nextRenewId++, domain: params[0], product_code: params[1], months: params[2], payment_ref: params[3], status: 'pending', requested_by: params[4], created_at: new Date().toISOString() };
    store.renewals.push(row);
    return { rows: [{ ...row }] };
  }
  if (q.includes('UPDATE saas_renewal_requests SET status')) {
    const row = store.renewals.find((r) => r.id === params[params.length - 1]);
    if (row) {
      row.status = q.includes("'approved'") ? 'approved' : 'rejected';
      if (q.includes("'approved'")) row.new_expires_at = params[0];
    }
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes('FROM saas_renewal_requests rr')) {
    const st = params[0];
    return {
      rows: store.renewals.filter((r) => st === 'all' || r.status === st).map((r) => {
        const d = store.domains.get(norm(r.domain));
        return { ...r, domain_status: d?.status, domain_expires_at: d?.expires_at, client_name: d?.client_name || '' };
      }),
    };
  }
  if (q.includes('FROM saas_renewal_requests')) {
    if (q.includes('WHERE id = $1')) {
      const row = store.renewals.find((r) => r.id === Number(params[0]));
      return { rows: row ? [{ ...row }] : [] };
    }
    const row = store.renewals.find((r) => norm(r.domain) === norm(params[0]) && r.months === params[1] && r.status === 'pending');
    return { rows: row ? [{ ...row }] : [] };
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
const ADMIN = { Authorization: `Bearer ${jwt.sign({ role: 'mba_super_admin' }, process.env.JWT_SECRET, { expiresIn: '1h' })}` };

let riceDomain; let riceToken; let riceRecoveryKey; let riceLicenseKey;

test('RICE license keys: build + verify, product mismatch rejected, HUMRAZ alias compatible', () => {
  const normalizeTenant = (d) => norm(d);
  const key = buildSaasLicenseKey({
    productCode: 'RICE', expiresAt: new Date(Date.now() + 86400000 * 90).toISOString(),
    maxBranches: 10, maxCounters: 5, domain: 'qa-rice.humraz.mbasofthub.com', normalizeTenant,
  });
  assert.ok(key.startsWith('MBA-SAAS-RICE-'), key);
  const ok = verifySaasLicenseKey(key, 'qa-rice.humraz.mbasofthub.com', 'RICE', { normalizeTenant });
  assert.equal(ok.valid, true, JSON.stringify(ok));
  assert.equal(ok.productCode, 'RICE');
  const alias = verifySaasLicenseKey(key, 'qa-rice.humraz.mbasofthub.com', 'HUMRAZ', { normalizeTenant });
  assert.equal(alias.valid, true, 'HUMRAZ expected-product alias accepts RICE key');
  const wrong = verifySaasLicenseKey(key, 'qa-rice.humraz.mbasofthub.com', 'PHM', { normalizeTenant });
  assert.equal(wrong.valid, false);
  assert.match(wrong.message, /Product Mismatch/);
  const wrongDomain = verifySaasLicenseKey(key, 'other.humraz.mbasofthub.com', 'RICE', { normalizeTenant });
  assert.equal(wrongDomain.valid, false);
  assert.equal(isProductCodeCompatible('RICE', 'HUMRAZ'), true);
  assert.equal(isProductCodeCompatible('RICE', 'SHP'), false);
});

test('signup RICE: humraz portal host, RICE codes, tenant token + recovery + license keys', async () => {
  const r = await call('POST', '/api/saas/demo-request', {
    productCode: 'RICE', ownerName: 'QA Tester', shopName: 'QA Rice Commission', phone: '03009998888',
    email: 'rice@example.com', city: 'Quetta', adminUsername: 'admin', adminPassword: 'DummyPass#123',
  }, GEO);
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.equal(r.json.ok, true);
  assert.equal(r.json.productCode, 'RICE');
  assert.equal(r.json.demoDomain, 'qa-rice-commission.humraz.mbasofthub.com');
  assert.equal(r.json.demoUrl, 'https://humraz.mbasofthub.com/?tenant=qa-rice-commission.humraz.mbasofthub.com');
  assert.equal(r.json.status, 'trial_active');
  assert.equal(r.json.portalReady, true);
  assert.ok(r.json.requestId && r.json.requestId.startsWith('REQ-RICE-'), r.json.requestId);
  assert.equal(r.json.id, r.json.requestId);
  assert.ok(r.json.recoveryKey && r.json.recoveryKey.startsWith('MBA-REC-RICE-'));
  assert.ok(r.json.licenseKey && r.json.licenseKey.startsWith('MBA-SAAS-RICE-'));
  assert.ok(r.json.tenantToken, 'tenant token issued at signup');
  riceDomain = r.json.demoDomain;
  riceToken = r.json.tenantToken;
  riceRecoveryKey = r.json.recoveryKey;
  riceLicenseKey = r.json.licenseKey;
  const dom = store.domains.get(riceDomain);
  assert.equal(dom.product_code, 'RICE');
  assert.equal(dom.license_key, riceLicenseKey, 'trial license key stored on domain');
  // Landing contract fields (DEPLOY-PLAN): every field the landing reads.
  for (const f of ['ok', 'requestCode', 'demoUrl', 'trialGranted', 'trialAlreadyUsed', 'daysRemaining', 'expiresAt', 'adminUsername', 'recoveryKey', 'recoveryKeyAvailable', 'changePasswordNote', 'message', 'status', 'portalReady']) {
    assert.ok(f in r.json, `signup response carries ${f}`);
  }
  assert.equal(r.json.trialGranted, true);
  assert.equal(r.json.adminUsername, 'admin');
});

test('RICE tenant seed: first sync pull carries default katoti rates + one Gudam, empty collections', async () => {
  const sync = await call('GET', `/api/rice/sync?tenant=${riceDomain}`, null, { Authorization: `Bearer ${riceToken}` });
  assert.equal(sync.status, 200, JSON.stringify(sync.json));
  const s = sync.json.data.settings;
  assert.ok(s, 'settings seeded');
  assert.equal(s.shopName, 'QA Rice Commission');
  assert.equal(s.katoti.aarhatPct, 2.5);
  assert.equal(s.katoti.mazdooriPerBori, 50);
  assert.equal(s.katoti.tulaiPerBori, 20);
  assert.equal(s.katoti.bardanaPerBori, 100);
  assert.equal(s.katoti.marketFeePct, 0);
  assert.equal(s.maundKg, 40);
  assert.equal(sync.json.data.godowns.length, 1);
  assert.equal(sync.json.data.godowns[0].name, 'Gudam 1');
  for (const t of ['parties', 'aamad', 'boli_sales', 'khata_entries', 'payments', 'godown_stock', 'rokar', 'expenses', 'munshis']) {
    assert.deepEqual(sync.json.data[t], [], `${t} seeded empty`);
  }
});

test('signup RICE repeat: idempotent reuse, no duplicate tenant', async () => {
  const before = store.demoRequests.length;
  const r = await call('POST', '/api/saas/demo-request', {
    productCode: 'RICE', ownerName: 'QA Tester', shopName: 'QA Rice Commission', phone: '03009998888',
    email: 'rice@example.com', city: 'Quetta', adminUsername: 'admin', adminPassword: 'OtherPass#999',
  }, GEO);
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.equal(r.json.alreadyRegistered, true);
  assert.equal(r.json.demoDomain, riceDomain);
  assert.equal(r.json.recoveryKey, undefined, 'recovery key never re-sent');
  assert.equal(store.demoRequests.length, before);
});

test('status RICE tenant: exists, productCode RICE, not locked during trial; unknown rice tenant not_found', async () => {
  const r = await call('GET', `/api/saas/status?domain=${riceDomain}&product=RICE`);
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.equal(r.json.exists, true);
  assert.equal(r.json.productCode, 'RICE');
  assert.equal(r.json.isLocked, false);
  const ghost = await call('GET', '/api/saas/status?domain=ghost-rice.humraz.mbasofthub.com&product=RICE');
  assert.equal(ghost.json.exists, false);
  assert.equal(ghost.json.status, 'not_found');
  assert.equal(ghost.json.productCode, 'RICE');
});

test('tenant login RICE: verify-tenant-login mints tenant_session token', async () => {
  const bad = await call('POST', '/api/saas/verify-tenant-login', { domain: riceDomain, username: 'admin', password: 'WrongPass#1' });
  assert.equal(bad.json.authenticated, false);
  const r = await call('POST', '/api/saas/verify-tenant-login', { domain: riceDomain, username: 'admin', password: 'DummyPass#123' });
  assert.equal(r.json.authenticated, true, JSON.stringify(r.json));
  assert.ok(r.json.tenantToken);
  const dec = jwt.verify(r.json.tenantToken, process.env.JWT_SECRET);
  assert.equal(dec.purpose, 'tenant_session');
  assert.equal(dec.domain, riceDomain);
  riceToken = r.json.tenantToken;
});

test('rice sync: 401 without token, update + sync round-trip, PIN stripped, pinHash kept', async () => {
  const noAuth = await call('GET', `/api/rice/sync?tenant=${riceDomain}`);
  assert.equal(noAuth.status, 401);
  const noAuthPost = await call('POST', '/api/rice/update', { tables: { aamad: [] } });
  assert.equal(noAuthPost.status, 401);

  const auth = { Authorization: `Bearer ${riceToken}` };
  const upd = await call('POST', `/api/rice/update?tenant=${riceDomain}`, {
    tables: {
      aamad: [{ id: 'lot-1', zamindar: 'QA Zamindar', bori: 40, wazanKg: 1600 }],
      munshis: [{ id: 'm1', name: 'QA Munshi', pin: '1234', pinHash: 'scrypt-hash' }],
      settings: { aarhatPct: 2.5, mazdooriPerBori: 50 },
    },
  }, auth);
  assert.equal(upd.status, 200, JSON.stringify(upd.json));
  assert.deepEqual([...upd.json.updatedTables].sort(), ['aamad', 'munshis', 'settings']);

  const sync = await call('GET', `/api/rice/sync?tenant=${riceDomain}`, null, auth);
  assert.equal(sync.status, 200, JSON.stringify(sync.json));
  assert.equal(sync.json.productCode, 'RICE');
  assert.equal(sync.json.tenantId, riceDomain);
  assert.equal(sync.json.data.aamad[0].bori, 40);
  assert.equal(sync.json.data.munshis[0].pin, undefined, 'plaintext PIN stripped');
  assert.equal(sync.json.data.munshis[0].pinHash, 'scrypt-hash', 'pinHash kept for offline login');
  assert.equal(sync.json.data.settings.aarhatPct, 2.5);
  assert.deepEqual(sync.json.tables, sync.json.data);
});

test('rice sync-batch + single-table update + null delete', async () => {
  const auth = { Authorization: `Bearer ${riceToken}` };
  const batch = await call('POST', '/api/rice/sync-batch', {
    tenant_id: riceDomain,
    tables: {
      khata_entries: [{ id: 'k1', party: 'QA Zamindar', credit: 5000 }],
      rokar: [{ id: 'r1', date: '2026-12-20', closing: 12000 }],
    },
  }, auth);
  assert.equal(batch.status, 200, JSON.stringify(batch.json));
  assert.equal(batch.json.synced.tables, 2);

  const single = await call('POST', `/api/rice/update?tenant=${riceDomain}`, { table: 'godown_stock', data: [{ id: 'g1', godown: 'Gudam 1', bori: 120 }] }, auth);
  assert.equal(single.status, 200);
  assert.deepEqual(single.json.updatedTables, ['godown_stock']);

  const del = await call('POST', `/api/rice/update?tenant=${riceDomain}`, { tables: { rokar: null } }, auth);
  assert.equal(del.status, 200);
  const sync = await call('GET', `/api/rice/sync?tenant=${riceDomain}`, null, auth);
  assert.equal(sync.json.data.rokar, undefined, 'null table value deletes the row');
  assert.equal(sync.json.data.khata_entries[0].credit, 5000);
  assert.equal(sync.json.data.godown_stock[0].bori, 120);

  const empty = await call('POST', `/api/rice/update?tenant=${riceDomain}`, {}, auth);
  assert.equal(empty.status, 400);
});

test('rice sync isolation: another tenant token gets 403; shared humraz root accepts subdomain token', async () => {
  const otherToken = jwt.sign({ purpose: 'tenant_session', domain: 'other-rice.humraz.mbasofthub.com', tenant: 'other-rice.humraz.mbasofthub.com', user: 'admin', role: 'admin' }, process.env.JWT_SECRET, { expiresIn: '1h' });
  const cross = await call('GET', `/api/rice/sync?tenant=${riceDomain}`, null, { Authorization: `Bearer ${otherToken}` });
  assert.equal(cross.status, 403, JSON.stringify(cross.json));
  const crossWrite = await call('POST', `/api/rice/update?tenant=${riceDomain}`, { tables: { aamad: [] } }, { Authorization: `Bearer ${otherToken}` });
  assert.equal(crossWrite.status, 403);
  // Shared portal root: requesting the humraz root with a subdomain token
  // resolves to the token's own tenant (same rule as school/shopigo roots).
  const root = await call('GET', '/api/rice/sync?tenant=humraz.mbasofthub.com', null, { Authorization: `Bearer ${riceToken}` });
  assert.equal(root.status, 200, JSON.stringify(root.json));
  assert.equal(root.json.tenantId, riceDomain);
  // x-tenant-token header shape also accepted.
  const xTok = await call('GET', `/api/rice/sync?tenant=${riceDomain}`, null, { 'x-tenant-token': riceToken });
  assert.equal(xTok.status, 200);
});

test('tenant-token refresh via stored RICE license key', async () => {
  const r = await call('POST', '/api/saas/tenant-token/refresh', { domain: riceDomain }, { Authorization: `Bearer ${riceLicenseKey}` });
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.ok(r.json.tenantToken);
  const sync = await call('GET', `/api/rice/sync?tenant=${riceDomain}`, null, { Authorization: `Bearer ${r.json.tenantToken}` });
  assert.equal(sync.status, 200);
});

test('renew RICE: tenant files pending request (no instant extension), master approves and extends', async () => {
  const auth = { Authorization: `Bearer ${riceToken}` };
  const before = store.domains.get(riceDomain).expires_at;
  const r = await call('POST', '/api/saas/renew-request', { domain: riceDomain, months: 3, paymentRef: 'QA-REF-1' }, auth);
  assert.equal(r.status, 201, JSON.stringify(r.json));
  assert.equal(r.json.status, 'pending');
  assert.equal(store.domains.get(riceDomain).expires_at, before, 'subscription NOT extended before approval');
  const reqRow = store.renewals.find((x) => x.id === r.json.requestId);
  assert.equal(reqRow.product_code, 'RICE');

  const dup = await call('POST', '/api/saas/renew-request', { domain: riceDomain, months: 3 }, auth);
  assert.equal(dup.json.alreadyPending, true);

  const list = await call('GET', '/api/saas/admin/renew-requests?status=pending', null, MASTER);
  assert.equal(list.status, 200);
  const listed = list.json.requests.find((x) => x.id === r.json.requestId);
  assert.ok(listed, 'rice renewal visible to master');
  assert.equal(listed.productCode, 'RICE');

  const noAuth = await call('POST', `/api/saas/admin/renew-requests/${r.json.requestId}/approve`, {});
  assert.equal(noAuth.status, 401);
  const appr = await call('POST', `/api/saas/admin/renew-requests/${r.json.requestId}/approve`, {}, MASTER);
  assert.equal(appr.status, 200, JSON.stringify(appr.json));
  assert.equal(appr.json.request.status, 'approved');
  assert.equal(appr.json.request.productCode, 'RICE');
  assert.ok(new Date(store.domains.get(riceDomain).expires_at) > new Date(before), 'expiry extended on approval');
  assert.equal(store.domains.get(riceDomain).status, 'active');
});

test('recovery RICE: recovery key verifies, password reset rotates to a fresh MBA-REC-RICE key', async () => {
  const v = await call('POST', '/api/saas/verify-recovery', { domain: riceDomain, recoveryKey: riceRecoveryKey, productCode: 'RICE' });
  assert.equal(v.json.verified, true, JSON.stringify(v.json));
  assert.equal(v.json.method, 'recovery_key');
  const reset = await call('POST', '/api/saas/update-tenant-password', {
    domain: riceDomain, username: 'admin', recoveryToken: v.json.recoveryToken, newPassword: 'NewDummyPass#9',
  });
  assert.equal(reset.json.ok, true, JSON.stringify(reset.json));
  assert.equal(reset.json.recoveryKeyRotated, true);
  assert.ok(reset.json.recoveryKey && reset.json.recoveryKey.startsWith('MBA-REC-RICE-'), reset.json.recoveryKey);
  const old = await call('POST', '/api/saas/verify-recovery', { domain: riceDomain, recoveryKey: riceRecoveryKey, productCode: 'RICE' });
  assert.equal(old.json.verified, false, 'old recovery key dead after rotation');
  const login = await call('POST', '/api/saas/verify-tenant-login', { domain: riceDomain, username: 'admin', password: 'NewDummyPass#9' });
  assert.equal(login.json.authenticated, true, 'new password logs in');
  riceToken = login.json.tenantToken;
});

test('admin display/approval: demo-requests filter RICE, hashes stripped, approve_trial works', async () => {
  const list = await call('GET', '/api/v2/admin/demo-requests?product=RICE', null, ADMIN);
  assert.equal(list.status, 200, JSON.stringify(list.json));
  assert.ok(list.json.requests.length >= 1);
  assert.ok(list.json.requests.every((x) => x.product_code === 'RICE'));
  const row = list.json.requests.find((x) => x.demo_domain === riceDomain);
  assert.ok(row);
  assert.equal(row.admin_pass_hash, undefined);
  assert.equal(row.recovery_key_hash, undefined);
  assert.equal(row.recoveryKeyAvailable, true);

  const appr = await call('POST', '/api/v2/admin/demo-requests/action', { action: 'approve_trial', id: row.id }, ADMIN);
  assert.equal(appr.status, 200, JSON.stringify(appr.json));
  assert.ok(appr.json.recoveryKey && appr.json.recoveryKey.startsWith('MBA-REC-RICE-'));
  assert.equal(appr.json.demoUrl, `https://humraz.mbasofthub.com/?tenant=${riceDomain}`);
  const auditBlob = JSON.stringify(store.activity);
  assert.ok(!auditBlob.includes(appr.json.recoveryKey), 'audit never contains key value');

  // Master SaaS domains list carries the rice tenant with productCode RICE.
  const doms = await call('GET', '/api/saas/domains', null, MASTER);
  assert.equal(doms.status, 200);
  const d = doms.json.domains.find((x) => x.domain === riceDomain);
  assert.ok(d);
  assert.equal(d.productCode, 'RICE');
});

test('RICE pending signup (IP trial claimed) seeds on admin approve_trial; re-seed never clobbers', async () => {
  const r = await call('POST', '/api/saas/demo-request', {
    productCode: 'RICE', ownerName: 'Second Malik', shopName: 'Pending Rice Shop', phone: '03007776666',
    email: 'pending@example.com', city: 'Quetta', adminUsername: 'admin', adminPassword: 'DummyPass#123',
  }, GEO);
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.equal(r.json.trialGranted, false);
  assert.equal(r.json.status, 'ip_trial_claimed');
  assert.ok('existingTrialUrl' in r.json, 'landing existingTrialUrl field present on IP-claimed path');
  const pendingDomain = r.json.demoDomain;
  assert.equal(pendingDomain, 'pending-rice-shop.humraz.mbasofthub.com');
  // Not seeded before approval.
  assert.equal([...store.riceStore.values()].filter((x) => x.tenant_id === pendingDomain).length, 0);

  const row = store.demoRequests.find((x) => x.demo_domain === pendingDomain);
  const appr = await call('POST', '/api/v2/admin/demo-requests/action', { action: 'approve_trial', id: row.id }, ADMIN);
  assert.equal(appr.status, 200, JSON.stringify(appr.json));
  const seededSettings = store.riceStore.get(`${pendingDomain}|settings`);
  assert.ok(seededSettings, 'seeded at approval');
  assert.equal(seededSettings.data.katoti.aarhatPct, 2.5);
  assert.equal(store.riceStore.get(`${pendingDomain}|godowns`).data[0].name, 'Gudam 1');

  // Malik edits rates; a second approve (re-seed) must not clobber them.
  store.riceStore.set(`${pendingDomain}|settings`, { tenant_id: pendingDomain, table_key: 'settings', data: { katoti: { aarhatPct: 3 } }, updated_at: new Date().toISOString() });
  const appr2 = await call('POST', '/api/v2/admin/demo-requests/action', { action: 'approve_trial', id: row.id }, ADMIN);
  assert.equal(appr2.status, 200);
  assert.equal(store.riceStore.get(`${pendingDomain}|settings`).data.katoti.aarhatPct, 3, 're-seed does not clobber live settings');
});

test('admin issue key RICE via /api/saas/admin/update mints MBA-SAAS-RICE and activates', async () => {
  const r = await call('POST', '/api/saas/admin/update', {
    action: 'approve', domain: 'second-rice.humraz.mbasofthub.com', clientName: 'Second Rice Commission',
    productCode: 'RICE', durationMonths: 12, branches: 10, counters: 5,
  }, MASTER);
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.ok(r.json.licenseKey && r.json.licenseKey.startsWith('MBA-SAAS-RICE-'), r.json.licenseKey);
  const check = verifySaasLicenseKey(r.json.licenseKey, 'second-rice.humraz.mbasofthub.com', 'RICE', { normalizeTenant: norm, storedLicenseKey: r.json.licenseKey });
  assert.equal(check.valid, true, JSON.stringify(check));
  // activate-key path accepts the same key for the rice tenant.
  const act = await call('POST', '/api/saas/activate-key', { domain: 'second-rice.humraz.mbasofthub.com', key: r.json.licenseKey, productCode: 'RICE' });
  assert.equal(act.status, 200, JSON.stringify(act.json));
  assert.equal(act.json.ok, true);
  const wrongProd = await call('POST', '/api/saas/activate-key', { domain: 'second-rice.humraz.mbasofthub.com', key: r.json.licenseKey, productCode: 'PHM' });
  assert.equal(wrongProd.status, 400, 'RICE key rejected for PHM portal');
  // Lazy seed: this admin-issued tenant was never signup-seeded; its first
  // sync pull seeds the defaults instead of returning a blank store.
  const sync = await call('GET', '/api/rice/sync?tenant=second-rice.humraz.mbasofthub.com', null, ADMIN);
  assert.equal(sync.status, 200, JSON.stringify(sync.json));
  assert.equal(sync.json.data.settings.katoti.aarhatPct, 2.5);
  assert.equal(sync.json.data.godowns[0].name, 'Gudam 1');
});

test('snapshots: rice store registered and round-trips through the real engine (PGlite)', async () => {
  assert.equal(SNAPSHOT_STORES.rice, 'rice_sync_store');
  const { PGlite } = await import('@electric-sql/pglite');
  const db = await PGlite.create();
  const query = async (sql, params = []) => {
    const r = await db.query(sql, params);
    return { rows: r.rows };
  };
  await query(TENANT_SNAPSHOTS_SQL);
  await query(`CREATE TABLE rice_sync_store (id serial PRIMARY KEY, tenant_id text NOT NULL DEFAULT 'humraz.mbasofthub.com', table_key text NOT NULL, data jsonb, updated_at timestamptz DEFAULT now(), UNIQUE(tenant_id, table_key))`);
  const T = 'qa-rice-commission.humraz.mbasofthub.com';
  await query(`INSERT INTO rice_sync_store (tenant_id, table_key, data) VALUES ($1,'aamad',$2::jsonb),($1,'khata_entries',$3::jsonb)`,
    [T, JSON.stringify([{ id: 'lot-1', bori: 40 }]), JSON.stringify([{ id: 'k1', credit: 5000 }])]);

  const summary = await runDailySnapshots({ query, now: new Date(), kind: 'daily' });
  assert.equal(summary.stores.rice.created, 1, JSON.stringify(summary.stores.rice));
  assert.equal(summary.stores.rice.tenants, 1);

  // Mutate + add a table, then restore: snapshot state must come back and
  // the post-snapshot table must be removed.
  await query(`UPDATE rice_sync_store SET data = $2::jsonb WHERE tenant_id = $1 AND table_key = 'aamad'`, [T, JSON.stringify([{ id: 'lot-1', bori: 99 }])]);
  await query(`INSERT INTO rice_sync_store (tenant_id, table_key, data) VALUES ($1,'rokar',$2::jsonb)`, [T, JSON.stringify([{ id: 'r1' }])]);
  const snap = await query(`SELECT id FROM tenant_snapshots WHERE store = 'rice' AND tenant_id = $1 AND kind = 'daily'`, [T]);
  const out = await restoreSnapshot({ query, snapshotId: snap.rows[0].id, now: new Date() });
  assert.equal(out.ok, true, JSON.stringify(out));
  const rows = await query(`SELECT table_key, data FROM rice_sync_store WHERE tenant_id = $1 ORDER BY table_key`, [T]);
  assert.deepEqual(rows.rows.map((r) => r.table_key), ['aamad', 'khata_entries']);
  assert.equal(rows.rows[0].data[0].bori, 40, 'snapshot value restored');
  await db.close();
});
