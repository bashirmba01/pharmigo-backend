// Ghar Kharcha cloud E2E (in-memory fake, no Postgres):
// bare slug issue -> portal URL poora -> cloud username/password login ->
// sync up/down amounts -> Cloud Key se join -> fresh phone data.
process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-jwt-secret-ghar-e2e';
process.env.DATABASE_URL = 'postgres://fake/fake';
process.env.MBA_ADMIN_SECRET = 'test-master-secret';
process.env.MBA_SAAS_SALT = 'test-saas-salt';

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { __setQueryForTests } from '../src/db.js';

const domains = new Map(); // domain -> row
const demoRequests = [];
const syncStore = new Map(); // tenant|table -> data
let nextId = 1;

function fakeQuery(sql, params = []) {
  const q = sql.replace(/\s+/g, ' ');
  if (q.includes('INSERT INTO mba_activity_logs')) return { rows: [] };
  if (q.includes('UPDATE saas_ip_trials')) return { rows: [] };
  if (q.includes('INSERT INTO mba_payments')) return { rows: [] };
  if (q.startsWith('UPDATE saas_domains SET domain')) {
    const [bare, full] = params;
    const row = domains.get(String(bare).toLowerCase());
    if (row && !domains.has(String(full).toLowerCase())) {
      domains.delete(String(bare).toLowerCase());
      row.domain = full; domains.set(String(full).toLowerCase(), row);
    }
    return { rows: [] };
  }
  if (q.startsWith('UPDATE mba_demo_requests SET demo_domain')) {
    demoRequests.forEach((r) => { if (r.demo_domain === params[0]) r.demo_domain = params[1]; });
    return { rows: [] };
  }
  if (q.startsWith('UPDATE ghar_sync_store SET tenant_id')) return { rows: [] };
  if (q.includes('INSERT INTO saas_domains')) {
    const [domain, client, prod, key, tier, br, ct, exp] = params;
    const row = { domain, client_name: client, product_code: prod, status: 'active', license_key: key, plan_tier: tier, max_branches: br, max_counters: ct, expires_at: exp, notes: params[8] || '' };
    domains.set(String(domain).toLowerCase(), row);
    return { rows: [{ ...row }] };
  }
  if (q.includes('FROM saas_domains WHERE UPPER')) {
    const row = [...domains.values()].find((r) => String(r.license_key || '').toUpperCase() === params[0]);
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes('FROM saas_domains WHERE domain = $1')) {
    const row = domains.get(String(params[0]).toLowerCase());
    return { rows: row ? [{ ...row }] : [] };
  }
  if (q.includes('UPDATE mba_demo_requests SET admin_user')) {
    const row = demoRequests.filter((r) => r.demo_domain === String(params[0]).toLowerCase()).at(-1);
    if (!row) return { rows: [] };
    row.admin_user = params[1]; row.admin_pass_hash = params[2]; row.product_code = params[3]; row.status = 'approved';
    return { rows: [{ id: row.id }] };
  }
  if (q.includes('INSERT INTO mba_demo_requests')) {
    const row = { id: nextId++, request_code: params[0], product_code: params[1], owner_name: params[2], shop_name: params[3], shop_slug: params[4], demo_domain: params[5], demo_url: params[6], admin_user: params[7], admin_pass_hash: params[8], status: 'approved', created_at: new Date().toISOString() };
    demoRequests.push(row);
    return { rows: [{ ...row }] };
  }
  if (q.includes('FROM mba_demo_requests') && q.includes('LIKE')) {
    const exact = String(params[0]).toLowerCase(); const prefix = String(params[1]).replace('%', '').toLowerCase();
    const rows = demoRequests.filter((r) => r.demo_domain === exact || r.demo_domain.startsWith(prefix));
    return { rows: rows.map((r) => ({ ...r })) };
  }
  if (q.includes('FROM mba_demo_requests')) {
    const rows = demoRequests.filter((r) => r.demo_domain === String(params[0] || '').toLowerCase());
    return { rows: rows.map((r) => ({ ...r })) };
  }
  if (q.includes('INSERT INTO ghar_sync_store')) {
    syncStore.set(`${params[0]}|${params[1]}`, typeof params[2] === 'string' ? JSON.parse(params[2]) : params[2]);
    return { rows: [] };
  }
  if (q.includes('DELETE FROM ghar_sync_store')) { syncStore.delete(`${params[0]}|${params[1]}`); return { rows: [] }; }
  if (q.includes('FROM ghar_sync_store')) {
    const rows = [...syncStore.entries()]
      .filter(([k]) => k.startsWith(`${params[0]}|`))
      .map(([k, data]) => ({ table_key: k.split('|')[1], data, updated_at: new Date().toISOString() }));
    return { rows };
  }
  return { rows: [] };
}
__setQueryForTests(fakeQuery);

let server; let base;
before(async () => {
  const { app } = await import('../src/index.js');
  await new Promise((resolve) => { server = app.listen(0, resolve); });
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server?.close());

async function post(path, body, headers = {}) {
  const res = await fetch(base + path, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body) });
  return { status: res.status, json: await res.json().catch(() => ({})) };
}

test('GHAR cloud E2E: bare slug -> poora portal, login, sync, key join', async () => {
  // Purana bare tenant pehle se mojood (javedmirza wala case)
  domains.set('qa-family', { domain: 'qa-family', client_name: 'QA Family', product_code: 'GHAR', status: 'active', license_key: '', expires_at: '2099-12-31' });

  const issued = await post('/api/saas/admin/update', {
    action: 'activate', domain: 'qa-family', productCode: 'GHAR', durationMonths: 999,
    anyCloud: true, clientName: 'QA Family', adminUsername: 'qaadmin', adminPassword: 'QaPass#12345',
  }, { 'x-mba-secret': 'test-master-secret' });
  assert.equal(issued.status, 200, JSON.stringify(issued.json));
  assert.equal(issued.json.portalUrl, 'https://qa-family.ghar.mbasofthub.com');
  assert.equal(issued.json.record.domain, 'qa-family.ghar.mbasofthub.com');
  assert.equal(issued.json.cloudLoginSet, true);
  assert.ok(!domains.has('qa-family'), 'bare row migrate ho gaya');
  const cloudKey = issued.json.licenseKey;
  assert.match(cloudKey, /^MBA-SAAS-GHAR-/);

  // Username/password login — bare slug domain se bhi
  const login = await post('/api/saas/verify-tenant-login', { domain: 'qa-family', username: 'qaadmin', password: 'QaPass#12345' });
  assert.equal(login.json.authenticated, true, JSON.stringify(login.json));
  assert.equal(login.json.domain, 'qa-family.ghar.mbasofthub.com');
  const token = login.json.tenantToken;

  // Sync up: deposit Rs 5,00,000, kharcha Rs 45,000
  const tables = { settings: { adminNaam: 'QA' }, bhais: [{ id: 'b1', naam: 'Bhai', deposit: 500000 }], kharchay: [{ id: 'k1', raqam: 45000 }] };
  const push = await post('/api/ghar/sync-batch', { tenant_id: 'qa-family.ghar.mbasofthub.com', tables }, { Authorization: `Bearer ${token}` });
  assert.equal(push.json.ok, true, JSON.stringify(push.json));

  // Cloud Key se join (fresh phone) -> token + domain, phir data down
  const keyJoin = await post('/api/saas/activate-key', { key: cloudKey, productCode: 'GHAR' });
  assert.equal(keyJoin.json.ok, true, JSON.stringify(keyJoin.json));
  assert.equal(keyJoin.json.domain, 'qa-family.ghar.mbasofthub.com');
  assert.ok(keyJoin.json.tenantToken);
  const pull = await fetch(`${base}/api/ghar/sync?tenant=qa-family.ghar.mbasofthub.com`, { headers: { Authorization: `Bearer ${keyJoin.json.tenantToken}` } });
  const pulled = await pull.json();
  assert.equal(pulled.tables.bhais[0].deposit, 500000);
  assert.equal(pulled.tables.kharchay[0].raqam, 45000);

  // Ghalat password par saaf Roman Urdu message
  const bad = await post('/api/saas/verify-tenant-login', { domain: 'qa-family', username: 'qaadmin', password: 'wrong' });
  assert.equal(bad.json.authenticated, false);
  assert.match(bad.json.message, /ghalat|nahi mila/);
});
