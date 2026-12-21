// Daily tenant snapshot tests: real (WASM) Postgres via PGlite, engine +
// HTTP endpoints. Covers idempotent daily runs, restore round-trip with
// safety snapshot, 30-day retention, platform snapshot with missing tables,
// and master-only endpoint auth.
process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-jwt-secret-at-least-32-characters-long';
process.env.DATABASE_URL = 'postgres://fake';
process.env.MBA_ADMIN_SECRET = 'test-master-secret';

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import jwt from 'jsonwebtoken';
import { PGlite } from '@electric-sql/pglite';
import { __setQueryForTests, withTransaction } from '../src/db.js';
import {
  runDailySnapshots, listSnapshots, restoreSnapshot, snapshotTenant,
  pktDateString, TENANT_SNAPSHOTS_SQL, TENANT_SNAPSHOTS_INDEX_SQL,
} from '../src/snapshots.js';

const db = await PGlite.create();
const query = (sql, params = []) => db.query(sql, params);
__setQueryForTests(query);

const SCHOOL = 'qa-school.school.mbasofthub.com';
const SHOP = 'qa-shop.shopigo.mbasofthub.com';
const RICE = 'qa-rice.humraz.mbasofthub.com';
// Fixed "now": 2026-12-20 10:00 UTC = 15:00 PKT same day.
const NOW = new Date('2026-12-20T10:00:00Z');
const TODAY = pktDateString(NOW);

async function seedSchema() {
  for (const t of ['school_sync_store', 'pharmigo_sync_store', 'restaurant_sync_store', 'shopigo_sync_store', 'rice_sync_store']) {
    await query(`CREATE TABLE ${t} (id serial PRIMARY KEY, tenant_id text NOT NULL, table_key text NOT NULL, data jsonb, updated_at timestamptz DEFAULT now(), UNIQUE(tenant_id, table_key))`);
  }
  await query(TENANT_SNAPSHOTS_SQL);
  await query(TENANT_SNAPSHOTS_INDEX_SQL);
  await query(`CREATE TABLE saas_domains (id serial PRIMARY KEY, domain text UNIQUE NOT NULL, client_name text DEFAULT '', status text DEFAULT 'trial', expires_at timestamptz)`);
  await query(`CREATE TABLE mba_demo_requests (id serial PRIMARY KEY, request_code text UNIQUE NOT NULL, demo_domain text DEFAULT '', status text DEFAULT 'pending')`);
  await query(`CREATE TABLE mba_activity_logs (id serial PRIMARY KEY, product_code text, event_type text, hwid_hash text DEFAULT '', domain text DEFAULT '', pc_name text DEFAULT '', ip_address text DEFAULT '', country text DEFAULT 'PK', details jsonb DEFAULT '{}'::jsonb, created_at timestamptz DEFAULT now())`);
  // saas_renewal_requests / saas_ip_trials / desktop tables intentionally
  // absent: platform snapshot must skip them gracefully.

  await query(`INSERT INTO school_sync_store (tenant_id, table_key, data) VALUES ($1,'students',$2::jsonb),($1,'fees',$3::jsonb)`,
    [SCHOOL, JSON.stringify([{ id: 'STD-0001', name: 'Ahmed QA' }]), JSON.stringify([{ id: 'FEE-1', amount: 2000 }])]);
  await query(`INSERT INTO shopigo_sync_store (tenant_id, table_key, data) VALUES ($1,'products',$2::jsonb)`,
    [SHOP, JSON.stringify([{ sku: 'DAAL', qty: 230 }])]);
  await query(`INSERT INTO rice_sync_store (tenant_id, table_key, data) VALUES ($1,'aamad',$2::jsonb),($1,'settings',$3::jsonb)`,
    [RICE, JSON.stringify([{ id: 'lot-1', bori: 40 }]), JSON.stringify({ katoti: { aarhatPct: 2.5 } })]);
  await query(`INSERT INTO saas_domains (domain, client_name, status) VALUES ($1,'QA School','trial')`, [SCHOOL]);
  await query(`INSERT INTO mba_demo_requests (request_code, demo_domain, status) VALUES ('REQ-SCH-QA1',$1,'trial_active')`, [SCHOOL]);
}
await seedSchema();

const { app } = await import('../src/index.js');
let server; let base;
before(async () => { await new Promise((r) => { server = app.listen(0, r); }); base = `http://127.0.0.1:${server.address().port}`; });
after(async () => { server.close(); await db.close(); });

async function call(method, path, body, headers = {}) {
  const res = await fetch(`${base}${path}`, { method, headers: { 'Content-Type': 'application/json', ...headers }, body: body ? JSON.stringify(body) : undefined });
  return { status: res.status, json: await res.json().catch(() => null) };
}
const MASTER = { 'x-mba-secret': 'test-master-secret' };

test('pktDateString: PKT calendar date (UTC+5)', () => {
  assert.equal(pktDateString(new Date('2026-12-20T10:00:00Z')), '2026-12-20');
  assert.equal(pktDateString(new Date('2026-12-20T20:30:00Z')), '2026-12-21'); // 01:30 PKT next day
});

test('runDailySnapshots: creates one snapshot per tenant + platform, skips missing platform tables', async () => {
  const s = await runDailySnapshots({ query, now: NOW });
  assert.equal(s.date, TODAY);
  assert.equal(s.stores.school.tenants, 1);
  assert.equal(s.stores.school.created, 1);
  assert.equal(s.stores.shopigo.created, 1);
  assert.equal(s.stores.rice.tenants, 1);
  assert.equal(s.stores.rice.created, 1);
  assert.equal(s.stores.pharmigo.tenants, 0);
  assert.equal(s.platform.created, true);
  assert.ok(s.platform.tables.includes('saas_domains'));
  assert.ok(s.platform.skippedTables.includes('saas_renewal_requests'));
  assert.ok(s.platform.skippedTables.includes('mba_desktop_licenses'));
  assert.deepEqual(s.errors, []);

  const list = await listSnapshots({ query });
  assert.equal(list.length, 4); // school + shopigo + rice + platform
  const schoolSnap = list.find((x) => x.store === 'school');
  assert.equal(schoolSnap.tenantId, SCHOOL);
  assert.equal(schoolSnap.snapshotDate, TODAY);
  assert.equal(schoolSnap.kind, 'daily');
  assert.equal(schoolSnap.tableCount, 2);
  assert.ok(schoolSnap.sizeBytes > 0);
});

test('runDailySnapshots: idempotent — second run same day creates nothing', async () => {
  const s = await runDailySnapshots({ query, now: NOW });
  assert.equal(s.stores.school.created, 0);
  assert.equal(s.stores.school.skipped, 1);
  assert.equal(s.platform.created, false);
  const list = await listSnapshots({ query });
  assert.equal(list.length, 4); // school + shopigo + rice + platform
});

test('restore: round-trip replaces changed data, removes added tables, takes safety snapshot', async () => {
  const list = await listSnapshots({ query, store: 'school', tenant: SCHOOL });
  const snapId = list[0].id;

  // Mutate live data after the snapshot: change fees, add a new table.
  await query(`UPDATE school_sync_store SET data = $2::jsonb WHERE tenant_id = $1 AND table_key = 'fees'`,
    [SCHOOL, JSON.stringify([{ id: 'FEE-1', amount: 9999 }])]);
  await query(`INSERT INTO school_sync_store (tenant_id, table_key, data) VALUES ($1,'notes',$2::jsonb)`,
    [SCHOOL, JSON.stringify([{ text: 'added later' }])]);

  const out = await restoreSnapshot({ query, transact: withTransaction, snapshotId: snapId, now: NOW });
  assert.equal(out.ok, true);
  assert.equal(out.restoredTables, 2);
  assert.equal(out.removedTables, 1);
  assert.ok(out.safetySnapshotId > 0);

  const rows = await query(`SELECT table_key, data FROM school_sync_store WHERE tenant_id = $1 ORDER BY table_key`, [SCHOOL]);
  assert.deepEqual(rows.rows.map((r) => r.table_key), ['fees', 'students']);
  assert.deepEqual(rows.rows[0].data, [{ id: 'FEE-1', amount: 2000 }]);

  // Safety snapshot holds the pre-restore (mutated) state, incl. 'notes'.
  const safety = await query(`SELECT tables FROM tenant_snapshots WHERE id = $1`, [out.safetySnapshotId]);
  assert.deepEqual(safety.rows[0].tables.fees, [{ id: 'FEE-1', amount: 9999 }]);
  assert.deepEqual(safety.rows[0].tables.notes, [{ text: 'added later' }]);

  // Undo: restoring the safety snapshot brings the mutated state back.
  const undo = await restoreSnapshot({ query, transact: withTransaction, snapshotId: out.safetySnapshotId, now: NOW });
  assert.equal(undo.ok, true);
  const rows2 = await query(`SELECT table_key, data FROM school_sync_store WHERE tenant_id = $1 ORDER BY table_key`, [SCHOOL]);
  assert.deepEqual(rows2.rows.map((r) => r.table_key), ['fees', 'notes', 'students']);
  assert.deepEqual(rows2.rows[0].data, [{ id: 'FEE-1', amount: 9999 }]);
});

test('restore: unknown snapshot id -> ok:false', async () => {
  const out = await restoreSnapshot({ query, transact: withTransaction, snapshotId: 999999, now: NOW });
  assert.equal(out.ok, false);
});

test('platform restore: upserts registry rows by id, keeps rows created after snapshot', async () => {
  const list = await listSnapshots({ query, store: 'platform' });
  const snapId = list.find((x) => x.kind === 'daily').id;

  await query(`UPDATE saas_domains SET status = 'revoked' WHERE domain = $1`, [SCHOOL]);
  await query(`INSERT INTO saas_domains (domain, client_name, status) VALUES ('new-tenant.school.mbasofthub.com','New','trial')`);

  const out = await restoreSnapshot({ query, transact: withTransaction, snapshotId: snapId, now: NOW });
  assert.equal(out.ok, true);
  assert.equal(out.platform.restored.saas_domains, 1);

  const rows = await query(`SELECT domain, status FROM saas_domains ORDER BY domain`);
  assert.deepEqual(rows.rows.map((r) => [r.domain, r.status]), [
    ['new-tenant.school.mbasofthub.com', 'trial'],
    [SCHOOL, 'trial'],
  ]);
});

test('retention: snapshots older than 30 days are pruned, newer kept', async () => {
  await query(
    `INSERT INTO tenant_snapshots (store, tenant_id, snapshot_date, kind, tables, size_bytes) VALUES
     ('school',$1,'2026-11-19','daily','{}'::jsonb,2),
     ('school',$1,'2026-11-20','daily','{}'::jsonb,2)`,
    [SCHOOL]
  );
  // NOW is 2026-12-20: 2026-11-19 is 31 days old (prune), 2026-11-20 is 30 (keep).
  const s = await runDailySnapshots({ query, now: NOW });
  assert.equal(s.pruned, 1);
  const dates = await query(`SELECT snapshot_date::text AS d FROM tenant_snapshots WHERE tenant_id = $1 ORDER BY d`, [SCHOOL]);
  const ds = dates.rows.map((r) => r.d);
  assert.ok(!ds.includes('2026-11-19'));
  assert.ok(ds.includes('2026-11-20'));
});

test('snapshotTenant: unknown store throws', async () => {
  await assert.rejects(() => snapshotTenant({ query, store: 'nope', tenantId: 'x', dateStr: TODAY }), /Unknown snapshot store/);
});

// ── HTTP endpoints ──────────────────────────────────────────────────────────

test('GET snapshots: no auth -> 401', async () => {
  const r = await call('GET', '/api/saas/admin/snapshots');
  assert.equal(r.status, 401);
});

test('POST snapshots/run + restore: no auth -> 401', async () => {
  assert.equal((await call('POST', '/api/saas/admin/snapshots/run', {})).status, 401);
  assert.equal((await call('POST', '/api/saas/admin/snapshots/restore', { snapshotId: 1 })).status, 401);
});

test('GET snapshots: master lists, store filter works, bad store -> 400', async () => {
  const all = await call('GET', '/api/saas/admin/snapshots', null, MASTER);
  assert.equal(all.status, 200);
  assert.equal(all.json.ok, true);
  assert.ok(all.json.count >= 3);
  const schoolOnly = await call('GET', '/api/saas/admin/snapshots?store=school', null, MASTER);
  assert.ok(schoolOnly.json.snapshots.every((s) => s.store === 'school'));
  const bad = await call('GET', '/api/saas/admin/snapshots?store=evil', null, MASTER);
  assert.equal(bad.status, 400);
});

test('GET snapshots: super-admin Bearer accepted', async () => {
  const token = jwt.sign({ role: 'mba_super_admin', user: 'master' }, process.env.JWT_SECRET, { expiresIn: '1h' });
  const r = await call('GET', '/api/saas/admin/snapshots', null, { Authorization: `Bearer ${token}` });
  assert.equal(r.status, 200);
});

test('POST snapshots/run: master run creates manual snapshots + audit entry', async () => {
  const r = await call('POST', '/api/saas/admin/snapshots/run', {}, MASTER);
  assert.equal(r.status, 200);
  assert.equal(r.json.ok, true);
  assert.equal(r.json.summary.kind, 'manual');
  assert.equal(r.json.summary.stores.school.created, 1);
  const audits = await query(`SELECT event_type FROM mba_activity_logs WHERE event_type = 'snapshots_run'`);
  assert.equal(audits.rows.length, 1);
});

test('POST snapshots/restore: master restore works + audit entry; bad id -> 400; missing -> 404', async () => {
  const list = await call('GET', `/api/saas/admin/snapshots?store=shopigo&tenant=${encodeURIComponent(SHOP)}`, null, MASTER);
  const snapId = list.json.snapshots.find((s) => s.kind === 'daily').id;

  await query(`UPDATE shopigo_sync_store SET data = $2::jsonb WHERE tenant_id = $1 AND table_key = 'products'`,
    [SHOP, JSON.stringify([{ sku: 'DAAL', qty: 0 }])]);

  const r = await call('POST', '/api/saas/admin/snapshots/restore', { snapshotId: snapId }, MASTER);
  assert.equal(r.status, 200);
  assert.equal(r.json.ok, true);
  assert.ok(r.json.safetySnapshotId > 0);

  const rows = await query(`SELECT data FROM shopigo_sync_store WHERE tenant_id = $1 AND table_key = 'products'`, [SHOP]);
  assert.deepEqual(rows.rows[0].data, [{ sku: 'DAAL', qty: 230 }]);

  const audits = await query(`SELECT event_type, domain FROM mba_activity_logs WHERE event_type = 'snapshot_restored'`);
  assert.equal(audits.rows.length, 1);
  assert.equal(audits.rows[0].domain, SHOP);

  assert.equal((await call('POST', '/api/saas/admin/snapshots/restore', { snapshotId: 'x' }, MASTER)).status, 400);
  assert.equal((await call('POST', '/api/saas/admin/snapshots/restore', { snapshotId: 424242 }, MASTER)).status, 404);
});
