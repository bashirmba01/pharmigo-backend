// Daily tenant snapshots (automatic backups).
//
// Tenant data lives in five sync-store tables, one row per (tenant, table),
// overwritten on every client push — no history. The production database
// (Neon Free) only keeps a 6-hour point-in-time window, so this module keeps
// our own 30-day snapshot history: once a day (03:00 PKT) every tenant's
// tables are copied into tenant_snapshots, plus one 'platform' snapshot of
// the SaaS registry/license tables. Restores always take a 'pre-restore'
// safety snapshot of the current state first, so a restore can itself be
// undone.
//
// The query function is injectable for tests. Table names below are fixed
// internal constants (never user input), so interpolating them is safe;
// all values go through bind parameters.

export const SNAPSHOT_STORES = {
  school: 'school_sync_store',
  pharmigo: 'pharmigo_sync_store',
  restaurant: 'restaurant_sync_store',
  shopigo: 'shopigo_sync_store',
  rice: 'rice_sync_store',
};

// Registry / licensing tables captured in the daily 'platform' snapshot.
// Tables that do not exist are skipped (checked per table) so a partial
// schema can never fail the whole run.
export const PLATFORM_TABLES = [
  'saas_domains',
  'mba_demo_requests',
  'saas_renewal_requests',
  'saas_ip_trials',
  'mba_desktop_licenses',
  'mba_desktop_machines',
  'mba_legacy_hwid_keys',
];

export const RETENTION_DAYS = 30;
export const SNAPSHOT_KINDS = new Set(['daily', 'pre-restore', 'manual']);

export const TENANT_SNAPSHOTS_SQL = `
  CREATE TABLE IF NOT EXISTS tenant_snapshots (
    id serial PRIMARY KEY,
    store text NOT NULL,
    tenant_id text NOT NULL,
    snapshot_date date NOT NULL,
    kind text NOT NULL DEFAULT 'daily',
    tables jsonb NOT NULL DEFAULT '{}'::jsonb,
    size_bytes int NOT NULL DEFAULT 0,
    created_at timestamptz DEFAULT now(),
    UNIQUE(store, tenant_id, snapshot_date, kind)
  )
`;
export const TENANT_SNAPSHOTS_INDEX_SQL =
  `CREATE INDEX IF NOT EXISTS idx_tenant_snapshots_lookup ON tenant_snapshots (store, tenant_id, snapshot_date DESC)`;

// PKT (Asia/Karachi, UTC+5, no DST) calendar date for a Date, YYYY-MM-DD.
export function pktDateString(now = new Date()) {
  try {
    return new Intl.DateTimeFormat('en-CA', {
      timeZone: 'Asia/Karachi', year: 'numeric', month: '2-digit', day: '2-digit',
    }).format(now);
  } catch {
    return new Date(now.getTime() + 5 * 60 * 60 * 1000).toISOString().slice(0, 10);
  }
}

// PKT hour (0-23) for a Date.
export function pktHour(now = new Date()) {
  try {
    const h = new Intl.DateTimeFormat('en-GB', {
      timeZone: 'Asia/Karachi', hour: '2-digit', hour12: false,
    }).format(now);
    return parseInt(h, 10) % 24;
  } catch {
    return (now.getUTCHours() + 5) % 24;
  }
}

// node-pg returns DATE columns as 'YYYY-MM-DD' strings, PGlite may return
// Date objects — normalize both.
export function dateOnly(value) {
  if (!value) return '';
  if (typeof value === 'string') return value.slice(0, 10);
  if (value instanceof Date) return value.toISOString().slice(0, 10);
  return String(value).slice(0, 10);
}

function jsonSize(value) {
  try { return Buffer.byteLength(JSON.stringify(value ?? null), 'utf8'); } catch { return 0; }
}

async function tableExists(query, table) {
  const res = await query(`SELECT to_regclass($1) AS reg`, [`public.${table}`]);
  return !!(res.rows[0] && res.rows[0].reg);
}

// Copy one tenant's current sync-store rows into a snapshot.
// kind 'daily'/'manual': first snapshot of the day wins (idempotent).
// kind 'pre-restore': always refreshes, so the safety copy is the state
// immediately before the most recent restore.
export async function snapshotTenant({ query, store, tenantId, dateStr, kind = 'daily' }) {
  const table = SNAPSHOT_STORES[store];
  if (!table) throw new Error(`Unknown snapshot store: ${store}`);
  const res = await query(
    `SELECT table_key, data FROM ${table} WHERE tenant_id = $1 ORDER BY table_key`,
    [tenantId]
  );
  const tables = {};
  for (const row of res.rows) tables[row.table_key] = row.data ?? null;
  const sizeBytes = jsonSize(tables);
  const conflict = kind === 'pre-restore'
    ? `DO UPDATE SET tables = EXCLUDED.tables, size_bytes = EXCLUDED.size_bytes, created_at = now()`
    : `DO NOTHING`;
  const ins = await query(
    `INSERT INTO tenant_snapshots (store, tenant_id, snapshot_date, kind, tables, size_bytes)
     VALUES ($1, $2, $3::date, $4, $5::jsonb, $6)
     ON CONFLICT (store, tenant_id, snapshot_date, kind) ${conflict}
     RETURNING id`,
    [store, tenantId, dateStr, kind, JSON.stringify(tables), sizeBytes]
  );
  const id = ins.rows[0]?.id ?? null;
  return { created: id !== null, id, tableCount: Object.keys(tables).length, sizeBytes };
}

// Snapshot the platform registry/license tables (rows keyed by table name).
export async function snapshotPlatform({ query, dateStr, kind = 'daily' }) {
  const tables = {};
  const skippedTables = [];
  for (const table of PLATFORM_TABLES) {
    try {
      if (!(await tableExists(query, table))) { skippedTables.push(table); continue; }
      const res = await query(`SELECT * FROM ${table} ORDER BY id`);
      tables[table] = res.rows;
    } catch (err) {
      skippedTables.push(table);
    }
  }
  const sizeBytes = jsonSize(tables);
  const conflict = kind === 'pre-restore'
    ? `DO UPDATE SET tables = EXCLUDED.tables, size_bytes = EXCLUDED.size_bytes, created_at = now()`
    : `DO NOTHING`;
  const ins = await query(
    `INSERT INTO tenant_snapshots (store, tenant_id, snapshot_date, kind, tables, size_bytes)
     VALUES ('platform', 'platform', $1::date, $2, $3::jsonb, $4)
     ON CONFLICT (store, tenant_id, snapshot_date, kind) ${conflict}
     RETURNING id`,
    [dateStr, kind, JSON.stringify(tables), sizeBytes]
  );
  const id = ins.rows[0]?.id ?? null;
  const rowCount = Object.values(tables).reduce((n, rows) => n + rows.length, 0);
  return { created: id !== null, id, tables: Object.keys(tables), skippedTables, rowCount, sizeBytes };
}

export async function pruneOldSnapshots({ query, dateStr, retentionDays = RETENTION_DAYS }) {
  const res = await query(
    `DELETE FROM tenant_snapshots
      WHERE snapshot_date < ($1::date - ($2::int * interval '1 day'))
      RETURNING id`,
    [dateStr, retentionDays]
  );
  return res.rows.length;
}

// Full daily run: every tenant in every store + platform + retention prune.
// Idempotent per PKT day — safe to call again after a restart or manually.
export async function runDailySnapshots({ query, now = new Date(), kind = 'daily' }) {
  const dateStr = pktDateString(now);
  const summary = { date: dateStr, kind, stores: {}, platform: null, pruned: 0, errors: [] };

  for (const [store, table] of Object.entries(SNAPSHOT_STORES)) {
    const stat = { tenants: 0, created: 0, skipped: 0, failed: 0 };
    try {
      // A store table that does not exist yet (partial/older schema) is
      // skipped, never an error — same rule as platform tables.
      if (!(await tableExists(query, table))) {
        stat.missing = true;
        summary.stores[store] = stat;
        continue;
      }
      const res = await query(`SELECT DISTINCT tenant_id FROM ${table} ORDER BY tenant_id`);
      stat.tenants = res.rows.length;
      for (const row of res.rows) {
        try {
          const out = await snapshotTenant({ query, store, tenantId: row.tenant_id, dateStr, kind });
          if (out.created) stat.created += 1; else stat.skipped += 1;
        } catch (err) {
          stat.failed += 1;
          summary.errors.push(`${store}/${row.tenant_id}: ${err.message}`);
        }
      }
    } catch (err) {
      summary.errors.push(`${store}: ${err.message}`);
    }
    summary.stores[store] = stat;
  }

  try {
    summary.platform = await snapshotPlatform({ query, dateStr, kind });
  } catch (err) {
    summary.errors.push(`platform: ${err.message}`);
  }

  try {
    summary.pruned = await pruneOldSnapshots({ query, dateStr });
  } catch (err) {
    summary.errors.push(`retention: ${err.message}`);
  }

  return summary;
}

export async function listSnapshots({ query, store = '', tenant = '', limit = 200 }) {
  const where = [];
  const params = [];
  if (store) { params.push(store); where.push(`store = $${params.length}`); }
  if (tenant) { params.push(tenant); where.push(`tenant_id = $${params.length}`); }
  params.push(Math.min(Math.max(parseInt(limit, 10) || 200, 1), 500));
  const res = await query(
    `SELECT id, store, tenant_id, snapshot_date, kind, size_bytes, created_at,
            COALESCE((SELECT COUNT(*) FROM jsonb_object_keys(tables)), 0) AS table_count
       FROM tenant_snapshots
      ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
      ORDER BY snapshot_date DESC, created_at DESC, id DESC
      LIMIT $${params.length}`,
    params
  );
  return res.rows.map((r) => ({
    id: r.id,
    store: r.store,
    tenantId: r.tenant_id,
    snapshotDate: dateOnly(r.snapshot_date),
    kind: r.kind,
    sizeBytes: Number(r.size_bytes) || 0,
    tableCount: Number(r.table_count) || 0,
    createdAt: r.created_at ? new Date(r.created_at).toISOString() : null,
  }));
}

export async function getSnapshot({ query, snapshotId }) {
  const res = await query(`SELECT * FROM tenant_snapshots WHERE id = $1`, [snapshotId]);
  return res.rows[0] || null;
}

export async function hasSnapshotsForDate({ query, dateStr }) {
  const res = await query(
    `SELECT COUNT(*)::int AS n FROM tenant_snapshots WHERE snapshot_date = $1::date AND kind = 'daily'`,
    [dateStr]
  );
  return Number(res.rows[0]?.n || 0) > 0;
}

// Value preparation for platform row upserts: pg turns JS arrays into PG
// arrays, which jsonb columns reject — stringify objects/arrays explicitly.
function paramValue(v) {
  if (v === null || v === undefined) return null;
  if (v instanceof Date) return v.toISOString();
  if (typeof v === 'object') return JSON.stringify(v);
  return v;
}

async function restorePlatformTables(query, tables) {
  const restored = {};
  const skippedTables = [];
  for (const [table, rows] of Object.entries(tables || {})) {
    if (!PLATFORM_TABLES.includes(table) || !Array.isArray(rows)) { skippedTables.push(table); continue; }
    if (!(await tableExists(query, table))) { skippedTables.push(table); continue; }
    let count = 0;
    for (const row of rows) {
      const cols = Object.keys(row).filter((c) => /^[a-z_][a-z0-9_]*$/i.test(c));
      if (!cols.length || !cols.includes('id')) continue;
      const placeholders = cols.map((_, i) => `$${i + 1}`).join(', ');
      const updates = cols.filter((c) => c !== 'id').map((c) => `${c} = EXCLUDED.${c}`).join(', ');
      await query(
        `INSERT INTO ${table} (${cols.join(', ')}) VALUES (${placeholders})
         ON CONFLICT (id) DO UPDATE SET ${updates}`,
        cols.map((c) => paramValue(row[c]))
      );
      count += 1;
    }
    // Keep serial sequences ahead of restored ids so future inserts don't collide.
    await query(
      `SELECT setval(pg_get_serial_sequence($1, 'id'), COALESCE((SELECT MAX(id) FROM ${table}), 1), true)`,
      [table]
    ).catch(() => {});
    restored[table] = count;
  }
  return { restored, skippedTables };
}

// Restore one snapshot. Takes a 'pre-restore' safety snapshot of the current
// state first, then applies the snapshot inside a transaction when a
// transact runner is provided (production passes db.withTransaction).
// Tenant restore replaces the tenant's sync rows with the snapshot set
// (tables added after the snapshot are removed). Platform restore upserts
// registry rows by id and never deletes rows created after the snapshot.
export async function restoreSnapshot({ query, transact = null, snapshotId, now = new Date() }) {
  const snap = await getSnapshot({ query, snapshotId });
  if (!snap) return { ok: false, error: 'Snapshot not found' };
  const dateStr = pktDateString(now);
  const tables = (snap.tables && typeof snap.tables === 'object') ? snap.tables : {};

  let safety;
  if (snap.store === 'platform') {
    safety = await snapshotPlatform({ query, dateStr, kind: 'pre-restore' });
  } else {
    safety = await snapshotTenant({ query, store: snap.store, tenantId: snap.tenant_id, dateStr, kind: 'pre-restore' });
  }

  const apply = async (q) => {
    if (snap.store === 'platform') {
      const out = await restorePlatformTables(q, tables);
      return { restoredTables: Object.keys(out.restored).length, restoredRows: Object.values(out.restored).reduce((a, b) => a + b, 0), removedTables: 0, platform: out };
    }
    const table = SNAPSHOT_STORES[snap.store];
    if (!table) throw new Error(`Unknown snapshot store: ${snap.store}`);
    const keys = Object.keys(tables);
    let removed = 0;
    if (keys.length) {
      const del = await q(
        `DELETE FROM ${table} WHERE tenant_id = $1 AND NOT (table_key = ANY($2::text[])) RETURNING table_key`,
        [snap.tenant_id, keys]
      );
      removed = del.rows.length;
    } else {
      const del = await q(`DELETE FROM ${table} WHERE tenant_id = $1 RETURNING table_key`, [snap.tenant_id]);
      removed = del.rows.length;
    }
    for (const [tableKey, data] of Object.entries(tables)) {
      await q(
        `INSERT INTO ${table} (tenant_id, table_key, data, updated_at)
         VALUES ($1, $2, $3::jsonb, now())
         ON CONFLICT (tenant_id, table_key) DO UPDATE SET data = EXCLUDED.data, updated_at = now()`,
        [snap.tenant_id, tableKey, JSON.stringify(data ?? null)]
      );
    }
    return { restoredTables: keys.length, restoredRows: keys.length, removedTables: removed };
  };

  const result = transact ? await transact(apply) : await apply(query);
  return {
    ok: true,
    snapshotId: snap.id,
    store: snap.store,
    tenantId: snap.tenant_id,
    snapshotDate: dateOnly(snap.snapshot_date),
    safetySnapshotId: safety.id,
    ...result,
  };
}
