// Hardware-bound license + trial (2026-12-28, Dub-Studio style).
//
// Desktop clients send ONLY a SHA-256 hash of stable machine identifiers
// (hardwareId, 64 hex chars) — raw serials/MACs never reach the server.
// Rules:
//  - License activation with a hardwareId binds that PC to the tenant
//    domain. Default limit 1 PC; admin may raise to 2 (never more here).
//    Same PC re-activating is always OK. A different PC beyond the limit
//    gets 403 Roman Urdu; admin "Hardware Reset/Transfer" clears bindings.
//  - Desktop trial signup with a hardwareId: one trial per PC per product
//    (in addition to the existing per-IP trial). Web (no hardwareId) is
//    unchanged.
//  - Grandfathering: existing tenants/licenses with no binding keep
//    working; binding is set on first activation that carries a
//    hardwareId. Activations without hardwareId (web) never bind/block.
//  - Offline grace: the desktop device-approval gate already gives a
//    previously-approved PC 7 days offline (frontend device.ts
//    DEVICE_GRACE_DAYS); an activated license therefore keeps working
//    offline inside that same 7-day window, then the server is checked.

export const HARDWARE_REJECT_MESSAGE =
  'Ye license doosre computer par pehle se istemal ho raha hai — admin se transfer karwayein.';
export const HARDWARE_TRIAL_REJECT_MESSAGE =
  'Is computer par free trial pehle hi istemal ho chuka hai — apni purani shop se login karein ya license lein.';
export const DEFAULT_HARDWARE_LIMIT = 1;
export const MAX_HARDWARE_LIMIT = 2;

/** Exact desktop-app origins allowed by CORS (no wildcards, no reflect-any). */
export const DESKTOP_APP_ORIGINS = new Set(['app://humraz']);

/** Validate + normalize a client hardware hash. Returns '' when absent/invalid. */
export function cleanHardwareId(raw) {
  const v = String(raw || '').trim().toLowerCase();
  return /^[a-f0-9]{64}$/.test(v) ? v : '';
}

export function shortHardwareId(hardwareId) {
  const v = cleanHardwareId(hardwareId);
  return v ? v.slice(0, 8) : '';
}

export function clampHardwareLimit(raw) {
  const n = parseInt(raw, 10);
  if (!Number.isInteger(n)) return DEFAULT_HARDWARE_LIMIT;
  return Math.min(MAX_HARDWARE_LIMIT, Math.max(1, n));
}

export async function initHardwareSchema(query) {
  await query(`
    CREATE TABLE IF NOT EXISTS saas_license_hardware (
      domain text NOT NULL,
      hardware_id text NOT NULL,
      device_name text NOT NULL DEFAULT '',
      bound_at timestamptz DEFAULT now(),
      last_seen_at timestamptz DEFAULT now(),
      PRIMARY KEY (domain, hardware_id)
    )
  `);
  await query(`CREATE INDEX IF NOT EXISTS idx_saas_license_hw_domain ON saas_license_hardware (domain)`).catch(() => {});
  await query(`
    CREATE TABLE IF NOT EXISTS saas_hardware_settings (
      domain text PRIMARY KEY,
      hardware_limit int NOT NULL DEFAULT ${DEFAULT_HARDWARE_LIMIT},
      updated_by text DEFAULT '',
      updated_at timestamptz DEFAULT now()
    )
  `);
  await query(`
    CREATE TABLE IF NOT EXISTS saas_hardware_trials (
      hardware_id text NOT NULL,
      product_code text NOT NULL DEFAULT 'PHM',
      domain text NOT NULL DEFAULT '',
      status text NOT NULL DEFAULT 'trial',
      expires_at timestamptz,
      created_at timestamptz DEFAULT now(),
      last_seen_at timestamptz DEFAULT now(),
      PRIMARY KEY (hardware_id, product_code)
    )
  `);
  await query(`CREATE INDEX IF NOT EXISTS idx_saas_hw_trials_domain ON saas_hardware_trials (domain)`).catch(() => {});
}

export async function hardwareLimitFor(query, domain) {
  const r = await query(
    `SELECT hardware_limit FROM saas_hardware_settings WHERE domain = $1 LIMIT 1`,
    [String(domain || '').toLowerCase()]
  ).catch(() => ({ rows: [] }));
  return r.rows?.[0] ? clampHardwareLimit(r.rows[0].hardware_limit) : DEFAULT_HARDWARE_LIMIT;
}

/**
 * Check (and, when allowed, record) a license activation from this PC.
 * No hardwareId => grandfathered OK, nothing recorded.
 */
export async function checkAndBindLicenseHardware(query, { domain, hardwareId, deviceName = '' }) {
  const dom = String(domain || '').trim().toLowerCase();
  const hw = cleanHardwareId(hardwareId);
  if (!hw) return { ok: true, grandfathered: true, bound: false, limit: DEFAULT_HARDWARE_LIMIT, count: 0 };
  const limit = await hardwareLimitFor(query, dom);
  const existing = await query(
    `SELECT hardware_id FROM saas_license_hardware WHERE domain = $1`,
    [dom]
  ).catch(() => ({ rows: [] }));
  const boundIds = (existing.rows || []).map((r) => String(r.hardware_id || '').toLowerCase());
  if (boundIds.includes(hw)) {
    await query(
      `UPDATE saas_license_hardware SET last_seen_at = now(), device_name = COALESCE(NULLIF($3, ''), device_name) WHERE domain = $1 AND hardware_id = $2`,
      [dom, hw, String(deviceName || '').slice(0, 80)]
    ).catch(() => {});
    return { ok: true, bound: true, alreadyBound: true, limit, count: boundIds.length };
  }
  if (boundIds.length >= limit) {
    return {
      ok: false,
      code: 'HARDWARE_LIMIT',
      status: 403,
      message: HARDWARE_REJECT_MESSAGE,
      limit,
      count: boundIds.length,
    };
  }
  await query(
    `INSERT INTO saas_license_hardware (domain, hardware_id, device_name, bound_at, last_seen_at)
     VALUES ($1, $2, $3, now(), now())
     ON CONFLICT (domain, hardware_id) DO UPDATE SET last_seen_at = now()`,
    [dom, hw, String(deviceName || '').slice(0, 80)]
  );
  return { ok: true, bound: true, alreadyBound: false, limit, count: boundIds.length + 1 };
}

/**
 * Desktop trial gate: same PC + same product may only ever claim one
 * trial shop. Returning to the SAME shop domain is fine.
 */
export async function checkHardwareTrial(query, { hardwareId, productCode, domain }) {
  const hw = cleanHardwareId(hardwareId);
  if (!hw) return { ok: true, grandfathered: true };
  const r = await query(
    `SELECT domain, status, expires_at FROM saas_hardware_trials WHERE hardware_id = $1 AND product_code = $2 LIMIT 1`,
    [hw, String(productCode || 'PHM').toUpperCase()]
  ).catch(() => ({ rows: [] }));
  const row = r.rows?.[0];
  if (!row) return { ok: true, firstTrial: true };
  const claimed = String(row.domain || '').trim().toLowerCase();
  const wanted = String(domain || '').trim().toLowerCase();
  if (!claimed || claimed === wanted) return { ok: true, sameShop: true, existingDomain: claimed };
  return {
    ok: false,
    code: 'HARDWARE_TRIAL_CLAIMED',
    status: 403,
    message: HARDWARE_TRIAL_REJECT_MESSAGE,
    existingDomain: claimed,
    expiresAt: row.expires_at || null,
  };
}

export async function recordHardwareTrial(query, { hardwareId, productCode, domain, expiresAt = null }) {
  const hw = cleanHardwareId(hardwareId);
  if (!hw) return false;
  await query(
    `INSERT INTO saas_hardware_trials (hardware_id, product_code, domain, status, expires_at, created_at, last_seen_at)
     VALUES ($1, $2, $3, 'trial', $4, now(), now())
     ON CONFLICT (hardware_id, product_code) DO UPDATE SET last_seen_at = now()`,
    [hw, String(productCode || 'PHM').toUpperCase(), String(domain || '').toLowerCase(), expiresAt]
  ).catch(() => {});
  return true;
}

async function auditHardware(query, eventType, domain, details) {
  await query(
    `INSERT INTO mba_activity_logs (product_code, event_type, domain, ip_address, country, details)
     VALUES ('ALL', $1, $2, '', 'PK', $3::jsonb)`,
    [eventType, domain, JSON.stringify(details)]
  ).catch(() => {});
}

/** Master-admin hardware panel API (list / reset-transfer / set limit). */
export function mountHardwareAdminRoutes(app, { query, isMasterAuthorized, normalizeTenant }) {
  const norm = typeof normalizeTenant === 'function'
    ? normalizeTenant
    : (raw) => String(raw || '').trim().toLowerCase();

  app.get('/api/saas/admin/hardware', async (req, res) => {
    if (!isMasterAuthorized(req)) {
      return res.status(401).json({ ok: false, error: 'Unauthorized: Valid Master Secret required' });
    }
    try {
      const domainFilter = String(req.query?.domain || '').trim().toLowerCase();
      const bindings = await query(
        domainFilter
          ? `SELECT domain, hardware_id, device_name, bound_at, last_seen_at FROM saas_license_hardware WHERE domain LIKE $1 ORDER BY bound_at DESC LIMIT 500`
          : `SELECT domain, hardware_id, device_name, bound_at, last_seen_at FROM saas_license_hardware ORDER BY bound_at DESC LIMIT 500`,
        domainFilter ? [`%${domainFilter}%`] : []
      ).catch(() => ({ rows: [] }));
      const settings = await query(
        `SELECT domain, hardware_limit FROM saas_hardware_settings ORDER BY domain ASC LIMIT 500`
      ).catch(() => ({ rows: [] }));
      const trials = await query(
        domainFilter
          ? `SELECT hardware_id, product_code, domain, status, expires_at, created_at FROM saas_hardware_trials WHERE domain LIKE $1 ORDER BY created_at DESC LIMIT 500`
          : `SELECT hardware_id, product_code, domain, status, expires_at, created_at FROM saas_hardware_trials ORDER BY created_at DESC LIMIT 500`,
        domainFilter ? [`%${domainFilter}%`] : []
      ).catch(() => ({ rows: [] }));
      const limitByDomain = new Map((settings.rows || []).map((r) => [r.domain, clampHardwareLimit(r.hardware_limit)]));
      return res.json({
        ok: true,
        // Short hash only in the panel — full hash stays server-side.
        bindings: (bindings.rows || []).map((r) => ({
          domain: r.domain,
          hardwareShort: shortHardwareId(r.hardware_id),
          deviceName: r.device_name || '',
          boundAt: r.bound_at,
          lastSeenAt: r.last_seen_at,
          hardwareLimit: limitByDomain.get(r.domain) || DEFAULT_HARDWARE_LIMIT,
        })),
        trials: (trials.rows || []).map((r) => ({
          hardwareShort: shortHardwareId(r.hardware_id),
          productCode: r.product_code,
          domain: r.domain,
          status: r.status,
          expiresAt: r.expires_at,
          createdAt: r.created_at,
        })),
      });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });

  // Hardware Reset / Transfer: clear license bindings so the license can
  // bind to a new PC on next activation. Trial history is NOT cleared
  // (that would reopen free trials); audit-logged.
  app.post('/api/saas/admin/hardware/reset', async (req, res) => {
    if (!isMasterAuthorized(req)) {
      return res.status(401).json({ ok: false, error: 'Unauthorized: Valid Master Secret required' });
    }
    try {
      const domain = norm(req.body?.domain || '');
      if (!domain) return res.status(400).json({ ok: false, error: 'domain is required' });
      const before = await query(
        `SELECT hardware_id FROM saas_license_hardware WHERE domain = $1`,
        [domain]
      ).catch(() => ({ rows: [] }));
      const clearedShort = (before.rows || []).map((r) => shortHardwareId(r.hardware_id));
      await query(`DELETE FROM saas_license_hardware WHERE domain = $1`, [domain]);
      await auditHardware(query, 'hardware_reset', domain, { clearedCount: clearedShort.length, clearedShort });
      return res.json({
        ok: true,
        domain,
        clearedCount: clearedShort.length,
        message: 'Hardware binding reset ho gaya — ab license naye computer par activate ho sakta hai.',
      });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });

  app.post('/api/saas/admin/hardware/limit', async (req, res) => {
    if (!isMasterAuthorized(req)) {
      return res.status(401).json({ ok: false, error: 'Unauthorized: Valid Master Secret required' });
    }
    try {
      const domain = norm(req.body?.domain || '');
      if (!domain) return res.status(400).json({ ok: false, error: 'domain is required' });
      const limit = clampHardwareLimit(req.body?.hardwareLimit ?? req.body?.limit);
      await query(
        `INSERT INTO saas_hardware_settings (domain, hardware_limit, updated_by, updated_at)
         VALUES ($1, $2, 'master', now())
         ON CONFLICT (domain) DO UPDATE SET hardware_limit = $2, updated_by = 'master', updated_at = now()`,
        [domain, limit]
      );
      await auditHardware(query, 'hardware_limit_set', domain, { hardwareLimit: limit });
      return res.json({ ok: true, domain, hardwareLimit: limit });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });
}
