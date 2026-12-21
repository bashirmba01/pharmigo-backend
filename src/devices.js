// Device approval registry (2026-12-21, owner order: "Approval system
// bana do (admin panel me devices approve/reject)").
//
// A desktop/native device must be approved from the master admin panel
// before tenant sync/data endpoints serve it, so one login/license
// cannot be shared across many PCs. Web browser sessions register as
// auto-approved (listed + blockable) and are never locked out.
//
// Grandfathering: tenants that existed before DEVICE_APPROVAL_EPOCH
// resolve to approval-mode OFF (devices auto-approve) until the owner
// toggles the mode per tenant in the admin panel. New tenants resolve
// to approval-mode ON. An explicit tenant_device_settings row (admin
// toggle) always wins. Suspension never deletes data.
//
// Tenant identity on this backend is the tenant domain
// (saas_domains.domain); device rows key on (domain, device_id).

// Deploy moment of the approval system (backend PR #11 merged
// 2026-12-21 17:51 UTC). Tenants created before this instant are
// "existing" and grandfathered OFF; tenants created after it start
// with approval ON. (Midnight would wrongly catch same-day tenants
// created before the deploy, e.g. the owner's testing tenant.)
export const DEVICE_APPROVAL_EPOCH = '2026-12-21T17:55:00.000Z';
export const DEFAULT_DEVICE_LIMIT = 2;

const DESKTOP_PLATFORMS = new Set(['windows', 'linux', 'macos', 'android', 'ios', 'desktop', 'electron']);

export function normalizePlatform(raw) {
  const p = String(raw || '').trim().toLowerCase();
  if (!p) return 'web';
  if (p === 'win32' || p === 'win' || p.startsWith('windows')) return 'windows';
  if (p === 'darwin' || p === 'mac' || p.startsWith('macos') || p.startsWith('osx')) return 'macos';
  if (p.startsWith('linux')) return 'linux';
  if (p.startsWith('android')) return 'android';
  if (p.startsWith('ios') || p === 'iphone' || p === 'ipad') return 'ios';
  if (DESKTOP_PLATFORMS.has(p)) return p;
  return 'web';
}

export function isDesktopPlatform(platform) {
  return DESKTOP_PLATFORMS.has(normalizePlatform(platform));
}

export function cleanDeviceId(raw) {
  return String(raw || '').trim().slice(0, 128);
}

export function cleanDeviceName(raw, platform) {
  const n = String(raw || '').trim().replace(/\s+/g, ' ').slice(0, 80);
  return n || (isDesktopPlatform(platform) ? 'PC' : 'Browser');
}

export async function initDeviceSchema(query) {
  await query(`
    CREATE TABLE IF NOT EXISTS saas_devices (
      id serial PRIMARY KEY,
      domain text NOT NULL,
      product_code text NOT NULL DEFAULT '',
      device_id text NOT NULL,
      device_name text NOT NULL DEFAULT '',
      platform text NOT NULL DEFAULT 'web',
      status text NOT NULL DEFAULT 'pending',
      first_seen timestamptz DEFAULT now(),
      last_seen timestamptz DEFAULT now(),
      last_ip text DEFAULT '',
      user_agent text DEFAULT '',
      decided_by text DEFAULT '',
      decided_at timestamptz,
      approved_at timestamptz,
      created_at timestamptz DEFAULT now(),
      updated_at timestamptz DEFAULT now(),
      UNIQUE(domain, device_id)
    )
  `);
  await query(`CREATE INDEX IF NOT EXISTS idx_saas_devices_status ON saas_devices (status, last_seen DESC)`).catch(() => {});
  await query(`CREATE INDEX IF NOT EXISTS idx_saas_devices_domain ON saas_devices (domain, status)`).catch(() => {});
  await query(`
    CREATE TABLE IF NOT EXISTS tenant_device_settings (
      domain text PRIMARY KEY,
      approval_mode bool NOT NULL DEFAULT true,
      device_limit int NOT NULL DEFAULT ${DEFAULT_DEVICE_LIMIT},
      updated_by text DEFAULT '',
      updated_at timestamptz DEFAULT now()
    )
  `);
}

// Effective approval settings for a tenant. Explicit admin settings win;
// otherwise pre-epoch tenants are grandfathered OFF, new tenants ON.
export async function resolveDeviceSettings(query, domain) {
  const dom = String(domain || '').trim().toLowerCase();
  const s = await query(
    `SELECT approval_mode, device_limit FROM tenant_device_settings WHERE domain = $1 LIMIT 1`,
    [dom]
  ).catch(() => ({ rows: [] }));
  if (s.rows?.[0]) {
    return {
      approvalMode: s.rows[0].approval_mode === true,
      deviceLimit: clampLimit(s.rows[0].device_limit),
      grandfathered: false,
      source: 'admin',
    };
  }
  const epochMs = Date.parse(DEVICE_APPROVAL_EPOCH);
  const d = await query(
    `SELECT created_at FROM saas_domains WHERE domain = $1 LIMIT 1`,
    [dom]
  ).catch(() => ({ rows: [] }));
  const domCreated = d.rows?.[0]?.created_at ? Date.parse(d.rows[0].created_at) : NaN;
  if (Number.isFinite(domCreated) && domCreated < epochMs) {
    return { approvalMode: false, deviceLimit: DEFAULT_DEVICE_LIMIT, grandfathered: true, source: 'grandfathered' };
  }
  const r = await query(
    `SELECT created_at FROM mba_demo_requests WHERE LOWER(demo_domain) = $1 ORDER BY created_at ASC LIMIT 1`,
    [dom]
  ).catch(() => ({ rows: [] }));
  const reqCreated = r.rows?.[0]?.created_at ? Date.parse(r.rows[0].created_at) : NaN;
  if (Number.isFinite(reqCreated) && reqCreated < epochMs) {
    return { approvalMode: false, deviceLimit: DEFAULT_DEVICE_LIMIT, grandfathered: true, source: 'grandfathered' };
  }
  // No pre-epoch trace: tenant was created after the approval system
  // shipped (or is unknown) -> approval ON.
  return { approvalMode: true, deviceLimit: DEFAULT_DEVICE_LIMIT, grandfathered: false, source: 'new-tenant' };
}

export function clampLimit(raw) {
  const n = parseInt(raw, 10);
  if (!Number.isInteger(n)) return DEFAULT_DEVICE_LIMIT;
  return Math.min(100, Math.max(1, n));
}

export async function countApprovedDesktop(query, domain) {
  const r = await query(
    `SELECT COUNT(*)::int AS n FROM saas_devices WHERE domain = $1 AND status = 'approved' AND platform <> 'web'`,
    [String(domain || '').toLowerCase()]
  ).catch(() => ({ rows: [{ n: 0 }] }));
  return Number(r.rows?.[0]?.n) || 0;
}

export function mapDeviceRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    domain: row.domain,
    productCode: row.product_code || '',
    deviceId: row.device_id,
    deviceName: row.device_name || '',
    platform: row.platform || 'web',
    status: row.status || 'pending',
    firstSeen: row.first_seen || null,
    lastSeen: row.last_seen || null,
    lastIp: row.last_ip || '',
    decidedBy: row.decided_by || '',
    decidedAt: row.decided_at || null,
    approvedAt: row.approved_at || null,
    clientName: row.client_name || '',
  };
}

// Decide the starting status for a brand-new device row.
export function initialDeviceStatus({ platform, settings }) {
  if (!isDesktopPlatform(platform)) return { status: 'approved', decidedBy: 'auto-web' };
  if (!settings.approvalMode) {
    return { status: 'approved', decidedBy: settings.grandfathered ? 'auto-grandfather' : 'auto-mode-off' };
  }
  return { status: 'pending', decidedBy: '' };
}

// Why a PENDING row may auto-approve without an admin decision, or
// null when it must stay pending. Blocked/rejected rows are never
// auto-approved (admin decision wins). A row whose stored platform is
// desktop is never auto-approved by a later "web" claim for the same
// device id (platform-flip spoof); approval-mode OFF approves all.
export function pendingAutoApproveReason({ storedPlatform, incomingPlatform, settings }) {
  if (!settings.approvalMode) {
    return settings.grandfathered ? 'auto-grandfather' : 'auto-mode-off';
  }
  if (!isDesktopPlatform(storedPlatform) && !isDesktopPlatform(incomingPlatform)) {
    return 'auto-web';
  }
  return null;
}

// Persist a pending -> approved auto-correction. Returns the updated
// row (or the input row when the update returns nothing).
async function correctPendingDevice(query, row, decidedBy) {
  const upd = await query(
    `UPDATE saas_devices SET status = $2, decided_by = $3, decided_at = now(),
       approved_at = CASE WHEN approved_at IS NULL THEN now() ELSE approved_at END,
       updated_at = now()
     WHERE id = $1 RETURNING *`,
    [row.id, 'approved', decidedBy]
  ).catch(() => ({ rows: [] }));
  return upd.rows?.[0] || { ...row, status: 'approved', decided_by: decidedBy };
}

// Register (or refresh) a device for a tenant. Returns the device row
// plus effective settings and counts. Existing blocked/rejected rows
// keep their status; a pending row auto-approves when the tenant mode
// is OFF or the device is a web device (see pendingAutoApproveReason).
export async function registerDevice(query, { domain, productCode = '', deviceId, deviceName = '', platform = 'web', ip = '', userAgent = '' }) {
  const dom = String(domain || '').trim().toLowerCase();
  const devId = cleanDeviceId(deviceId);
  if (!dom || !devId) return null;
  const plat = normalizePlatform(platform);
  const name = cleanDeviceName(deviceName, plat);
  const settings = await resolveDeviceSettings(query, dom);

  const existing = await query(
    `SELECT * FROM saas_devices WHERE domain = $1 AND device_id = $2 LIMIT 1`,
    [dom, devId]
  ).catch(() => ({ rows: [] }));
  const row = existing.rows?.[0] || null;

  if (!row) {
    const init = initialDeviceStatus({ platform: plat, settings });
    const ins = await query(
      `INSERT INTO saas_devices (domain, product_code, device_id, device_name, platform, status, last_ip, user_agent, decided_by, decided_at, approved_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, CASE WHEN $9 <> '' THEN now() ELSE NULL END, CASE WHEN $6 = 'approved' THEN now() ELSE NULL END)
       ON CONFLICT (domain, device_id) DO UPDATE SET last_seen = now(), updated_at = now()
       RETURNING *`,
      [dom, String(productCode || '').toUpperCase().slice(0, 16), devId, name, plat, init.status, String(ip || '').slice(0, 64), String(userAgent || '').slice(0, 200), init.decidedBy]
    );
    const saved = ins.rows?.[0] || null;
    // Insert-race: ON CONFLICT can return a pre-existing pending row.
    if (saved && saved.status === 'pending') {
      const reason = pendingAutoApproveReason({ storedPlatform: saved.platform, incomingPlatform: plat, settings });
      if (reason) {
        const fixed = await correctPendingDevice(query, saved, reason);
        return { device: mapDeviceRow(fixed), settings, approvedCount: await countApprovedDesktop(query, dom), created: true };
      }
    }
    return { device: mapDeviceRow(saved), settings, approvedCount: await countApprovedDesktop(query, dom), created: true };
  }

  // Refresh metadata; keep decided status unless the row is pending
  // and auto-approval applies (mode OFF, or a web device). A stored
  // desktop platform is never downgraded by a later "web" claim.
  let status = row.status || 'pending';
  let decidedBy = row.decided_by || '';
  if (status === 'pending') {
    const reason = pendingAutoApproveReason({ storedPlatform: row.platform, incomingPlatform: plat, settings });
    if (reason) {
      status = 'approved';
      decidedBy = reason;
    }
  }
  const effectivePlatform = isDesktopPlatform(row.platform) ? normalizePlatform(row.platform) : plat;
  const upd = await query(
    `UPDATE saas_devices SET
       device_name = CASE WHEN $3 <> '' THEN $3 ELSE device_name END,
       platform = $4,
       product_code = CASE WHEN $5 <> '' THEN $5 ELSE product_code END,
       status = $6,
       decided_by = CASE WHEN $6 <> status THEN $7 ELSE decided_by END,
       decided_at = CASE WHEN $6 <> status THEN now() ELSE decided_at END,
       approved_at = CASE WHEN $6 = 'approved' AND approved_at IS NULL THEN now() ELSE approved_at END,
       last_ip = $8,
       user_agent = CASE WHEN $9 <> '' THEN $9 ELSE user_agent END,
       last_seen = now(),
       updated_at = now()
     WHERE domain = $1 AND device_id = $2
     RETURNING *`,
    [dom, devId, name, effectivePlatform, String(productCode || '').toUpperCase().slice(0, 16), status, decidedBy, String(ip || '').slice(0, 64), String(userAgent || '').slice(0, 200)]
  );
  const saved = upd.rows?.[0] || row;
  return { device: mapDeviceRow(saved), settings, approvedCount: await countApprovedDesktop(query, dom), created: false };
}

export async function getDeviceStatus(query, domain, deviceId) {
  const dom = String(domain || '').trim().toLowerCase();
  const settings = await resolveDeviceSettings(query, dom);
  let device = null;
  const devId = cleanDeviceId(deviceId);
  if (devId) {
    const r = await query(
      `SELECT * FROM saas_devices WHERE domain = $1 AND device_id = $2 LIMIT 1`,
      [dom, devId]
    ).catch(() => ({ rows: [] }));
    let row = r.rows?.[0] || null;
    // Effective status: a pending row that qualifies for auto-approval
    // (web device, or tenant mode OFF) is corrected here too, so the
    // status endpoint never reports a stale "pending" for it.
    if (row && row.status === 'pending') {
      const reason = pendingAutoApproveReason({ storedPlatform: row.platform, incomingPlatform: row.platform, settings });
      if (reason) row = await correctPendingDevice(query, row, reason);
    }
    device = mapDeviceRow(row);
  }
  const approvedCount = await countApprovedDesktop(query, dom);
  return { settings, approvedCount, device };
}

// Admin decision on one device. Actions: approve | reject | block | unblock.
// Approve/unblock respect the tenant device limit while approval mode
// is ON (409 DEVICE_LIMIT_REACHED) — raise the limit first if needed.
export async function decideDevice(query, id, action, decidedBy = 'master') {
  const r = await query(`SELECT * FROM saas_devices WHERE id = $1 LIMIT 1`, [id]).catch(() => ({ rows: [] }));
  const row = r.rows?.[0] || null;
  if (!row) return { ok: false, status: 404, error: 'Device not found' };
  const cur = row.status || 'pending';

  let next = null;
  if (action === 'approve') next = 'approved';
  else if (action === 'reject') {
    if (cur === 'blocked') return { ok: false, status: 409, error: 'Device is blocked — unblock it instead of rejecting' };
    next = 'rejected';
  } else if (action === 'block') next = 'blocked';
  // Unblock: a rejected desktop goes back to pending (fresh admin
  // decision); a rejected web device re-approves (web auto-approves).
  else if (action === 'unblock') next = cur === 'rejected' && isDesktopPlatform(row.platform) ? 'pending' : 'approved';
  else return { ok: false, status: 400, error: 'Unknown device action' };

  if (next === cur) return { ok: true, device: mapDeviceRow(row), unchanged: true };

  if (next === 'approved' && isDesktopPlatform(row.platform)) {
    const settings = await resolveDeviceSettings(query, row.domain);
    if (settings.approvalMode) {
      const approved = await countApprovedDesktop(query, row.domain);
      if (approved >= settings.deviceLimit) {
        return {
          ok: false, status: 409, code: 'DEVICE_LIMIT_REACHED',
          error: `Device limit reached (${approved}/${settings.deviceLimit}) for ${row.domain} — raise the tenant device limit first`,
        };
      }
    }
  }

  const upd = await query(
    `UPDATE saas_devices SET status = $2, decided_by = $3, decided_at = now(),
       approved_at = CASE WHEN $2 = 'approved' THEN now() ELSE approved_at END,
       updated_at = now()
     WHERE id = $1 RETURNING *`,
    [id, next, decidedBy]
  );
  return { ok: true, device: mapDeviceRow(upd.rows?.[0] || { ...row, status: next }) };
}

const DEVICE_ERROR_TEXT = {
  DEVICE_PENDING: 'This PC is waiting for admin approval',
  DEVICE_REJECTED: 'This PC was rejected by the admin',
  DEVICE_BLOCKED: 'This PC is blocked by the admin',
  DEVICE_ID_REQUIRED: 'Device ID required for desktop access',
  DEVICE_LIMIT_REACHED: 'Tenant device limit reached',
};

// Sync/data enforcement gate. Runs after tenant auth. Desktop devices
// must be approved; web devices register auto-approved and only a
// blocked/rejected web device is denied. Requests without any device
// identification (legacy clients) pass — enforcement applies to
// clients that identify as desktop, which all MBA desktop shells do.
// Gate errors fail open (same DB backs sync; a gate bug must never
// lock out paying tenants) but are audited.
export function createDeviceGate({ query, audit = null }) {
  return async function deviceGate(req, res, next) {
    try {
      const path = String(req.path || req.url || '');
      if (path.startsWith('/api/devices')) return next();
      if (!req.auth || req.auth.kind === 'master' || req.auth.kind === 'legacy') return next();
      const domain = String(req.tenantDomain || '').toLowerCase();
      if (!domain) return next();

      const platform = normalizePlatform(req.headers?.['x-mba-device-platform'] || req.body?.devicePlatform || '');
      const deviceId = cleanDeviceId(req.headers?.['x-mba-device-id'] || req.body?.deviceId || '');
      const deviceName = req.headers?.['x-mba-device-name'] || req.body?.deviceName || '';
      const productCode = req.headers?.['x-mba-product'] || req.body?.productCode || '';
      const ip = String(req.headers?.['cf-connecting-ip'] || req.headers?.['x-forwarded-for'] || req.ip || '').split(',')[0].trim().slice(0, 64);
      const userAgent = String(req.headers?.['user-agent'] || '').slice(0, 200);

      if (!isDesktopPlatform(platform)) {
        if (deviceId) {
          const reg = await registerDevice(query, { domain, productCode, deviceId, deviceName, platform: 'web', ip, userAgent }).catch(() => null);
          const st = reg?.device?.status;
          if (st === 'blocked' || st === 'rejected') {
            const code = st === 'blocked' ? 'DEVICE_BLOCKED' : 'DEVICE_REJECTED';
            return res.status(403).json({ ok: false, code, error: DEVICE_ERROR_TEXT[code], deviceStatus: st });
          }
          if (reg?.device) req.device = reg.device;
        }
        return next();
      }

      if (!deviceId) {
        return res.status(403).json({ ok: false, code: 'DEVICE_ID_REQUIRED', error: DEVICE_ERROR_TEXT.DEVICE_ID_REQUIRED });
      }
      const reg = await registerDevice(query, { domain, productCode, deviceId, deviceName, platform, ip, userAgent });
      const st = reg?.device?.status || 'pending';
      if (st === 'approved') {
        req.device = reg.device;
        return next();
      }
      const code = st === 'blocked' ? 'DEVICE_BLOCKED' : st === 'rejected' ? 'DEVICE_REJECTED' : 'DEVICE_PENDING';
      return res.status(403).json({ ok: false, code, error: DEVICE_ERROR_TEXT[code], deviceStatus: st });
    } catch (err) {
      if (audit) audit(req, 'device_gate_error', String(req.tenantDomain || ''), { message: String(err?.message || err).slice(0, 200) }).catch(() => {});
      return next();
    }
  };
}

function reqIp(req) {
  return String(req.headers?.['cf-connecting-ip'] || req.headers?.['x-forwarded-for'] || req.ip || '').split(',')[0].trim().slice(0, 64);
}

export function mountDeviceRoutes(app, deps) {
  const { query, resolveAuth, isMasterAuthorized, normalizeTenant, audit = null, deviceLimiter = null } = deps;
  const limiter = deviceLimiter ? [deviceLimiter.middleware] : [];
  // Device routes take the tenant from the credential itself (the
  // desktop shell may not know to send ?tenant= yet). JWT tenant
  // sessions carry their domain; license-key auth falls back to the
  // domain named in body/query/header.
  const deviceTenantAuth = async (req, res, next) => {
    try {
      let r = await resolveAuth(req, '');
      if (!r.ok) {
        const named = normalizeTenant(req.body?.domain || req.query?.domain || req.headers?.['x-tenant-domain'] || '');
        if (named) r = await resolveAuth(req, named);
      }
      if (!r.ok) return res.status(r.status || 401).json({ ok: false, error: r.error || 'Unauthorized' });
      if (r.auth.kind === 'user') return res.status(403).json({ ok: false, error: 'Forbidden: tenant session required' });
      req.auth = r.auth;
      req.tenantDomain = r.auth.domain || '';
      if (!req.tenantDomain) return res.status(400).json({ ok: false, error: 'Tenant domain required' });
      return next();
    } catch {
      return res.status(500).json({ ok: false, error: 'Authorization check failed' });
    }
  };
  const masterOnly = (req, res) => {
    if (!isMasterAuthorized(req)) {
      res.status(401).json({ ok: false, error: 'Unauthorized: Valid Master Secret required' });
      return false;
    }
    return true;
  };

  // Tenant: register this device (desktop shells + web clients).
  app.post('/api/devices/register', ...limiter, deviceTenantAuth, async (req, res) => {
    try {
      const domain = String(req.tenantDomain || '').toLowerCase();
      const deviceId = cleanDeviceId(req.body?.deviceId || req.headers?.['x-mba-device-id']);
      if (!deviceId) return res.status(400).json({ ok: false, error: 'deviceId is required' });
      const reg = await registerDevice(query, {
        domain,
        productCode: req.body?.productCode || req.headers?.['x-mba-product'] || '',
        deviceId,
        deviceName: req.body?.deviceName || req.headers?.['x-mba-device-name'] || '',
        platform: req.body?.platform || req.headers?.['x-mba-device-platform'] || 'web',
        ip: reqIp(req),
        userAgent: String(req.headers?.['user-agent'] || ''),
      });
      if (!reg) return res.status(400).json({ ok: false, error: 'Device registration failed' });
      if (reg.created && audit) {
        audit(req, 'device_registered', domain, { deviceId, platform: reg.device.platform, status: reg.device.status }).catch(() => {});
      }
      return res.json({
        ok: true,
        device: reg.device,
        status: reg.device.status,
        approvalMode: reg.settings.approvalMode,
        deviceLimit: reg.settings.deviceLimit,
        approvedCount: reg.approvedCount,
      });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });

  // Tenant: current device status + tenant limit info.
  app.get('/api/devices/status', deviceTenantAuth, async (req, res) => {
    try {
      const domain = String(req.tenantDomain || '').toLowerCase();
      const deviceId = cleanDeviceId(req.query?.deviceId || req.headers?.['x-mba-device-id']);
      const out = await getDeviceStatus(query, domain, deviceId);
      return res.json({
        ok: true,
        domain,
        approvalMode: out.settings.approvalMode,
        deviceLimit: out.settings.deviceLimit,
        grandfathered: out.settings.grandfathered,
        approvedCount: out.approvedCount,
        device: out.device,
        status: out.device?.status || 'unregistered',
      });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });

  // Admin: list devices (filters: status, domain, product).
  app.get('/api/saas/admin/devices', async (req, res) => {
    if (!masterOnly(req, res)) return;
    try {
      const status = String(req.query?.status || 'pending').toLowerCase();
      if (!['pending', 'approved', 'rejected', 'blocked', 'all'].includes(status)) {
        return res.status(400).json({ ok: false, error: 'status must be pending, approved, rejected, blocked or all' });
      }
      const domain = String(req.query?.domain || '').trim().toLowerCase();
      const product = String(req.query?.product || '').trim().toUpperCase();
      const r = await query(
        `SELECT dv.*, d.client_name
           FROM saas_devices dv
           LEFT JOIN saas_domains d ON d.domain = dv.domain
          WHERE ($1 = 'all' OR dv.status = $1)
            AND ($2 = '' OR dv.domain LIKE '%' || $2 || '%')
            AND ($3 = '' OR dv.product_code = $3)
          ORDER BY dv.last_seen DESC
          LIMIT 300`,
        [status, domain, product]
      );
      const devices = (r.rows || []).map(mapDeviceRow);
      const pending = await query(`SELECT COUNT(*)::int AS n FROM saas_devices WHERE status = 'pending'`).catch(() => ({ rows: [{ n: 0 }] }));
      return res.json({ ok: true, count: devices.length, pendingCount: Number(pending.rows?.[0]?.n) || 0, devices });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });

  for (const action of ['approve', 'reject', 'block', 'unblock']) {
    app.post(`/api/saas/admin/devices/:id/${action}`, async (req, res) => {
      if (!masterOnly(req, res)) return;
      try {
        const id = parseInt(req.params.id, 10);
        if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ ok: false, error: 'Invalid device id' });
        const out = await decideDevice(query, id, action, 'master');
        if (!out.ok) return res.status(out.status || 400).json({ ok: false, code: out.code || '', error: out.error });
        if (audit) audit(req, `device_${action}`, out.device.domain, { deviceRowId: id, deviceId: out.device.deviceId, status: out.device.status }).catch(() => {});
        return res.json({ ok: true, device: out.device });
      } catch (err) {
        return res.status(500).json({ ok: false, error: err.message });
      }
    });
  }

  // Admin: effective device settings for one tenant.
  app.get('/api/saas/admin/device-settings', async (req, res) => {
    if (!masterOnly(req, res)) return;
    try {
      const domain = normalizeTenant(req.query?.domain || '');
      if (!domain) return res.status(400).json({ ok: false, error: 'domain is required' });
      const settings = await resolveDeviceSettings(query, domain);
      const approvedCount = await countApprovedDesktop(query, domain);
      const counts = await query(
        `SELECT status, COUNT(*)::int AS n FROM saas_devices WHERE domain = $1 GROUP BY status`,
        [domain]
      ).catch(() => ({ rows: [] }));
      const byStatus = {};
      for (const row of counts.rows || []) byStatus[row.status] = Number(row.n) || 0;
      const dom = await query(`SELECT client_name, product_code, status FROM saas_domains WHERE domain = $1 LIMIT 1`, [domain]).catch(() => ({ rows: [] }));
      return res.json({
        ok: true,
        domain,
        clientName: dom.rows?.[0]?.client_name || '',
        productCode: dom.rows?.[0]?.product_code || '',
        approvalMode: settings.approvalMode,
        deviceLimit: settings.deviceLimit,
        grandfathered: settings.grandfathered,
        settingsSource: settings.source,
        approvedCount,
        counts: byStatus,
      });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });

  // Admin: set per-tenant approval mode + device limit.
  app.post('/api/saas/admin/device-settings', async (req, res) => {
    if (!masterOnly(req, res)) return;
    try {
      const domain = normalizeTenant(req.body?.domain || '');
      if (!domain) return res.status(400).json({ ok: false, error: 'domain is required' });
      const approvalMode = req.body?.approvalMode === true || req.body?.approvalMode === 'true';
      const deviceLimit = clampLimit(req.body?.deviceLimit);
      await query(
        `INSERT INTO tenant_device_settings (domain, approval_mode, device_limit, updated_by, updated_at)
         VALUES ($1, $2, $3, 'master', now())
         ON CONFLICT (domain) DO UPDATE SET approval_mode = $2, device_limit = $3, updated_by = 'master', updated_at = now()`,
        [domain, approvalMode, deviceLimit]
      );
      if (audit) audit(req, 'device_settings_updated', domain, { approvalMode, deviceLimit }).catch(() => {});
      const settings = await resolveDeviceSettings(query, domain);
      return res.json({ ok: true, domain, approvalMode: settings.approvalMode, deviceLimit: settings.deviceLimit, grandfathered: settings.grandfathered, settingsSource: settings.source });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });
}
