import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import jwt from 'jsonwebtoken';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const TRIAL_HOURS = 72; // Strict 3-day free trial (server UTC)
const DESKTOP_FEATURES_ALL = [
  'all', 'transcribe', 'translate', 'voice_dub', 'recap',
  'voice_clone', 'thumbnail', 'watermark', 'smart_fit', 'export',
];

function b64uEncode(buf) {
  return Buffer.from(buf).toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function resolveCountryFromReq(req) {
  return String(
    req.headers['cf-ipcountry']
    || req.headers['x-vercel-ip-country']
    || req.body?.country
    || 'PK'
  ).trim().toUpperCase().slice(0, 8);
}

function resolveIpFromReq(req) {
  const fwd = String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || req.ip || '').split(',')[0].trim();
  return fwd.slice(0, 64) || '0.0.0.0';
}

export function loadOrCreateEd25519KeyPair(keyDir) {
  if (process.env.MBA_ED25519_PRIVATE_KEY_PEM && process.env.MBA_ED25519_PUBLIC_KEY_PEM) {
    return {
      privateKeyPem: process.env.MBA_ED25519_PRIVATE_KEY_PEM.replace(/\\n/g, '\n'),
      publicKeyPem: process.env.MBA_ED25519_PUBLIC_KEY_PEM.replace(/\\n/g, '\n'),
    };
  }
  const dir = keyDir || path.resolve(__dirname, '..', 'data');
  fs.mkdirSync(dir, { recursive: true });
  const privPath = path.join(dir, 'ed25519_private.pem');
  const pubPath = path.join(dir, 'ed25519_public.pem');

  if (fs.existsSync(privPath) && fs.existsSync(pubPath)) {
    return {
      privateKeyPem: fs.readFileSync(privPath, 'utf8'),
      publicKeyPem: fs.readFileSync(pubPath, 'utf8'),
    };
  }
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  fs.writeFileSync(privPath, privateKey, { mode: 0o600 });
  fs.writeFileSync(pubPath, publicKey, { mode: 0o644 });
  return { privateKeyPem: privateKey, publicKeyPem: publicKey };
}

export function signLicenseCertificate(payloadObj, privateKeyPem) {
  const payloadBytes = Buffer.from(JSON.stringify(payloadObj), 'utf8');
  const sig = crypto.sign(null, payloadBytes, privateKeyPem);
  return `${b64uEncode(payloadBytes)}.${b64uEncode(sig)}`;
}

export function generateFormattedLicenseKey(productCode = 'BADUB') {
  const tagMap = {
    BADUB: 'DUB',
    BACLIP: 'CLIP',
    PHM: 'PHM',
    SCH: 'SCH',
    RES: 'RES',
    SHP: 'SHP',
  };
  const norm = String(productCode || 'BADUB').toUpperCase();
  const tag = tagMap[norm] || norm.slice(0, 4);
  const seg = () => crypto.randomBytes(2).toString('hex').toUpperCase();
  return `MBASH-${tag}-${seg()}-${seg()}-${seg()}-${seg()}`;
}

export async function initDesktopLicensingSchema(query) {
  await query(`
    CREATE TABLE IF NOT EXISTS mba_desktop_machines (
      id serial PRIMARY KEY,
      product_code text NOT NULL DEFAULT 'BADUB',
      hwid_hash text NOT NULL,
      pc_name text DEFAULT '',
      os_info text DEFAULT '',
      app_version text DEFAULT '1.0.0',
      ip_address text DEFAULT '',
      country text DEFAULT 'PK',
      status text NOT NULL DEFAULT 'trial',
      trial_started_at timestamptz,
      trial_expires_at timestamptz,
      trial_used bool NOT NULL DEFAULT false,
      license_key text,
      customer_name text DEFAULT '',
      customer_contact text DEFAULT '',
      first_seen_at timestamptz DEFAULT now(),
      last_seen_at timestamptz DEFAULT now(),
      last_heartbeat_at timestamptz DEFAULT now(),
      UNIQUE(product_code, hwid_hash)
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS mba_desktop_licenses (
      id serial PRIMARY KEY,
      license_key text UNIQUE NOT NULL,
      product_code text NOT NULL DEFAULT 'BADUB',
      customer_name text NOT NULL DEFAULT 'Customer',
      customer_contact text DEFAULT '',
      customer_email text DEFAULT '',
      plan_name text DEFAULT 'Pro Annual',
      max_pcs int NOT NULL DEFAULT 1,
      bound_hwids jsonb NOT NULL DEFAULT '[]'::jsonb,
      status text NOT NULL DEFAULT 'active',
      expires_at timestamptz,
      notes text DEFAULT '',
      created_at timestamptz DEFAULT now(),
      updated_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS mba_payments (
      id serial PRIMARY KEY,
      product_code text NOT NULL DEFAULT 'BADUB',
      customer_name text NOT NULL DEFAULT 'Customer',
      customer_contact text DEFAULT '',
      license_key text DEFAULT '',
      hwid_hash text DEFAULT '',
      amount_usd numeric NOT NULL DEFAULT 0,
      amount_pkr numeric NOT NULL DEFAULT 0,
      payment_method text NOT NULL DEFAULT 'JazzCash',
      status text NOT NULL DEFAULT 'paid',
      notes text DEFAULT '',
      paid_at timestamptz DEFAULT now(),
      created_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS mba_activity_logs (
      id serial PRIMARY KEY,
      product_code text NOT NULL DEFAULT 'BADUB',
      event_type text NOT NULL,
      hwid_hash text DEFAULT '',
      domain text DEFAULT '',
      pc_name text DEFAULT '',
      ip_address text DEFAULT '',
      country text DEFAULT 'PK',
      details jsonb NOT NULL DEFAULT '{}'::jsonb,
      created_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS mba_app_releases (
      id serial PRIMARY KEY,
      product_code text UNIQUE NOT NULL,
      version text NOT NULL DEFAULT '3.0.0',
      download_url text NOT NULL DEFAULT '',
      release_notes text DEFAULT '',
      sha256 text DEFAULT '',
      is_mandatory boolean NOT NULL DEFAULT false,
      published_at timestamptz DEFAULT now(),
      updated_at timestamptz DEFAULT now()
    )
  `);
}

function compareSemver(a, b) {
  const pa = String(a || '0').replace(/^v/i, '').split('.').map((n) => parseInt(n, 10) || 0);
  const pb = String(b || '0').replace(/^v/i, '').split('.').map((n) => parseInt(n, 10) || 0);
  const len = Math.max(pa.length, pb.length, 3);
  for (let i = 0; i < len; i += 1) {
    const va = pa[i] || 0;
    const vb = pb[i] || 0;
    if (va > vb) return 1;
    if (va < vb) return -1;
  }
  return 0;
}

export function mountDesktopAndAdminRoutes(app, deps) {
  const { query, keyDir, jwtSecret } = deps;
  const { privateKeyPem, publicKeyPem } = loadOrCreateEd25519KeyPair(keyDir);
  const resolvedJwtSecret = jwtSecret || process.env.JWT_SECRET || crypto.createHash('sha256').update(privateKeyPem).digest('hex');

  function resolveExpectedAdminSecret() {
    return String(process.env.MBA_ADMIN_SECRET || process.env.OWNER_MASTER_PIN || '').trim();
  }

  function requireAdmin(req, res, next) {
    const authHeader = String(req.headers['authorization'] || '');
    if (authHeader.startsWith('Bearer ')) {
      try {
        const decoded = jwt.verify(authHeader.slice(7).trim(), resolvedJwtSecret);
        if (decoded && decoded.role === 'mba_super_admin') {
          req.admin = decoded;
          return next();
        }
      } catch {
        return res.status(401).json({ ok: false, error: 'Invalid or expired admin token' });
      }
    }
    const secretHeader = String(req.headers['x-mba-admin-secret'] || '').trim();
    const expectedSecret = resolveExpectedAdminSecret();
    if (expectedSecret && secretHeader && secretHeader === expectedSecret) {
      req.admin = { role: 'mba_super_admin', via: 'header_secret' };
      return next();
    }
    return res.status(401).json({ ok: false, error: 'Admin authentication required' });
  }

  async function logActivity({ product = 'BADUB', eventType, hwid = '', domain = '', pcName = '', req = null, details = {} }) {
    try {
      const ip = req ? resolveIpFromReq(req) : '';
      const country = req ? resolveCountryFromReq(req) : 'PK';
      await query(
        `INSERT INTO mba_activity_logs (product_code, event_type, hwid_hash, domain, pc_name, ip_address, country, details)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)`,
        [String(product || 'BADUB').toUpperCase(), eventType, hwid, domain, pcName, ip, country, JSON.stringify(details || {})]
      );
    } catch {
      // telemetry logging must never crash primary response
    }
  }

  async function resolvePendingUpdate(productCode, clientVer) {
    try {
      const r = await query(
        `SELECT * FROM mba_app_releases WHERE product_code = $1 LIMIT 1`,
        [String(productCode || 'BADUB').toUpperCase()]
      );
      if (!r.rows.length) return null;
      const rel = r.rows[0];
      const dl = String(rel.download_url || '').trim();
      if (!dl.startsWith('https://')) return null;
      if (compareSemver(rel.version, clientVer || '0.0.0') > 0) {
        return {
          available: true,
          latest_version: rel.version,
          download_url: dl,
          release_notes: rel.release_notes || '',
          sha256: rel.sha256 || '',
          mandatory: Boolean(rel.is_mandatory),
        };
      }
      return null;
    } catch {
      return null;
    }
  }

  function buildSignedCert({ product, hwid, status, plan, expiresAt, licenseKey = '', trialUsed = true }) {
    const nowSec = Math.floor(Date.now() / 1000);
    const expSec = expiresAt ? Math.floor(new Date(expiresAt).getTime() / 1000) : Math.floor(new Date('2099-12-31T23:59:59Z').getTime() / 1000);
    const refreshAfter = status === 'trial'
      ? Math.min(expSec, nowSec + 86400)
      : Math.min(expSec, nowSec + 7 * 86400);

    const payload = {
      v: 2,
      issuer: 'MBA SoftHub',
      product: String(product || 'BADUB').toUpperCase(),
      hwid: String(hwid || ''),
      status,
      plan,
      features: DESKTOP_FEATURES_ALL,
      trial_used: Boolean(trialUsed),
      license_id: licenseKey ? `${licenseKey.slice(0, 12)}***` : '',
      issued_utc: nowSec,
      server_utc: nowSec,
      refresh_after_utc: refreshAfter,
      expires_utc: expSec,
      nonce: crypto.randomBytes(8).toString('hex'),
    };
    return {
      payload,
      certificate: signLicenseCertificate(payload, privateKeyPem),
    };
  }

  async function evaluateMachineEntitlement(productCode, hwidHash) {
    const mRes = await query(
      `SELECT * FROM mba_desktop_machines WHERE product_code = $1 AND hwid_hash = $2 LIMIT 1`,
      [productCode, hwidHash]
    );
    if (mRes.rows.length === 0) {
      return { allowed: false, code: 'UNREGISTERED', machine: null, license: null };
    }
    const machine = mRes.rows[0];
    if (machine.status === 'banned') {
      return { allowed: false, code: 'MACHINE_BANNED', message: 'This machine has been suspended by MBA SoftHub.', machine, license: null };
    }

    // Check paid license if linked
    if (machine.license_key) {
      const lRes = await query(
        `SELECT * FROM mba_desktop_licenses WHERE license_key = $1 LIMIT 1`,
        [machine.license_key]
      );
      if (lRes.rows.length > 0) {
        const lic = lRes.rows[0];
        const hwids = Array.isArray(lic.bound_hwids) ? lic.bound_hwids : [];
        if (lic.status === 'revoked' || lic.status === 'suspended') {
          return { allowed: false, code: 'LICENSE_REVOKED', message: 'Your license key has been revoked or suspended.', machine, license: lic };
        }
        if (lic.expires_at && new Date(lic.expires_at).getTime() <= Date.now()) {
          return { allowed: false, code: 'LICENSE_EXPIRED', message: 'Your subscription has expired. Please renew on mbasofthub.com.', machine, license: lic };
        }
        if (hwids.length > 0 && !hwids.includes(hwidHash)) {
          return { allowed: false, code: 'HWID_UNBOUND', message: 'This machine was unbound from the license.', machine, license: lic };
        }
        return {
          allowed: true,
          code: 'LICENSE_ACTIVE',
          status: 'active',
          plan: lic.plan_name || 'Pro',
          expiresAt: lic.expires_at,
          licenseKey: lic.license_key,
          machine,
          license: lic,
        };
      }
    }

    // Check strict 3-day server trial
    if (machine.trial_used && machine.trial_expires_at) {
      const expMs = new Date(machine.trial_expires_at).getTime();
      if (expMs > Date.now() && machine.status === 'trial') {
        return {
          allowed: true,
          code: 'TRIAL_ACTIVE',
          status: 'trial',
          plan: '3-Day Free Trial',
          expiresAt: machine.trial_expires_at,
          machine,
          license: null,
        };
      }
      await query(
        `UPDATE mba_desktop_machines SET status = 'expired' WHERE id = $1 AND status = 'trial'`,
        [machine.id]
      ).catch(() => {});
      return {
        allowed: false,
        code: 'TRIAL_EXPIRED',
        message: 'Your 3-day free trial on this PC has ended. Enter a license key from mbasofthub.com to continue.',
        machine,
        license: null,
      };
    }

    return { allowed: false, code: 'TRIAL_REQUIRED', message: 'Start your 3-day free trial or activate a license key.', machine, license: null };
  }

  // ------------------------------------------------------------------
  // 1. DESKTOP PUBLIC & ENTITLEMENT ROUTES (/api/v2/desktop/*)
  // ------------------------------------------------------------------
  app.get('/api/v2/desktop/public-key', (_req, res) => {
    res.json({ ok: true, algorithm: 'Ed25519', public_key_pem: publicKeyPem });
  });

  app.get('/api/v2/desktop/latest', async (req, res) => {
    try {
      const product = String(req.query.product || 'BADUB').toUpperCase();
      const r = await query(`SELECT product_code, version, download_url, release_notes, sha256, is_mandatory, published_at FROM mba_app_releases WHERE product_code = $1 LIMIT 1`, [product]);
      const row = r.rows[0] || null;
      return res.json({
        ok: true,
        release: row ? {
          product_code: row.product_code,
          version: row.version,
          download_url: row.download_url,
          release_notes: row.release_notes || '',
          sha256: row.sha256 || '',
          mandatory: Boolean(row.is_mandatory),
          published_at: row.published_at,
        } : null,
      });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });

  app.post('/api/v2/telemetry/download', async (req, res) => {
    const product = String(req.body?.product || 'BADUB').toUpperCase();
    await logActivity({ product, eventType: 'download_click', req, details: { source: req.body?.source || 'website' } });
    res.json({ ok: true });
  });

  app.post('/api/v2/desktop/trial/start', async (req, res) => {
    try {
      const productCode = String(req.body?.product || 'BADUB').toUpperCase();
      const hwidHash = String(req.body?.hwid || '').trim().toUpperCase();
      const pcName = String(req.body?.pc_name || '').trim().slice(0, 120);
      const osInfo = String(req.body?.os_info || '').trim().slice(0, 120);
      const appVer = String(req.body?.app_version || '1.0.0').trim().slice(0, 32);
      const ip = resolveIpFromReq(req);
      const country = resolveCountryFromReq(req);

      if (!hwidHash || hwidHash.length < 16) {
        return res.status(400).json({ ok: false, allowed: false, code: 'INVALID_HWID', message: 'Valid Hardware ID required.' });
      }

      const existing = await query(
        `SELECT * FROM mba_desktop_machines WHERE product_code = $1 AND hwid_hash = $2 LIMIT 1`,
        [productCode, hwidHash]
      );

      if (existing.rows.length > 0) {
        await query(
          `UPDATE mba_desktop_machines SET pc_name = COALESCE(NULLIF($3, ''), pc_name), os_info = COALESCE(NULLIF($4, ''), os_info),
           app_version = $5, ip_address = $6, country = $7, last_seen_at = now(), last_heartbeat_at = now()
           WHERE product_code = $1 AND hwid_hash = $2`,
          [productCode, hwidHash, pcName, osInfo, appVer, ip, country]
        );
        const ent = await evaluateMachineEntitlement(productCode, hwidHash);
        if (!ent.allowed) {
          await logActivity({ product: productCode, eventType: 'trial_blocked', hwid: hwidHash, pcName, req, details: { code: ent.code } });
          return res.status(403).json({ ok: false, allowed: false, code: ent.code === 'TRIAL_EXPIRED' ? 'TRIAL_ALREADY_USED' : ent.code, message: ent.message });
        }
        const cert = buildSignedCert({ product: productCode, hwid: hwidHash, status: ent.status, plan: ent.plan, expiresAt: ent.expiresAt, licenseKey: ent.licenseKey || '', trialUsed: true });
        const pendingUpdate = await resolvePendingUpdate(productCode, appVer);
        return res.json({ ok: true, allowed: true, code: ent.code, ...cert, server_utc: cert.payload.server_utc, update: pendingUpdate });
      }

      const trialStart = new Date();
      const trialExpires = new Date(trialStart.getTime() + TRIAL_HOURS * 3600 * 1000);
      await query(
        `INSERT INTO mba_desktop_machines
          (product_code, hwid_hash, pc_name, os_info, app_version, ip_address, country, status, trial_started_at, trial_expires_at, trial_used)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'trial', $8, $9, true)`,
        [productCode, hwidHash, pcName, osInfo, appVer, ip, country, trialStart.toISOString(), trialExpires.toISOString()]
      );

      await logActivity({ product: productCode, eventType: 'app_opened', hwid: hwidHash, pcName, req });
      await logActivity({ product: productCode, eventType: 'trial_started', hwid: hwidHash, pcName, req, details: { hours: TRIAL_HOURS } });

      const cert = buildSignedCert({
        product: productCode,
        hwid: hwidHash,
        status: 'trial',
        plan: '3-Day Free Trial',
        expiresAt: trialExpires.toISOString(),
        trialUsed: true,
      });
      const pendingUpdate = await resolvePendingUpdate(productCode, appVer);
      return res.json({
        ok: true,
        allowed: true,
        code: 'TRIAL_STARTED',
        message: '3-Day Full-Feature Free Trial activated for this PC.',
        ...cert,
        server_utc: cert.payload.server_utc,
        update: pendingUpdate,
      });
    } catch (err) {
      return res.status(500).json({ ok: false, allowed: false, code: 'SERVER_ERROR', message: err.message });
    }
  });

  app.post('/api/v2/desktop/activate', async (req, res) => {
    try {
      const productCode = String(req.body?.product || 'BADUB').toUpperCase();
      const hwidHash = String(req.body?.hwid || '').trim().toUpperCase();
      const licenseKey = String(req.body?.license_key || '').trim().toUpperCase();
      const pcName = String(req.body?.pc_name || '').trim().slice(0, 120);
      const osInfo = String(req.body?.os_info || '').trim().slice(0, 120);
      const appVer = String(req.body?.app_version || '1.0.0').trim().slice(0, 32);
      const ip = resolveIpFromReq(req);
      const country = resolveCountryFromReq(req);

      if (!hwidHash || hwidHash.length < 16 || !licenseKey) {
        return res.status(400).json({ ok: false, allowed: false, code: 'INVALID_REQUEST', message: 'Hardware ID and License Key are required.' });
      }

      const lRes = await query(`SELECT * FROM mba_desktop_licenses WHERE license_key = $1 LIMIT 1`, [licenseKey]);
      if (lRes.rows.length === 0) {
        return res.status(404).json({ ok: false, allowed: false, code: 'INVALID_KEY', message: 'License key not found.' });
      }
      const lic = lRes.rows[0];
      if (lic.product_code !== 'ALL' && lic.product_code !== productCode) {
        return res.status(403).json({ ok: false, allowed: false, code: 'PRODUCT_MISMATCH', message: `This key is for ${lic.product_code}, not ${productCode}.` });
      }
      if (lic.status !== 'active') {
        return res.status(403).json({ ok: false, allowed: false, code: 'LICENSE_REVOKED', message: `License status is ${lic.status}.` });
      }
      if (lic.expires_at && new Date(lic.expires_at).getTime() <= Date.now()) {
        return res.status(403).json({ ok: false, allowed: false, code: 'LICENSE_EXPIRED', message: 'License key has expired.' });
      }

      const hwids = Array.isArray(lic.bound_hwids) ? [...lic.bound_hwids] : [];
      if (!hwids.includes(hwidHash)) {
        if (hwids.length >= (lic.max_pcs || 1)) {
          await logActivity({ product: productCode, eventType: 'license_hwid_mismatch', hwid: hwidHash, pcName, req, details: { license_key: licenseKey } });
          return res.status(403).json({
            ok: false,
            allowed: false,
            code: 'HWID_LIMIT_REACHED',
            message: `License is already bound to ${hwids.length}/${lic.max_pcs || 1} PC(s). Contact MBA SoftHub to transfer device.`,
          });
        }
        hwids.push(hwidHash);
        await query(
          `UPDATE mba_desktop_licenses SET bound_hwids = $1::jsonb, updated_at = now() WHERE id = $2`,
          [JSON.stringify(hwids), lic.id]
        );
      }

      await query(
        `INSERT INTO mba_desktop_machines
          (product_code, hwid_hash, pc_name, os_info, app_version, ip_address, country, status, trial_used, license_key, customer_name, customer_contact, last_seen_at, last_heartbeat_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', true, $8, $9, $10, now(), now())
         ON CONFLICT (product_code, hwid_hash) DO UPDATE SET
           pc_name = COALESCE(NULLIF($3, ''), mba_desktop_machines.pc_name),
           os_info = COALESCE(NULLIF($4, ''), mba_desktop_machines.os_info),
           app_version = $5,
           ip_address = $6,
           country = $7,
           status = 'active',
           trial_used = true,
           license_key = $8,
           customer_name = COALESCE(NULLIF($9, ''), mba_desktop_machines.customer_name),
           customer_contact = COALESCE(NULLIF($10, ''), mba_desktop_machines.customer_contact),
           last_seen_at = now(),
           last_heartbeat_at = now()`,
        [productCode, hwidHash, pcName, osInfo, appVer, ip, country, licenseKey, lic.customer_name || '', lic.customer_contact || '']
      );

      await logActivity({ product: productCode, eventType: 'license_activated', hwid: hwidHash, pcName, req, details: { plan: lic.plan_name } });
      const cert = buildSignedCert({
        product: productCode,
        hwid: hwidHash,
        status: 'active',
        plan: lic.plan_name || 'Pro',
        expiresAt: lic.expires_at,
        licenseKey,
        trialUsed: true,
      });
      const pendingUpdate = await resolvePendingUpdate(productCode, appVer);
      return res.json({
        ok: true,
        allowed: true,
        code: 'LICENSE_ACTIVE',
        message: `Activated ${lic.plan_name} on this hardware PC.`,
        ...cert,
        server_utc: cert.payload.server_utc,
        update: pendingUpdate,
      });
    } catch (err) {
      return res.status(500).json({ ok: false, allowed: false, code: 'SERVER_ERROR', message: err.message });
    }
  });

  app.post(['/api/v2/desktop/status', '/api/v2/desktop/heartbeat'], async (req, res) => {
    try {
      const productCode = String(req.body?.product || 'BADUB').toUpperCase();
      const hwidHash = String(req.body?.hwid || '').trim().toUpperCase();
      const appVer = String(req.body?.app_version || '1.0.0').trim().slice(0, 32);
      const pcName = String(req.body?.pc_name || '').trim().slice(0, 120);
      const ip = resolveIpFromReq(req);
      const country = resolveCountryFromReq(req);

      if (!hwidHash || hwidHash.length < 16) {
        return res.status(400).json({ ok: false, allowed: false, code: 'INVALID_HWID', message: 'Valid Hardware ID required.' });
      }

      await query(
        `UPDATE mba_desktop_machines SET app_version = $3, pc_name = COALESCE(NULLIF($4, ''), pc_name),
         ip_address = $5, country = $6, last_seen_at = now(), last_heartbeat_at = now()
         WHERE product_code = $1 AND hwid_hash = $2`,
        [productCode, hwidHash, appVer, pcName, ip, country]
      ).catch(() => {});

      const ent = await evaluateMachineEntitlement(productCode, hwidHash);
      if (!ent.allowed) {
        return res.status(403).json({
          ok: false,
          allowed: false,
          code: ent.code,
          message: ent.message || 'License verification required.',
          server_utc: Math.floor(Date.now() / 1000),
        });
      }

      const cert = buildSignedCert({
        product: productCode,
        hwid: hwidHash,
        status: ent.status,
        plan: ent.plan,
        expiresAt: ent.expiresAt,
        licenseKey: ent.licenseKey || '',
        trialUsed: true,
      });
      const pendingUpdate = await resolvePendingUpdate(productCode, appVer);
      return res.json({ ok: true, allowed: true, code: ent.code, ...cert, server_utc: cert.payload.server_utc, update: pendingUpdate });
    } catch (err) {
      return res.status(500).json({ ok: false, allowed: false, code: 'SERVER_ERROR', message: err.message });
    }
  });

  // ------------------------------------------------------------------
  // 2. ADMIN AUTH & LIVE SAAS DASHBOARD APIS (/api/v2/admin/*)
  // ------------------------------------------------------------------
  app.post('/api/v2/admin/login', (req, res) => {
    const secret = String(req.body?.secret || '').trim();
    const expected = resolveExpectedAdminSecret();
    if (!expected) {
      return res.status(503).json({ ok: false, error: 'MBA_ADMIN_SECRET is not configured on backend server.' });
    }
    if (!secret || secret !== expected) {
      return res.status(401).json({ ok: false, error: 'Invalid Master Admin credentials.' });
    }
    const token = jwt.sign({ role: 'mba_super_admin' }, resolvedJwtSecret, { expiresIn: '24h' });
    return res.json({ ok: true, token, brand: 'MBA SoftHub' });
  });

  app.get('/api/v2/admin/dashboard/overview', requireAdmin, async (req, res) => {
    try {
      const product = String(req.query.product || 'ALL').toUpperCase();
      const days = Math.min(365, Math.max(1, parseInt(String(req.query.days || '30'), 10) || 30));
      const prodFilter = product === 'ALL' ? null : product;

      const machRes = await query(
        prodFilter
          ? `SELECT * FROM mba_desktop_machines WHERE product_code = $1`
          : `SELECT * FROM mba_desktop_machines`,
        prodFilter ? [prodFilter] : []
      );
      const licRes = await query(
        prodFilter
          ? `SELECT * FROM mba_desktop_licenses WHERE product_code = $1 ORDER BY created_at DESC`
          : `SELECT * FROM mba_desktop_licenses ORDER BY created_at DESC`,
        prodFilter ? [prodFilter] : []
      );
      const saasRes = await query(
        prodFilter && ['PHM', 'SCH', 'RES', 'SHP'].includes(prodFilter)
          ? `SELECT * FROM saas_domains WHERE product_code = $1`
          : (prodFilter ? `SELECT * FROM saas_domains WHERE false` : `SELECT * FROM saas_domains`),
        prodFilter && ['PHM', 'SCH', 'RES', 'SHP'].includes(prodFilter) ? [prodFilter] : []
      );
      const payRes = await query(
        prodFilter
          ? `SELECT * FROM mba_payments WHERE product_code = $1 AND status = 'paid' ORDER BY paid_at DESC`
          : `SELECT * FROM mba_payments WHERE status = 'paid' ORDER BY paid_at DESC`,
        prodFilter ? [prodFilter] : []
      );
      const actRes = await query(
        prodFilter
          ? `SELECT * FROM mba_activity_logs WHERE product_code = $1 ORDER BY created_at DESC LIMIT 40`
          : `SELECT * FROM mba_activity_logs ORDER BY created_at DESC LIMIT 40`,
        prodFilter ? [prodFilter] : []
      );

      const nowMs = Date.now();
      const fifteenMinAgo = nowMs - 15 * 60 * 1000;
      const monthStart = new Date();
      monthStart.setUTCDate(1);
      monthStart.setUTCHours(0, 0, 0, 0);

      const machines = machRes.rows;
      const licenses = licRes.rows;
      const saasRows = saasRes.rows;

      const activeDesktopLicenses = licenses.filter(
        (l) => l.status === 'active' && (!l.expires_at || new Date(l.expires_at).getTime() > nowMs)
      ).length;
      const activeSaas = saasRows.filter(
        (s) => s.status === 'active' && (!s.expires_at || new Date(s.expires_at).getTime() > nowMs)
      ).length;
      const trialsRunningDesktop = machines.filter(
        (m) => m.status === 'trial' && m.trial_expires_at && new Date(m.trial_expires_at).getTime() > nowMs
      ).length;
      const trialsRunningSaas = saasRows.filter(
        (s) => s.status === 'trial' && s.expires_at && new Date(s.expires_at).getTime() > nowMs
      ).length;
      const onlineNow = machines.filter(
        (m) => m.last_heartbeat_at && new Date(m.last_heartbeat_at).getTime() >= fifteenMinAgo
      ).length;

      const becamePaid = machines.filter((m) => m.status === 'active' && m.license_key).length;
      const endedNotPaid = machines.filter(
        (m) => m.trial_used && !m.license_key && m.trial_expires_at && new Date(m.trial_expires_at).getTime() <= nowMs
      ).length;
      const convDenom = becamePaid + endedNotPaid;
      const conversionPct = convDenom > 0 ? Math.round((becamePaid / convDenom) * 100) : 0;

      let revMonthUsd = 0;
      let revAllUsd = 0;
      const seriesMap = new Map();
      for (const p of payRes.rows) {
        const amt = Number(p.amount_usd || 0);
        revAllUsd += amt;
        const pMs = new Date(p.paid_at || p.created_at).getTime();
        if (pMs >= monthStart.getTime()) revMonthUsd += amt;
        if (pMs >= nowMs - days * 86400 * 1000) {
          const dayKey = new Date(pMs).toISOString().slice(0, 10);
          seriesMap.set(dayKey, (seriesMap.get(dayKey) || 0) + amt);
        }
      }

      const revenueSeries = [];
      for (let i = days - 1; i >= 0; i--) {
        const dKey = new Date(nowMs - i * 86400 * 1000).toISOString().slice(0, 10);
        revenueSeries.push({ date: dKey, amount_usd: Number((seriesMap.get(dKey) || 0).toFixed(2)) });
      }

      const sevenDaysMs = nowMs + 7 * 86400 * 1000;
      const expiringSoon = licenses
        .filter((l) => l.status === 'active' && l.expires_at && new Date(l.expires_at).getTime() > nowMs && new Date(l.expires_at).getTime() <= sevenDaysMs)
        .slice(0, 15);

      return res.json({
        ok: true,
        kpis: {
          active_licenses: activeDesktopLicenses + activeSaas,
          revenue_this_month_usd: Number(revMonthUsd.toFixed(2)),
          revenue_all_time_usd: Number(revAllUsd.toFixed(2)),
          trials_running: trialsRunningDesktop + trialsRunningSaas,
          total_pcs: machines.length,
          total_saas_portals: saasRows.length,
          online_now: onlineNow,
        },
        trial_conversion: {
          became_paid: becamePaid,
          trial_ended_not_paid: endedNotPaid,
          conversion_pct: conversionPct,
        },
        revenue_series: revenueSeries,
        expiring_soon: expiringSoon,
        live_activity: actRes.rows,
      });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });

  app.get('/api/v2/admin/dashboard/payments', requireAdmin, async (req, res) => {
    try {
      const product = String(req.query.product || 'ALL').toUpperCase();
      const days = Math.min(365, Math.max(1, parseInt(String(req.query.days || '30'), 10) || 30));
      const prodFilter = product === 'ALL' ? null : product;
      const nowMs = Date.now();
      const cutoff = new Date(nowMs - days * 86400 * 1000).toISOString();

      const payRes = await query(
        prodFilter
          ? `SELECT * FROM mba_payments WHERE product_code = $1 AND paid_at >= $2 ORDER BY paid_at DESC`
          : `SELECT * FROM mba_payments WHERE paid_at >= $1 ORDER BY paid_at DESC`,
        prodFilter ? [prodFilter, cutoff] : [cutoff]
      );
      const actCountRes = await query(
        prodFilter
          ? `SELECT event_type, COUNT(*)::int AS cnt FROM mba_activity_logs WHERE product_code = $1 GROUP BY event_type`
          : `SELECT event_type, COUNT(*)::int AS cnt FROM mba_activity_logs GROUP BY event_type`,
        prodFilter ? [prodFilter] : []
      );
      const machRes = await query(
        prodFilter
          ? `SELECT * FROM mba_desktop_machines WHERE product_code = $1`
          : `SELECT * FROM mba_desktop_machines`,
        prodFilter ? [prodFilter] : []
      );

      const evMap = Object.fromEntries(actCountRes.rows.map((r) => [r.event_type, r.cnt]));
      const machines = machRes.rows;
      const paidMachines = machines.filter((m) => m.status === 'active' && m.license_key).length;
      const endedTrials = machines.filter((m) => m.trial_used && m.trial_expires_at && new Date(m.trial_expires_at).getTime() <= nowMs).length;

      let totalUsd = 0;
      const byMethod = {};
      for (const p of payRes.rows) {
        if (p.status !== 'paid') continue;
        const amt = Number(p.amount_usd || 0);
        totalUsd += amt;
        const meth = p.payment_method || 'Other';
        byMethod[meth] = (byMethod[meth] || 0) + amt;
      }

      return res.json({
        ok: true,
        summary: {
          revenue_usd: Number(totalUsd.toFixed(2)),
          licenses_sold: payRes.rows.filter((p) => p.status === 'paid').length,
          new_pcs: machines.length,
          trial_to_paid_pct: (paidMachines + endedTrials) > 0 ? Math.round((paidMachines / Math.max(1, machines.length)) * 100) : 0,
          avg_per_day_usd: Number((totalUsd / days).toFixed(2)),
        },
        funnel: {
          website_downloads: evMap.download_click || machines.length,
          opened_app: machines.length,
          trial_started: machines.filter((m) => m.trial_used).length,
          trial_ended: endedTrials,
          paid: paidMachines || payRes.rows.length,
        },
        payment_methods: Object.entries(byMethod).map(([method, amount_usd]) => ({ method, amount_usd: Number(amount_usd.toFixed(2)) })),
        payments: payRes.rows,
      });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });

  app.get('/api/v2/admin/machines', requireAdmin, async (req, res) => {
    try {
      const product = String(req.query.product || 'ALL').toUpperCase();
      const search = String(req.query.q || '').trim().toLowerCase();
      const mRes = await query(
        product === 'ALL'
          ? `SELECT * FROM mba_desktop_machines ORDER BY last_seen_at DESC`
          : `SELECT * FROM mba_desktop_machines WHERE product_code = $1 ORDER BY last_seen_at DESC`,
        product === 'ALL' ? [] : [product]
      );
      const lRes = await query(
        product === 'ALL'
          ? `SELECT * FROM mba_desktop_licenses ORDER BY created_at DESC`
          : `SELECT * FROM mba_desktop_licenses WHERE product_code = $1 ORDER BY created_at DESC`,
        product === 'ALL' ? [] : [product]
      );
      const sRes = await query(`SELECT * FROM saas_domains ORDER BY updated_at DESC`).catch(() => ({ rows: [] }));

      const filterFn = (row) => {
        if (!search) return true;
        return JSON.stringify(row).toLowerCase().includes(search);
      };

      res.json({
        ok: true,
        machines: mRes.rows.filter(filterFn),
        licenses: lRes.rows.filter(filterFn),
        saas_domains: sRes.rows.filter(filterFn),
      });
    } catch (err) {
      res.status(500).json({ ok: false, error: err.message });
    }
  });

  app.post('/api/v2/admin/licenses/issue', requireAdmin, async (req, res) => {
    try {
      const {
        product_code = 'BADUB',
        customer_name = 'Customer',
        customer_contact = '',
        customer_email = '',
        plan_name = 'Pro Annual',
        duration_days = 365,
        max_pcs = 1,
        bind_hwid = '',
        amount_usd = 0,
        amount_pkr = 0,
        payment_method = 'JazzCash',
        notes = '',
      } = req.body || {};

      const prod = String(product_code || 'BADUB').toUpperCase();
      const key = generateFormattedLicenseKey(prod);
      const isLifetime = Number(duration_days) >= 36000;
      const exp = isLifetime
        ? new Date('2099-12-31T23:59:59Z')
        : new Date(Date.now() + Math.max(1, Number(duration_days) || 30) * 86400 * 1000);
      const hwids = bind_hwid ? [String(bind_hwid).trim().toUpperCase()] : [];

      const ins = await query(
        `INSERT INTO mba_desktop_licenses
          (license_key, product_code, customer_name, customer_contact, customer_email, plan_name, max_pcs, bound_hwids, status, expires_at, notes)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, 'active', $9, $10) RETURNING *`,
        [key, prod, customer_name, customer_contact, customer_email, plan_name, Math.max(1, Number(max_pcs) || 1), JSON.stringify(hwids), exp.toISOString(), notes]
      );

      if (hwids.length > 0) {
        await query(
          `INSERT INTO mba_desktop_machines (product_code, hwid_hash, status, trial_used, license_key, customer_name, customer_contact)
           VALUES ($1, $2, 'active', true, $3, $4, $5)
           ON CONFLICT (product_code, hwid_hash) DO UPDATE SET
             status = 'active', license_key = $3, customer_name = COALESCE(NULLIF($4, ''), mba_desktop_machines.customer_name)`,
          [prod, hwids[0], key, customer_name, customer_contact]
        );
      }

      if (Number(amount_usd) > 0 || Number(amount_pkr) > 0) {
        await query(
          `INSERT INTO mba_payments (product_code, customer_name, customer_contact, license_key, hwid_hash, amount_usd, amount_pkr, payment_method, status, notes)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'paid', $9)`,
          [prod, customer_name, customer_contact, key, hwids[0] || '', Number(amount_usd) || 0, Number(amount_pkr) || 0, payment_method, notes]
        );
        await logActivity({ product: prod, eventType: 'payment_recorded', hwid: hwids[0] || '', req, details: { amount_usd, payment_method, license_key: key } });
      }

      await logActivity({ product: prod, eventType: 'admin_issue', hwid: hwids[0] || '', req, details: { license_key: key, plan_name } });
      res.json({ ok: true, license: ins.rows[0] });
    } catch (err) {
      res.status(500).json({ ok: false, error: err.message });
    }
  });

  app.post('/api/v2/admin/machines/action', requireAdmin, async (req, res) => {
    try {
      const { action, product_code = 'BADUB', hwid_hash, license_key, extend_days = 30 } = req.body || {};
      const prod = String(product_code || 'BADUB').toUpperCase();

      if (action === 'ban_machine' && hwid_hash) {
        await query(`UPDATE mba_desktop_machines SET status = 'banned' WHERE product_code = $1 AND hwid_hash = $2`, [prod, hwid_hash.toUpperCase()]);
        await logActivity({ product: prod, eventType: 'admin_revoke', hwid: hwid_hash, req, details: { action } });
        return res.json({ ok: true, message: 'Machine suspended.' });
      }
      if (action === 'unban_machine' && hwid_hash) {
        await query(`UPDATE mba_desktop_machines SET status = 'active' WHERE product_code = $1 AND hwid_hash = $2`, [prod, hwid_hash.toUpperCase()]);
        return res.json({ ok: true, message: 'Machine restored.' });
      }
      if (action === 'revoke_license' && license_key) {
        await query(`UPDATE mba_desktop_licenses SET status = 'revoked', updated_at = now() WHERE license_key = $1`, [license_key]);
        await logActivity({ product: prod, eventType: 'admin_revoke', req, details: { license_key } });
        return res.json({ ok: true, message: 'License revoked globally.' });
      }
      if (action === 'activate_license' && license_key) {
        await query(`UPDATE mba_desktop_licenses SET status = 'active', updated_at = now() WHERE license_key = $1`, [license_key]);
        return res.json({ ok: true, message: 'License restored active.' });
      }
      if (action === 'unbind_hwid' && license_key) {
        await query(`UPDATE mba_desktop_licenses SET bound_hwids = '[]'::jsonb, updated_at = now() WHERE license_key = $1`, [license_key]);
        await query(`UPDATE mba_desktop_machines SET license_key = NULL, status = 'expired' WHERE license_key = $1`, [license_key]);
        return res.json({ ok: true, message: 'Bound PC slot cleared for transfer.' });
      }
      if (action === 'extend_license' && license_key) {
        const addDays = Math.max(1, Number(extend_days) || 30);
        await query(
          `UPDATE mba_desktop_licenses
           SET status = 'active',
               expires_at = GREATEST(COALESCE(expires_at, now()), now()) + ($2 || ' days')::interval,
               updated_at = now()
           WHERE license_key = $1`,
          [license_key, String(addDays)]
        );
        return res.json({ ok: true, message: `Extended license by ${addDays} day(s).` });
      }
      return res.status(400).json({ ok: false, error: 'Unsupported action or missing identifiers.' });
    } catch (err) {
      res.status(500).json({ ok: false, error: err.message });
    }
  });

  app.get('/api/v2/admin/releases', requireAdmin, async (_req, res) => {
    try {
      const r = await query(`SELECT * FROM mba_app_releases ORDER BY product_code ASC`);
      res.json({ ok: true, releases: r.rows });
    } catch (err) {
      res.status(500).json({ ok: false, error: err.message });
    }
  });

  app.post('/api/v2/admin/releases/publish', requireAdmin, async (req, res) => {
    try {
      const { product_code = 'BADUB', version = '', download_url = '', release_notes = '', sha256 = '', is_mandatory = false } = req.body || {};
      const prod = String(product_code || 'BADUB').trim().toUpperCase();
      const ver = String(version || '').trim().replace(/^v/i, '').slice(0, 32);
      const dl = String(download_url || '').trim();
      if (!ver || !dl.startsWith('https://')) {
        return res.status(400).json({ ok: false, error: 'Valid version (e.g. 3.0.1) and https:// download_url are required.' });
      }
      const r = await query(
        `INSERT INTO mba_app_releases (product_code, version, download_url, release_notes, sha256, is_mandatory, published_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, now(), now())
         ON CONFLICT (product_code) DO UPDATE SET
           version = $2,
           download_url = $3,
           release_notes = $4,
           sha256 = $5,
           is_mandatory = $6,
           published_at = now(),
           updated_at = now()
         RETURNING *`,
        [prod, ver, dl, String(release_notes || ''), String(sha256 || '').trim().toLowerCase(), Boolean(is_mandatory)]
      );
      await logActivity({ product: prod, eventType: 'release_published', req, details: { version: ver, mandatory: Boolean(is_mandatory) } });
      return res.json({ ok: true, release: r.rows[0] });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });
}
