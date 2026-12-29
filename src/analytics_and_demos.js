import crypto from 'crypto';
import jwt from 'jsonwebtoken';
import { createRateLimiter, decideSlugAction, buildSaasLicenseKey, hashTenantSecret, isEquivalentTenantDomain, tenantDomainSlug } from './auth.js';
import { cleanHardwareId, checkHardwareTrial, recordHardwareTrial } from './hardware.js';

const VISITOR_GEO_CACHE = new Map();

export function parseUserAgent(uaRaw = '') {
  const ua = String(uaRaw || '');
  const low = ua.toLowerCase();

  let deviceType = 'Desktop';
  if (/bot|crawl|spider|slurp|headless|lighthouse/i.test(low)) deviceType = 'Bot';
  else if (/ipad|tablet|playbook|silk|(android(?!.*mobile))/i.test(low)) deviceType = 'Tablet';
  else if (/mobi|iphone|ipod|android.*mobile|windows phone|blackberry/i.test(low)) deviceType = 'Mobile';

  let os = 'Other';
  if (/windows nt/i.test(ua)) os = 'Windows';
  else if (/android/i.test(ua)) os = 'Android';
  else if (/iphone|ipad|ipod/i.test(ua)) os = 'iOS';
  else if (/mac os x|macintosh/i.test(ua)) os = 'macOS';
  else if (/linux/i.test(ua)) os = 'Linux';

  let browser = 'Other';
  if (/edg\//i.test(ua)) browser = 'Edge';
  else if (/opr\/|opera/i.test(ua)) browser = 'Opera';
  else if (/chrome|crios/i.test(ua) && !/edg|opr/i.test(ua)) browser = 'Chrome';
  else if (/firefox|fxios/i.test(ua)) browser = 'Firefox';
  else if (/safari/i.test(ua) && !/chrome|crios/i.test(ua)) browser = 'Safari';

  return { deviceType, os, browser };
}

function isPublicIpAddr(ip) {
  if (!ip) return false;
  if (ip === '::1' || ip === '127.0.0.1' || ip === '0.0.0.0') return false;
  if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|fe80:|fc00:|fd00:)/i.test(ip)) return false;
  return true;
}

export async function resolveVisitorGeo(ipAddr, req) {
  const hdrCountry = String(req.headers['cf-ipcountry'] || req.headers['x-vercel-ip-country'] || '').trim().toUpperCase().slice(0, 8);
  const hdrCity = String(req.headers['cf-ipcity'] || req.headers['x-vercel-ip-city'] || '').trim().slice(0, 64);
  const hdrRegion = String(req.headers['cf-region'] || req.headers['x-vercel-ip-country-region'] || '').trim().slice(0, 64);
  const hdrLat = Number(req.headers['cf-iplatitude'] || req.headers['x-vercel-ip-latitude']);
  const hdrLon = Number(req.headers['cf-iplongitude'] || req.headers['x-vercel-ip-longitude']);
  const hdrTz = String(req.headers['cf-timezone'] || req.headers['x-vercel-ip-timezone'] || '').trim().slice(0, 64);

  if (hdrCity && hdrCountry && Number.isFinite(hdrLat) && Number.isFinite(hdrLon)) {
    return { country: hdrCountry, region: hdrRegion, city: hdrCity, latitude: hdrLat, longitude: hdrLon, timezone: hdrTz, isp: '' };
  }

  const cached = ipAddr ? VISITOR_GEO_CACHE.get(ipAddr) : null;
  if (cached && Date.now() - cached.ts < 24 * 3600 * 1000) {
    return {
      country: hdrCountry || cached.country || 'PK',
      region: hdrRegion || cached.region || '',
      city: hdrCity || cached.city || '',
      latitude: Number.isFinite(hdrLat) ? hdrLat : cached.latitude,
      longitude: Number.isFinite(hdrLon) ? hdrLon : cached.longitude,
      timezone: hdrTz || cached.timezone || '',
      isp: cached.isp || '',
    };
  }

  let out = {
    country: hdrCountry || 'PK',
    region: hdrRegion || '',
    city: hdrCity || '',
    latitude: Number.isFinite(hdrLat) ? hdrLat : null,
    longitude: Number.isFinite(hdrLon) ? hdrLon : null,
    timezone: hdrTz || '',
    isp: '',
  };

  if (isPublicIpAddr(ipAddr)) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1400);
    try {
      const geoRes = await fetch(`https://ipwho.is/${encodeURIComponent(ipAddr)}`, { signal: controller.signal });
      if (geoRes.ok) {
        const g = await geoRes.json();
        if (g && g.success !== false) {
          out = {
            country: String(g.country_code || out.country || 'PK').toUpperCase().slice(0, 8),
            region: String(g.region || out.region || '').slice(0, 64),
            city: String(g.city || out.city || '').slice(0, 64),
            latitude: Number.isFinite(Number(g.latitude)) ? Number(g.latitude) : out.latitude,
            longitude: Number.isFinite(Number(g.longitude)) ? Number(g.longitude) : out.longitude,
            timezone: String(g.timezone?.id || out.timezone || '').slice(0, 64),
            isp: String(g.connection?.isp || g.connection?.org || '').slice(0, 96),
          };
        }
      }
    } catch {
      // non-fatal Geo fallback
    } finally {
      clearTimeout(timer);
    }
  }

  if (ipAddr) {
    VISITOR_GEO_CACHE.set(ipAddr, { ...out, ts: Date.now() });
  }
  return out;
}

export async function initAnalyticsAndDemoSchema(query) {
  await query(`
    CREATE TABLE IF NOT EXISTS mba_site_visitors (
      id serial PRIMARY KEY,
      visitor_id text UNIQUE NOT NULL,
      ip_address text DEFAULT '',
      country text DEFAULT 'PK',
      region text DEFAULT '',
      city text DEFAULT '',
      latitude double precision,
      longitude double precision,
      timezone text DEFAULT '',
      isp text DEFAULT '',
      device_type text DEFAULT 'Desktop',
      browser text DEFAULT 'Other',
      os text DEFAULT 'Other',
      referrer text DEFAULT '',
      landing_site text DEFAULT 'mbasofthub.com',
      last_site text DEFAULT 'mbasofthub.com',
      last_path text DEFAULT '/',
      last_product text DEFAULT 'HUB',
      page_views int DEFAULT 1,
      session_seconds int DEFAULT 0,
      first_seen_at timestamptz DEFAULT now(),
      last_seen_at timestamptz DEFAULT now()
    )
  `);
  await query(`CREATE INDEX IF NOT EXISTS idx_mba_visitors_seen ON mba_site_visitors (last_seen_at DESC)`).catch(() => {});
  await query(`CREATE INDEX IF NOT EXISTS idx_mba_visitors_country ON mba_site_visitors (country)`).catch(() => {});

  await query(`
    CREATE TABLE IF NOT EXISTS mba_visitor_events (
      id serial PRIMARY KEY,
      visitor_id text NOT NULL,
      session_id text DEFAULT '',
      site_host text NOT NULL DEFAULT 'mbasofthub.com',
      page_path text DEFAULT '/',
      product_code text DEFAULT 'HUB',
      event_type text DEFAULT 'page_view',
      ip_address text DEFAULT '',
      country text DEFAULT 'PK',
      region text DEFAULT '',
      city text DEFAULT '',
      device_type text DEFAULT 'Desktop',
      browser text DEFAULT 'Other',
      os text DEFAULT 'Other',
      referrer text DEFAULT '',
      viewport text DEFAULT '',
      duration_sec int DEFAULT 0,
      created_at timestamptz DEFAULT now()
    )
  `);
  await query(`CREATE INDEX IF NOT EXISTS idx_mba_vevents_created ON mba_visitor_events (created_at DESC)`).catch(() => {});
  await query(`CREATE INDEX IF NOT EXISTS idx_mba_vevents_site ON mba_visitor_events (site_host, created_at DESC)`).catch(() => {});

  await query(`
    CREATE TABLE IF NOT EXISTS mba_demo_requests (
      id serial PRIMARY KEY,
      request_code text UNIQUE NOT NULL,
      product_code text NOT NULL DEFAULT 'PHM',
      owner_name text NOT NULL DEFAULT '',
      shop_name text NOT NULL DEFAULT '',
      shop_slug text NOT NULL DEFAULT '',
      demo_domain text NOT NULL DEFAULT '',
      demo_url text NOT NULL DEFAULT '',
      phone text DEFAULT '',
      email text DEFAULT '',
      admin_user text DEFAULT '',
      admin_pass_hash text DEFAULT '',
      city text DEFAULT '',
      country text DEFAULT 'PK',
      plan_interest text DEFAULT '1-Month Free Trial',
      notes text DEFAULT '',
      ip_address text DEFAULT '',
      trial_granted bool DEFAULT false,
      trial_already_used bool DEFAULT false,
      trial_expires_at timestamptz,
      status text NOT NULL DEFAULT 'pending',
      admin_notes text DEFAULT '',
      created_at timestamptz DEFAULT now(),
      updated_at timestamptz DEFAULT now()
    )
  `);
  await query(`CREATE INDEX IF NOT EXISTS idx_mba_demo_requests_created ON mba_demo_requests (created_at DESC)`).catch(() => {});
  await query(`ALTER TABLE mba_demo_requests ADD COLUMN IF NOT EXISTS admin_user text DEFAULT ''`).catch(() => {});
  await query(`ALTER TABLE mba_demo_requests ADD COLUMN IF NOT EXISTS admin_pass_hash text DEFAULT ''`).catch(() => {});
  await query(`ALTER TABLE mba_demo_requests ADD COLUMN IF NOT EXISTS recovery_key_hash text DEFAULT ''`).catch(() => {});
}

function normalizeDemoDomain(raw) {
  let clean = String(raw || '').trim().toLowerCase();
  clean = clean.replace(/^https?:\/\//, '').split('/')[0].split(':')[0].trim();
  return clean;
}

function slugifyShopName(rawShop) {
  const ascii = String(rawShop || '')
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32);
  if (ascii && ascii.length >= 3) return ascii;
  const suffix = crypto.randomBytes(2).toString('hex');
  return `shop-${suffix}`;
}

const ERP_PORTAL_HOSTS = {
  // Pharmigo tenants mint under pharmigo.mbasofthub.com. The legacy
  // pharma.mbasofthub.com host 301-redirects there (query string kept);
  // tenants minted before the migration keep their <slug>.pharma... domain
  // and are matched across both bases (see LEGACY_PORTAL_BASES).
  PHM: 'pharmigo.mbasofthub.com',
  SCH: 'school.mbasofthub.com',
  RES: 'restaurant.mbasofthub.com',
  SHP: 'shopigo.mbasofthub.com',
  RICE: 'humraz.mbasofthub.com',
  GHAR: 'ghar.mbasofthub.com',
};

// Retired portal bases whose existing tenants must still resolve. Signup
// lookups match a slug across the current base AND these legacy bases so a
// returning legacy customer reuses their tenant instead of minting a
// duplicate under the new base.
const LEGACY_PORTAL_BASES = {
  PHM: ['pharma.mbasofthub.com'],
};

function portalBasesFor(productCode) {
  const code = String(productCode || 'PHM').toUpperCase();
  return [ERP_PORTAL_HOSTS[code] || ERP_PORTAL_HOSTS.PHM, ...(LEGACY_PORTAL_BASES[code] || [])];
}

function candidateDomainsForSlug(slug, productCode) {
  return portalBasesFor(productCode).map((base) => normalizeDemoDomain(`${slug}.${base}`));
}

function portalUrlFor(portalHost, domain) {
  return `https://${portalHost}/?tenant=${encodeURIComponent(domain)}`;
}

// Stored demo_urls for legacy tenants point at the retired host; the
// Cloudflare redirect makes them work, but responses should hand out the
// canonical current-host URL (legacy tenant param preserved — the app
// accepts it) so customers never depend on the redirect.
function canonicalPortalUrl(storedUrl, domain, productCode) {
  const portalHost = ERP_PORTAL_HOSTS[String(productCode || 'PHM').toUpperCase()] || ERP_PORTAL_HOSTS.PHM;
  const fallback = portalUrlFor(portalHost, domain);
  const raw = String(storedUrl || '').trim();
  if (!raw) return fallback;
  try {
    const u = new URL(raw);
    if (portalBasesFor(productCode).includes(u.hostname.toLowerCase())) {
      return portalUrlFor(portalHost, domain);
    }
    return raw;
  } catch {
    return fallback;
  }
}

function resolveClientIp(req) {
  return String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || req.ip || '')
    .split(',')[0]
    .trim()
    .slice(0, 64) || '0.0.0.0';
}

function extractRefHost(ref) {
  if (!ref) return 'Direct / Typed URL';
  try {
    const u = new URL(ref);
    return (u.hostname || 'Direct / Typed URL').replace(/^www\./, '').slice(0, 64);
  } catch {
    return 'Direct / Typed URL';
  }
}

export function mountAnalyticsAndDemoRoutes(app, deps) {
  const {
    query,
    requireAdmin,
    canonicalSaasProduct,
    evaluateIpTrialRow,
    approveSaasDomainTrial,
    issueSaasDomainKey,
    revokeSaasDomainRecord,
    computeSaasDomainHash8,
    jwtSecret,
    normalizeTenant: normalizeTenantDep,
    defaultClientNameForProduct,
    seedRiceTenantDefaults,
  } = deps;
  const normalizeTenantFn = typeof normalizeTenantDep === 'function'
    ? normalizeTenantDep
    : (raw) => String(raw || '').trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0].split(':')[0].trim();
  const signupLimiter = createRateLimiter({ windowMs: 60 * 60 * 1000, max: 10 });

  async function recordVisitTelemetry(req, res) {
    try {
      const src = req.method === 'GET' ? (req.query || {}) : (req.body || {});
      const ipAddr = resolveClientIp(req);
      const ua = String(req.headers['user-agent'] || '').slice(0, 260);
      const parsedUa = parseUserAgent(ua);
      const geo = await resolveVisitorGeo(ipAddr, req);

      const fallbackVid = crypto
        .createHash('sha256')
        .update(`${ipAddr}|${ua}|${String(src.site_host || '')}`)
        .digest('hex')
        .slice(0, 24);
      const visitorId = String(src.visitor_id || fallbackVid).trim().replace(/[^a-zA-Z0-9._-]/g, '').slice(0, 64) || fallbackVid;
      const sessionId = String(src.session_id || '').trim().replace(/[^a-zA-Z0-9._-]/g, '').slice(0, 64);
      const siteHost = String(src.site_host || req.headers.host || 'mbasofthub.com')
        .toLowerCase()
        .replace(/^https?:\/\//, '')
        .split('/')[0]
        .split(':')[0]
        .slice(0, 80) || 'mbasofthub.com';
      const pagePath = String(src.page_path || '/').trim().slice(0, 120) || '/';
      const productCode = String(src.product_code || 'HUB').toUpperCase().replace(/[^A-Z0-9_]/g, '').slice(0, 16) || 'HUB';
      const eventType = String(src.event_type || 'page_view').toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 32) || 'page_view';
      const referrer = String(src.referrer || req.headers.referer || '').trim().slice(0, 300);
      const viewport = String(src.viewport || '').trim().slice(0, 32);
      const durationSec = Math.max(0, Math.min(120, parseInt(String(src.duration_sec || 0), 10) || 0));
      const pvInc = eventType === 'page_view' ? 1 : 0;

      await query(
        `INSERT INTO mba_site_visitors (
           visitor_id, ip_address, country, region, city, latitude, longitude, timezone, isp,
           device_type, browser, os, referrer, landing_site, last_site, last_path, last_product,
           page_views, session_seconds, first_seen_at, last_seen_at
         ) VALUES (
           $1, $2, $3, $4, $5, $6, $7, $8, $9,
           $10, $11, $12, $13, $14, $14, $15, $16,
           $17, $18, now(), now()
         )
         ON CONFLICT (visitor_id) DO UPDATE SET
           ip_address = $2,
           country = COALESCE(NULLIF($3, ''), mba_site_visitors.country),
           region = COALESCE(NULLIF($4, ''), mba_site_visitors.region),
           city = COALESCE(NULLIF($5, ''), mba_site_visitors.city),
           latitude = COALESCE($6, mba_site_visitors.latitude),
           longitude = COALESCE($7, mba_site_visitors.longitude),
           timezone = COALESCE(NULLIF($8, ''), mba_site_visitors.timezone),
           isp = COALESCE(NULLIF($9, ''), mba_site_visitors.isp),
           device_type = $10,
           browser = $11,
           os = $12,
           referrer = CASE WHEN mba_site_visitors.referrer = '' AND $13 <> '' THEN $13 ELSE mba_site_visitors.referrer END,
           last_site = $14,
           last_path = $15,
           last_product = $16,
           page_views = COALESCE(mba_site_visitors.page_views, 0) + $17,
           session_seconds = COALESCE(mba_site_visitors.session_seconds, 0) + $18,
           last_seen_at = now()`,
        [
          visitorId, ipAddr, geo.country || 'PK', geo.region || '', geo.city || '',
          geo.latitude, geo.longitude, geo.timezone || '', geo.isp || '',
          parsedUa.deviceType, parsedUa.browser, parsedUa.os, referrer, siteHost, pagePath,
          productCode, pvInc, durationSec,
        ]
      );

      if (eventType !== 'heartbeat') {
        await query(
          `INSERT INTO mba_visitor_events (
             visitor_id, session_id, site_host, page_path, product_code, event_type,
             ip_address, country, region, city, device_type, browser, os, referrer, viewport, duration_sec
           ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
          [
            visitorId, sessionId, siteHost, pagePath, productCode, eventType,
            ipAddr, geo.country || 'PK', geo.region || '', geo.city || '',
            parsedUa.deviceType, parsedUa.browser, parsedUa.os, referrer, viewport, durationSec,
          ]
        );
      }

      return res.json({ ok: true, visitor_id: visitorId, country: geo.country, city: geo.city });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  }

  app.post(['/api/v2/telemetry/visit', '/api/v2/telemetry/ping'], recordVisitTelemetry);
  app.get(['/api/v2/telemetry/visit', '/api/v2/telemetry/ping'], recordVisitTelemetry);

  // Public Custom Shop Demo Link & 1-Month Free Trial Request Endpoint
  app.post('/api/saas/demo-request', signupLimiter.middleware, async (req, res) => {
    try {
      const body = req.body || {};
      const productCode = canonicalSaasProduct(body.productCode || body.product || 'PHM');
      if (productCode === 'GHAR') {
        return res.status(403).json({ ok: false, code: 'PRIVATE_PRODUCT', error: 'Ghar Kharcha private family software hai — account sirf admin banata hai, public signup/trial nahi hai.' });
      }
      const portalHost = ERP_PORTAL_HOSTS[productCode] || ERP_PORTAL_HOSTS.PHM;
      const ownerName = String(body.ownerName || body.name || '').trim().slice(0, 100);
      const shopName = String(body.shopName || body.businessName || '').trim().slice(0, 120);
      const phone = String(body.phone || body.whatsapp || '').trim().slice(0, 40);
      const email = String(body.email || '').trim().slice(0, 120);
      const cityInput = String(body.city || '').trim().slice(0, 80);
      const planInterest = String(body.planInterest || '1-Month Free Trial').trim().slice(0, 60);
      const notes = String(body.notes || '').trim().slice(0, 400);
      const customUser = String(body.adminUsername || '').trim().toLowerCase().slice(0, 40) || 'admin';
      const rawPwdInput = String(body.adminPassword || '').trim().slice(0, 64);
      if (rawPwdInput && rawPwdInput.length < 8) {
        return res.status(400).json({ ok: false, error: 'Portal password must be at least 8 characters.' });
      }
      const autoGeneratedPass = !rawPwdInput;
      const effectivePass = rawPwdInput || `Mba#${crypto.randomBytes(4).toString('hex')}`;

      if (!ownerName || ownerName.length < 2) {
        return res.status(400).json({ ok: false, error: 'Please enter your full name.' });
      }
      if (!shopName || shopName.length < 2) {
        return res.status(400).json({ ok: false, error: 'Please enter your Shop, Pharmacy, School, Restaurant, or Rice Commission shop name.' });
      }
      if (!phone || phone.length < 6) {
        return res.status(400).json({ ok: false, error: 'Please enter a valid WhatsApp / mobile number.' });
      }

      const ipAddr = resolveClientIp(req);
      const ua = String(req.headers['user-agent'] || '').slice(0, 200);
      const geo = await resolveVisitorGeo(ipAddr, req);
      const city = cityInput || geo.city || '';
      const country = geo.country || 'PK';

      // Single-slug rule: reuse the slug when the existing domain row is an
      // auto-registered placeholder or the same owner (phone) claimed it.
      // A -xxxx suffix is minted only on a genuine collision with another shop.
      // The lookup matches the slug across the current portal base AND any
      // legacy base (Pharmigo: pharmigo + retired pharma), so a tenant
      // minted before the host migration is found and reused instead of a
      // duplicate being minted under the new base.
      const lookupSlug = async (slug) => {
        const candidates = candidateDomainsForSlug(slug, productCode);
        const preferred = normalizeDemoDomain(`${slug}.${portalHost}`);
        const dom = await query(
          `SELECT domain, client_name, status, notes FROM saas_domains
            WHERE LOWER(domain) = ANY($1::text[])
            ORDER BY (LOWER(domain) = $2) DESC, updated_at DESC LIMIT 1`,
          [candidates, preferred]
        );
        const reqRow = await query(
          `SELECT id, request_code, recovery_key_hash, phone, demo_domain, demo_url, status, trial_expires_at, admin_user FROM mba_demo_requests
            WHERE LOWER(demo_domain) = ANY($1::text[])
            ORDER BY (LOWER(demo_domain) = $2) DESC, created_at DESC LIMIT 1`,
          [candidates, preferred]
        ).catch(() => ({ rows: [] }));
        const decision = decideSlugAction({
          existingDomain: dom.rows[0] || null,
          existingRequest: reqRow.rows[0] || null,
          phone,
          defaultClientName: typeof defaultClientNameForProduct === 'function' ? defaultClientNameForProduct(preferred, productCode) : '',
        });
        return { existingDomain: dom.rows[0] || null, existingRequest: reqRow.rows[0] || null, decision };
      };

      const reuseExistingResponse = (prev) => {
        // Idempotent repeat signup: never overwrite the existing password.
        // The tenant keeps its stored domain (a legacy pharma-domain tenant
        // stays on that domain); only the handed-out URL is canonicalized
        // to the current portal host.
        const existingDomain = normalizeDemoDomain(prev.demo_domain);
        return res.json({
          ok: true,
          alreadyRegistered: true,
          // Round 13: every signup response carries requestId AND id (same
          // value) + status + portalReady so landing panels never render
          // "(undefined)" for the request ID.
          requestId: prev.request_code,
          id: prev.request_code,
          requestCode: prev.request_code,
          status: prev.status || 'pending_approval',
          portalReady: prev.status === 'trial_active',
          // A Recovery Key was issued at original activation; its hash is
          // stored server-side and the key itself is never re-sent. Owners
          // who lost it need an admin reissue (Round 13 endpoint).
          recoveryKeyAvailable: Boolean(prev.recovery_key_hash),
          productCode,
          shopName,
          shopSlug: tenantDomainSlug(existingDomain),
          demoDomain: existingDomain,
          demoUrl: canonicalPortalUrl(prev.demo_url, existingDomain, productCode),
          trialGranted: prev.status === 'trial_active',
          trialAlreadyUsed: true,
          expiresAt: prev.trial_expires_at ? String(prev.trial_expires_at).slice(0, 10) : null,
          adminUsername: prev.admin_user || customUser,
          message: `Your portal for "${shopName}" already exists. Login with your password, or use Forgot Password with your Recovery Key.`,
        });
      };

      const baseSlug = slugifyShopName(shopName);
      let shopSlug = baseSlug;
      let demoDomain = normalizeDemoDomain(`${shopSlug}.${portalHost}`);
      // Desktop trial hardware gate (2026-12-28): one free trial per PC
      // per product, in addition to per-IP. Web signup (no hardwareId)
      // is unchanged. Returning to the same shop is always allowed.
      const trialHardwareId = cleanHardwareId(body.hardwareId || req.headers['x-mba-hardware-id']);
      if (trialHardwareId) {
        const hwTrial = await checkHardwareTrial(query, { hardwareId: trialHardwareId, productCode, domain: demoDomain });
        const claimedSlug = hwTrial.existingDomain ? tenantDomainSlug(hwTrial.existingDomain) : '';
        const sameShopFamily = claimedSlug === baseSlug || claimedSlug.startsWith(`${baseSlug}-`);
        if (!hwTrial.ok && !sameShopFamily) {
          return res.json({
            ok: true,
            status: 'hardware_trial_claimed',
            code: hwTrial.code,
            portalReady: false,
            approvalRequired: true,
            trialGranted: false,
            trialAlreadyUsed: true,
            productCode,
            shopName,
            demoDomain,
            existingTrialDomain: hwTrial.existingDomain || '',
            existingTrial: {
              slug: claimedSlug || null,
              domain: hwTrial.existingDomain || null,
              expiresAt: hwTrial.expiresAt ? String(hwTrial.expiresAt).slice(0, 10) : null,
            },
            message: hwTrial.message,
          });
        }
      }
      let slugLookup = await lookupSlug(shopSlug);
      if (slugLookup.decision.action === 'reuse_existing_request') {
        return reuseExistingResponse(slugLookup.existingRequest);
      }
      if (slugLookup.decision.action === 'suffix_collision') {
        const suffix = crypto.createHash('sha1').update(`${shopName}|${phone}`).digest('hex').slice(0, 4);
        // Re-check the suffixed slug across bases too: the same owner may
        // already hold the suffixed tenant (possibly on the legacy base),
        // and a further collision gets one more numeric suffix.
        for (let attempt = 1; attempt <= 3; attempt += 1) {
          shopSlug = attempt === 1 ? `${baseSlug.slice(0, 27)}-${suffix}` : `${baseSlug.slice(0, 25)}-${suffix}-${attempt}`;
          demoDomain = normalizeDemoDomain(`${shopSlug}.${portalHost}`);
          slugLookup = await lookupSlug(shopSlug);
          if (slugLookup.decision.action === 'reuse_existing_request') {
            return reuseExistingResponse(slugLookup.existingRequest);
          }
          if (slugLookup.decision.action !== 'suffix_collision') break;
        }
      }

function hashSecret(domain, secret) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(`${String(domain || '').toLowerCase()}:${secret}`, salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

      const adminPassHash = hashSecret(demoDomain, effectivePass);
      const recoveryKey = `MBA-REC-${productCode}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
      const recoveryKeyHash = hashSecret(demoDomain, recoveryKey);

      let trialGranted = false;
      let trialAlreadyUsed = false;
      let daysRemaining = 0;
      let expiresAt = null;
      let existingTrialDomain = '';
      let existingTrialUrl = '';
      let message = '';

      // Enforce strict 1-Trial-per-IP-per-ERP (locked to the first shop domain claimed from this IP)
      const ipRes = await query(
        `SELECT * FROM saas_ip_trials WHERE ip_address = $1 AND product_code = $2 LIMIT 1`,
        [ipAddr, productCode]
      );

      if (ipRes.rows.length === 0) {
        const expDate = new Date(Date.now() + 30 * 86400 * 1000);
        await query(
          `INSERT INTO saas_ip_trials (ip_address, product_code, domain, client_name, country, region, city, status, trial_started_at, expires_at, last_seen_at, ping_count, user_agent, notes)
           VALUES ($1, $2, $3, $4, $5, $6, $7, 'trial', now(), $8, now(), 1, $9, $10)
           ON CONFLICT (ip_address, product_code) DO UPDATE SET last_seen_at = now()`,
          [ipAddr, productCode, demoDomain, shopName, country, geo.region || '', city, expDate.toISOString(), ua, `Demo Req: ${ownerName} (${phone})`]
        );

        const domUpsert = await query(
          `INSERT INTO saas_domains (domain, client_name, product_code, status, plan_tier, max_branches, max_counters, expires_at, notes, last_ip, last_country, ping_count, last_seen_at, updated_at)
           VALUES ($1, $2, $3, 'trial', 'demo_trial_30d', 10, 5, $4, $5, $6, $7, 1, now(), now())
           ON CONFLICT (domain) DO UPDATE SET
             client_name = CASE WHEN saas_domains.status = 'active' THEN saas_domains.client_name ELSE EXCLUDED.client_name END,
             status = CASE WHEN saas_domains.status IN ('active','trial','expired') THEN saas_domains.status ELSE 'trial' END,
             expires_at = CASE WHEN saas_domains.status IN ('active','trial','expired') AND saas_domains.expires_at IS NOT NULL THEN saas_domains.expires_at ELSE EXCLUDED.expires_at END,
             notes = EXCLUDED.notes,
             last_ip = EXCLUDED.last_ip,
             last_country = EXCLUDED.last_country,
             updated_at = now()
           RETURNING *`,
          [demoDomain, shopName, productCode, expDate.toISOString(), `Owner: ${ownerName} · WA: ${phone} · ${planInterest}`, ipAddr, country]
        );
        const savedDom = domUpsert.rows[0];
        const actualExpDate = savedDom?.expires_at ? new Date(savedDom.expires_at) : expDate;
        const evalNew = evaluateIpTrialRow({ status: savedDom?.status || 'trial', expires_at: actualExpDate.toISOString() });

        trialGranted = !evalNew.isLocked;
        daysRemaining = Math.max(0, Number(evalNew.daysRemaining || 0));
        expiresAt = actualExpDate.toISOString();
        message = trialGranted
          ? `1-Month (30-Day) Free Trial link created for "${shopName}"! Open your personalized portal below.`
          : `Trial for "${shopName}" has already expired (${evalNew.expiresAt}). Upgrade to continue.`;
      } else {
        const ipRow = ipRes.rows[0];
        const ipEval = evaluateIpTrialRow(ipRow);
        trialAlreadyUsed = true;
        daysRemaining = Math.max(0, Number(ipEval.daysRemaining || 0));
        expiresAt = ipEval.expiresAt || null;
        existingTrialDomain = String(ipRow.domain || '').trim();
        existingTrialUrl = existingTrialDomain ? portalUrlFor(portalHost, existingTrialDomain) : '';
        // Same shop across portal bases: an IP trial claimed on the legacy
        // pharma base is the same tenant as its pharmigo-base twin, so the
        // returning owner keeps the original trial window instead of being
        // treated as a second shop.
        const isSameClaimedShop = !existingTrialDomain || isEquivalentTenantDomain(existingTrialDomain, demoDomain);

        if (!ipEval.isLocked && ipRow.status === 'trial' && isSameClaimedShop) {
          // Returning to the SAME shop claimed under this IP's single trial window (preserve original expiry!)
          await query(
            `INSERT INTO saas_domains (domain, client_name, product_code, status, plan_tier, expires_at, notes, last_ip, last_country, last_seen_at, updated_at)
             VALUES ($1, $2, $3, 'trial', 'demo_trial_30d', $4, $5, $6, $7, now(), now())
             ON CONFLICT (domain) DO UPDATE SET client_name = CASE WHEN saas_domains.status = 'active' THEN saas_domains.client_name ELSE COALESCE(NULLIF($2, ''), saas_domains.client_name) END, last_ip = $6, updated_at = now()`,
            [demoDomain, shopName, productCode, new Date(ipRow.expires_at).toISOString(), `Owner: ${ownerName} · WA: ${phone}`, ipAddr, country]
          ).catch(() => {});
          trialGranted = true;
          message = `Your portal for "${shopName}" is active under your IP trial (${daysRemaining} days remaining, exp ${expiresAt}).`;
        } else if (!ipEval.isLocked && ipRow.status === 'trial') {
          await query(
            `INSERT INTO saas_domains (domain, client_name, product_code, status, plan_tier, notes, last_ip, last_country, last_seen_at, updated_at)
             VALUES ($1, $2, $3, 'unactivated', 'demo_pending', $4, $5, $6, now(), now())
             ON CONFLICT (domain) DO UPDATE SET client_name = CASE WHEN saas_domains.status = 'active' THEN saas_domains.client_name ELSE COALESCE(NULLIF($2, ''), saas_domains.client_name) END, last_ip = $5, updated_at = now()`,
            [demoDomain, shopName, productCode, `2nd Shop Blocked (1-Trial/IP on ${existingTrialDomain}) · Owner: ${ownerName} · WA: ${phone}`, ipAddr, country]
          ).catch(() => {});
          message = `1 free trial per IP is already active on "${ipRow.client_name || existingTrialDomain}" (${daysRemaining}d left, exp ${expiresAt}). Request $5/mo or $120 Lifetime to activate "${shopName}".`;
        } else {
          await query(
            `INSERT INTO saas_domains (domain, client_name, product_code, status, plan_tier, notes, last_ip, last_country, last_seen_at, updated_at)
             VALUES ($1, $2, $3, 'unactivated', 'demo_pending', $4, $5, $6, now(), now())
             ON CONFLICT (domain) DO UPDATE SET client_name = CASE WHEN saas_domains.status = 'active' THEN saas_domains.client_name ELSE COALESCE(NULLIF($2, ''), saas_domains.client_name) END, last_ip = $5, updated_at = now()`,
            [demoDomain, shopName, productCode, `Demo Requested (${planInterest}) · Owner: ${ownerName} · WA: ${phone}`, ipAddr, country]
          ).catch(() => {});
          message = `Your 1 free trial per IP was already used earlier, so "${shopName}" demo request was saved for admin approval ($5/mo or $120 Lifetime).`;
        }
      }

      const demoUrl = portalUrlFor(portalHost, demoDomain);

      const reqCode = `REQ-${productCode}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
      const insReq = await query(
        `INSERT INTO mba_demo_requests (
           request_code, product_code, owner_name, shop_name, shop_slug, demo_domain, demo_url,
           phone, email, admin_user, admin_pass_hash, recovery_key_hash, city, country, plan_interest, notes, ip_address,
           trial_granted, trial_already_used, trial_expires_at, status
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)
         RETURNING *`,
        [
          reqCode, productCode, ownerName, shopName, shopSlug, demoDomain, demoUrl,
          phone, email, customUser, adminPassHash, recoveryKeyHash, city, country, planInterest, notes, ipAddr,
          trialGranted, trialAlreadyUsed, expiresAt ? (String(expiresAt).includes('T') ? new Date(expiresAt).toISOString() : new Date(`${expiresAt}T00:00:00Z`).toISOString()) : null,
          trialGranted ? 'trial_active' : 'pending_approval',
        ]
      );

      // Readback verification so signup never falsely claims success if DB write failed
      const savedReq = insReq.rows[0];
      if (!savedReq || !savedReq.id || !savedReq.admin_pass_hash) {
        return res.status(500).json({ ok: false, error: 'Account creation could not be verified. Please retry.' });
      }
      const { admin_pass_hash: _ph, recovery_key_hash: _rh, ...safeRequest } = savedReq;

      await query(
        `INSERT INTO mba_activity_logs (product_code, event_type, domain, ip_address, country, details)
         VALUES ($1, 'demo_request_created', $2, $3, $4, $5::jsonb)`,
        [productCode, demoDomain, ipAddr, country, JSON.stringify({ reqCode, ownerName, shopName, phone, city, trialGranted })]
      ).catch(() => {});

      const expiresDateOnly = expiresAt ? String(expiresAt).slice(0, 10) : null;

      // Humraz Rice: seed default katoti rates + one Gudam at activation
      // so the first portal pull is a working shop, not a blank app.
      // ON CONFLICT DO NOTHING inside the seeder — repeat/returning
      // signups never clobber live tenant data.
      if (trialGranted && trialHardwareId) {
        await recordHardwareTrial(query, {
          hardwareId: trialHardwareId, productCode, domain: demoDomain,
          expiresAt: expiresAt ? new Date(expiresAt).toISOString() : null,
        });
      }
      if (trialGranted && productCode === 'RICE' && typeof seedRiceTenantDefaults === 'function') {
        await seedRiceTenantDefaults(query, demoDomain, shopName).catch(() => {});
      }

      // Trial license key (stored on the domain; enables license-key recovery)
      let trialLicenseKey = '';
      if (trialGranted && expiresAt) {
        trialLicenseKey = buildSaasLicenseKey({
          productCode, expiresAt, maxBranches: 10, maxCounters: 5,
          domain: demoDomain, normalizeTenant: normalizeTenantFn,
        });
        await query(
          `UPDATE saas_domains SET license_key = COALESCE(NULLIF(license_key, ''), $2), updated_at = now() WHERE domain = $1`,
          [demoDomain, trialLicenseKey]
        ).catch(() => {});
      }
      const tenantToken = jwtSecret
        ? jwt.sign({ purpose: 'tenant_session', domain: demoDomain, tenant: demoDomain, user: customUser, role: 'admin' }, jwtSecret, { expiresIn: '30d' })
        : '';

      return res.json({
        ok: true,
        // Round 13: requestId AND id, same value, on every signup path
        // (activated / ip_trial_claimed / pending_approval) — landing
        // headings read these and rendered "(undefined)" without them.
        requestId: reqCode,
        id: reqCode,
        requestCode: reqCode,
        productCode,
        ownerName,
        shopName,
        shopSlug,
        demoDomain,
        domainHash: computeSaasDomainHash8(demoDomain),
        demoUrl,
        // Machine-readable signup state: landing panels must key off this,
        // not the human message. Non-activated tenants get NO credentials.
        status: trialGranted ? 'trial_active' : (trialAlreadyUsed ? 'ip_trial_claimed' : 'pending_approval'),
        portalReady: trialGranted,
        approvalRequired: !trialGranted,
        ...(trialGranted ? {} : {
          existingTrial: {
            slug: existingTrialDomain ? existingTrialDomain.split('.')[0] : null,
            domain: existingTrialDomain || null,
            url: existingTrialUrl || null,
            expiresAt: expiresDateOnly,
            daysRemaining,
          },
        }),
        trialGranted,
        trialAlreadyUsed,
        existingTrialDomain: existingTrialDomain || undefined,
        existingTrialUrl: existingTrialUrl || undefined,
        trialStartDate: new Date().toLocaleDateString('en-CA', { timeZone: 'Asia/Karachi' }),
        daysRemaining,
        expiresAt: expiresDateOnly,
        adminUsername: customUser,
        // Recovery Key is a live credential — issue it only for activated
        // tenants. Pending tenants receive it at activation (admin approve
        // flow / password reset rotates and returns a fresh key).
        // Round 13: IP-claimed responses flag that a Recovery Key already
        // exists server-side (issued at the original activation) without
        // ever re-sending it — the stored value is a hash. Landing must
        // show "use your existing Recovery Key / ask admin to reissue"
        // instead of an empty key box.
        ...(trialGranted
          ? { recoveryKey, recoveryKeyAvailable: true }
          : { recoveryKeyStatus: 'pending_activation', recoveryKeyAvailable: trialAlreadyUsed }),
        ...(trialLicenseKey ? { licenseKey: trialLicenseKey } : {}),
        ...(trialGranted && tenantToken ? { tenantToken, token: tenantToken } : {}),
        generatedPassword: trialGranted && autoGeneratedPass ? effectivePass : undefined,
        changePasswordNote: 'Keep your password and Recovery Key safe. You can update your password anytime inside Settings.',
        location: [city, country].filter(Boolean).join(', '),
        city,
        request: safeRequest,
        message,
      });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });

  // Admin: Real-Time Website Visitors & Traffic Analytics
  app.get('/api/v2/admin/analytics/visitors', requireAdmin, async (req, res) => {
    try {
      const days = Math.min(90, Math.max(1, parseInt(String(req.query.days || '30'), 10) || 30));
      const productFilter = String(req.query.product || 'ALL').trim().toUpperCase();
      const siteFilter = String(req.query.site || 'ALL').trim().toLowerCase();

      const nowMs = Date.now();
      const cutoffDate = new Date(nowMs - days * 86400 * 1000).toISOString();
      const cutoff24h = new Date(nowMs - 24 * 3600 * 1000).toISOString();
      const todayIsoPrefix = new Date().toISOString().slice(0, 10);

      const [visitorsRes, eventsRes, demosRes] = await Promise.all([
        query(`SELECT * FROM mba_site_visitors ORDER BY last_seen_at DESC LIMIT 1500`),
        query(`SELECT * FROM mba_visitor_events WHERE created_at >= $1 ORDER BY created_at DESC LIMIT 8000`, [cutoffDate]),
        query(`SELECT id, product_code, status, created_at FROM mba_demo_requests WHERE created_at >= $1 ORDER BY created_at DESC`, [cutoffDate]),
      ]);

      const matchProd = (code) => {
        if (!productFilter || productFilter === 'ALL') return true;
        return String(code || '').toUpperCase() === productFilter;
      };
      const matchSite = (site) => {
        if (!siteFilter || siteFilter === 'all') return true;
        return String(site || '').toLowerCase().includes(siteFilter);
      };

      const allVisitors = visitorsRes.rows.filter((v) => matchProd(v.last_product) && matchSite(v.last_site));
      const allEvents = eventsRes.rows.filter((e) => matchProd(e.product_code) && matchSite(e.site_host));
      const demos = demosRes.rows.filter((d) => matchProd(d.product_code));

      const fiveMinAgo = nowMs - 5 * 60 * 1000;
      const fifteenMinAgo = nowMs - 15 * 60 * 1000;
      const cutoffMs = new Date(cutoffDate).getTime();

      const activeVisitorsInRange = allVisitors.filter((v) => new Date(v.last_seen_at).getTime() >= cutoffMs);
      const watching5m = allVisitors.filter((v) => new Date(v.last_seen_at).getTime() >= fiveMinAgo).length;
      const watching15m = allVisitors.filter((v) => new Date(v.last_seen_at).getTime() >= fifteenMinAgo).length;
      const todayVisitors = allVisitors.filter((v) => new Date(v.last_seen_at).toISOString().slice(0, 10) === todayIsoPrefix).length;
      const pageViewsEvents = allEvents.filter((e) => e.event_type === 'page_view' || e.event_type === 'section_view');
      const todayViews = pageViewsEvents.filter((e) => new Date(e.created_at).toISOString().slice(0, 10) === todayIsoPrefix).length;

      const totalSeconds = activeVisitorsInRange.reduce((acc, v) => acc + Number(v.session_seconds || 0), 0);
      const avgDurationSec = activeVisitorsInRange.length ? Math.round(totalSeconds / activeVisitorsInRange.length) : 0;

      // Hourly 24h timeline
      const hourlyMap = new Map();
      for (let h = 23; h >= 0; h--) {
        const dt = new Date(nowMs - h * 3600 * 1000);
        const key = dt.toISOString().slice(0, 13);
        hourlyMap.set(key, { hour: key, label: `${String(dt.getUTCHours()).padStart(2, '0')}:00`, views: 0, visitorsSet: new Set() });
      }
      for (const e of allEvents) {
        if (new Date(e.created_at).toISOString() < cutoff24h) continue;
        const hKey = new Date(e.created_at).toISOString().slice(0, 13);
        const bucket = hourlyMap.get(hKey);
        if (bucket) {
          bucket.views += 1;
          bucket.visitorsSet.add(e.visitor_id);
        }
      }
      const hourlySeries = [...hourlyMap.values()].map((b) => ({
        hour: b.hour,
        label: b.label,
        views: b.views,
        visitors: b.visitorsSet.size,
      }));

      // Daily timeline
      const dailyMap = new Map();
      for (let i = days - 1; i >= 0; i--) {
        const dKey = new Date(nowMs - i * 86400 * 1000).toISOString().slice(0, 10);
        dailyMap.set(dKey, { date: dKey, views: 0, visitorsSet: new Set(), demos: 0 });
      }
      for (const e of allEvents) {
        const dKey = new Date(e.created_at).toISOString().slice(0, 10);
        const bucket = dailyMap.get(dKey);
        if (bucket) {
          bucket.views += 1;
          bucket.visitorsSet.add(e.visitor_id);
        }
      }
      for (const d of demos) {
        const dKey = new Date(d.created_at).toISOString().slice(0, 10);
        const bucket = dailyMap.get(dKey);
        if (bucket) bucket.demos += 1;
      }
      const dailySeries = [...dailyMap.values()].map((b) => ({
        date: b.date,
        views: b.views,
        visitors: b.visitorsSet.size,
        demos: b.demos,
      }));

      const siteStats = new Map();
      for (const e of allEvents) {
        const cleanPath = e.page_path && e.page_path !== '/' ? e.page_path.replace(/\/+$/, '') : '';
        const key = `${e.site_host}${cleanPath}`;
        if (!siteStats.has(key)) siteStats.set(key, { target: key, site: e.site_host, path: e.page_path, product: e.product_code, views: 0, visitorsSet: new Set() });
        const st = siteStats.get(key);
        st.views += 1;
        st.visitorsSet.add(e.visitor_id);
      }
      const bySite = [...siteStats.values()]
        .map((s) => ({ target: s.target, site: s.site, path: s.path, product: s.product, views: s.views, visitors: s.visitorsSet.size }))
        .sort((a, b) => b.views - a.views)
        .slice(0, 15);

      const countryMap = new Map();
      const cityMap = new Map();
      const deviceMap = new Map();
      const browserMap = new Map();
      const refMap = new Map();

      for (const v of activeVisitorsInRange) {
        const isOnline = new Date(v.last_seen_at).getTime() >= fiveMinAgo;
        const cc = v.country || 'PK';
        if (!countryMap.has(cc)) countryMap.set(cc, { country: cc, visitors: 0, views: 0, online: 0 });
        const cm = countryMap.get(cc);
        cm.visitors += 1;
        cm.views += Number(v.page_views || 1);
        if (isOnline) cm.online += 1;

        const cityLabel = [v.city || v.region || 'Unknown City', cc].filter(Boolean).join(', ');
        if (!cityMap.has(cityLabel)) {
          cityMap.set(cityLabel, {
            label: cityLabel, city: v.city || '', region: v.region || '', country: cc,
            visitors: 0, views: 0, online: 0, latitude: v.latitude, longitude: v.longitude,
          });
        }
        const cty = cityMap.get(cityLabel);
        cty.visitors += 1;
        cty.views += Number(v.page_views || 1);
        if (isOnline) cty.online += 1;

        const dev = v.device_type || 'Desktop';
        deviceMap.set(dev, (deviceMap.get(dev) || 0) + 1);

        const brw = v.browser || 'Other';
        browserMap.set(brw, (browserMap.get(brw) || 0) + 1);

        const rHost = extractRefHost(v.referrer);
        refMap.set(rHost, (refMap.get(rHost) || 0) + 1);
      }

      const byCountry = [...countryMap.values()].sort((a, b) => b.visitors - a.visitors).slice(0, 20);
      const byCity = [...cityMap.values()].sort((a, b) => b.online - a.online || b.visitors - a.visitors).slice(0, 20);
      const byDevice = [...deviceMap.entries()].map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count);
      const byBrowser = [...browserMap.entries()].map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count).slice(0, 8);
      const byReferrer = [...refMap.entries()].map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count).slice(0, 10);

      const liveWatchers = allVisitors.slice(0, 80).map((v) => ({
        ...v,
        online_5m: new Date(v.last_seen_at).getTime() >= fiveMinAgo,
        online_15m: new Date(v.last_seen_at).getTime() >= fifteenMinAgo,
        location: [v.city, v.region, v.country].filter(Boolean).join(', ') || v.country || 'Unknown',
        ref_host: extractRefHost(v.referrer),
      }));

      return res.json({
        ok: true,
        summary: {
          watching_now_5m: watching5m,
          watching_now_15m: watching15m,
          unique_visitors: activeVisitorsInRange.length,
          all_time_visitors: allVisitors.length,
          total_page_views: pageViewsEvents.length || activeVisitorsInRange.reduce((a, v) => a + Number(v.page_views || 1), 0),
          today_visitors: todayVisitors,
          today_views: todayViews,
          avg_duration_sec: avgDurationSec,
          countries_count: countryMap.size,
          demo_requests_total: demos.length,
          demo_requests_pending: demos.filter((d) => d.status === 'pending_approval').length,
        },
        hourly_series: hourlySeries,
        daily_series: dailySeries,
        by_site: bySite,
        by_country: byCountry,
        by_city: byCity,
        by_device: byDevice,
        by_browser: byBrowser,
        by_referrer: byReferrer,
        live_watchers: liveWatchers,
        recent_events: allEvents.slice(0, 50),
      });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });

  // Admin: List & Manage Custom Shop Demo Requests
  app.get('/api/v2/admin/demo-requests', requireAdmin, async (req, res) => {
    try {
      const product = String(req.query.product || 'ALL').trim().toUpperCase();
      const q = String(req.query.q || '').trim().toLowerCase();
      const r = await query(`SELECT * FROM mba_demo_requests ORDER BY created_at DESC LIMIT 300`);
      const rows = (r.rows || []).filter((row) => {
        if (product !== 'ALL' && String(row.product_code || '').toUpperCase() !== product) return false;
        if (q && !JSON.stringify(row).toLowerCase().includes(q)) return false;
        return true;
      }).map((row) => {
        // Round 13: credential hashes never leave the server — the admin
        // UI only needs to know whether a Recovery Key exists.
        const { admin_pass_hash: _ph, recovery_key_hash: _rh, ...safe } = row;
        return { ...safe, recoveryKeyAvailable: Boolean(row.recovery_key_hash) };
      });
      return res.json({ ok: true, requests: rows });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });

  app.post('/api/v2/admin/demo-requests/action', requireAdmin, async (req, res) => {
    try {
      const { action, id, durationMonths = 1, branches = 10, counters = 5, amountUsd = 0, amountPkr = 0, paymentMethod = 'JazzCash', notes = '' } = req.body || {};
      const existing = await query(`SELECT * FROM mba_demo_requests WHERE id = $1 LIMIT 1`, [Number(id)]);
      if (!existing.rows.length) {
        return res.status(404).json({ ok: false, error: 'Demo request record not found.' });
      }
      const row = existing.rows[0];

      // Round 13: mint a fresh one-time Recovery Key for this tenant.
      // Old keys die everywhere verify-recovery looks (hashes cleared on
      // sibling rows); only the new hash is stored; the key is returned
      // once and never written to logs/admin_notes.
      const mintRecoveryKey = async () => {
        const domain = String(row.demo_domain || '').toLowerCase();
        const productCode = String(row.product_code || 'PHM').toUpperCase();
        const recoveryKey = `MBA-REC-${productCode}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
        await query(
          `UPDATE mba_demo_requests SET recovery_key_hash = '', updated_at = now() WHERE LOWER(demo_domain) = $1 AND id <> $2`,
          [domain, row.id]
        ).catch(() => {});
        await query(
          `UPDATE mba_demo_requests SET recovery_key_hash = $1, updated_at = now() WHERE id = $2`,
          [hashTenantSecret(domain, recoveryKey), row.id]
        );
        await query(
          `INSERT INTO mba_activity_logs (product_code, event_type, domain, ip_address, country, details)
           VALUES ($1, 'recovery_key_reissued', $2, '', 'PK', $3::jsonb)`,
          [productCode, domain, JSON.stringify({ via: 'admin_demo_requests_action', requestCode: row.request_code, reissuedAt: new Date().toISOString() })]
        ).catch(() => {});
        return recoveryKey;
      };

      if (action === 'reissue_recovery_key') {
        const recoveryKey = await mintRecoveryKey();
        return res.json({
          ok: true, recoveryKey, demoUrl: canonicalPortalUrl(row.demo_url, row.demo_domain, row.product_code),
          message: `New Recovery Key issued for "${row.shop_name}". Share it with the owner once — it will not be shown again.`,
        });
      }

      if (action === 'approve_trial') {
        const result = await approveSaasDomainTrial({
          domain: row.demo_domain,
          clientName: row.shop_name,
          productCode: row.product_code,
          branches,
          counters,
          notes: notes || `30d Trial approved from Demo Request ${row.request_code}`,
        });
        await query(
          `UPDATE mba_demo_requests SET status = 'trial_active', trial_granted = true, trial_expires_at = $2, admin_notes = $3, updated_at = now() WHERE id = $1`,
          [row.id, result.record?.expires_at || new Date(Date.now() + 30 * 86400 * 1000).toISOString(), notes || '30d Trial Approved']
        );
        // Round 13: signup withholds the Recovery Key until activation, and
        // the key minted at signup was never shown to anyone — deliver a
        // fresh one at approval so the owner actually receives a key.
        const recoveryKey = await mintRecoveryKey();
        return res.json({ ok: true, message: result.message, demoUrl: canonicalPortalUrl(row.demo_url, row.demo_domain, row.product_code), recoveryKey });
      }

      if (action === 'issue_key') {
        const result = await issueSaasDomainKey({
          domain: row.demo_domain,
          clientName: row.shop_name,
          productCode: row.product_code,
          durationMonths,
          branches,
          counters,
          amountUsd,
          amountPkr,
          paymentMethod,
          notes: notes || `Activated from Demo Request ${row.request_code}`,
        });
        await query(
          `UPDATE mba_demo_requests SET status = 'converted', trial_expires_at = $2, admin_notes = $3, updated_at = now() WHERE id = $1`,
          [row.id, result.record?.expires_at || null, `Key: ${result.licenseKey}`]
        );
        return res.json({ ok: true, licenseKey: result.licenseKey, demoUrl: canonicalPortalUrl(row.demo_url, row.demo_domain, row.product_code), record: result.record, message: result.message });
      }

      if (action === 'revoke') {
        await revokeSaasDomainRecord({ domain: row.demo_domain, clientName: row.shop_name, productCode: row.product_code, notes: notes || 'Revoked by admin' });
        await query(`UPDATE mba_demo_requests SET status = 'revoked', admin_notes = $2, updated_at = now() WHERE id = $1`, [row.id, notes || 'Revoked']);
        return res.json({ ok: true, message: `Demo domain "${row.demo_domain}" revoked.` });
      }

      if (action === 'mark_contacted') {
        await query(`UPDATE mba_demo_requests SET status = 'contacted', admin_notes = COALESCE(NULLIF($2, ''), admin_notes), updated_at = now() WHERE id = $1`, [row.id, notes]);
        return res.json({ ok: true, message: 'Marked as contacted.' });
      }

      if (action === 'delete') {
        await query(`DELETE FROM mba_demo_requests WHERE id = $1`, [row.id]);
        return res.json({ ok: true, deleted: true });
      }

      return res.status(400).json({ ok: false, error: 'Unsupported action.' });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });
}
