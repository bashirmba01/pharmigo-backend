// Round 7 backend security tests — run: npm test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import jwt from 'jsonwebtoken';
import {
  resolveJwtSecret, createRateLimiter, stripCredentials,
  hashTenantSecret, verifyTenantSecret,
  buildSaasLicenseKey, verifySaasLicenseKey, computeDomainHash8, computeSaasSignature, LEGACY_SAAS_SALT,
  createTenantAuth, decideSlugAction, hashOtp,
  phmEquivalentDomains, isEquivalentTenantDomain, tenantDomainSlug,
} from '../src/auth.js';

const normalizeTenant = (raw) => {
  let clean = String(raw || '').trim().toLowerCase();
  clean = clean.replace(/^https?:\/\//, '').split('/')[0].split(':')[0].trim();
  if (!clean || clean === 'default' || clean === 'null' || clean === 'undefined') return 'pharmigo.mbasofthub.com';
  return clean;
};
const SECRET = 'test-secret-that-is-at-least-32-chars-long!!';

test('resolveJwtSecret fails closed in production', () => {
  assert.throws(() => resolveJwtSecret({ NODE_ENV: 'production' }), /JWT_SECRET/);
  assert.throws(() => resolveJwtSecret({ NODE_ENV: 'production', JWT_SECRET: 'short' }), /JWT_SECRET/);
  assert.equal(resolveJwtSecret({ NODE_ENV: 'production', JWT_SECRET: SECRET }), SECRET);
  assert.ok(resolveJwtSecret({}).length >= 32); // ephemeral dev secret
});

test('rate limiter blocks after max', () => {
  const rl = createRateLimiter({ windowMs: 60000, max: 3 });
  assert.equal(rl.check('k', 1000).allowed, true);
  assert.equal(rl.check('k', 1001).allowed, true);
  assert.equal(rl.check('k', 1002).allowed, true);
  assert.equal(rl.check('k', 1003).allowed, false);
  assert.equal(rl.check('other', 1003).allowed, true);
  assert.equal(rl.check('k', 1000 + 61000).allowed, true);
});

test('stripCredentials removes plaintext secrets, keeps hashes', () => {
  const out = stripCredentials({
    employees: [{ name: 'A', password: 'x', pin: '1234', passwordHash: 'h1', pinHash: 'h2' }],
    settings: { financialPin: '9999', financialPinHash: 'h3', wifiPassword: 'w', schoolName: 'S' },
    students: [{ pin: '1111', pinHash: 'h4' }],
  });
  assert.equal(out.employees[0].password, undefined);
  assert.equal(out.employees[0].pin, undefined);
  assert.equal(out.employees[0].passwordHash, 'h1');
  assert.equal(out.employees[0].pinHash, 'h2');
  assert.equal(out.settings.financialPin, undefined);
  assert.equal(out.settings.wifiPassword, undefined);
  assert.equal(out.settings.financialPinHash, 'h3');
  assert.equal(out.settings.schoolName, 'S');
  assert.equal(out.students[0].pin, undefined);
  assert.equal(out.students[0].pinHash, 'h4');
});

test('tenant secret hashing roundtrip + legacy sha256 upgrade flag', () => {
  const h = hashTenantSecret('school-a.school.mbasofthub.com', 'MBA-REC-SCH-ABCD1234');
  assert.equal(verifyTenantSecret('school-a.school.mbasofthub.com', 'MBA-REC-SCH-ABCD1234', h).ok, true);
  assert.equal(verifyTenantSecret('other.school.mbasofthub.com', 'MBA-REC-SCH-ABCD1234', h).ok, false);
  assert.equal(verifyTenantSecret('school-a.school.mbasofthub.com', 'wrong', h).ok, false);
});

test('license: magic renewal keys rejected', () => {
  for (const k of ['PHARM-RENEW-30D', 'PHARM-RENEW-1Y']) {
    const r = verifySaasLicenseKey(k, 'a.pharma.mbasofthub.com', 'PHM', { normalizeTenant });
    assert.equal(r.valid, false, k);
  }
});

test('license: env-salt key verifies; forged legacy-salt key rejected without stored match', () => {
  const env = { MBA_SAAS_SALT: 'unit-test-salt-xyz' };
  const domain = 'shop1.pharma.mbasofthub.com';
  const key = buildSaasLicenseKey({ productCode: 'PHM', expiresAt: new Date(Date.now() + 86400000 * 30), domain, normalizeTenant, env });
  assert.equal(verifySaasLicenseKey(key, domain, 'PHM', { normalizeTenant, env }).valid, true);
  // Forged with the public legacy salt, not stored on the domain -> rejected
  const expHex = (Math.floor((Date.now() + 86400000 * 365) / 86400000) & 0xffff).toString(16).toUpperCase().padStart(4, '0');
  const dh = computeDomainHash8(domain, normalizeTenant);
  const forged = `MBA-SAAS-PHM-${expHex}-3214-${dh}-${computeSaasSignature('PHM', expHex, '3214', dh, LEGACY_SAAS_SALT)}`;
  assert.equal(verifySaasLicenseKey(forged, domain, 'PHM', { normalizeTenant, env }).valid, false);
  // Same legacy key accepted when it is the stored key for the domain
  assert.equal(verifySaasLicenseKey(forged, domain, 'PHM', { normalizeTenant, env, storedLicenseKey: forged }).valid, true);
  // Wrong domain rejected
  assert.equal(verifySaasLicenseKey(key, 'other.pharma.mbasofthub.com', 'PHM', { normalizeTenant, env }).valid, false);
});

function fakeRes() {
  return {
    statusCode: 200, body: null, headers: {},
    status(c) { this.statusCode = c; return this; },
    json(b) { this.body = b; return this; },
    setHeader(k, v) { this.headers[k] = v; },
  };
}
const fakeQuery = async (sql, params) => {
  if (sql.includes('FROM saas_domains')) {
    return { rows: params[0] === 'lic.pharma.mbasofthub.com' ? [{ license_key: 'MBA-SAAS-PHM-AAAA-3214-XXXXXXXX-YYYYYY' }] : [] };
  }
  if (sql.includes('FROM tenants')) return { rows: [{ slug: 'default' }] };
  return { rows: [] };
};
const getDomain = (req) => req.query?.tenant || 'a.pharma.mbasofthub.com';

test('tenant auth: no token -> 401, wrong tenant -> 403, right tenant -> next', async () => {
  const auth = createTenantAuth({ query: fakeQuery, jwtSecret: SECRET, normalizeTenant });
  const mw = auth.requireTenantDomain(getDomain);

  let res = fakeRes(); let nexted = false;
  await mw({ headers: {}, query: { tenant: 'a.pharma.mbasofthub.com' }, method: 'GET' }, res, () => { nexted = true; });
  assert.equal(res.statusCode, 401); assert.equal(nexted, false);

  const tokA = jwt.sign({ purpose: 'tenant_session', domain: 'a.pharma.mbasofthub.com', user: 'admin' }, SECRET);
  res = fakeRes(); nexted = false;
  const req2 = { headers: { authorization: `Bearer ${tokA}` }, query: { tenant: 'b.pharma.mbasofthub.com' }, method: 'GET' };
  await mw(req2, res, () => { nexted = true; });
  assert.equal(res.statusCode, 403); assert.equal(nexted, false);

  res = fakeRes(); nexted = false;
  const req3 = { headers: { authorization: `Bearer ${tokA}` }, query: { tenant: 'a.pharma.mbasofthub.com' }, method: 'GET' };
  await mw(req3, res, () => { nexted = true; });
  assert.equal(nexted, true); assert.equal(req3.tenantDomain, 'a.pharma.mbasofthub.com');

  // Garbage token -> 401
  res = fakeRes(); nexted = false;
  await mw({ headers: { authorization: 'Bearer not-a-token' }, query: { tenant: 'a.pharma.mbasofthub.com' }, method: 'GET' }, res, () => { nexted = true; });
  assert.equal(res.statusCode, 401);

  // Stored license key as Bearer (Restaurant client) -> next
  res = fakeRes(); nexted = false;
  const req5 = { headers: { authorization: 'Bearer MBA-SAAS-PHM-AAAA-3214-XXXXXXXX-YYYYYY' }, query: { tenant: 'lic.pharma.mbasofthub.com' }, method: 'GET' };
  await mw(req5, res, () => { nexted = true; });
  assert.equal(nexted, true); assert.equal(req5.auth.kind, 'license');

  // Master token -> any tenant
  const master = jwt.sign({ role: 'mba_super_admin' }, SECRET);
  res = fakeRes(); nexted = false;
  await mw({ headers: { authorization: `Bearer ${master}` }, query: { tenant: 'zzz.pharma.mbasofthub.com' }, method: 'GET' }, res, () => { nexted = true; });
  assert.equal(nexted, true);
});

test('tenant auth: legacy grace only when explicitly enabled', async () => {
  const auth = createTenantAuth({ query: fakeQuery, jwtSecret: SECRET, normalizeTenant, allowLegacy: true });
  const mw = auth.requireTenantDomain(getDomain);
  const res = fakeRes(); let nexted = false;
  const req = { headers: {}, query: { tenant: 'a.pharma.mbasofthub.com' }, method: 'GET', path: '/api/db/sync' };
  await mw(req, res, () => { nexted = true; });
  assert.equal(nexted, true);
  assert.equal(req.auth.kind, 'legacy');
  assert.equal(res.headers['X-Auth-Warning'], 'legacy-unauthenticated-sync');
});

test('slug decision: placeholder reuse, same-owner idempotent, real collision suffix', () => {
  const def = 'JINN-QA-ROUND6-SCHOOL-QUETTA Institute';
  assert.equal(decideSlugAction({ existingDomain: null, existingRequest: null, phone: '0300', defaultClientName: def }).action, 'create');
  assert.equal(decideSlugAction({
    existingDomain: { status: 'unactivated', client_name: def }, existingRequest: null, phone: '0300', defaultClientName: def,
  }).action, 'reuse_placeholder');
  assert.equal(decideSlugAction({
    existingDomain: { status: 'trial', client_name: 'Jinn QA Round6 School Quetta' },
    existingRequest: { phone: '03001234567' }, phone: '03001234567', defaultClientName: def,
  }).action, 'reuse_existing_request');
  assert.equal(decideSlugAction({
    existingDomain: { status: 'active', client_name: 'Someone Else School' },
    existingRequest: { phone: '03999999999' }, phone: '03001234567', defaultClientName: def,
  }).action, 'suffix_collision');
});

test('phm portal-host alias: pharma/pharmigo bases are the same tenant, others exact only', () => {
  assert.deepEqual(phmEquivalentDomains('qa-pharmacy.pharma.mbasofthub.com'), [
    'qa-pharmacy.pharmigo.mbasofthub.com', 'qa-pharmacy.pharma.mbasofthub.com',
  ]);
  assert.deepEqual(phmEquivalentDomains('qa-pharmacy.pharmigo.mbasofthub.com'), [
    'qa-pharmacy.pharmigo.mbasofthub.com', 'qa-pharmacy.pharma.mbasofthub.com',
  ]);
  assert.equal(isEquivalentTenantDomain('qa-pharmacy.pharma.mbasofthub.com', 'qa-pharmacy.pharmigo.mbasofthub.com'), true);
  assert.equal(isEquivalentTenantDomain('https://QA-Pharmacy.Pharma.Mbasofthub.com/', 'qa-pharmacy.pharmigo.mbasofthub.com'), true);
  assert.equal(isEquivalentTenantDomain('qa-pharmacy.pharma.mbasofthub.com', 'other.pharmigo.mbasofthub.com'), false);
  // Non-Pharmigo products never alias across bases.
  assert.equal(isEquivalentTenantDomain('qa-pharmacy.school.mbasofthub.com', 'qa-pharmacy.pharmigo.mbasofthub.com'), false);
  assert.deepEqual(phmEquivalentDomains('qa-school.school.mbasofthub.com'), ['qa-school.school.mbasofthub.com']);
  assert.equal(tenantDomainSlug('qa-pharmacy.pharma.mbasofthub.com'), 'qa-pharmacy');
  assert.equal(isEquivalentTenantDomain('', 'qa-pharmacy.pharmigo.mbasofthub.com'), false);
});

test('otp hash is domain+email bound', () => {
  assert.notEqual(hashOtp('a.x.com', 'e@x.com', '123456'), hashOtp('b.x.com', 'e@x.com', '123456'));
  assert.equal(hashOtp('a.x.com', 'e@x.com', '123456'), hashOtp('a.x.com', 'e@x.com', '123456'));
});
