// Sync-auth tests: restaurant tenant token flow (401 root-cause fix).
// Run: node --test test/syncauth.test.js
import { test } from 'node:test';
import assert from 'node:assert/strict';
import jwt from 'jsonwebtoken';
import { createTenantAuth, refreshTenantToken } from '../src/auth.js';

const SECRET = 'test-secret-that-is-at-least-32-chars-long!!';
const RESTAURANT_DOMAIN = 'qa-test-restaurant.restaurant.mbasofthub.com';
const LICENSE = 'MBA-SAAS-RES-FFFF-3214-DEADBEEF-ABC123';

const normalizeTenant = (raw) => String(raw || '').trim().toLowerCase()
  .replace(/^https?:\/\//, '').split('/')[0].split(':')[0].trim();

// Fake DB: saas_domains row for the approved restaurant trial tenant.
const fakeQuery = async (sql, params) => {
  if (/FROM saas_domains/i.test(sql) && params?.[0] === RESTAURANT_DOMAIN) {
    return { rows: [{ license_key: LICENSE }] };
  }
  if (/FROM tenants/i.test(sql)) return { rows: [] };
  return { rows: [] };
};

const auth = createTenantAuth({ query: fakeQuery, jwtSecret: SECRET, normalizeTenant });
const signToken = (payload) => jwt.sign(payload, SECRET, { expiresIn: '30d' });
const reqWith = (bearer) => ({ method: 'POST', headers: bearer ? { authorization: `Bearer ${bearer}` } : {}, query: {} });

test('restaurant sync: no credential -> 401 (the live bug)', async () => {
  const r = await auth.resolveAuth(reqWith(''), RESTAURANT_DOMAIN);
  assert.equal(r.ok, false);
  assert.equal(r.status, 401);
});

test('restaurant sync: stored license key bearer accepted', async () => {
  const r = await auth.resolveAuth(reqWith(LICENSE), RESTAURANT_DOMAIN);
  assert.equal(r.ok, true);
  assert.equal(r.auth.kind, 'license');
  assert.equal(r.auth.domain, RESTAURANT_DOMAIN);
});

test('restaurant sync: tenant_session JWT from verify-tenant-login accepted', async () => {
  const token = signToken({ purpose: 'tenant_session', domain: RESTAURANT_DOMAIN, user: 'admin', role: 'admin' });
  const r = await auth.resolveAuth(reqWith(token), RESTAURANT_DOMAIN);
  assert.equal(r.ok, true);
  assert.equal(r.auth.kind, 'tenant');
});

test('restaurant sync: token for another tenant -> 403', async () => {
  const token = signToken({ purpose: 'tenant_session', domain: 'other.restaurant.mbasofthub.com', user: 'admin' });
  const r = await auth.resolveAuth(reqWith(token), RESTAURANT_DOMAIN);
  assert.equal(r.ok, false);
  assert.equal(r.status, 403);
});

test('refresh: license key exchanges for fresh tenant token', async () => {
  const out = await refreshTenantToken(reqWith(LICENSE), RESTAURANT_DOMAIN, { resolveAuth: auth.resolveAuth, signToken });
  assert.equal(out.ok, true);
  assert.equal(out.via, 'license');
  const dec = jwt.verify(out.tenantToken, SECRET);
  assert.equal(dec.purpose, 'tenant_session');
  assert.equal(dec.domain, RESTAURANT_DOMAIN);
  // Fresh token passes sync auth.
  const r = await auth.resolveAuth(reqWith(out.tenantToken), RESTAURANT_DOMAIN);
  assert.equal(r.ok, true);
});

test('refresh: valid tenant token exchanges for fresh token', async () => {
  const old = signToken({ purpose: 'tenant_session', domain: RESTAURANT_DOMAIN, user: 'admin', role: 'admin' });
  const out = await refreshTenantToken(reqWith(old), RESTAURANT_DOMAIN, { resolveAuth: auth.resolveAuth, signToken });
  assert.equal(out.ok, true);
  assert.equal(out.via, 'tenant');
});

test('refresh: expired token alone stays dead (401)', async () => {
  const expired = jwt.sign({ purpose: 'tenant_session', domain: RESTAURANT_DOMAIN }, SECRET, { expiresIn: '-10s' });
  const out = await refreshTenantToken(reqWith(expired), RESTAURANT_DOMAIN, { resolveAuth: auth.resolveAuth, signToken });
  assert.equal(out.ok, false);
  assert.equal(out.status, 401);
});

test('refresh: wrong license key -> 401; missing domain -> 400', async () => {
  const bad = await refreshTenantToken(reqWith('MBA-SAAS-RES-FFFF-3214-DEADBEEF-000000'), RESTAURANT_DOMAIN, { resolveAuth: auth.resolveAuth, signToken });
  assert.equal(bad.ok, false);
  assert.equal(bad.status, 401);
  const noDomain = await refreshTenantToken(reqWith(LICENSE), '', { resolveAuth: auth.resolveAuth, signToken });
  assert.equal(noDomain.ok, false);
  assert.equal(noDomain.status, 400);
});

test('refresh: numeric user token cannot mint tenant token', async () => {
  const userToken = signToken({ id: 7, tenant_id: 3, role: 'staff' });
  const out = await refreshTenantToken(reqWith(userToken), RESTAURANT_DOMAIN, { resolveAuth: auth.resolveAuth, signToken });
  assert.equal(out.ok, false);
  assert.equal(out.status, 403);
});
