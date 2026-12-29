// Ghar Kharcha (GHAR) private family product tests.
process.env.NODE_ENV = 'test';
process.env.MBA_SAAS_SALT = 'test-saas-salt';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { buildSaasLicenseKey, verifySaasLicenseKey, isProductCodeCompatible, stripCredentials } from '../src/auth.js';

test('GHAR compat: GHAR key sirf GHAR ke liye, RICE se alag', () => {
  assert.equal(isProductCodeCompatible('GHAR', 'GHAR'), true);
  assert.equal(isProductCodeCompatible('GHAR_KHARCHA', 'GHAR'), true);
  assert.equal(isProductCodeCompatible('GHAR', 'RICE'), false);
  assert.equal(isProductCodeCompatible('RICE', 'GHAR'), false);
});

test('GHAR lifetime license key banta aur verify hota hai', () => {
  const domain = 'mirza-family.ghar.mbasofthub.com';
  const key = buildSaasLicenseKey({ productCode: 'GHAR', domain, expiresAt: new Date('2099-12-31'), normalizeTenant: (d) => String(d).toLowerCase() });
  assert.match(key, /^MBA-SAAS-GHAR-/);
  const ok = verifySaasLicenseKey(key, domain, 'GHAR', { normalizeTenant: (d) => String(d).toLowerCase() });
  assert.equal(ok.valid, true, ok.message);
  const wrong = verifySaasLicenseKey(key, domain, 'RICE', { normalizeTenant: (d) => String(d).toLowerCase() });
  assert.equal(wrong.valid, false);
});

test('stripCredentials: plain pin strip, pinHash sync hota hai', () => {
  const out = stripCredentials({ users: [{ name: 'Bhai', pin: '1234', pinHash: 'abc123', password: 'x' }] });
  assert.equal(out.users[0].pin, undefined);
  assert.equal(out.users[0].password, undefined);
  assert.equal(out.users[0].pinHash, 'abc123');
});

test('GHAR sync endpoints + private signup block mojood hain', () => {
  const idx = fs.readFileSync(new URL('../src/index.js', import.meta.url), 'utf8');
  assert.match(idx, /app\.get\('\/api\/ghar\/sync'/);
  assert.match(idx, /app\.post\('\/api\/ghar\/sync-batch'/);
  assert.match(idx, /ghar_sync_store/);
  assert.match(idx, /PRIVATE_PRODUCT/);
  const demo = fs.readFileSync(new URL('../src/analytics_and_demos.js', import.meta.url), 'utf8');
  assert.match(demo, /GHAR: 'ghar\.mbasofthub\.com'/);
  assert.match(demo, /productCode === 'GHAR'/);
  const db = fs.readFileSync(new URL('../src/db.js', import.meta.url), 'utf8');
  assert.match(db, /CREATE TABLE IF NOT EXISTS ghar_sync_store/);
  const admin = fs.readFileSync(new URL('../public/admin/index.html', import.meta.url), 'utf8');
  assert.match(admin, /value="GHAR"/);
});

test('expandSaasDomain: bare slug poora domain banta hai har product par', async () => {
  const { expandSaasDomain } = await import('../src/auth.js');
  assert.equal(expandSaasDomain('javedmirza', 'GHAR'), 'javedmirza.ghar.mbasofthub.com');
  assert.equal(expandSaasDomain('https://javedmirza', 'GHAR'), 'javedmirza.ghar.mbasofthub.com');
  assert.equal(expandSaasDomain('myshop', 'RICE'), 'myshop.humraz.mbasofthub.com');
  assert.equal(expandSaasDomain('myshop', 'SCH'), 'myshop.school.mbasofthub.com');
  assert.equal(expandSaasDomain('already.full.domain.com', 'GHAR'), 'already.full.domain.com');
  assert.equal(expandSaasDomain('', 'GHAR'), '');
});

test('admin cloud login + bare-slug migration + key tenantToken mojood hain', () => {
  const idx = fs.readFileSync(new URL('../src/index.js', import.meta.url), 'utf8');
  assert.match(idx, /expandSaasDomain\(rawDomain, productCode\)/);
  assert.match(idx, /ensureCloudLogin/);
  assert.match(idx, /adminUsername/);
  assert.match(idx, /UPDATE saas_domains SET domain = \$2/);
  assert.match(idx, /tenantToken,/);
  const admin = fs.readFileSync(new URL('../public/admin/index.html', import.meta.url), 'utf8');
  assert.match(admin, /saasCloudUser/);
  assert.match(admin, /saasCloudPass/);
  assert.match(admin, /res\.portalUrl/);
});
