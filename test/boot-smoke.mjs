// Boot smoke: real (WASM) Postgres via PGlite socket + full schema init +
// live HTTP checks against the real server process code path.
// Run: node test/boot-smoke.mjs
import { PGlite } from '@electric-sql/pglite';
import { PGLiteSocketServer } from '@electric-sql/pglite-socket';
import { spawn } from 'child_process';

const db = await PGlite.create();
const server = new PGLiteSocketServer({ db, port: 55433, host: '127.0.0.1' });
await server.start();
console.log('PGlite socket up');

const env = {
  ...process.env,
  DATABASE_URL: 'postgres://postgres:postgres@127.0.0.1:55433/postgres',
  JWT_SECRET: 'boot-smoke-secret-at-least-32-chars-long!',
  MBA_ADMIN_SECRET: 'boot-smoke-admin-secret',
  MBA_SAAS_SALT: 'boot-smoke-salt',
  PORT: '4417',
  NODE_ENV: 'development',
  PG_POOL_MAX: '1',
};
const child = spawn('node', ['src/index.js'], { env, cwd: new URL('..', import.meta.url).pathname });
let out = '';
child.stdout.on('data', (d) => { out += d; });
child.stderr.on('data', (d) => { out += d; });

const deadline = Date.now() + 60000;
let health = null;
while (Date.now() < deadline) {
  try {
    const r = await fetch('http://127.0.0.1:4417/api/health');
    if (r.ok) { health = await r.json(); break; }
  } catch { /* not up yet */ }
  await new Promise((r) => setTimeout(r, 500));
}
if (!health) {
  console.error('BOOT FAILED. Server output:\n', out.slice(-3000));
  child.kill(); await server.stop(); process.exit(1);
}
console.log('health:', JSON.stringify(health));

async function call(method, path, body, headers = {}) {
  const r = await fetch(`http://127.0.0.1:4417${path}`, {
    method, headers: { 'Content-Type': 'application/json', ...headers },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: r.status, json: await r.json().catch(() => null) };
}

let r = await call('GET', '/api/saas/status?domain=fake-xyz.school.mbasofthub.com&product=SCH');
console.log('fake tenant status exists:', r.json?.exists, r.json?.status);
if (r.json?.exists !== false) throw new Error('fake tenant must be exists:false');

r = await call('POST', '/api/saas/demo-request', {
  productCode: 'SCH', ownerName: 'Boot Owner', shopName: 'Boot Test School',
  phone: '03009998877', email: 'boot@example.com', city: 'Quetta', adminPassword: 'BootPass#123',
});
console.log('signup:', r.status, JSON.stringify(r.json).slice(0,400));
if (!r.json?.ok || !r.json?.token) throw new Error('signup failed');
const domain = r.json.demoDomain; const token = r.json.token;

r = await call('POST', '/api/saas/demo-request', {
  productCode: 'SCH', ownerName: 'Boot Owner', shopName: 'Boot Test School',
  phone: '03009998877', email: 'boot@example.com', city: 'Quetta', adminPassword: 'OtherPass#999',
});
console.log('repeat signup idempotent:', r.json?.alreadyRegistered, r.json?.demoDomain === domain);
if (!r.json?.alreadyRegistered) throw new Error('repeat signup must be idempotent');

r = await call('GET', `/api/db/sync?tenant=${domain}`);
console.log('sync no token:', r.status);
if (r.status !== 401) throw new Error('sync without token must be 401');

r = await call('POST', '/api/school/update', { tables: { students: [{ id: 's1', name: 'Kid', pin: '1234', pinHash: 'h' }] } }, { Authorization: `Bearer ${token}` });
console.log('school update with token:', r.status, r.json?.ok);
if (r.status !== 200) throw new Error('school update with token failed');

r = await call('GET', `/api/school/sync?tenant=${domain}`, null, { Authorization: `Bearer ${token}` });
const kid = r.json?.data?.students?.[0];
console.log('school sync pin stripped:', kid?.pin === undefined, 'pinHash kept:', kid?.pinHash === 'h');
if (kid?.pin !== undefined) throw new Error('plaintext pin must be stripped');

console.log('BOOT SMOKE PASS');
child.kill();
await server.stop();
process.exit(0);
