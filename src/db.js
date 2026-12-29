// PostgreSQL connection pool
import 'dotenv/config';
import pg from 'pg';
import { initDesktopLicensingSchema } from './desktop_licensing.js';
import { initAnalyticsAndDemoSchema } from './analytics_and_demos.js';
import { initDeviceSchema } from './devices.js';
import { initHardwareSchema } from './hardware.js';
import { TENANT_SNAPSHOTS_SQL, TENANT_SNAPSHOTS_INDEX_SQL } from './snapshots.js';
const { Pool } = pg;

if (!process.env.DATABASE_URL && process.env.NODE_ENV !== 'test') {
  console.error('❌ DATABASE_URL not set in .env');
  process.exit(1);
}

const isCloudPostgres = process.env.DATABASE_URL && (process.env.DATABASE_URL.includes('neon.tech') || process.env.DATABASE_URL.includes('sslmode=require'));

export const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: isCloudPostgres ? { rejectUnauthorized: false } : undefined,
  max: Number(process.env.PG_POOL_MAX) || 10,
});

let queryOverride = null;
// Test hook: lets unit/integration tests inject an in-memory query fake.
export function __setQueryForTests(fn) { queryOverride = fn; }

export async function query(sql, params = []) {
  if (queryOverride) return queryOverride(sql, params);
  const client = await pool.connect();
  try {
    return await client.query(sql, params);
  } finally {
    client.release();
  }
}

// ── Humraz Rice tenant seed ─────────────────────────────────────────────────
// A new RICE tenant starts with editable defaults so the first cloud pull
// already carries the katoti (deduction) rates and one Gudam: Malik changes
// rates in Settings, Munshi PIN accounts are created in Settings (never at
// signup). Every row is INSERT ... ON CONFLICT DO NOTHING, so re-seeding an
// existing tenant can never clobber live data.
export const RICE_DEFAULT_KATOTI = {
  aarhatPct: 2.5,
  mazdooriPerBori: 50,
  tulaiPerBori: 20,
  bardanaPerBori: 100,
  marketFeePct: 0,
  munshianaPerBori: 0,
};

export function riceSeedTables(shopName = '') {
  const name = String(shopName || '').trim().slice(0, 120);
  return {
    settings: {
      shopName: name,
      brandName: name,
      currency: 'Rs',
      maundKg: 40,
      katoti: { ...RICE_DEFAULT_KATOTI },
      seededDefaults: true,
    },
    godowns: [{ id: 'gudam-1', name: 'Gudam 1', location: '', capacityBori: 0 }],
    godown_stock: [],
    parties: [],
    aamad: [],
    boli_sales: [],
    hisaab: [],
    parchis: [],
    khata_entries: [],
    payments: [],
    rokar: [],
    expenses: [],
    munshis: [],
    audit_log: [],
    whatsapp_log: [],
  };
}

export async function seedRiceTenantDefaults(q, tenantId, shopName = '') {
  const tenant = String(tenantId || '').trim().toLowerCase();
  if (!tenant) return { seeded: [] };
  const seeded = [];
  for (const [tableKey, data] of Object.entries(riceSeedTables(shopName))) {
    const r = await q(
      `INSERT INTO rice_sync_store (tenant_id, table_key, data, updated_at)
       VALUES ($1, $2, $3::jsonb, now())
       ON CONFLICT (tenant_id, table_key) DO NOTHING
       RETURNING table_key`,
      [tenant, tableKey, JSON.stringify(data)]
    ).catch(() => ({ rows: [] }));
    if (r.rows?.length) seeded.push(tableKey);
  }
  return { seeded };
}

// Run fn(q) inside a single transaction on one pooled client. In tests the
// query override (single in-memory connection) receives BEGIN/COMMIT.
export async function withTransaction(fn) {
  if (queryOverride) {
    await queryOverride('BEGIN');
    try {
      const out = await fn((sql, params = []) => queryOverride(sql, params));
      await queryOverride('COMMIT');
      return out;
    } catch (err) {
      await queryOverride('ROLLBACK').catch(() => {});
      throw err;
    }
  }
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const out = await fn((sql, params = []) => client.query(sql, params));
    await client.query('COMMIT');
    return out;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

export function nowIso() {
  return new Date().toISOString();
}

// Initialize all database tables
export async function initSchema() {
  await query(`
    CREATE TABLE IF NOT EXISTS tenants (
      id serial PRIMARY KEY,
      name text NOT NULL DEFAULT 'Pharmigo Pharmacy',
      slug text UNIQUE,
      status text DEFAULT 'active',
      tier text DEFAULT 'single_pc',
      created_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS licenses (
      id serial PRIMARY KEY,
      license_key text UNIQUE NOT NULL,
      tenant_id int REFERENCES tenants(id),
      tier text DEFAULT 'single_pc',
      status text DEFAULT 'active',
      machine_hwid text,
      max_branches int DEFAULT 1,
      max_devices int DEFAULT 1,
      expires_at timestamptz,
      activated_at timestamptz,
      created_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS users (
      id serial PRIMARY KEY,
      tenant_id int REFERENCES tenants(id),
      username text NOT NULL,
      password_hash text NOT NULL,
      role text DEFAULT 'cashier',
      agency_id text,
      is_active bool DEFAULT true,
      created_at timestamptz DEFAULT now(),
      UNIQUE(tenant_id, username)
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS settings (
      id serial PRIMARY KEY,
      tenant_id int REFERENCES tenants(id),
      key text NOT NULL,
      value text,
      UNIQUE(tenant_id, key)
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS agencies (
      id serial PRIMARY KEY,
      tenant_id int REFERENCES tenants(id),
      agency_code text NOT NULL,
      name text NOT NULL,
      city text,
      partner_name text,
      username text,
      password_hash text,
      is_active bool DEFAULT true,
      created_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS products (
      id serial PRIMARY KEY,
      tenant_id int REFERENCES tenants(id),
      agency_id text,
      name text NOT NULL,
      generic_name text,
      manufacturer text,
      category text DEFAULT 'medicine',
      unit text DEFAULT 'strip',
      purchase_price numeric DEFAULT 0,
      sale_price numeric DEFAULT 0,
      stock_qty numeric DEFAULT 0,
      min_stock numeric DEFAULT 10,
      is_narcotic bool DEFAULT false,
      is_active bool DEFAULT true,
      created_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS batches (
      id serial PRIMARY KEY,
      tenant_id int REFERENCES tenants(id),
      product_id int REFERENCES products(id),
      batch_number text,
      expiry_date date,
      qty numeric DEFAULT 0,
      purchase_price numeric DEFAULT 0,
      created_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS customers (
      id serial PRIMARY KEY,
      tenant_id int REFERENCES tenants(id),
      agency_id text,
      name text NOT NULL,
      phone text,
      address text,
      credit_limit numeric DEFAULT 0,
      balance numeric DEFAULT 0,
      is_active bool DEFAULT true,
      created_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS suppliers (
      id serial PRIMARY KEY,
      tenant_id int REFERENCES tenants(id),
      agency_id text,
      name text NOT NULL,
      phone text,
      address text,
      balance numeric DEFAULT 0,
      is_active bool DEFAULT true,
      created_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS sales (
      id serial PRIMARY KEY,
      tenant_id int REFERENCES tenants(id),
      agency_id text,
      invoice_no text,
      customer_id int REFERENCES customers(id),
      subtotal numeric DEFAULT 0,
      discount numeric DEFAULT 0,
      total numeric DEFAULT 0,
      paid numeric DEFAULT 0,
      change_due numeric DEFAULT 0,
      payment_method text DEFAULT 'cash',
      narration text,
      created_by int REFERENCES users(id),
      created_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS sale_items (
      id serial PRIMARY KEY,
      sale_id int REFERENCES sales(id) ON DELETE CASCADE,
      product_id int REFERENCES products(id),
      batch_id int REFERENCES batches(id),
      qty numeric NOT NULL,
      unit_price numeric NOT NULL,
      discount numeric DEFAULT 0,
      total numeric NOT NULL
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS purchases (
      id serial PRIMARY KEY,
      tenant_id int REFERENCES tenants(id),
      agency_id text,
      po_number text,
      supplier_id int REFERENCES suppliers(id),
      subtotal numeric DEFAULT 0,
      discount numeric DEFAULT 0,
      total numeric DEFAULT 0,
      paid numeric DEFAULT 0,
      status text DEFAULT 'draft',
      narration text,
      created_by int REFERENCES users(id),
      created_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS purchase_items (
      id serial PRIMARY KEY,
      purchase_id int REFERENCES purchases(id) ON DELETE CASCADE,
      product_id int REFERENCES products(id),
      batch_number text,
      expiry_date date,
      qty numeric NOT NULL,
      unit_price numeric NOT NULL,
      sale_price numeric DEFAULT 0,
      total numeric NOT NULL
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS returns (
      id serial PRIMARY KEY,
      tenant_id int REFERENCES tenants(id),
      agency_id text,
      sale_id int REFERENCES sales(id),
      return_no text,
      total numeric DEFAULT 0,
      reason text,
      created_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS expenses (
      id serial PRIMARY KEY,
      tenant_id int REFERENCES tenants(id),
      agency_id text,
      category text,
      amount numeric NOT NULL,
      description text,
      created_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS employees (
      id serial PRIMARY KEY,
      tenant_id int REFERENCES tenants(id),
      agency_id text,
      name text NOT NULL,
      role text DEFAULT 'cashier',
      phone text,
      salary numeric DEFAULT 0,
      pin text,
      user_id int REFERENCES users(id),
      is_active bool DEFAULT true,
      joined_at date DEFAULT CURRENT_DATE
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS narcotic_register (
      id serial PRIMARY KEY,
      tenant_id int REFERENCES tenants(id),
      agency_id text,
      product_id int REFERENCES products(id),
      patient_name text,
      doctor_name text,
      prescription_no text,
      qty_dispensed numeric,
      dispensed_at timestamptz DEFAULT now()
    )
  `);

  // --- Restaurant ERP Hybrid Cloud Tables ---
  await query(`
    CREATE TABLE IF NOT EXISTS restaurant_orders (
      id serial PRIMARY KEY,
      tenant_id text NOT NULL DEFAULT 'restaurant.mbasofthub.com',
      order_id text UNIQUE NOT NULL,
      order_number text NOT NULL,
      kot_number int,
      order_type text DEFAULT 'dine_in',
      table_id text,
      table_number text,
      room_number text,
      customer_name text,
      customer_phone text,
      delivery_address text,
      delivery_location_url text,
      rider_id text,
      rider_name text,
      waiter_id text,
      waiter_name text,
      waiter_commission numeric DEFAULT 0,
      items jsonb DEFAULT '[]'::jsonb,
      subtotal numeric DEFAULT 0,
      discount numeric DEFAULT 0,
      tax_amount numeric DEFAULT 0,
      service_charges numeric DEFAULT 0,
      delivery_fee numeric DEFAULT 0,
      total_amount numeric DEFAULT 0,
      payment_method text DEFAULT 'cash',
      payment_status text DEFAULT 'pending',
      status text DEFAULT 'kot_printed',
      timestamp timestamptz DEFAULT now(),
      created_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS restaurant_menu_items (
      id text PRIMARY KEY,
      name text NOT NULL,
      name_urdu text,
      category text,
      price numeric DEFAULT 0,
      cost_price numeric DEFAULT 0,
      portion_type text,
      half_price numeric,
      full_price numeric,
      spicy_level text,
      prep_time_mins int DEFAULT 15,
      calories int,
      image text,
      barcode text,
      is_available bool DEFAULT true,
      variants jsonb,
      modifiers jsonb,
      updated_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS restaurant_tables (
      id text PRIMARY KEY,
      table_number text NOT NULL,
      capacity int DEFAULT 4,
      floor_id text,
      status text DEFAULT 'vacant',
      current_order_id text,
      waiter_name text,
      guest_count int,
      updated_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS restaurant_settings (
      id serial PRIMARY KEY,
      tenant_id text NOT NULL DEFAULT 'restaurant.mbasofthub.com',
      key text UNIQUE NOT NULL,
      value jsonb,
      updated_at timestamptz DEFAULT now()
    )
  `);

  // Ensure tenant_id exists on pre-existing Restaurant tables for multi-tenant SaaS isolation
  await query(`ALTER TABLE restaurant_orders ADD COLUMN IF NOT EXISTS tenant_id text NOT NULL DEFAULT 'restaurant.mbasofthub.com'`).catch(() => {});
  await query(`ALTER TABLE restaurant_menu_items ADD COLUMN IF NOT EXISTS tenant_id text NOT NULL DEFAULT 'restaurant.mbasofthub.com'`).catch(() => {});
  await query(`ALTER TABLE restaurant_tables ADD COLUMN IF NOT EXISTS tenant_id text NOT NULL DEFAULT 'restaurant.mbasofthub.com'`).catch(() => {});
  await query(`ALTER TABLE restaurant_settings ADD COLUMN IF NOT EXISTS tenant_id text NOT NULL DEFAULT 'restaurant.mbasofthub.com'`).catch(() => {});

  // --- School & Madrasa ERP Hybrid Tables ---
  await query(`
    CREATE TABLE IF NOT EXISTS school_students (
      id text PRIMARY KEY,
      tenant_id text DEFAULT 'default_school',
      roll_number text,
      name text NOT NULL,
      father_name text,
      class_id text,
      class_name text,
      phone text,
      status text DEFAULT 'Active',
      data jsonb DEFAULT '{}'::jsonb,
      updated_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS school_teachers (
      id text PRIMARY KEY,
      tenant_id text DEFAULT 'default_school',
      name text NOT NULL,
      phone text,
      subject text,
      salary numeric DEFAULT 0,
      data jsonb DEFAULT '{}'::jsonb,
      updated_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS school_classes (
      id text PRIMARY KEY,
      tenant_id text DEFAULT 'default_school',
      name text NOT NULL,
      section text,
      monthly_fee numeric DEFAULT 0,
      data jsonb DEFAULT '{}'::jsonb,
      updated_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS school_fees (
      id text PRIMARY KEY,
      tenant_id text DEFAULT 'default_school',
      student_id text,
      student_name text,
      amount numeric DEFAULT 0,
      amount_paid numeric DEFAULT 0,
      status text DEFAULT 'Unpaid',
      period_month int,
      period_year int,
      data jsonb DEFAULT '{}'::jsonb,
      updated_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS school_attendance (
      id serial PRIMARY KEY,
      tenant_id text DEFAULT 'default_school',
      date date NOT NULL,
      records jsonb DEFAULT '[]'::jsonb,
      updated_at timestamptz DEFAULT now(),
      UNIQUE(tenant_id, date)
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS school_transactions (
      id text PRIMARY KEY,
      tenant_id text DEFAULT 'default_school',
      type text,
      category text,
      amount numeric DEFAULT 0,
      description text,
      date date DEFAULT CURRENT_DATE,
      created_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS school_settings (
      id serial PRIMARY KEY,
      tenant_id text DEFAULT 'default_school',
      key text NOT NULL,
      value jsonb,
      updated_at timestamptz DEFAULT now(),
      UNIQUE(tenant_id, key)
    )
  `);

  // --- Shoppigo Retail & Enterprise Hybrid Tables ---
  await query(`
    CREATE TABLE IF NOT EXISTS shopigo_products (
      id text PRIMARY KEY,
      tenant_id text DEFAULT 'default_shop',
      name text NOT NULL,
      category text,
      barcode text,
      cost_price numeric DEFAULT 0,
      sale_price numeric DEFAULT 0,
      stock_qty numeric DEFAULT 0,
      min_stock numeric DEFAULT 5,
      is_active bool DEFAULT true,
      data jsonb DEFAULT '{}'::jsonb,
      updated_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS shopigo_customers (
      id text PRIMARY KEY,
      tenant_id text DEFAULT 'default_shop',
      name text NOT NULL,
      phone text,
      balance numeric DEFAULT 0,
      data jsonb DEFAULT '{}'::jsonb,
      updated_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS shopigo_sales (
      id serial PRIMARY KEY,
      tenant_id text DEFAULT 'default_shop',
      client_uuid text UNIQUE NOT NULL,
      invoice_no text,
      customer_id text,
      customer_name text,
      items jsonb DEFAULT '[]'::jsonb,
      subtotal numeric DEFAULT 0,
      discount numeric DEFAULT 0,
      tax numeric DEFAULT 0,
      total numeric DEFAULT 0,
      payment_method text DEFAULT 'cash',
      status text DEFAULT 'completed',
      created_at timestamptz DEFAULT now()
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS shopigo_settings (
      id serial PRIMARY KEY,
      tenant_id text DEFAULT 'default_shop',
      key text NOT NULL,
      value jsonb,
      updated_at timestamptz DEFAULT now(),
      UNIQUE(tenant_id, key)
    )
  `);

  // --- Pharmigo Cloud Synchronization Store (Multi-Tenant Isolated by Domain/Tenant) ---
  await query(`
    CREATE TABLE IF NOT EXISTS pharmigo_sync_store (
      id serial PRIMARY KEY,
      tenant_id text NOT NULL DEFAULT 'pharmigo.mbasofthub.com',
      table_key text NOT NULL,
      data jsonb,
      updated_at timestamptz DEFAULT now()
    )
  `);

  // Safe live migration for existing pharmigo_sync_store rows
  try {
    await query(`ALTER TABLE pharmigo_sync_store ADD COLUMN IF NOT EXISTS tenant_id text NOT NULL DEFAULT 'pharmigo.mbasofthub.com'`);
    await query(`ALTER TABLE pharmigo_sync_store DROP CONSTRAINT IF EXISTS pharmigo_sync_store_table_key_key`);
    await query(`CREATE UNIQUE INDEX IF NOT EXISTS idx_pharmigo_sync_tenant_table ON pharmigo_sync_store (tenant_id, table_key)`);
  } catch (migErr) {
    console.warn('Sync store tenant migration warning:', migErr.message);
  }

  // --- School & Madrasa Cloud Synchronization Store (Multi-Tenant Isolated by Domain/Tenant) ---
  await query(`
    CREATE TABLE IF NOT EXISTS school_sync_store (
      id serial PRIMARY KEY,
      tenant_id text NOT NULL DEFAULT 'school.mbasofthub.com',
      table_key text NOT NULL,
      data jsonb,
      updated_at timestamptz DEFAULT now(),
      UNIQUE(tenant_id, table_key)
    )
  `);

  // --- Restaurant & Hotel Cloud Synchronization Store (Multi-Tenant Isolated by Domain/Tenant) ---
  await query(`
    CREATE TABLE IF NOT EXISTS restaurant_sync_store (
      id serial PRIMARY KEY,
      tenant_id text NOT NULL DEFAULT 'restaurant.mbasofthub.com',
      table_key text NOT NULL,
      data jsonb,
      updated_at timestamptz DEFAULT now(),
      UNIQUE(tenant_id, table_key)
    )
  `);

  // --- Shopigo Multi-Tenant Cloud Synchronization Store (All-in-One Commercial ERP) ---
  await query(`
    CREATE TABLE IF NOT EXISTS shopigo_sync_store (
      id serial PRIMARY KEY,
      tenant_id text NOT NULL DEFAULT 'shopigo.pages.dev',
      table_key text NOT NULL,
      data jsonb,
      updated_at timestamptz DEFAULT now(),
      UNIQUE(tenant_id, table_key)
    )
  `);

  // --- Humraz Rice (Rice Commission Agent) Cloud Synchronization Store (Multi-Tenant Isolated by Domain/Tenant) ---
  await query(`
    CREATE TABLE IF NOT EXISTS rice_sync_store (
      id serial PRIMARY KEY,
      tenant_id text NOT NULL DEFAULT 'humraz.mbasofthub.com',
      table_key text NOT NULL,
      data jsonb,
      updated_at timestamptz DEFAULT now(),
      UNIQUE(tenant_id, table_key)
    )
  `);

  // --- Ghar Kharcha (private family expense) Cloud Sync Store ---
  await query(`
    CREATE TABLE IF NOT EXISTS ghar_sync_store (
      id serial PRIMARY KEY,
      tenant_id text NOT NULL DEFAULT 'ghar.mbasofthub.com',
      table_key text NOT NULL,
      data jsonb,
      updated_at timestamptz DEFAULT now(),
      UNIQUE(tenant_id, table_key)
    )
  `);

  // --- Cloud SaaS Domain Registry & Subscription Control Table ---
  await query(`
    CREATE TABLE IF NOT EXISTS saas_domains (
      id serial PRIMARY KEY,
      domain text UNIQUE NOT NULL,
      client_name text NOT NULL DEFAULT 'Cloud Client',
      product_code text NOT NULL DEFAULT 'PHM',
      status text NOT NULL DEFAULT 'unactivated',
      license_key text,
      plan_tier text DEFAULT 'partner_enterprise',
      max_branches int DEFAULT 50,
      max_counters int DEFAULT 20,
      expires_at timestamptz,
      notes text,
      last_ip text DEFAULT '',
      last_country text DEFAULT 'PK',
      ping_count int DEFAULT 0,
      client_app text DEFAULT '',
      last_seen_at timestamptz DEFAULT now(),
      created_at timestamptz DEFAULT now(),
      updated_at timestamptz DEFAULT now()
    )
  `);
  await query(`ALTER TABLE saas_domains ADD COLUMN IF NOT EXISTS last_ip text DEFAULT ''`).catch(() => {});
  await query(`ALTER TABLE saas_domains ADD COLUMN IF NOT EXISTS last_country text DEFAULT 'PK'`).catch(() => {});
  await query(`ALTER TABLE saas_domains ADD COLUMN IF NOT EXISTS ping_count int DEFAULT 0`).catch(() => {});
  await query(`ALTER TABLE saas_domains ADD COLUMN IF NOT EXISTS client_app text DEFAULT ''`).catch(() => {});

  // --- Per-IP 30-Day Web Trial Ledger (Strict 1 Trial per IP per Software + Live Geo Telemetry) ---
  await query(`
    CREATE TABLE IF NOT EXISTS saas_ip_trials (
      id serial PRIMARY KEY,
      ip_address text NOT NULL,
      product_code text NOT NULL DEFAULT 'PHM',
      domain text NOT NULL DEFAULT '',
      client_name text NOT NULL DEFAULT '',
      country text DEFAULT 'PK',
      region text DEFAULT '',
      city text DEFAULT '',
      status text NOT NULL DEFAULT 'trial',
      trial_started_at timestamptz DEFAULT now(),
      expires_at timestamptz NOT NULL,
      last_seen_at timestamptz DEFAULT now(),
      ping_count int DEFAULT 1,
      user_agent text DEFAULT '',
      notes text DEFAULT '',
      UNIQUE(ip_address, product_code)
    )
  `);
  await query(`CREATE INDEX IF NOT EXISTS idx_saas_ip_trials_status ON saas_ip_trials (status, expires_at DESC)`).catch(() => {});
  await query(`CREATE INDEX IF NOT EXISTS idx_saas_ip_trials_seen ON saas_ip_trials (last_seen_at DESC)`).catch(() => {});

  // --- Recovery OTPs (DB-backed, hashed, single-use) ---
  await query(`
    CREATE TABLE IF NOT EXISTS saas_recovery_otps (
      domain text NOT NULL,
      email text NOT NULL,
      otp_hash text NOT NULL,
      attempts int NOT NULL DEFAULT 0,
      expires_at timestamptz NOT NULL,
      created_at timestamptz DEFAULT now(),
      PRIMARY KEY (domain, email)
    )
  `);

  // --- Subscription renewal requests (tenant asks, master approves) ---
  // A renewal request NEVER changes the subscription by itself: it sits
  // 'pending' until the master approves after confirming payment out of
  // band (JazzCash/Easypaisa reference in payment_ref).
  await query(`
    CREATE TABLE IF NOT EXISTS saas_renewal_requests (
      id serial PRIMARY KEY,
      domain text NOT NULL,
      product_code text NOT NULL DEFAULT 'PHM',
      months int NOT NULL,
      payment_ref text NOT NULL DEFAULT '',
      status text NOT NULL DEFAULT 'pending',
      requested_by text NOT NULL DEFAULT '',
      ip_address text NOT NULL DEFAULT '',
      decided_by text NOT NULL DEFAULT '',
      decided_at timestamptz,
      new_expires_at timestamptz,
      created_at timestamptz DEFAULT now(),
      updated_at timestamptz DEFAULT now()
    )
  `);
  await query(`CREATE INDEX IF NOT EXISTS idx_saas_renewal_status ON saas_renewal_requests (status, created_at DESC)`).catch(() => {});
  await query(`CREATE INDEX IF NOT EXISTS idx_saas_renewal_domain ON saas_renewal_requests (domain, status)`).catch(() => {});

  // --- Daily tenant snapshots (automatic backups, 30-day history) ---
  // One row per (store, tenant, PKT day, kind); 'tables' holds the tenant's
  // full sync-store state (table_key -> data) or, for store='platform', the
  // SaaS registry/license tables (table name -> rows). Engine: src/snapshots.js.
  await query(TENANT_SNAPSHOTS_SQL);
  await query(TENANT_SNAPSHOTS_INDEX_SQL).catch(() => {});

  // --- Tenant-composite uniqueness (Round 7): client-generated ids are only
  // unique within a tenant. Single-column PKs let one tenant's sync-batch
  // overwrite another tenant's rows via ON CONFLICT (id). Move to composite
  // (tenant_id, id) keys; each step is guarded so live data issues only warn.
  const compositePk = async (table, cols) => {
    try {
      await query(`ALTER TABLE ${table} DROP CONSTRAINT IF EXISTS ${table}_pkey`);
      await query(`ALTER TABLE ${table} ADD PRIMARY KEY (${cols})`);
    } catch (e) {
      console.warn(`Composite PK migration warning (${table}):`, e.message);
    }
  };
  await compositePk('school_students', 'tenant_id, id');
  await compositePk('school_teachers', 'tenant_id, id');
  await compositePk('school_classes', 'tenant_id, id');
  await compositePk('school_fees', 'tenant_id, id');
  await compositePk('school_transactions', 'tenant_id, id');
  await compositePk('shopigo_products', 'tenant_id, id');
  await compositePk('shopigo_customers', 'tenant_id, id');
  await compositePk('restaurant_menu_items', 'tenant_id, id');
  await compositePk('restaurant_tables', 'tenant_id, id');
  try {
    await query(`ALTER TABLE restaurant_orders DROP CONSTRAINT IF EXISTS restaurant_orders_order_id_key`);
    await query(`CREATE UNIQUE INDEX IF NOT EXISTS idx_restaurant_orders_tenant_order ON restaurant_orders (tenant_id, order_id)`);
    await query(`ALTER TABLE shopigo_sales DROP CONSTRAINT IF EXISTS shopigo_sales_client_uuid_key`);
    await query(`CREATE UNIQUE INDEX IF NOT EXISTS idx_shopigo_sales_tenant_uuid ON shopigo_sales (tenant_id, client_uuid)`);
    await query(`ALTER TABLE restaurant_settings DROP CONSTRAINT IF EXISTS restaurant_settings_key_key`);
    await query(`CREATE UNIQUE INDEX IF NOT EXISTS idx_restaurant_settings_tenant_key ON restaurant_settings (tenant_id, key)`);
  } catch (e) {
    console.warn('Composite unique migration warning:', e.message);
  }

  await initDesktopLicensingSchema(query);
  await initAnalyticsAndDemoSchema(query);
  await initDeviceSchema(query);
  await initHardwareSchema(query);
  console.log('✅ Master Schema Initialized: Pharmigo Multi-Tenant SaaS, Restaurant, School, Shoppigo, Humraz Rice & MBA Desktop Licensing Active');
}
