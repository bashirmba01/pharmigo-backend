// PostgreSQL connection pool
import 'dotenv/config';
import pg from 'pg';
const { Pool } = pg;

if (!process.env.DATABASE_URL) {
  console.error('❌ DATABASE_URL not set in .env');
  process.exit(1);
}

const isCloudPostgres = process.env.DATABASE_URL && (process.env.DATABASE_URL.includes('neon.tech') || process.env.DATABASE_URL.includes('sslmode=require'));

export const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: isCloudPostgres ? { rejectUnauthorized: false } : undefined
});

export async function query(sql, params = []) {
  const client = await pool.connect();
  try {
    return await client.query(sql, params);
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
      key text UNIQUE NOT NULL,
      value jsonb,
      updated_at timestamptz DEFAULT now()
    )
  `);

  console.log('✅ Pharmigo & Restaurant schema initialized');
}
