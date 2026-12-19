// Seed initial demo and master pharmacy data into PostgreSQL
import 'dotenv/config';
import bcrypt from 'bcrypt';
import { query, initSchema } from './db.js';

export async function runSeed() {
  console.log('🌱 Starting Pharmigo PostgreSQL Database Seeding...');
  await initSchema();

  // 1. Create Default Tenant
  const tenantRes = await query(`
    INSERT INTO tenants (name, slug, status, tier)
    VALUES ('Pharmigo Model Pharmacy', 'default', 'active', 'enterprise')
    ON CONFLICT (slug) DO UPDATE SET status = 'active'
    RETURNING id
  `);
  const tenantId = tenantRes.rows[0].id;
  console.log(`✅ Tenant ID: ${tenantId}`);

  // 2. License only when the owner provides one via env (no known default key)
  const seedLicenseKey = String(process.env.SEED_LICENSE_KEY || '').trim();
  if (seedLicenseKey) {
    await query(`
      INSERT INTO licenses (license_key, tenant_id, tier, status, max_branches, max_devices, expires_at)
      VALUES ($1, $2, 'enterprise', 'active', 5, 20, now() + interval '10 years')
      ON CONFLICT (license_key) DO NOTHING
    `, [seedLicenseKey, tenantId]);
  }

  // 3. Create Admin and Cashier Users — passwords from env or random (printed once)
  const crypto = await import('crypto');
  const adminPass = String(process.env.SEED_ADMIN_PASSWORD || '').trim() || `Mba#${crypto.randomBytes(6).toString('hex')}`;
  const cashierPass = String(process.env.SEED_CASHIER_PASSWORD || '').trim() || `Mba#${crypto.randomBytes(6).toString('hex')}`;
  const salt = await bcrypt.genSalt(10);
  const adminHash = await bcrypt.hash(adminPass, salt);
  const cashierHash = await bcrypt.hash(cashierPass, salt);

  await query(`
    INSERT INTO users (tenant_id, username, password_hash, role)
    VALUES ($1, 'admin', $2, 'admin')
    ON CONFLICT (tenant_id, username) DO UPDATE SET password_hash = $2
  `, [tenantId, adminHash]);

  await query(`
    INSERT INTO users (tenant_id, username, password_hash, role)
    VALUES ($1, 'cashier', $2, 'cashier')
    ON CONFLICT (tenant_id, username) DO UPDATE SET password_hash = $2
  `, [tenantId, cashierHash]);

  // 4. Default Store Settings
  const defaultSettings = [
    ['store_name', 'Pharmigo Model Pharmacy & General Store'],
    ['tagline', 'Your Trusted Health & Wellness Partner'],
    ['phone', '+92 303 7700067'],
    ['address', 'Main Boulevard, Commercial Market, Pakistan'],
    ['currency', 'Rs.'],
    ['currency_name', 'PKR'],
    ['drug_sale_license', 'DSL-LHR-2026/8941'],
    ['ntn', '7864201-9'],
    ['receipt_header', 'Welcome to Pharmigo Pharmacy'],
    ['receipt_footer', 'Get well soon! Medicines once sold can be returned within 3 days with bill & intact strip.'],
    ['enable_fefo', 'true'],
    ['enable_narcotics_compliance', 'true'],
    ['tax_rate', '0'],
  ];

  for (const [k, v] of defaultSettings) {
    await query(`
      INSERT INTO settings (tenant_id, key, value)
      VALUES ($1, $2, $3)
      ON CONFLICT (tenant_id, key) DO UPDATE SET value = $3
    `, [tenantId, k, v]);
  }

  // 5. Initial Supplier & Customer
  const supRes = await query(`
    INSERT INTO suppliers (tenant_id, name, phone, address, balance)
    VALUES ($1, 'Ali Brothers Pharma Distribution', '+92 300 1234567', 'Medicine Wholesale Market, Lahore', 0)
    RETURNING id
  `, [tenantId]);
  const supplierId = supRes.rows[0].id;

  const custRes = await query(`
    INSERT INTO customers (tenant_id, name, phone, address, credit_limit, balance)
    VALUES ($1, 'Walk-in Customer (کاؤنٹر گاہک)', '+92 300 0000000', 'Local Area', 0, 0)
    RETURNING id
  `, [tenantId]);

  // 6. Initial Fast-Moving Medicines with Batches
  const sampleProducts = [
    {
      name: 'Panadol 500mg Tablets (Paracetamol)',
      generic: 'Paracetamol',
      mfr: 'GSK Pakistan Ltd',
      cat: 'Analgesics / Antipyretics',
      unit: 'strip',
      pPrice: 35,
      sPrice: 45,
      stock: 120,
      minStock: 20,
      isNarcotic: false,
      batch: 'B-PND-901',
      expiry: '2027-08-30'
    },
    {
      name: 'Augmentin 625mg Tablets (Amoxicillin + Clavulanate)',
      generic: 'Amoxicillin + Clavulanic Acid',
      mfr: 'GSK Pakistan Ltd',
      cat: 'Antibiotics',
      unit: 'pack',
      pPrice: 280,
      sPrice: 340,
      stock: 50,
      minStock: 10,
      isNarcotic: false,
      batch: 'B-AUG-442',
      expiry: '2027-04-15'
    },
    {
      name: 'Brufen 400mg Tablets (Ibuprofen)',
      generic: 'Ibuprofen',
      mfr: 'Abbott Laboratories',
      cat: 'NSAID / Pain Relief',
      unit: 'strip',
      pPrice: 42,
      sPrice: 55,
      stock: 80,
      minStock: 15,
      isNarcotic: false,
      batch: 'B-BRF-119',
      expiry: '2026-11-20'
    },
    {
      name: 'Arinac Forte Tablets',
      generic: 'Ibuprofen + Pseudoephedrine',
      mfr: 'Abbott Laboratories',
      cat: 'Cold & Flu',
      unit: 'strip',
      pPrice: 65,
      sPrice: 85,
      stock: 60,
      minStock: 15,
      isNarcotic: false,
      batch: 'B-ARN-782',
      expiry: '2027-06-10'
    },
    {
      name: 'Risek 20mg Capsules (Omeprazole)',
      generic: 'Omeprazole',
      mfr: 'Getz Pharma',
      cat: 'Antacid / Anti-Ulcerant',
      unit: 'pack',
      pPrice: 210,
      sPrice: 260,
      stock: 75,
      minStock: 10,
      isNarcotic: false,
      batch: 'B-RSK-302',
      expiry: '2027-09-01'
    },
    {
      name: 'Xanax 0.5mg Tablets (Alprazolam - Schedule G Controlled)',
      generic: 'Alprazolam',
      mfr: 'Pfizer Pakistan',
      cat: 'Sedative / Anxiolytic',
      unit: 'strip',
      pPrice: 110,
      sPrice: 145,
      stock: 30,
      minStock: 10,
      isNarcotic: true,
      batch: 'B-XNX-911',
      expiry: '2027-02-28'
    }
  ];

  for (const item of sampleProducts) {
    const prodRes = await query(`
      INSERT INTO products (
        tenant_id, name, generic_name, manufacturer, category, unit,
        purchase_price, sale_price, stock_qty, min_stock, is_narcotic, is_active
      )
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, true)
      RETURNING id
    `, [
      tenantId, item.name, item.generic, item.mfr, item.cat, item.unit,
      item.pPrice, item.sPrice, item.stock, item.minStock, item.isNarcotic
    ]);
    const prodId = prodRes.rows[0].id;

    // Create Batch
    await query(`
      INSERT INTO batches (tenant_id, product_id, batch_number, expiry_date, qty, purchase_price)
      VALUES ($1, $2, $3, $4, $5, $6)
    `, [tenantId, prodId, item.batch, item.expiry, item.stock, item.pPrice]);
  }

  console.log('✅ Initial Seed Complete!');
  console.log(`🔑 Admin login: admin / ${adminPass}  (change after first login)`);
  console.log(`🔑 Cashier login: cashier / ${cashierPass}  (change after first login)`);
}

// Auto-run if executed directly
if (process.argv[1]?.endsWith('seed.js')) {
  runSeed().then(() => process.exit(0)).catch(err => {
    console.error('❌ Seeding error:', err);
    process.exit(1);
  });
}
