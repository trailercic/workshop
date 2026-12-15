const { Pool } = require('pg');
const bcrypt = require('bcryptjs');

if (!process.env.DATABASE_URL) {
  console.error('ERROR: DATABASE_URL is not set in environment variables.');
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
  max: 5,
  idleTimeoutMillis: 10000,
  keepAlive: true,
});

// Without this handler, an unexpected dropped connection (e.g. Supabase's
// pooler closing an idle connection) throws an uncaught 'error' event and
// crashes the whole Node process. Logging it instead lets the pool quietly
// open a fresh connection for the next query.
pool.on('error', (err) => {
  console.error('Unexpected error on idle database client:', err.message);
});

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      username    TEXT PRIMARY KEY,
      pass_hash   TEXT NOT NULL,
      role        TEXT NOT NULL CHECK (role IN ('narucilac','magacioner','admin','estimator')),
      location    TEXT CHECK (location IN ('SOHO','MEPA')),
      created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
    );
  `);

  // Migration for installs created before the location column existed,
  // and to relax it to optional (only requesters need a location).
  await pool.query(`
    ALTER TABLE users ADD COLUMN IF NOT EXISTS location TEXT;
  `);
  await pool.query(`
    ALTER TABLE users ALTER COLUMN location DROP NOT NULL;
  `);
  await pool.query(`
    ALTER TABLE users ALTER COLUMN location DROP DEFAULT;
  `);
  await pool.query(`
    ALTER TABLE users ADD COLUMN IF NOT EXISTS can_manage_own_tickets BOOLEAN NOT NULL DEFAULT false;
  `);
  await pool.query(`
    ALTER TABLE users ADD COLUMN IF NOT EXISTS can_track_own_orders BOOLEAN NOT NULL DEFAULT false;
  `);

  // Migration: allow the new 'estimator' role for installs whose CHECK
  // constraint predates this value.
  await pool.query(`ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check;`);
  await pool.query(`ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN ('narucilac','magacioner','admin','estimator'));`);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS orders (
      id            TEXT PRIMARY KEY,
      part          TEXT,
      code          TEXT,
      qty           INTEGER,
      requester     TEXT NOT NULL,
      note          TEXT,
      priority      TEXT NOT NULL DEFAULT 'normal' CHECK (priority IN ('normal','hitno')),
      status        TEXT NOT NULL DEFAULT 'novo' CHECK (status IN ('novo','u_obradi','ceka_delove','spremno')),
      service_order TEXT,
      items         JSONB NOT NULL DEFAULT '[]'::jsonb,
      created_at    BIGINT NOT NULL
    );
  `);

  // Migration: make old single-part columns optional and add the new
  // service_order / items (multi-part) columns for installs created
  // before this change.
  await pool.query(`
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='orders' AND column_name='part') THEN
        ALTER TABLE orders ALTER COLUMN part DROP NOT NULL;
      END IF;
      IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='orders' AND column_name='qty') THEN
        ALTER TABLE orders ALTER COLUMN qty DROP NOT NULL;
      END IF;
    END $$;
  `);
  await pool.query(`ALTER TABLE orders ADD COLUMN IF NOT EXISTS service_order TEXT;`);
  await pool.query(`ALTER TABLE orders ADD COLUMN IF NOT EXISTS items JSONB NOT NULL DEFAULT '[]'::jsonb;`);
  await pool.query(`ALTER TABLE orders ADD COLUMN IF NOT EXISTS location TEXT NOT NULL DEFAULT 'SOHO';`);

  // "Issued" orders are archived instead of deleted, so admins can review history.
  await pool.query(`ALTER TABLE orders ADD COLUMN IF NOT EXISTS issued_by TEXT;`);
  await pool.query(`ALTER TABLE orders ADD COLUMN IF NOT EXISTS issued_at BIGINT;`);

  // Tracks when an order entered the Ready column, so it can be
  // auto-issued after sitting there untouched for too long.
  await pool.query(`ALTER TABLE orders ADD COLUMN IF NOT EXISTS ready_at BIGINT;`);

  // Lets a requester (with permission) withdraw their own order before it's issued.
  await pool.query(`ALTER TABLE orders ADD COLUMN IF NOT EXISTS cancelled_by TEXT;`);
  await pool.query(`ALTER TABLE orders ADD COLUMN IF NOT EXISTS cancelled_at BIGINT;`);

  // Tracks whether the "sitting in New too long" SMS alert has already
  // been sent for this order, so it doesn't get texted repeatedly.
  await pool.query(`ALTER TABLE orders ADD COLUMN IF NOT EXISTS stale_notified_at BIGINT;`);

  // Estimate workflow: an order flagged as an estimate is hidden from the
  // normal warehouse board until an Estimator (or admin) approves it.
  await pool.query(`ALTER TABLE orders ADD COLUMN IF NOT EXISTS is_estimate BOOLEAN NOT NULL DEFAULT false;`);
  await pool.query(`ALTER TABLE orders ADD COLUMN IF NOT EXISTS estimate_approved_by TEXT;`);
  await pool.query(`ALTER TABLE orders ADD COLUMN IF NOT EXISTS estimate_approved_at BIGINT;`);

  // After the estimator approves, the ticket sits in a warehouse review
  // gate ("Estimates" column) until warehouse either accepts it into the
  // normal flow or sends it back to the estimator for more work.
  await pool.query(`ALTER TABLE orders ADD COLUMN IF NOT EXISTS warehouse_confirmed_by TEXT;`);
  await pool.query(`ALTER TABLE orders ADD COLUMN IF NOT EXISTS warehouse_confirmed_at BIGINT;`);

  // Marks a ticket the warehouse bounced back so the estimator's queue can
  // clearly flag it, until they act on it again.
  await pool.query(`ALTER TABLE orders ADD COLUMN IF NOT EXISTS estimate_returned_at BIGINT;`);

  // Garage map: which bay/spot the vehicle for this order is parked in, and
  // the hand-drawn garage layout itself (one row, edited by an admin).
  await pool.query(`ALTER TABLE orders ADD COLUMN IF NOT EXISTS garage_spot TEXT;`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS garage_layout (
      id         INTEGER PRIMARY KEY,
      spots      JSONB NOT NULL DEFAULT '[]'::jsonb,
      updated_at BIGINT
    );
  `);
  const layoutCheck = await pool.query('SELECT COUNT(*)::int AS n FROM garage_layout');
  if (layoutCheck.rows[0].n === 0) {
    // Starter layout (indoor bays 1-8 in two rows, outdoor spots O1-O8).
    // The admin can drag, rename, add and delete spots from the Garage Map.
    const spots = [];
    for (let i = 0; i < 4; i++) {
      spots.push({ id: 'B' + (i + 1), label: 'Bay ' + (i + 1), zone: 'indoor', x: 40 + i * 150, y: 70, w: 130, h: 150 });
      spots.push({ id: 'B' + (i + 5), label: 'Bay ' + (i + 5), zone: 'indoor', x: 40 + i * 150, y: 250, w: 130, h: 150 });
    }
    for (let i = 0; i < 4; i++) {
      spots.push({ id: 'O' + (i + 1), label: 'Lot ' + (i + 1), zone: 'outdoor', x: 700 + (i % 2) * 130, y: 70 + Math.floor(i / 2) * 120, w: 110, h: 100 });
    }
    await pool.query('INSERT INTO garage_layout (id, spots, updated_at) VALUES (1, $1, $2)', [JSON.stringify(spots), Date.now()]);
  }

  // Vehicle number + description of the work to do. Entered by requesters
  // and visible only to requesters (and admin) — stripped for everyone else.
  await pool.query(`ALTER TABLE orders ADD COLUMN IF NOT EXISTS vehicle_no TEXT;`);
  await pool.query(`ALTER TABLE orders ADD COLUMN IF NOT EXISTS work_desc TEXT;`);

  // Per-requester permission: may see the Garage Map and the vehicle info on it.
  await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS can_view_garage BOOLEAN NOT NULL DEFAULT true;`);

  // Which vehicle is parked in which spot. Independent of tickets: closing
  // (issuing) a parts ticket does NOT free the spot — only "Vehicle left" does.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS garage_occupancy (
      location   TEXT NOT NULL,
      spot_id    TEXT NOT NULL,
      vehicle_no TEXT,
      parked_at  BIGINT NOT NULL,
      parked_by  TEXT,
      PRIMARY KEY (location, spot_id)
    );
  `);
  await pool.query(`ALTER TABLE garage_occupancy ADD COLUMN IF NOT EXISTS work_desc TEXT;`);
  // One-time-ish backfill from tickets that are already open on a spot.
  await pool.query(`
    INSERT INTO garage_occupancy (location, spot_id, vehicle_no, parked_at, parked_by)
    SELECT DISTINCT ON (location, garage_spot) location, garage_spot, vehicle_no, created_at, requester
    FROM orders
    WHERE garage_spot IS NOT NULL AND issued_at IS NULL AND cancelled_at IS NULL
    ORDER BY location, garage_spot, created_at ASC
    ON CONFLICT DO NOTHING;
  `);

  // Two garages: row 1 = SOHO, row 2 = MEPA. MEPA starts as a copy of SOHO's layout.
  const mepa = await pool.query('SELECT 1 FROM garage_layout WHERE id = 2');
  if (!mepa.rows.length) {
    await pool.query(
      `INSERT INTO garage_layout (id, spots, updated_at) SELECT 2, spots, $1 FROM garage_layout WHERE id = 1`,
      [Date.now()]
    );
  }

  // Full audit trail: one row per action taken on an order.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS order_events (
      id          SERIAL PRIMARY KEY,
      order_id    TEXT NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
      action      TEXT NOT NULL,
      actor       TEXT NOT NULL,
      detail      TEXT,
      created_at  BIGINT NOT NULL
    );
  `);
  await pool.query(`CREATE INDEX IF NOT EXISTS order_events_order_id_idx ON order_events (order_id);`);

  // Migration: allow the new 'ceka_delove' (waiting for parts) status for
  // installs whose status CHECK constraint predates this value.
  await pool.query(`ALTER TABLE orders DROP CONSTRAINT IF EXISTS orders_status_check;`);
  await pool.query(`ALTER TABLE orders ADD CONSTRAINT orders_status_check CHECK (status IN ('novo','u_obradi','ceka_delove','spremno'));`);

  const { rows } = await pool.query('SELECT COUNT(*)::int AS n FROM users');
  if (rows[0].n === 0) {
    const hash = await bcrypt.hash('admin123', 10);
    await pool.query(
      'INSERT INTO users (username, pass_hash, role) VALUES ($1, $2, $3)',
      ['admin', hash, 'admin']
    );
    console.log('Default admin account created: admin / admin123 — change it right after logging in.');
  }
}

module.exports = { pool, initDb };
