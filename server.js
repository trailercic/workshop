require('dotenv').config();
const express = require('express');
const compression = require('compression');
const cookieParser = require('cookie-parser');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');
const RingCentralSDK = require('@ringcentral/sdk').SDK;
const { pool, initDb } = require('./db');

const app = express();
app.set('trust proxy', 1);
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET) {
  console.error('ERROR: JWT_SECRET is not set in environment variables. Set it before running in production.');
}

// Compresses every response (HTML, CSS, JS, JSON) before sending it —
// the single-file frontend goes from ~93KB to ~20KB over the wire.
app.use(compression());

app.use(express.json({ limit: '2mb' }));
app.use((req, res, next) => {
  res.setHeader('X-Robots-Tag', 'noindex, nofollow, noarchive');
  next();
});
app.use('/api', (req, res, next) => {
  // API responses must never be cached — always reflect the latest data.
  res.setHeader('Cache-Control', 'no-store');
  next();
});
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

// ---------- helpers ----------
function signToken(user) {
  return jwt.sign({ username: user.username, role: user.role }, JWT_SECRET || 'dev-only-secret-change-me', {
    expiresIn: '12h',
  });
}

function requireAuth(req, res, next) {
  const token = req.cookies.token;
  if (!token) return res.status(401).json({ error: 'You are not logged in.' });
  try {
    req.user = jwt.verify(token, JWT_SECRET || 'dev-only-secret-change-me');
    next();
  } catch (e) {
    return res.status(401).json({ error: 'Your session has expired, please log in again.' });
  }
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'You do not have permission for this action.' });
    }
    next();
  };
}

async function logEvent(orderId, action, actor, detail) {
  await pool.query(
    'INSERT INTO order_events (order_id, action, actor, detail, created_at) VALUES ($1,$2,$3,$4,$5)',
    [orderId, action, actor, detail || null, Date.now()]
  );
}

// ---------- ticket locks (in-memory, so only one person edits at a time) ----------
const ticketLocks = new Map(); // orderId -> { username, lockedAt }
const LOCK_TIMEOUT_MS = 5 * 60 * 1000; // stale locks (crashed tab, lost connection) expire after 5 min

function getActiveLock(orderId) {
  const lock = ticketLocks.get(orderId);
  if (!lock) return null;
  if (Date.now() - lock.lockedAt > LOCK_TIMEOUT_MS) {
    ticketLocks.delete(orderId);
    return null;
  }
  return lock;
}

// Vehicle number and "work to do" are for requesters (and admin) only.
function stripPrivate(rows, role, allowed) {
  if (role === 'admin' || (role === 'narucilac' && allowed !== false)) return rows;
  return rows.map((r) => { const { vehicle_no, work_desc, ...rest } = r; return rest; });
}

function attachLockInfo(rows) {
  return rows.map((r) => {
    const lock = getActiveLock(r.id);
    return { ...r, locked_by: lock ? lock.username : null };
  });
}

// ---------- live updates (Server-Sent Events) ----------
// Broadcasts a lightweight "something changed" signal to every connected
// screen/browser so boards refresh immediately instead of waiting for the
// next poll. No order data is sent through this channel — clients still
// fetch the actual data via the existing REST routes.
const sseClients = new Set();

function broadcastUpdate() {
  for (const client of sseClients) {
    client.write('data: update\n\n');
  }
}

setInterval(() => {
  for (const client of sseClients) {
    client.write(': keep-alive\n\n');
  }
}, 25000);

app.get('/api/events', (req, res) => {
  res.set({
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache',
    Connection: 'keep-alive',
  });
  res.flushHeaders();
  res.write('data: connected\n\n');

  sseClients.add(res);
  req.on('close', () => sseClients.delete(res));
});

const COOKIE_OPTS = {
  httpOnly: true,
  sameSite: 'lax',
  secure: process.env.NODE_ENV === 'production',
  maxAge: 12 * 60 * 60 * 1000,
};

// ---------- auth routes ----------
// Simple in-memory brute-force guard: after 6 failed attempts from the same
// IP within 10 minutes, further logins are blocked for that window.
const loginAttempts = new Map(); // ip -> { count, firstAttempt }
const LOGIN_MAX_ATTEMPTS = 6;
const LOGIN_WINDOW_MS = 10 * 60 * 1000;

function isRateLimited(ip) {
  const entry = loginAttempts.get(ip);
  if (!entry) return false;
  if (Date.now() - entry.firstAttempt > LOGIN_WINDOW_MS) {
    loginAttempts.delete(ip);
    return false;
  }
  return entry.count >= LOGIN_MAX_ATTEMPTS;
}

function recordFailedAttempt(ip) {
  const entry = loginAttempts.get(ip);
  if (!entry || Date.now() - entry.firstAttempt > LOGIN_WINDOW_MS) {
    loginAttempts.set(ip, { count: 1, firstAttempt: Date.now() });
  } else {
    entry.count += 1;
  }
}

app.post('/api/login', async (req, res) => {
  const ip = req.ip;
  if (isRateLimited(ip)) {
    return res.status(429).json({ error: 'Too many failed attempts. Try again in a few minutes.' });
  }

  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'Enter your username and password.' });

  const { rows } = await pool.query('SELECT * FROM users WHERE lower(username) = lower($1)', [username]);
  const user = rows[0];
  if (!user) {
    recordFailedAttempt(ip);
    return res.status(401).json({ error: 'Incorrect username or password.' });
  }

  const ok = await bcrypt.compare(password, user.pass_hash);
  if (!ok) {
    recordFailedAttempt(ip);
    return res.status(401).json({ error: 'Incorrect username or password.' });
  }

  loginAttempts.delete(ip);
  const token = signToken(user);
  res.cookie('token', token, COOKIE_OPTS);
  res.json({
    username: user.username, role: user.role,
    canManageOwnTickets: !!user.can_manage_own_tickets,
    canTrackOwnOrders: !!user.can_track_own_orders,
    canViewGarage: !!user.can_view_garage,
  });
});

app.post('/api/logout', (req, res) => {
  res.clearCookie('token', COOKIE_OPTS);
  res.json({ ok: true });
});

app.get('/api/me', requireAuth, async (req, res) => {
  const { rows } = await pool.query('SELECT can_manage_own_tickets, can_track_own_orders, can_view_garage FROM users WHERE username = $1', [req.user.username]);
  res.json({
    username: req.user.username,
    role: req.user.role,
    canManageOwnTickets: !!(rows[0] && rows[0].can_manage_own_tickets),
    canTrackOwnOrders: !!(rows[0] && rows[0].can_track_own_orders),
    canViewGarage: !!(rows[0] && rows[0].can_view_garage),
  });
});

// Read-only: a requester's own order history/status, for the optional
// "track own orders" permission. No editing capability here at all.
app.get('/api/my-order-status', requireAuth, async (req, res) => {
  if (req.user.role !== 'admin') {
    const perm = await pool.query('SELECT can_track_own_orders FROM users WHERE username = $1', [req.user.username]);
    if (!perm.rows.length || !perm.rows[0].can_track_own_orders) {
      return res.status(403).json({ error: 'You do not have permission to track orders.' });
    }
  }
  const { rows } = await pool.query(
    'SELECT * FROM orders WHERE requester = $1 ORDER BY created_at DESC LIMIT 100',
    [req.user.username]
  );
  res.json(rows);
});

// ---------- orders routes ----------
const ACTIVE_BOARD_WHERE = "issued_at IS NULL AND cancelled_at IS NULL AND (is_estimate = false OR estimate_approved_at IS NOT NULL)";

// Public, read-only board for the "screen" role — no login required.
// Intended for a TV/tablet permanently showing the warehouse display.
app.get('/api/public/board', async (req, res) => {
  const { rows } = await pool.query(`SELECT * FROM orders WHERE ${ACTIVE_BOARD_WHERE} ORDER BY created_at ASC`);
  res.json(stripPrivate(attachLockInfo(rows), 'public'));
});

app.get('/api/orders', requireAuth, async (req, res) => {
  const { rows } = await pool.query(`SELECT * FROM orders WHERE ${ACTIVE_BOARD_WHERE} ORDER BY created_at ASC`);
  let allowed = true;
  if (req.user.role === 'narucilac') {
    const pr = await pool.query('SELECT can_view_garage FROM users WHERE username = $1', [req.user.username]);
    allowed = !!(pr.rows[0] && pr.rows[0].can_view_garage);
  }
  res.json(stripPrivate(attachLockInfo(rows), req.user.role, allowed));
});

// Estimator queue: orders flagged as an estimate, waiting for approval.
app.get('/api/estimates', requireAuth, requireRole('estimator', 'admin'), async (req, res) => {
  const { rows } = await pool.query(
    "SELECT * FROM orders WHERE is_estimate = true AND estimate_approved_at IS NULL AND issued_at IS NULL AND cancelled_at IS NULL ORDER BY created_at ASC"
  );
  res.json(stripPrivate(rows, req.user.role));
});

app.post('/api/orders/:id/approve-estimate', requireAuth, requireRole('estimator', 'admin'), async (req, res) => {
  const { rows } = await pool.query('SELECT id, is_estimate, estimate_approved_at FROM orders WHERE id = $1', [req.params.id]);
  if (!rows.length) return res.status(404).json({ error: 'Order not found.' });
  if (!rows[0].is_estimate) return res.status(400).json({ error: 'This order is not an estimate.' });
  if (rows[0].estimate_approved_at) return res.status(400).json({ error: 'This estimate was already approved.' });

  await pool.query(
    'UPDATE orders SET estimate_approved_by = $1, estimate_approved_at = $2, estimate_returned_at = NULL WHERE id = $3',
    [req.user.username, Date.now(), req.params.id]
  );
  await logEvent(req.params.id, 'estimate_approved', req.user.username);

  broadcastUpdate();
  res.json({ ok: true });
});

// Lets the estimator skip the warehouse review gate entirely and put a
// ticket straight into New — handy for a ticket that was just returned
// and reworked, so it doesn't need a second warehouse look.
app.post('/api/orders/:id/estimate-to-new', requireAuth, requireRole('estimator', 'admin'), async (req, res) => {
  const { rows } = await pool.query('SELECT id, is_estimate, estimate_approved_at FROM orders WHERE id = $1', [req.params.id]);
  if (!rows.length) return res.status(404).json({ error: 'Order not found.' });
  if (!rows[0].is_estimate) return res.status(400).json({ error: 'This order is not an estimate.' });
  if (rows[0].estimate_approved_at) return res.status(400).json({ error: 'This estimate was already approved.' });

  const now = Date.now();
  await pool.query(
    `UPDATE orders SET estimate_approved_by = $1, estimate_approved_at = $2,
     warehouse_confirmed_by = $1, warehouse_confirmed_at = $2, estimate_returned_at = NULL
     WHERE id = $3`,
    [req.user.username, now, req.params.id]
  );
  await logEvent(req.params.id, 'estimate_sent_to_new', req.user.username);

  broadcastUpdate();
  res.json({ ok: true });
});

// Warehouse review gate: after the estimator approves, the ticket sits in
// the "Estimates" board column until warehouse either confirms it (moving
// it into the normal New/In Progress flow) or bounces it back to the
// estimator for more work.
app.post('/api/orders/:id/confirm-estimate', requireAuth, requireRole('magacioner', 'admin'), async (req, res) => {
  const { rows } = await pool.query('SELECT id, is_estimate, estimate_approved_at, warehouse_confirmed_at FROM orders WHERE id = $1', [req.params.id]);
  if (!rows.length) return res.status(404).json({ error: 'Order not found.' });
  if (!rows[0].is_estimate || !rows[0].estimate_approved_at) return res.status(400).json({ error: 'This ticket is not waiting for warehouse review.' });
  if (rows[0].warehouse_confirmed_at) return res.status(400).json({ error: 'This ticket was already accepted.' });

  await pool.query(
    'UPDATE orders SET warehouse_confirmed_by = $1, warehouse_confirmed_at = $2 WHERE id = $3',
    [req.user.username, Date.now(), req.params.id]
  );
  await logEvent(req.params.id, 'warehouse_confirmed_estimate', req.user.username);

  broadcastUpdate();
  res.json({ ok: true });
});

app.post('/api/orders/:id/return-estimate', requireAuth, requireRole('magacioner', 'admin'), async (req, res) => {
  const { rows } = await pool.query('SELECT id, is_estimate, estimate_approved_at, warehouse_confirmed_at FROM orders WHERE id = $1', [req.params.id]);
  if (!rows.length) return res.status(404).json({ error: 'Order not found.' });
  if (!rows[0].is_estimate || !rows[0].estimate_approved_at) return res.status(400).json({ error: 'This ticket is not waiting for warehouse review.' });
  if (rows[0].warehouse_confirmed_at) return res.status(400).json({ error: 'This ticket was already accepted and can no longer be sent back.' });

  await pool.query(
    'UPDATE orders SET estimate_approved_by = NULL, estimate_approved_at = NULL, estimate_returned_at = $1 WHERE id = $2',
    [Date.now(), req.params.id]
  );
  await logEvent(req.params.id, 'returned_to_estimator', req.user.username);

  broadcastUpdate();
  res.json({ ok: true });
});

app.get('/api/my-orders', requireAuth, async (req, res) => {
  let canManageAll = req.user.role === 'admin';
  if (!canManageAll) {
    const perm = await pool.query('SELECT can_manage_own_tickets FROM users WHERE username = $1', [req.user.username]);
    canManageAll = !!(perm.rows[0] && perm.rows[0].can_manage_own_tickets);
  }

  if (!canManageAll) {
    return res.status(403).json({ error: 'You do not have permission to manage tickets.' });
  }

  // This permission grants oversight of every requester's tickets, not just
  // the caller's own — hence no "WHERE requester = ..." filter here.
  const { rows } = await pool.query('SELECT * FROM orders ORDER BY created_at DESC LIMIT 200');
  res.json(rows);
});

app.post('/api/orders/:id/lock', requireAuth, requireRole('magacioner', 'admin'), async (req, res) => {
  const id = req.params.id;
  const existing = getActiveLock(id);
  if (existing && existing.username !== req.user.username) {
    return res.status(409).json({ error: `Currently open by ${existing.username}.`, lockedBy: existing.username });
  }
  ticketLocks.set(id, { username: req.user.username, lockedAt: Date.now() });
  broadcastUpdate();
  res.json({ ok: true });
});

app.post('/api/orders/:id/unlock', requireAuth, requireRole('magacioner', 'admin'), async (req, res) => {
  const id = req.params.id;
  const existing = ticketLocks.get(id);
  if (existing && existing.username === req.user.username) {
    ticketLocks.delete(id);
  }
  broadcastUpdate();
  res.json({ ok: true });
});

// ---------- garage map ----------
const garageLoc = (v) => (String(v || '').toUpperCase() === 'MEPA' ? 'MEPA' : 'SOHO');
const garageRowId = (loc) => (loc === 'MEPA' ? 2 : 1);

async function getGarageSpots(loc) {
  const { rows } = await pool.query('SELECT spots FROM garage_layout WHERE id = $1', [garageRowId(garageLoc(loc))]);
  return rows[0] && Array.isArray(rows[0].spots) ? rows[0].spots : [];
}

// A spot holds ONE vehicle (garage_occupancy), independent of tickets: a
// second ticket is allowed only for the same vehicle number, and the spot is
// freed only by "Vehicle left" — not by issuing a parts ticket.
const normVehicle = (v) => String(v || '').toLowerCase().replace(/\s+/g, '');

async function garageAllowed(req) {
  if (req.user.role === 'admin') return true;
  if (req.user.role !== 'narucilac') return false;
  const pr = await pool.query('SELECT can_view_garage FROM users WHERE username = $1', [req.user.username]);
  return !!(pr.rows[0] && pr.rows[0].can_view_garage);
}

async function getOccupant(loc, spot) {
  const { rows } = await pool.query('SELECT * FROM garage_occupancy WHERE location = $1 AND spot_id = $2', [loc, spot]);
  return rows[0] || null;
}

app.get('/api/garage', requireAuth, async (req, res) => {
  let loc = garageLoc(req.query.location);
  if (req.user.role === 'narucilac') {
    // Requesters only ever see their own garage.
    const u = await pool.query('SELECT location FROM users WHERE username = $1', [req.user.username]);
    loc = garageLoc(u.rows[0] && u.rows[0].location);
  }
  const allowed = await garageAllowed(req);
  const occ = await pool.query('SELECT spot_id, vehicle_no, work_desc, parked_by, parked_at FROM garage_occupancy WHERE location = $1', [loc]);
  res.json({
    location: loc,
    spots: await getGarageSpots(loc),
    occupancy: occ.rows.map((o) => ({ spot: o.spot_id, vehicle_no: allowed ? o.vehicle_no : undefined, work_desc: allowed ? o.work_desc : undefined, parked_by: o.parked_by, parked_at: o.parked_at ? Number(o.parked_at) : null })),
  });
});

app.put('/api/garage', requireAuth, requireRole('admin'), async (req, res) => {
  const loc = garageLoc(req.body && req.body.location);
  const raw = req.body && req.body.spots;
  if (!Array.isArray(raw) || raw.length > 200) return res.status(400).json({ error: 'Invalid layout.' });
  const seen = new Set();
  const clean = [];
  for (const s of raw) {
    const id = String((s && s.id) || '').trim().slice(0, 20);
    if (!id || seen.has(id)) return res.status(400).json({ error: 'Every spot needs a unique ID.' });
    seen.add(id);
    const num = (v, min, max, d) => { const n = Math.round(Number(v)); return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : d; };
    clean.push({
      id,
      label: String(s.label || id).trim().slice(0, 24) || id,
      zone: s.zone === 'outdoor' ? 'outdoor' : 'indoor',
      x: num(s.x, 0, 1000, 0), y: num(s.y, 0, 480, 0),
      w: num(s.w, 40, 400, 120), h: num(s.h, 40, 400, 120),
    });
  }
  await pool.query(
    `INSERT INTO garage_layout (id, spots, updated_at) VALUES ($1, $2, $3)
     ON CONFLICT (id) DO UPDATE SET spots = EXCLUDED.spots, updated_at = EXCLUDED.updated_at`,
    [garageRowId(loc), JSON.stringify(clean), Date.now()]
  );
  broadcastUpdate();
  res.json({ ok: true, spots: clean });
});

// Requesters decide where the vehicle is: they set/move the spot on their own tickets (admin can too).
app.patch('/api/orders/:id/garage-spot', requireAuth, requireRole('narucilac', 'admin'), async (req, res) => {
  const { rows } = await pool.query('SELECT id, garage_spot, requester, location, vehicle_no FROM orders WHERE id = $1', [req.params.id]);
  if (!rows.length) return res.status(404).json({ error: 'Order not found.' });
  const ord = rows[0];
  // Any requester with the Garage Map permission may move a vehicle (same garage only).
  if (req.user.role !== 'admin') {
    if (!(await garageAllowed(req))) return res.status(403).json({ error: 'You do not have permission for the Garage Map.' });
    const u = await pool.query('SELECT location FROM users WHERE username = $1', [req.user.username]);
    if (!u.rows[0] || u.rows[0].location !== ord.location) return res.status(403).json({ error: 'This vehicle is in a different garage.' });
  }
  const spot = String((req.body && req.body.spot) || '').trim();
  if (!spot) return res.status(400).json({ error: 'Choose a spot.' });
  const spots = await getGarageSpots(ord.location);
  if (!spots.some((s) => s.id === spot)) return res.status(400).json({ error: 'Unknown garage spot.' });
  if (spot === ord.garage_spot) return res.json({ ok: true });

  const target = await getOccupant(ord.location, spot);
  if (ord.garage_spot) {
    // Moving the vehicle: it and all its open tickets go to the new (empty) spot.
    if (target) return res.status(409).json({ error: 'That spot is occupied. Choose an empty spot.' });
    const old = await getOccupant(ord.location, ord.garage_spot);
    if (old) {
      await pool.query('UPDATE garage_occupancy SET spot_id = $1 WHERE location = $2 AND spot_id = $3', [spot, ord.location, ord.garage_spot]);
    } else {
      await pool.query('INSERT INTO garage_occupancy (location, spot_id, vehicle_no, parked_at, parked_by) VALUES ($1,$2,$3,$4,$5)', [ord.location, spot, ord.vehicle_no || null, Date.now(), req.user.username]);
    }
    await pool.query(
      'UPDATE orders SET garage_spot = $1 WHERE (id = $4) OR (garage_spot = $2 AND location = $3 AND issued_at IS NULL AND cancelled_at IS NULL)',
      [spot, ord.garage_spot, ord.location, ord.id]
    );
  } else if (target) {
    // A ticket without a spot joins a vehicle that is already there — same vehicle only.
    if (!normVehicle(ord.vehicle_no) || normVehicle(ord.vehicle_no) !== normVehicle(target.vehicle_no)) {
      return res.status(409).json({ error: 'That spot is occupied by a different vehicle.' });
    }
    await pool.query('UPDATE orders SET garage_spot = $1 WHERE id = $2', [spot, ord.id]);
  } else {
    if (!normVehicle(ord.vehicle_no)) return res.status(400).json({ error: 'Add the vehicle number first (Edit vehicle info).' });
    await pool.query('INSERT INTO garage_occupancy (location, spot_id, vehicle_no, parked_at, parked_by) VALUES ($1,$2,$3,$4,$5)', [ord.location, spot, ord.vehicle_no, Date.now(), req.user.username]);
    await pool.query('UPDATE orders SET garage_spot = $1 WHERE id = $2', [spot, ord.id]);
  }
  await logEvent(ord.id, 'spot', req.user.username, (ord.garage_spot || '—') + ' → ' + spot);
  broadcastUpdate();
  res.json({ ok: true });
});

// Resolve which garage the caller may act on (requesters: only their own).
async function callerGarage(req) {
  if (req.user.role === 'narucilac') {
    const u = await pool.query('SELECT location FROM users WHERE username = $1', [req.user.username]);
    return garageLoc(u.rows[0] && u.rows[0].location);
  }
  return garageLoc(req.body && req.body.location);
}

// Park a vehicle on an empty spot WITHOUT any parts ticket (e.g. the truck is
// repaired with its own parts). It occupies the spot until "Vehicle left".
app.post('/api/garage/park', requireAuth, requireRole('narucilac', 'admin'), async (req, res) => {
  if (!(await garageAllowed(req))) return res.status(403).json({ error: 'You do not have permission for the Garage Map.' });
  const loc = await callerGarage(req);
  const spot = String((req.body && req.body.spot) || '').trim();
  const vehicleNo = String((req.body && req.body.vehicleNo) || '').trim().slice(0, 40);
  const workDesc = String((req.body && req.body.workDesc) || '').trim().slice(0, 1000);
  if (!spot) return res.status(400).json({ error: 'Choose a spot.' });
  if (!vehicleNo) return res.status(400).json({ error: 'Enter the vehicle number.' });
  const spots = await getGarageSpots(loc);
  if (!spots.some((x) => x.id === spot)) return res.status(400).json({ error: 'Unknown garage spot.' });
  if (await getOccupant(loc, spot)) return res.status(409).json({ error: 'That spot is occupied. Choose an empty spot.' });
  await pool.query(
    'INSERT INTO garage_occupancy (location, spot_id, vehicle_no, work_desc, parked_at, parked_by) VALUES ($1,$2,$3,$4,$5,$6)',
    [loc, spot, vehicleNo, workDesc || null, Date.now(), req.user.username]
  );
  console.log(`Vehicle parked (no ticket): ${loc} spot ${spot} ${vehicleNo} by ${req.user.username}`);
  broadcastUpdate();
  res.json({ ok: true });
});

// Edit the vehicle number / work description of the vehicle on a spot.
app.patch('/api/garage/vehicle', requireAuth, requireRole('narucilac', 'admin'), async (req, res) => {
  if (!(await garageAllowed(req))) return res.status(403).json({ error: 'You do not have permission for the Garage Map.' });
  const loc = await callerGarage(req);
  const spot = String((req.body && req.body.spot) || '').trim();
  const vehicleNo = String((req.body && req.body.vehicleNo) || '').trim().slice(0, 40);
  const workDesc = String((req.body && req.body.workDesc) || '').trim().slice(0, 1000);
  if (!vehicleNo) return res.status(400).json({ error: 'The vehicle number cannot be empty.' });
  if (!(await getOccupant(loc, spot))) return res.status(404).json({ error: 'No vehicle on that spot.' });
  await pool.query('UPDATE garage_occupancy SET vehicle_no = $1, work_desc = $2 WHERE location = $3 AND spot_id = $4', [vehicleNo, workDesc || null, loc, spot]);
  await pool.query(
    'UPDATE orders SET vehicle_no = $1 WHERE garage_spot = $2 AND location = $3 AND issued_at IS NULL AND cancelled_at IS NULL',
    [vehicleNo, spot, loc]
  );
  broadcastUpdate();
  res.json({ ok: true });
});

// Move the vehicle (and all its open tickets) to another EMPTY spot — works
// for a parked vehicle that has no tickets, too.
app.post('/api/garage/move', requireAuth, requireRole('narucilac', 'admin'), async (req, res) => {
  if (!(await garageAllowed(req))) return res.status(403).json({ error: 'You do not have permission for the Garage Map.' });
  const loc = await callerGarage(req);
  const from = String((req.body && req.body.from) || '').trim();
  const to = String((req.body && req.body.to) || '').trim();
  if (!from || !to) return res.status(400).json({ error: 'Choose a spot.' });
  if (from === to) return res.json({ ok: true });
  const spots = await getGarageSpots(loc);
  if (!spots.some((x) => x.id === to)) return res.status(400).json({ error: 'Unknown garage spot.' });
  if (!(await getOccupant(loc, from))) return res.status(404).json({ error: 'No vehicle on that spot.' });
  if (await getOccupant(loc, to)) return res.status(409).json({ error: 'That spot is occupied. Choose an empty spot.' });
  await pool.query('UPDATE garage_occupancy SET spot_id = $1 WHERE location = $2 AND spot_id = $3', [to, loc, from]);
  const open = await pool.query(
    'SELECT id FROM orders WHERE garage_spot = $1 AND location = $2 AND issued_at IS NULL AND cancelled_at IS NULL', [from, loc]
  );
  await pool.query('UPDATE orders SET garage_spot = $1 WHERE garage_spot = $2 AND location = $3 AND issued_at IS NULL AND cancelled_at IS NULL', [to, from, loc]);
  for (const o of open.rows) await logEvent(o.id, 'spot', req.user.username, from + ' → ' + to);
  broadcastUpdate();
  res.json({ ok: true });
});

// "Vehicle left": frees the spot. Open tickets of that vehicle stay open but lose their spot.
app.post('/api/garage/vehicle-left', requireAuth, requireRole('narucilac', 'admin'), async (req, res) => {
  if (!(await garageAllowed(req))) return res.status(403).json({ error: 'You do not have permission for the Garage Map.' });
  let loc = garageLoc(req.body && req.body.location);
  if (req.user.role === 'narucilac') {
    const u = await pool.query('SELECT location FROM users WHERE username = $1', [req.user.username]);
    loc = garageLoc(u.rows[0] && u.rows[0].location);
  }
  const spot = String((req.body && req.body.spot) || '').trim();
  if (!spot) return res.status(400).json({ error: 'Missing spot.' });
  await pool.query('DELETE FROM garage_occupancy WHERE location = $1 AND spot_id = $2', [loc, spot]);
  const open = await pool.query(
    'SELECT id FROM orders WHERE garage_spot = $1 AND location = $2 AND issued_at IS NULL AND cancelled_at IS NULL', [spot, loc]
  );
  await pool.query('UPDATE orders SET garage_spot = NULL WHERE garage_spot = $1 AND location = $2 AND issued_at IS NULL AND cancelled_at IS NULL', [spot, loc]);
  for (const o of open.rows) await logEvent(o.id, 'vehicle_left', req.user.username, 'Spot ' + spot + ' freed');
  console.log(`Vehicle left: ${loc} spot ${spot} by ${req.user.username}`);
  broadcastUpdate();
  res.json({ ok: true });
});

// Requesters edit the vehicle number / work description on their own tickets.
app.patch('/api/orders/:id/vehicle-info', requireAuth, requireRole('narucilac', 'admin'), async (req, res) => {
  const { rows } = await pool.query('SELECT id, requester, garage_spot, location FROM orders WHERE id = $1', [req.params.id]);
  if (!rows.length) return res.status(404).json({ error: 'Order not found.' });
  if (req.user.role !== 'admin' && rows[0].requester !== req.user.username) {
    return res.status(403).json({ error: 'You can only edit your own orders.' });
  }
  const vehicleNo = String((req.body && req.body.vehicleNo) || '').trim().slice(0, 40);
  const workDesc = String((req.body && req.body.workDesc) || '').trim().slice(0, 1000);
  if (rows[0].garage_spot) {
    // The vehicle number belongs to the vehicle: update the spot and all its open tickets.
    if (!vehicleNo) return res.status(400).json({ error: 'The vehicle number cannot be empty while the vehicle is parked.' });
    await pool.query('UPDATE garage_occupancy SET vehicle_no = $1 WHERE location = $2 AND spot_id = $3', [vehicleNo, rows[0].location, rows[0].garage_spot]);
    await pool.query(
      'UPDATE orders SET vehicle_no = $1 WHERE garage_spot = $2 AND location = $3 AND issued_at IS NULL AND cancelled_at IS NULL',
      [vehicleNo, rows[0].garage_spot, rows[0].location]
    );
    await pool.query('UPDATE orders SET work_desc = $1 WHERE id = $2', [workDesc || null, req.params.id]);
  } else {
    await pool.query('UPDATE orders SET vehicle_no = $1, work_desc = $2 WHERE id = $3', [vehicleNo || null, workDesc || null, req.params.id]);
  }
  await logEvent(req.params.id, 'vehicle_info', req.user.username);
  broadcastUpdate();
  res.json({ ok: true });
});

app.post('/api/orders', requireAuth, async (req, res) => {
  let { serviceOrder, items, note, priority, isEstimate, garageSpot, vehicleNo, workDesc } = req.body || {};

  if (!Array.isArray(items) || items.length === 0) {
    return res.status(400).json({ error: 'Add at least one part.' });
  }

  const cleanItems = [];
  for (const raw of items) {
    const part = (raw && raw.part ? String(raw.part) : '').trim();
    if (!part) continue;
    const qty = Math.max(1, parseInt(raw.qty, 10) || 1);
    let photo = null;
    if (raw && raw.photo && typeof raw.photo === 'string' && raw.photo.startsWith('data:image/') && raw.photo.length <= 1_500_000) {
      photo = raw.photo;
    }
    cleanItems.push({ part, qty, state: 'none', photo });
  }
  if (cleanItems.length === 0) {
    return res.status(400).json({ error: 'Add at least one part with a name.' });
  }

  const cleanServiceOrder = (serviceOrder || '').trim();
  let finalServiceOrder = cleanServiceOrder;

  if (cleanServiceOrder) {
    const existingRows = await pool.query(
      `SELECT service_order FROM orders WHERE lower(service_order) = lower($1) OR lower(service_order) LIKE lower($1) || '/%'`,
      [cleanServiceOrder]
    );
    if (existingRows.rows.length) {
      let maxSuffix = 0;
      for (const row of existingRows.rows) {
        const so = row.service_order || '';
        const match = so.match(/\/(\d+)$/);
        if (match) {
          const n = parseInt(match[1], 10);
          if (n > maxSuffix) maxSuffix = n;
        }
      }
      finalServiceOrder = `${cleanServiceOrder}/${maxSuffix + 1}`;
    }
  }

  const id = Date.now().toString(36).toUpperCase() + Math.random().toString(36).slice(2, 5).toUpperCase();
  const createdAt = Date.now();
  const safePriority = priority === 'hitno' ? 'hitno' : 'normal';

  const userRow = await pool.query('SELECT location FROM users WHERE username = $1', [req.user.username]);
  const location = userRow.rows[0]?.location || 'SOHO';
  const safeIsEstimate = !!isEstimate;

  let safeSpot = String(garageSpot || '').trim();
  if (safeSpot) {
    const spots = await getGarageSpots(location);
    if (!spots.some((s) => s.id === safeSpot)) safeSpot = '';
  }
  // Requesters without the Garage Map permission can't use the garage fields.
  const garageOk = req.user.role === 'narucilac' ? await garageAllowed(req) : true;
  if (!garageOk) { safeSpot = ''; vehicleNo = ''; workDesc = ''; }

  // The spot is optional. If one is chosen, a vehicle number is required.
  const enteredVehicle = String(vehicleNo || '').trim().slice(0, 40);
  let ticketVehicle = enteredVehicle;
  let occ = null;
  if (safeSpot) {
    occ = await getOccupant(location, safeSpot);
    if (occ) {
      if (!normVehicle(occ.vehicle_no)) return res.status(409).json({ error: 'This spot is occupied by a vehicle without a number. Choose another spot, or mark that vehicle as "left" on the Garage Map first.' });
      if (!enteredVehicle) return res.status(409).json({ error: 'This spot is occupied. Enter the vehicle number — a second ticket is only allowed for the same vehicle.' });
      if (normVehicle(occ.vehicle_no) !== normVehicle(enteredVehicle)) {
        return res.status(409).json({ error: 'This spot is occupied by a different vehicle. Choose another spot, or wait until that vehicle has left.' });
      }
      ticketVehicle = occ.vehicle_no;
    } else if (!enteredVehicle) {
      return res.status(400).json({ error: 'Enter the vehicle number when you choose a garage spot.' });
    }
  }

  await pool.query(
    `INSERT INTO orders (id, service_order, requester, note, priority, status, items, location, is_estimate, created_at, garage_spot, vehicle_no, work_desc)
     VALUES ($1,$2,$3,$4,$5,'novo',$6,$7,$8,$9,$10,$11,$12)`,
    [id, finalServiceOrder, req.user.username, (note || '').trim(), safePriority, JSON.stringify(cleanItems), location, safeIsEstimate, createdAt, safeSpot || null,
      ticketVehicle || null, String(workDesc || '').trim().slice(0, 1000) || null]
  );

  if (safeSpot && !occ) {
    await pool.query(
      'INSERT INTO garage_occupancy (location, spot_id, vehicle_no, parked_at, parked_by) VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING',
      [location, safeSpot, ticketVehicle, Date.now(), req.user.username]
    );
  }

  await logEvent(id, 'created', req.user.username, (finalServiceOrder ? finalServiceOrder : '(no SO)') + (safeIsEstimate ? ' — estimate' : '') + (safeSpot ? ' — spot ' + safeSpot : ''));

  if (safeIsEstimate) {
    const label = finalServiceOrder || ('#' + id.slice(-6));
    sendSms(`New estimate request: ${label} (${location}) from ${req.user.username} — needs your approval.`, 'RC_ESTIMATOR_NUMBER');
  }

  broadcastUpdate();
  res.json({ id, ticket: '#' + id.slice(-6), serviceOrder: finalServiceOrder, isEstimate: safeIsEstimate });
});

const ITEM_STATE_CYCLE = ['none', 'green', 'yellow', 'red'];

app.patch('/api/orders/:id/items/:index', requireAuth, requireRole('magacioner', 'admin'), async (req, res) => {
  const { id, index } = req.params;
  const idx = parseInt(index, 10);

  const { rows } = await pool.query('SELECT items FROM orders WHERE id = $1', [id]);
  if (!rows.length) return res.status(404).json({ error: 'Order not found.' });

  const items = Array.isArray(rows[0].items) ? rows[0].items : [];
  if (!items[idx]) return res.status(400).json({ error: 'Invalid item.' });
  if (items[idx].state === 'removed') return res.status(400).json({ error: 'This part was removed and can no longer be marked.' });

  const currentState = items[idx].state || 'none';
  const nextState = ITEM_STATE_CYCLE[(ITEM_STATE_CYCLE.indexOf(currentState) + 1) % ITEM_STATE_CYCLE.length];
  items[idx] = { ...items[idx], state: nextState };

  await pool.query('UPDATE orders SET items = $1 WHERE id = $2', [JSON.stringify(items), id]);
  await logEvent(id, 'item_marked', req.user.username, `${items[idx].part}: ${nextState}`);

  broadcastUpdate();
  res.json({ ok: true, items });
});

app.patch('/api/orders/:id/items/:index/photo', requireAuth, requireRole('magacioner', 'admin'), async (req, res) => {
  const { id, index } = req.params;
  const idx = parseInt(index, 10);
  const { photo } = req.body || {};

  if (photo && (typeof photo !== 'string' || !photo.startsWith('data:image/') || photo.length > 1_500_000)) {
    return res.status(400).json({ error: 'Invalid or oversized photo.' });
  }

  const { rows } = await pool.query('SELECT items FROM orders WHERE id = $1', [id]);
  if (!rows.length) return res.status(404).json({ error: 'Order not found.' });

  const items = Array.isArray(rows[0].items) ? rows[0].items : [];
  if (!items[idx]) return res.status(400).json({ error: 'Invalid item.' });

  items[idx] = { ...items[idx], photo: photo || null };

  await pool.query('UPDATE orders SET items = $1 WHERE id = $2', [JSON.stringify(items), id]);
  await logEvent(id, photo ? 'photo_added' : 'photo_removed', req.user.username, items[idx].part);

  broadcastUpdate();
  res.json({ ok: true, items });
});

const STATUS_ACTION_LABEL = {
  u_obradi: 'claimed',
  ceka_delove: 'waiting',
  spremno: 'ready',
};

const STATUS_DISPLAY_NAME = {
  novo: 'New',
  u_obradi: 'In Progress',
  ceka_delove: 'Waiting for Parts',
  spremno: 'Ready',
};

app.patch('/api/orders/:id', requireAuth, requireRole('magacioner', 'admin'), async (req, res) => {
  const { status, expectedStatus } = req.body || {};
  if (!['novo', 'u_obradi', 'ceka_delove', 'spremno'].includes(status)) {
    return res.status(400).json({ error: 'Invalid status.' });
  }

  const prevRow = await pool.query('SELECT status FROM orders WHERE id = $1', [req.params.id]);
  if (!prevRow.rows.length) return res.status(404).json({ error: 'Order not found.' });
  const prevStatus = prevRow.rows[0].status;

  if (expectedStatus && expectedStatus !== prevStatus) {
    const lastEvent = await pool.query(
      'SELECT actor FROM order_events WHERE order_id = $1 ORDER BY created_at DESC LIMIT 1',
      [req.params.id]
    );
    const actor = lastEvent.rows[0]?.actor || 'someone else';
    return res.status(409).json({
      error: `Already updated by ${actor} — now: ${STATUS_DISPLAY_NAME[prevStatus] || prevStatus}.`,
      currentStatus: prevStatus,
    });
  }

  if (status === 'spremno' && prevStatus !== 'spremno') {
    await pool.query('UPDATE orders SET status = $1, ready_at = $2 WHERE id = $3', [status, Date.now(), req.params.id]);
  } else if (prevStatus === 'spremno' && status !== 'spremno') {
    await pool.query('UPDATE orders SET status = $1, ready_at = NULL WHERE id = $2', [status, req.params.id]);
  } else {
    await pool.query('UPDATE orders SET status = $1 WHERE id = $2', [status, req.params.id]);
  }

  const label =
    status === 'u_obradi' && prevStatus === 'ceka_delove' ? 'resumed' :
    status === 'u_obradi' && prevStatus === 'spremno' ? 'reopened' :
    STATUS_ACTION_LABEL[status];
  if (label && status !== prevStatus) {
    await logEvent(req.params.id, label, req.user.username);
  }

  broadcastUpdate();
  res.json({ ok: true });
});

app.patch('/api/orders/:id/note', requireAuth, requireRole('magacioner', 'admin'), async (req, res) => {
  const { note } = req.body || {};
  const cleanNote = (note || '').toString().trim();

  const { rows } = await pool.query('SELECT id FROM orders WHERE id = $1', [req.params.id]);
  if (!rows.length) return res.status(404).json({ error: 'Order not found.' });

  await pool.query('UPDATE orders SET note = $1 WHERE id = $2', [cleanNote, req.params.id]);
  await logEvent(req.params.id, 'note_updated', req.user.username, cleanNote || '(cleared)');

  broadcastUpdate();
  res.json({ ok: true, note: cleanNote });
});

app.post('/api/orders/:id/issue', requireAuth, requireRole('magacioner', 'admin'), async (req, res) => {
  const { rows } = await pool.query('SELECT status FROM orders WHERE id = $1', [req.params.id]);
  if (!rows.length) return res.status(404).json({ error: 'Order not found.' });

  const issuedAt = Date.now();
  await pool.query('UPDATE orders SET issued_by = $1, issued_at = $2 WHERE id = $3', [req.user.username, issuedAt, req.params.id]);
  await logEvent(req.params.id, 'issued', req.user.username);

  broadcastUpdate();
  res.json({ ok: true });
});

// A requester with the "can manage tickets" permission may withdraw ANY
// order, or remove/add a part on ANY order, at any point before it's
// actually issued. Admins and Estimators can always do this too.
async function canManageOrder(req, res, order) {
  if (!order) {
    res.status(404).json({ error: 'Order not found.' });
    return false;
  }
  if (req.user.role !== 'admin' && req.user.role !== 'estimator') {
    const { rows } = await pool.query('SELECT can_manage_own_tickets FROM users WHERE username = $1', [req.user.username]);
    if (!rows.length || !rows[0].can_manage_own_tickets) {
      res.status(403).json({ error: 'You do not have permission to manage tickets.' });
      return false;
    }
  }
  if (order.issued_at || order.cancelled_at) {
    res.status(400).json({ error: 'This order has already been completed and can no longer be changed.' });
    return false;
  }
  return true;
}

app.post('/api/orders/:id/cancel', requireAuth, async (req, res) => {
  const { rows } = await pool.query('SELECT * FROM orders WHERE id = $1', [req.params.id]);
  if (!(await canManageOrder(req, res, rows[0]))) return;

  await pool.query('UPDATE orders SET cancelled_by = $1, cancelled_at = $2 WHERE id = $3', [req.user.username, Date.now(), req.params.id]);
  await logEvent(req.params.id, 'cancelled', req.user.username);

  broadcastUpdate();
  res.json({ ok: true });
});

app.delete('/api/orders/:id/items/:index', requireAuth, async (req, res) => {
  const { rows } = await pool.query('SELECT * FROM orders WHERE id = $1', [req.params.id]);
  const order = rows[0];
  if (!(await canManageOrder(req, res, order))) return;

  const items = Array.isArray(order.items) ? [...order.items] : [];
  const idx = parseInt(req.params.index, 10);
  if (!items[idx]) return res.status(400).json({ error: 'Invalid item.' });
  if (items[idx].state === 'removed') return res.status(400).json({ error: 'This part was already removed.' });

  const activeCount = items.filter((it) => it.state !== 'removed').length;
  if (activeCount <= 1) {
    return res.status(400).json({ error: 'An order needs at least one active part — withdraw the whole order instead.' });
  }

  // Keep the item visible but marked, instead of deleting it outright, so
  // the warehouse can clearly see something was pulled from an order they
  // may already be working on.
  items[idx] = { part: items[idx].part, qty: items[idx].qty, state: 'removed', removedBy: req.user.username };

  let newStatus = order.status;
  if (order.status === 'ceka_delove' || order.status === 'spremno') {
    newStatus = 'u_obradi';
  }

  await pool.query('UPDATE orders SET items = $1, status = $2 WHERE id = $3', [JSON.stringify(items), newStatus, req.params.id]);
  await logEvent(req.params.id, 'item_removed', req.user.username, items[idx].part);
  if (newStatus !== order.status) {
    await logEvent(req.params.id, 'returned_to_progress', req.user.username, `"${items[idx].part}" was removed`);
  }

  broadcastUpdate();
  res.json({ ok: true, items, status: newStatus });
});

app.post('/api/orders/:id/items', requireAuth, async (req, res) => {
  const { rows } = await pool.query('SELECT * FROM orders WHERE id = $1', [req.params.id]);
  const order = rows[0];
  if (!(await canManageOrder(req, res, order))) return;

  const { part, qty } = req.body || {};
  const cleanPart = (part || '').toString().trim();
  if (!cleanPart) return res.status(400).json({ error: 'Part name is required.' });
  const safeQty = Math.max(1, parseInt(qty, 10) || 1);

  const items = Array.isArray(order.items) ? [...order.items] : [];
  items.push({ part: cleanPart, qty: safeQty, state: 'none', photo: null });

  let newStatus = order.status;
  if (order.status === 'ceka_delove' || order.status === 'spremno') {
    newStatus = 'u_obradi';
  }

  await pool.query('UPDATE orders SET items = $1, status = $2 WHERE id = $3', [JSON.stringify(items), newStatus, req.params.id]);
  await logEvent(req.params.id, 'item_added', req.user.username, cleanPart);
  if (newStatus !== order.status) {
    await logEvent(req.params.id, 'returned_to_progress', req.user.username, `"${cleanPart}" was added`);
  }

  broadcastUpdate();
  res.json({ ok: true, items, status: newStatus });
});

// ---------- backup (admin only) ----------
// Supabase's free tier has no automated backups, so this lets an admin
// download a full snapshot of the data on demand.
app.get('/api/backup', requireAuth, requireRole('admin'), async (req, res) => {
  const [usersRes, ordersRes, eventsRes] = await Promise.all([
    pool.query('SELECT username, role, location, created_at FROM users ORDER BY created_at ASC'),
    pool.query('SELECT * FROM orders ORDER BY created_at ASC'),
    pool.query('SELECT * FROM order_events ORDER BY created_at ASC'),
  ]);

  const backup = {
    generated_at: new Date().toISOString(),
    users: usersRes.rows,
    orders: ordersRes.rows,
    order_events: eventsRes.rows,
  };

  res.setHeader('Content-Disposition', `attachment; filename="backup-${new Date().toISOString().slice(0, 10)}.json"`);
  res.json(backup);
});

app.get('/api/history', requireAuth, requireRole('admin'), async (req, res) => {
  const { rows: orders } = await pool.query(
    "SELECT * FROM orders WHERE issued_at IS NOT NULL OR cancelled_at IS NOT NULL ORDER BY COALESCE(issued_at, cancelled_at) DESC LIMIT 200"
  );
  if (orders.length === 0) return res.json([]);

  const ids = orders.map((o) => o.id);
  const { rows: events } = await pool.query(
    'SELECT * FROM order_events WHERE order_id = ANY($1) ORDER BY created_at ASC',
    [ids]
  );

  const eventsByOrder = {};
  events.forEach((e) => {
    if (!eventsByOrder[e.order_id]) eventsByOrder[e.order_id] = [];
    eventsByOrder[e.order_id].push(e);
  });

  res.json(orders.map((o) => ({ ...o, events: eventsByOrder[o.id] || [] })));
});

// ---------- user management (admin only) ----------
app.get('/api/users', requireAuth, requireRole('admin'), async (req, res) => {
  const { rows } = await pool.query('SELECT username, role, location, can_manage_own_tickets, can_track_own_orders, can_view_garage, pass_hash, created_at FROM users ORDER BY created_at ASC');
  const out = await Promise.all(rows.map(async (u) => {
    let warnDefault = false;
    if (u.username === 'admin') {
      warnDefault = await bcrypt.compare('admin123', u.pass_hash);
    }
    return {
      username: u.username, role: u.role, location: u.location,
      canManageOwnTickets: !!u.can_manage_own_tickets,
      canTrackOwnOrders: !!u.can_track_own_orders,
      canViewGarage: !!u.can_view_garage,
      created_at: u.created_at, warn_default: warnDefault,
    };
  }));
  res.json(out);
});

app.post('/api/users', requireAuth, requireRole('admin'), async (req, res) => {
  const { username, password, role, location, canManageOwnTickets, canTrackOwnOrders, canViewGarage } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'Fill in username and password.' });
  if (password.length < 4) return res.status(400).json({ error: 'Password must be at least 4 characters.' });
  if (!['narucilac', 'magacioner', 'admin', 'estimator'].includes(role)) return res.status(400).json({ error: 'Invalid role.' });

  let safeLocation = null;
  let safeCanManage = false;
  let safeCanTrack = false;
  let safeCanGarage = false;
  if (role === 'narucilac') {
    if (!['SOHO', 'MEPA'].includes(location)) return res.status(400).json({ error: 'Invalid location.' });
    safeLocation = location;
    safeCanManage = !!canManageOwnTickets;
    safeCanTrack = !!canTrackOwnOrders;
    safeCanGarage = !!canViewGarage;
  }

  const existing = await pool.query('SELECT username FROM users WHERE lower(username) = lower($1)', [username]);
  if (existing.rows.length) return res.status(409).json({ error: 'Username already exists.' });

  const hash = await bcrypt.hash(password, 10);
  await pool.query(
    'INSERT INTO users (username, pass_hash, role, location, can_manage_own_tickets, can_track_own_orders, can_view_garage) VALUES ($1,$2,$3,$4,$5,$6,$7)',
    [username.trim(), hash, role, safeLocation, safeCanManage, safeCanTrack, safeCanGarage]
  );
  res.json({ ok: true });
});

app.patch('/api/users/:username', requireAuth, requireRole('admin'), async (req, res) => {
  const { password } = req.body || {};
  if (!password || password.length < 4) return res.status(400).json({ error: 'Password must be at least 4 characters.' });
  const hash = await bcrypt.hash(password, 10);
  await pool.query('UPDATE users SET pass_hash = $1 WHERE username = $2', [hash, req.params.username]);
  res.json({ ok: true });
});

app.patch('/api/users/:username/permissions', requireAuth, requireRole('admin'), async (req, res) => {
  const { canManageOwnTickets, canTrackOwnOrders, canViewGarage, location } = req.body || {};
  const { rows } = await pool.query('SELECT role FROM users WHERE username = $1', [req.params.username]);
  if (!rows.length) return res.status(404).json({ error: 'User does not exist.' });
  if (rows[0].role !== 'narucilac') return res.status(400).json({ error: 'This permission only applies to Requester accounts.' });

  if (canManageOwnTickets !== undefined) {
    await pool.query('UPDATE users SET can_manage_own_tickets = $1 WHERE username = $2', [!!canManageOwnTickets, req.params.username]);
  }
  if (canTrackOwnOrders !== undefined) {
    await pool.query('UPDATE users SET can_track_own_orders = $1 WHERE username = $2', [!!canTrackOwnOrders, req.params.username]);
  }
  if (canViewGarage !== undefined) {
    await pool.query('UPDATE users SET can_view_garage = $1 WHERE username = $2', [!!canViewGarage, req.params.username]);
  }
  if (location !== undefined) {
    if (!['SOHO', 'MEPA'].includes(location)) return res.status(400).json({ error: 'Invalid location.' });
    await pool.query('UPDATE users SET location = $1 WHERE username = $2', [location, req.params.username]);
  }
  res.json({ ok: true });
});

app.delete('/api/users/:username', requireAuth, requireRole('admin'), async (req, res) => {
  const target = req.params.username;
  const adminCountRes = await pool.query("SELECT COUNT(*)::int AS n FROM users WHERE role = 'admin'");
  const targetRes = await pool.query('SELECT role FROM users WHERE username = $1', [target]);
  if (!targetRes.rows.length) return res.status(404).json({ error: 'User does not exist.' });

  if (targetRes.rows[0].role === 'admin' && adminCountRes.rows[0].n <= 1) {
    return res.status(400).json({ error: 'The last admin account cannot be deleted.' });
  }

  await pool.query('DELETE FROM users WHERE username = $1', [target]);
  if (target === req.user.username) res.clearCookie('token', COOKIE_OPTS);
  res.json({ ok: true, self: target === req.user.username });
});

// ---------- fallback to SPA ----------
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ---------- SMS alerts via RingCentral ----------
// Texts the warehouse (or estimators) about things that need attention.
// Requires RC_CLIENT_ID, RC_CLIENT_SECRET, RC_JWT, and RC_FROM_NUMBER —
// if they aren't set, this feature quietly does nothing rather than
// crashing the app. RC_TO_NUMBER and RC_ESTIMATOR_NUMBER are each
// optional independently, so one alert type can work without the other.
const RC_SERVER = process.env.RC_SERVER || 'https://platform.ringcentral.com';
const SMS_CONFIGURED = !!(
  process.env.RC_CLIENT_ID && process.env.RC_CLIENT_SECRET && process.env.RC_JWT && process.env.RC_FROM_NUMBER
);

let rcPlatform = null;
if (SMS_CONFIGURED) {
  const rcsdk = new RingCentralSDK({
    server: RC_SERVER,
    clientId: process.env.RC_CLIENT_ID,
    clientSecret: process.env.RC_CLIENT_SECRET,
  });
  rcPlatform = rcsdk.platform();
} else {
  console.log('SMS alerts disabled — RingCentral environment variables are not fully set.');
}

async function sendSms(text, toEnvVar = 'RC_TO_NUMBER') {
  if (!SMS_CONFIGURED || !rcPlatform) return;
  const rawNumbers = process.env[toEnvVar];
  if (!rawNumbers) return;
  try {
    await rcPlatform.login({ jwt: process.env.RC_JWT });
    const toNumbers = rawNumbers.split(',').map((n) => n.trim()).filter(Boolean);
    await rcPlatform.post('/restapi/v1.0/account/~/extension/~/sms', {
      from: { phoneNumber: process.env.RC_FROM_NUMBER },
      to: toNumbers.map((phoneNumber) => ({ phoneNumber })),
      text,
    });
  } catch (err) {
    console.error('Failed to send SMS via RingCentral:', err.message || err);
  }
}

// ---------- alert warehouse about tickets stuck in New ----------
const STALE_NEW_ALERT_MS = 15 * 60 * 1000; // 15 minutes
const STALE_NEW_CHECK_INTERVAL_MS = 2 * 60 * 1000; // check every 2 minutes

async function alertStaleNewOrders() {
  if (!SMS_CONFIGURED) return;
  try {
    const cutoff = Date.now() - STALE_NEW_ALERT_MS;
    const { rows } = await pool.query(
      "SELECT id, service_order, location FROM orders WHERE status = 'novo' AND created_at <= $1 AND stale_notified_at IS NULL",
      [cutoff]
    );
    if (rows.length === 0) return;

    for (const row of rows) {
      const label = row.service_order || ('#' + row.id.slice(-6));
      await sendSms(`Workshop alert: ticket ${label} (${row.location}) has been waiting 15+ min unclaimed in New.`);
      await pool.query('UPDATE orders SET stale_notified_at = $1 WHERE id = $2', [Date.now(), row.id]);
      await logEvent(row.id, 'sms_alert_sent', 'auto', '15+ minutes unclaimed');
    }
  } catch (err) {
    console.error('Stale-ticket SMS check failed:', err);
  }
}

// ---------- auto-issue orders left sitting in Ready too long ----------
const READY_AUTO_ISSUE_MS = 60 * 60 * 1000; // 1 hour
const AUTO_ISSUE_CHECK_INTERVAL_MS = 5 * 60 * 1000; // check every 5 minutes

async function autoIssueStaleReadyOrders() {
  try {
    const cutoff = Date.now() - READY_AUTO_ISSUE_MS;
    const { rows } = await pool.query(
      "SELECT id FROM orders WHERE status = 'spremno' AND issued_at IS NULL AND ready_at IS NOT NULL AND ready_at <= $1",
      [cutoff]
    );
    if (rows.length === 0) return;

    for (const row of rows) {
      await pool.query('UPDATE orders SET issued_by = $1, issued_at = $2 WHERE id = $3', ['auto', Date.now(), row.id]);
      await logEvent(row.id, 'issued', 'auto', 'Automatically issued after 1 hour in Ready');
    }
    broadcastUpdate();
  } catch (err) {
    console.error('Auto-issue check failed:', err);
  }
}

initDb()
  .then(() => {
    app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
    setInterval(autoIssueStaleReadyOrders, AUTO_ISSUE_CHECK_INTERVAL_MS);
    setInterval(alertStaleNewOrders, STALE_NEW_CHECK_INTERVAL_MS);
  })
  .catch((err) => {
    console.error('Database connection error:', err);
    process.exit(1);
  });
