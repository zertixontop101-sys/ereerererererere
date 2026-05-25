'use strict';
const express = require('express');
const fs      = require('fs');
const path    = require('path');
const crypto  = require('crypto');

const app        = express();
const PORT       = process.env.PORT || 3000;
const DATA_DIR   = path.join(__dirname, 'data');
const STORE_FILE = path.join(DATA_DIR, 'store.json');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const UPLOADS_DIR= path.join(DATA_DIR, 'uploads');
const PUBLIC     = path.join(__dirname, 'public');
const OWNER_EMAIL = 'privateuseonly1011@gmail.com';

app.use(express.json({ limit: '30mb' }));
app.use(express.urlencoded({ extended: true }));

// ── Helpers ────────────────────────────────────────────────────────────────────
function ensureDir(d) { fs.mkdirSync(d || DATA_DIR, { recursive: true }); }
function loadJSON(file, def) {
  try { if (fs.existsSync(file)) return JSON.parse(fs.readFileSync(file, 'utf8')); } catch(e) {}
  return def;
}
function saveJSON(file, data) {
  ensureDir(path.dirname(file));
  fs.writeFileSync(file, JSON.stringify(data, null, 2));
}

let DB    = loadJSON(STORE_FILE, {});
let users = loadJSON(USERS_FILE, []);

// ── Auth helpers ───────────────────────────────────────────────────────────────
const SECRET = process.env.AUTH_SALT || 'fleet_command_2026_secret';
function hashPwd(p) { return crypto.createHmac('sha256', SECRET).update(p).digest('hex'); }
function signToken(uid) {
  const payload = uid + ':' + Date.now();
  const sig = crypto.createHmac('sha256', SECRET).update(payload).digest('hex').slice(0, 24);
  return Buffer.from(payload).toString('base64url') + '.' + sig;
}
function verifyToken(tok) {
  try {
    const [enc, sig] = (tok || '').split('.');
    const payload = Buffer.from(enc, 'base64url').toString();
    const exp = crypto.createHmac('sha256', SECRET).update(payload).digest('hex').slice(0, 24);
    if (sig !== exp) return null;
    return payload.split(':')[0];
  } catch(e) { return null; }
}
function saveUsers() { saveJSON(USERS_FILE, users); }

function authMW(req, res, next) {
  const uid = verifyToken(req.headers['x-auth-token']);
  if (!uid) return res.status(401).json({ error: 'Not authenticated' });
  const user = users.find(u => u.id === uid);
  if (!user) return res.status(401).json({ error: 'User not found' });
  req.user = user;
  next();
}
function adminOnly(req, res, next) {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admins only' });
  next();
}

// Seed owner admin
if (!users.find(u => u.email === OWNER_EMAIL.toLowerCase())) {
  users.push({ id: 'admin_1', name: 'Admin', username: 'admin',
    email: OWNER_EMAIL.toLowerCase(), password: hashPwd('admin123'), role: 'admin',
    createdAt: new Date().toISOString(), phone: '', address: '', dob: '', license: '',
    profileComplete: true, approved: true });
  saveUsers();
}

// ── SSE ────────────────────────────────────────────────────────────────────────
const sseClients = new Set();
function broadcast(key, value) {
  const msg = `data: ${JSON.stringify({ key, value })}\n\n`;
  for (const r of sseClients) { try { r.write(msg); } catch(e) { sseClients.delete(r); } }
}

// ── Health ─────────────────────────────────────────────────────────────────────
app.get('/api/health', (req, res) => res.json({ ok: true, ts: Date.now() }));

// ── SSE ────────────────────────────────────────────────────────────────────────
app.get('/api/events', (req, res) => {
  res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache',
            'Connection': 'keep-alive', 'X-Accel-Buffering': 'no' });
  res.flushHeaders(); res.write(': connected\n\n');
  const hb = setInterval(() => { try { res.write(': ping\n\n'); } catch(e) {} }, 25000);
  sseClients.add(res);
  req.on('close', () => { clearInterval(hb); sseClients.delete(res); });
});

// ── Auth ───────────────────────────────────────────────────────────────────────
app.post('/api/auth/signup', (req, res) => {
  try {
    const { name, username, email, password } = req.body || {};
    if (!name || !email || !password)
      return res.status(400).json({ error: 'Name, email and password required' });
    if (password.length < 6)
      return res.status(400).json({ error: 'Password must be 6+ characters' });
    const norm = email.toLowerCase().trim();
    if (users.find(u => u.email === norm))
      return res.status(409).json({ error: 'Email already registered' });
    const trimUser = (username || '').trim().toLowerCase();
    if (trimUser && !/^[a-z0-9_]{3,20}$/.test(trimUser))
      return res.status(400).json({ error: 'Username: 3-20 chars, letters/numbers/underscore' });
    if (trimUser && users.find(u => u.username === trimUser))
      return res.status(409).json({ error: 'Username already taken' });
    const finalUser = trimUser || name.trim().toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 20) || 'user' + Date.now();
    const role = norm === OWNER_EMAIL.toLowerCase() ? 'admin' : 'customer';
    const user = { id: 'u_' + Date.now(), name: name.trim(), username: finalUser, email: norm,
      password: hashPwd(password), role, createdAt: new Date().toISOString(),
      phone: '', address: '', dob: '', license: '', profileComplete: false, approved: true };
    users.push(user); saveUsers();
    const { password: _, ...safe } = user;
    res.json({ token: signToken(user.id), user: safe });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/auth/login', (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
    const user = users.find(u => u.email === email.toLowerCase().trim());
    if (!user || user.password !== hashPwd(password))
      return res.status(401).json({ error: 'Invalid email or password' });
    const { password: _, ...safe } = user;
    res.json({ token: signToken(user.id), user: safe });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/auth/me', authMW, (req, res) => {
  const { password: _, ...safe } = req.user; res.json(safe);
});

app.post('/api/auth/logout', (req, res) => res.json({ ok: true }));

app.put('/api/auth/profile', authMW, (req, res) => {
  const idx = users.findIndex(u => u.id === req.user.id);
  if (idx < 0) return res.status(404).json({ error: 'User not found' });
  ['name','phone','address','dob','license','avatar','profileComplete','username'].forEach(k => {
    if (req.body[k] !== undefined) users[idx][k] = req.body[k];
  });
  saveUsers();
  const { password: _, ...safe } = users[idx];
  res.json(safe);
});

app.post('/api/auth/set-password', authMW, (req, res) => {
  try {
    const { password } = req.body || {};
    if (!password || password.length < 6) return res.status(400).json({ error: 'Password must be 6+ characters' });
    const idx = users.findIndex(u => u.id === req.user.id);
    if (idx < 0) return res.status(404).json({ error: 'User not found' });
    users[idx].password = hashPwd(password);
    users[idx].mustChangePassword = false;
    delete users[idx].tempPassword;
    saveUsers();
    res.json({ ok: true });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ── User management ────────────────────────────────────────────────────────────
app.get('/api/users', authMW, adminOnly, (req, res) => {
  res.json(users.map(({ password: _, ...u }) => u));
});

// NOTE: /api/users/create MUST be before /api/users/:id
app.post('/api/users/create', authMW, adminOnly, (req, res) => {
  try {
    const { name, email, role, phone, address, dob, license } = req.body || {};
    if (!name || !email) return res.status(400).json({ error: 'Name and email required' });
    const norm = email.toLowerCase().trim();
    if (users.find(u => u.email === norm)) return res.status(409).json({ error: 'Email already registered' });
    const tempPwd = Math.random().toString(36).slice(2, 10);
    const username = name.trim().toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 20) || 'user' + Date.now();
    const user = { id: 'u_' + Date.now(), name: name.trim(), username,
      email: norm, password: hashPwd(tempPwd), role: role || 'customer',
      createdAt: new Date().toISOString(), phone: phone||'', address: address||'',
      dob: dob||'', license: license||'', profileComplete: !!(phone && address),
      approved: true, tempPassword: tempPwd, mustChangePassword: true };
    users.push(user); saveUsers();
    const { password: _, ...safe } = user;
    res.json({ ...safe, tempPassword: tempPwd });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/users/:id', authMW, adminOnly, (req, res) => {
  const idx = users.findIndex(u => u.id === req.params.id);
  if (idx < 0) return res.status(404).json({ error: 'User not found' });
  ['role','name','phone','address','dob','license','approved','username'].forEach(k => {
    if (req.body[k] !== undefined) users[idx][k] = req.body[k];
  });
  saveUsers();
  const { password: _, ...safe } = users[idx];
  broadcast('fc_users_updated', safe);
  res.json(safe);
});

app.delete('/api/users/:id', authMW, adminOnly, (req, res) => {
  if (req.params.id === req.user.id) return res.status(400).json({ error: "Can't delete yourself" });
  users = users.filter(u => u.id !== req.params.id); saveUsers();
  res.json({ ok: true });
});

// ── Public data endpoints (fleet, clients, history) ────────────────────────────
app.get('/api/fleet', (req, res) => res.json(DB['fc_cars'] || []));
app.get('/api/clients', (req, res) => res.json(DB['fc_clients'] || []));
app.get('/api/history', (req, res) => res.json(DB['fc_history'] || []));

// ── Portal data store ─────────────────────────────────────────────────────────
app.get('/api/data', (req, res) => res.json(DB));
app.get('/api/data/:key', (req, res) => {
  const v = DB[req.params.key];
  v !== undefined ? res.json({ key: req.params.key, value: v }) : res.status(404).json({ error: 'Not found' });
});
app.put('/api/data/:key', (req, res) => {
  if (req.body.value === undefined) return res.status(400).json({ error: 'Missing value' });
  DB[req.params.key] = req.body.value;
  saveJSON(STORE_FILE, DB);
  broadcast(req.params.key, req.body.value);
  res.json({ ok: true });
});
app.delete('/api/data/:key', (req, res) => {
  delete DB[req.params.key]; saveJSON(STORE_FILE, DB); res.json({ ok: true });
});
app.delete('/api/data', (req, res) => {
  DB = {}; saveJSON(STORE_FILE, DB); broadcast('fc_reset', null); res.json({ ok: true });
});

// ── Incidents ─────────────────────────────────────────────────────────────────
app.post('/api/incidents', (req, res) => {
  try {
    const { rentalId, carId, carName, clientName, type, note, reportedAt } = req.body || {};
    if (!type) return res.status(400).json({ error: 'type required' });
    const file = path.join(DATA_DIR, 'incidents.json');
    const list = loadJSON(file, []);
    const entry = { id: 'inc_' + Date.now(), rentalId, carId, carName, clientName,
      type, note: note||'', reportedAt: reportedAt || new Date().toISOString() };
    list.push(entry); saveJSON(file, list);
    broadcast('fc_incident', entry);
    res.json(entry);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/incidents', (req, res) => {
  const list = loadJSON(path.join(DATA_DIR, 'incidents.json'), []);
  const { rentalId, clientId, carId } = req.query;
  let r = list;
  if (rentalId) r = r.filter(i => i.rentalId === rentalId);
  if (clientId) r = r.filter(i => String(i.clientId) === String(clientId));
  if (carId)    r = r.filter(i => String(i.carId) === String(carId));
  res.json(r);
});

// ── Payment confirmation ───────────────────────────────────────────────────────
app.post('/api/payments/confirm', (req, res) => {
  try {
    const { rentalId, depositAmount, rentalAmount, method, confirmedBy, note } = req.body || {};
    if (!rentalId) return res.status(400).json({ error: 'rentalId required' });
    const file = path.join(DATA_DIR, 'payments.json');
    const list = loadJSON(file, []);
    const entry = { id: 'pay_' + Date.now(), rentalId,
      depositAmount: depositAmount||0, rentalAmount: rentalAmount||0,
      totalReceived: (depositAmount||0)+(rentalAmount||0),
      method: method||'cash', confirmedBy: confirmedBy||'porter',
      note: note||'', confirmedAt: new Date().toISOString() };
    list.push(entry); saveJSON(file, list);
    // Update history entry
    const h = DB['fc_history'] || [];
    const nh = h.map(r => r.id === rentalId ? { ...r, paymentConfirmed: true, depositPaid: true } : r);
    DB['fc_history'] = nh; saveJSON(STORE_FILE, DB);
    broadcast('fc_history', nh);
    res.json(entry);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ── Post-rental review ────────────────────────────────────────────────────────
app.post('/api/reviews', (req, res) => {
  try {
    const { rentalId, clientId, rating, lateReturn, damageFlagged, paymentIssue, note } = req.body || {};
    if (!rentalId) return res.status(400).json({ error: 'rentalId required' });
    const file = path.join(DATA_DIR, 'reviews.json');
    const list = loadJSON(file, []);
    const entry = { id: 'rev_' + Date.now(), rentalId, clientId,
      rating: rating||'good', lateReturn: !!lateReturn, damageFlagged: !!damageFlagged,
      paymentIssue: !!paymentIssue, note: note||'', reviewedAt: new Date().toISOString() };
    list.push(entry); saveJSON(file, list);
    const h = DB['fc_history'] || [];
    const nh = h.map(r => r.id === rentalId ? { ...r, lateReturn: !!lateReturn, damageFlagged: !!damageFlagged, reviewed: true } : r);
    DB['fc_history'] = nh; saveJSON(STORE_FILE, DB);
    broadcast('fc_history', nh);
    broadcast('fc_review', entry);
    res.json(entry);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ── Photo upload ──────────────────────────────────────────────────────────────
app.post('/api/upload', (req, res) => {
  try {
    const { data } = req.body || {};
    if (!data || !data.startsWith('data:')) return res.status(400).json({ error: 'Invalid image data' });
    const match = data.match(/^data:([a-zA-Z0-9+/]+\/[a-zA-Z0-9+/]+);base64,(.+)$/);
    if (!match) return res.status(400).json({ error: 'Invalid base64' });
    const ext = match[1].includes('png') ? 'png' : match[1].includes('gif') ? 'gif' : match[1].includes('webp') ? 'webp' : 'jpg';
    ensureDir(UPLOADS_DIR);
    const filename = 'photo_' + Date.now() + '_' + Math.random().toString(36).slice(2) + '.' + ext;
    fs.writeFileSync(path.join(UPLOADS_DIR, filename), Buffer.from(match[2], 'base64'));
    res.json({ url: '/uploads/' + filename });
  } catch(e) { res.status(500).json({ error: 'Upload failed: ' + e.message }); }
});

// ── Serve uploaded photos ─────────────────────────────────────────────────────
app.use('/uploads', express.static(UPLOADS_DIR));

// ── Static files ──────────────────────────────────────────────────────────────
app.use(express.static(PUBLIC));

// ── SPA fallback ──────────────────────────────────────────────────────────────
app.get('*', (req, res) => res.sendFile(path.join(PUBLIC, 'login.html')));

app.listen(PORT, () => {
  console.log('\n🚗  Fleet Command → http://localhost:' + PORT);
  console.log('    Owner: ' + OWNER_EMAIL + ' / admin123\n');
});

// ════════════════════════════════════════════════════════════════
// BOOKINGS — server-authoritative, persistent, cross-portal
// ════════════════════════════════════════════════════════════════
const BOOKINGS_FILE = path.join(DATA_DIR, 'bookings.json');
function loadBookings() { return loadJSON(BOOKINGS_FILE, []); }
function saveBookings(list) { saveJSON(BOOKINGS_FILE, list); }

// CREATE booking (broker calls this)
app.post('/api/bookings', authMW, (req, res) => {
  try {
    const b = req.body;
    if (!b.carId || !b.carName) return res.status(400).json({ error: 'carId and carName required' });
    const bookings = loadBookings();
    const booking = {
      id:           b.id || 'bk_' + Date.now(),
      carId:        b.carId,
      carName:      b.carName,
      clientId:     b.clientId || null,
      clientName:   b.clientName || '',
      clientEmail:  b.clientEmail || '',
      clientPhone:  b.clientPhone || '',
      brokerId:     req.user.id,
      brokerName:   req.user.name,
      start:        b.start,
      end:          b.end,
      days:         b.days || 1,
      sellPrice:    b.sellPrice || 0,
      cost:         b.cost || 0,
      margin:       b.margin || 0,
      depositAmount:b.depositAmount || 0,
      deliveryMode: b.deliveryMode || 'porter',
      notes:        b.notes || '',
      status:       'pending_delivery',   // ← NOT active until delivery confirmed
      paymentConfirmed: false,
      depositPaid:  false,
      createdAt:    new Date().toISOString(),
    };
    bookings.push(booking);
    saveBookings(bookings);
    // Update car status in DB
    const cars = DB['fc_cars'] || [];
    DB['fc_cars'] = cars.map(c => c.id === b.carId
      ? { ...c, status: 'pending', pendingBookingId: booking.id }
      : c);
    saveJSON(STORE_FILE, DB);
    broadcast('fc_booking_created', booking);
    broadcast('fc_cars', DB['fc_cars']);
    res.json(booking);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// GET all bookings (admin) or broker's own bookings
app.get('/api/bookings', authMW, (req, res) => {
  const bookings = loadBookings();
  if (req.user.role === 'admin') return res.json(bookings);
  if (req.user.role === 'broker') return res.json(bookings.filter(b => b.brokerId === req.user.id));
  res.status(403).json({ error: 'Not authorized' });
});

// GET customer's own rentals (by their user id in clientId OR their email)
app.get('/api/rentals', authMW, (req, res) => {
  const bookings = loadBookings();
  const uid = req.user.id;
  const email = (req.user.email || '').toLowerCase();
  const rentals = bookings.filter(b =>
    String(b.clientId) === String(uid) ||
    (b.clientEmail || '').toLowerCase() === email
  );
  res.json(rentals);
});

// UPDATE booking status (porter/broker delivery confirmation)
app.patch('/api/bookings/:id', authMW, (req, res) => {
  try {
    const bookings = loadBookings();
    const idx = bookings.findIndex(b => b.id === req.params.id);
    if (idx < 0) return res.status(404).json({ error: 'Booking not found' });
    const allowed = ['status','paymentConfirmed','depositPaid','depositAmount',
                     'rentalAmount','paymentMethod','inspection','sig','deliveredAt',
                     'returnedAt','lateReturn','damageFlagged'];
    allowed.forEach(k => { if (req.body[k] !== undefined) bookings[idx][k] = req.body[k]; });
    // When status goes active → update car status in DB
    if (req.body.status === 'active') {
      const cars = DB['fc_cars'] || [];
      DB['fc_cars'] = cars.map(c => c.id === bookings[idx].carId
        ? { ...c, status: 'rented', renterName: bookings[idx].clientName,
            rentStart: bookings[idx].start, rentEnd: bookings[idx].end }
        : c);
      saveJSON(STORE_FILE, DB);
      broadcast('fc_cars', DB['fc_cars']);
    }
    if (req.body.status === 'returned') {
      const cars = DB['fc_cars'] || [];
      DB['fc_cars'] = cars.map(c => c.id === bookings[idx].carId
        ? { ...c, status: 'available', renterName: '', rentStart: '', rentEnd: '' }
        : c);
      saveJSON(STORE_FILE, DB);
      broadcast('fc_cars', DB['fc_cars']);
    }
    saveBookings(bookings);
    broadcast('fc_booking_updated', bookings[idx]);
    res.json(bookings[idx]);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ════════════════════════════════════════════════════════════════
// KEEP-ALIVE — prevents Render free-tier sleep
// Pings itself every 14 minutes so the server never idles out
// ════════════════════════════════════════════════════════════════
function keepAlive() {
  const url = process.env.RENDER_EXTERNAL_URL || `http://localhost:${PORT}`;
  try {
    require('http').get(url + '/api/health', (res) => {
      res.resume(); // discard body
    }).on('error', () => {}); // silently ignore errors
  } catch(e) {}
}
// Start pinging after 30s, then every 14min
setTimeout(() => {
  keepAlive();
  setInterval(keepAlive, 14 * 60 * 1000);
}, 30000);
