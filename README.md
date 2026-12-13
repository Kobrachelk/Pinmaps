/**
 * PinMap Thailand — Full-Stack Secure Backend (Node.js + Express)
 * Implements:
 * - Salted scrypt password hashing + timingSafeEqual
 * - Signed HMAC session tokens with TTL + server-side token revocation
 * - Forced initial admin password change (no static admin/admin1234 left active)
 * - Server-enforced place approval (strips autoApprove from non-admins)
 * - Public data isolation (getPublicData returns approved items only)
 * - Pagination, Image Upload (base64 -> /uploads), Review Anti-Spam, Audit Logs
 * - Automated & Manual JSON Backup/Restore + Google Places API Proxy
 */
const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const SESSION_TTL_MS = 2 * 60 * 60 * 1000; // 2 hours
const GOOGLE_MAPS_API_KEY = process.env.GOOGLE_MAPS_API_KEY || '';
const BACKUP_INTERVAL_MS = Number(process.env.BACKUP_INTERVAL_MINUTES || 60) * 60 * 1000;

const DATA_DIR = path.join(__dirname, 'data');
const UPLOAD_DIR = path.join(__dirname, 'uploads');
const BACKUP_DIR = path.join(DATA_DIR, 'backups');
const DB_FILE = path.join(DATA_DIR, 'db.json');

for (const dir of [DATA_DIR, UPLOAD_DIR, BACKUP_DIR]) {
  fs.mkdirSync(dir, { recursive: true });
}

app.use(express.json({ limit: '10mb' }));
app.use('/uploads', express.static(UPLOAD_DIR));
app.use(express.static(path.join(__dirname, 'public')));

// --- Security Helpers: Salted Scrypt Password Hashing ---
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  const [salt, keyHex] = String(storedHash || '').split(':');
  if (!salt || !keyHex) return false;
  const keyBuf = Buffer.from(keyHex, 'hex');
  const derivedBuf = crypto.scryptSync(password, salt, 64);
  if (keyBuf.length !== derivedBuf.length) return false;
  return crypto.timingSafeEqual(keyBuf, derivedBuf);
}

// --- Security Helpers: Signed Session Tokens with TTL & Revocation ---
const revokedTokens = new Map(); // jti -> expiresAt
const reviewRateLimit = new Map(); // key (userId or IP) -> lastTimestamp

function signToken(payload) {
  const jti = crypto.randomUUID();
  const exp = Date.now() + SESSION_TTL_MS;
  const body = Buffer.from(JSON.stringify({ ...payload, jti, exp })).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  return { token: `${body}.${sig}`, jti, exp };
}

function verifyToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const data = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!data.exp || Date.now() > data.exp) return null;
    if (revokedTokens.has(data.jti)) return null;
    return data;
  } catch {
    return null;
  }
}

setInterval(() => {
  const now = Date.now();
  for (const [jti, exp] of revokedTokens.entries()) {
    if (exp < now) revokedTokens.delete(jti);
  }
}, 10 * 60 * 1000).unref();

function sanitizeText(str, maxLen = 500) {
  return String(str || '').replace(/[<>]/g, '').trim().slice(0, maxLen);
}

// --- Database Persistence ---
function createInitialDb() {
  const initialAdminPass = process.env.ADMIN_INITIAL_PASSWORD || crypto.randomBytes(8).toString('hex');
  if (!process.env.ADMIN_INITIAL_PASSWORD) {
    console.log(`[SECURITY] Generated one-time initial admin password: ${initialAdminPass}`);
  }
  return {
    users: [
      {
        id: 'u_admin',
        username: 'admin',
        displayName: 'ผู้ดูแลระบบ',
        role: 'admin',
        passwordHash: hashPassword(initialAdminPass),
        mustChangePassword: true,
        savedPlaceIds: ['p_tontann', 'p_watnongwang'],
        createdAt: new Date().toISOString()
      }
    ],
    places: [
      {
        id: 'p_tontann',
        slug: 'ton-tann-market-khon-kaen',
        name: 'ตลาดต้นตาล (Ton Tann Market)',
        category: 'market',
        address: '281/58 หมู่ 17 ถ.มิตรภาพ ต.ในเมือง อ.เมืองขอนแก่น จ.ขอนแก่น 40000',
        lat: 16.4255,
        lng: 102.8285,
        phone: '083-284-5351',
        hours: '16:00 - 23:00',
        website: 'https://www.facebook.com/TonTannMarket',
        description: 'ตลาดนัดกลางคืนยอดนิยมใจกลางขอนแก่น รวมสตรีทฟู้ด ดนตรีสด งานคราฟต์ และโซนนั่งชิล',
        tags: ['ตลาดกลางคืน', 'อาหารอีสาน', 'ดนตรีสด'],
        images: [],
        featured: true,
        status: 'approved',
        views: 1840,
        createdBy: 'u_admin',
        createdAt: new Date().toISOString()
      }
    ],
    reviews: [],
    auditLogs: [
      {
        id: 'log_init',
        actor: 'system',
        action: 'SYSTEM_INIT',
        target: 'database',
        detail: 'Initialized secure database with salted scrypt admin account',
        timestamp: new Date().toISOString()
      }
    ],
    stats: {
      totalVisitors: 12450,
      dailyVisitors: [380, 420, 510, 490, 620, 740, 810]
    }
  };
}

let db = fs.existsSync(DB_FILE)
  ? JSON.parse(fs.readFileSync(DB_FILE, 'utf8'))
  : createInitialDb();

function saveDb() {
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2), 'utf8');
}
if (!fs.existsSync(DB_FILE)) saveDb();

function addAuditLog(actor, action, target, detail) {
  db.auditLogs.unshift({
    id: `log_${crypto.randomUUID().slice(0, 8)}`,
    actor,
    action,
    target,
    detail: sanitizeText(detail, 300),
    timestamp: new Date().toISOString()
  });
  if (db.auditLogs.length > 500) db.auditLogs.length = 500;
}

// --- Auth Middleware ---
function authenticate(req, res, next) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
  const decoded = verifyToken(token);
  if (!decoded) return res.status(401).json({ error: 'กรุณาเข้าสู่ระบบ หรือ Session หมดอายุแล้ว' });
  const user = db.users.find((u) => u.id === decoded.userId);
  if (!user) return res.status(401).json({ error: 'ไม่พบบัญชีผู้ใช้' });
  req.user = user;
  req.tokenData = decoded;
  next();
}

function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'จำกัดสิทธิ์เฉพาะผู้ดูแลระบบ (Admin) เท่านั้น' });
  }
  if (req.user.mustChangePassword && req.path !== '/auth/change-password') {
    return res.status(403).json({
      error: 'กรุณาเปลี่ยนรหัสผ่านเริ่มต้นก่อนเข้าใช้งานระบบแอดมิน',
      requirePasswordChange: true
    });
  }
  next();
}

// --- Public Data Isolation (NEVER leak pending/rejected items) ---
function getPublicData({ q = '', category = 'all', page = 1, limit = 12 } = {}) {
  const approvedPlaces = db.places.filter((p) => p.status === 'approved');
  const query = String(q).trim().toLowerCase();
  const filtered = approvedPlaces.filter((p) => {
    const matchCat = category === 'all' || p.category === category;
    const matchQuery =
      !query ||
      p.name.toLowerCase().includes(query) ||
      p.address.toLowerCase().includes(query) ||
      p.tags.some((t) => t.toLowerCase().includes(query));
    return matchCat && matchQuery;
  });

  const safePage = Math.max(1, Number(page) || 1);
  const safeLimit = Math.min(50, Math.max(1, Number(limit) || 12));
  const total = filtered.length;
  const totalPages = Math.max(1, Math.ceil(total / safeLimit));
  const items = filtered.slice((safePage - 1) * safeLimit, safePage * safeLimit).map((p) => {
    const placeReviews = db.reviews.filter((r) => r.placeId === p.id && r.status === 'approved');
    const avgRating = placeReviews.length
      ? Number((placeReviews.reduce((s, r) => s + r.rating, 0) / placeReviews.length).toFixed(1))
      : 0;
    return {
      id: p.id,
      slug: p.slug,
      name: p.name,
      category: p.category,
      address: p.address,
      lat: p.lat,
      lng: p.lng,
      phone: p.phone,
      hours: p.hours,
      website: p.website,
      description: p.description,
      tags: p.tags,
      images: p.images,
      featured: p.featured,
      views: p.views,
      avgRating,
      reviewCount: placeReviews.length,
      reviews: placeReviews
    };
  });

  return { items, pagination: { page: safePage, limit: safeLimit, total, totalPages } };
}

// --- Auth Routes ---
app.post('/api/auth/register', (req, res) => {
  const username = sanitizeText(req.body.username, 40).toLowerCase();
  const displayName = sanitizeText(req.body.displayName || username, 60);
  const password = String(req.body.password || '');
  if (!username || password.length < 8) {
    return res.status(400).json({ error: 'ชื่อผู้ใช้ห้ามว่าง และรหัสผ่านต้องมีอย่างน้อย 8 ตัวอักษร' });
  }
  if (db.users.some((u) => u.username === username)) {
    return res.status(409).json({ error: 'ชื่อผู้ใช้นี้ถูกใช้งานแล้ว' });
  }
  const newUser = {
    id: `u_${crypto.randomUUID().slice(0, 8)}`,
    username,
    displayName,
    role: 'member', // Always member; cannot self-assign admin
    passwordHash: hashPassword(password),
    mustChangePassword: false,
    savedPlaceIds: [],
    createdAt: new Date().toISOString()
  };
  db.users.push(newUser);
  addAuditLog(username, 'USER_REGISTER', newUser.id, 'Registered new member account');
  saveDb();
  const { token, exp } = signToken({ userId: newUser.id, role: newUser.role });
  res.status(201).json({
    token,
    exp,
    user: { id: newUser.id, username: newUser.username, displayName: newUser.displayName, role: newUser.role }
  });
});

app.post('/api/auth/login', (req, res) => {
  const username = sanitizeText(req.body.username, 40).toLowerCase();
  const password = String(req.body.password || '');
  const user = db.users.find((u) => u.username === username);
  if (!user || !verifyPassword(password, user.passwordHash)) {
    return res.status(401).json({ error: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
  }
  const { token, exp } = signToken({ userId: user.id, role: user.role });
  addAuditLog(user.username, 'AUTH_LOGIN', user.id, 'User logged in');
  saveDb();
  res.json({
    token,
    exp,
    user: {
      id: user.id,
      username: user.username,
      displayName: user.displayName,
      role: user.role,
      mustChangePassword: Boolean(user.mustChangePassword)
    }
  });
});

app.post('/api/auth/logout', authenticate, (req, res) => {
  revokedTokens.set(req.tokenData.jti, req.tokenData.exp);
  addAuditLog(req.user.username, 'AUTH_LOGOUT', req.user.id, 'Token revoked on logout');
  saveDb();
  res.json({ ok: true });
});

app.post('/api/auth/change-password', authenticate, (req, res) => {
  const { currentPassword, newPassword } = req.body;
  if (!verifyPassword(String(currentPassword || ''), req.user.passwordHash)) {
    return res.status(400).json({ error: 'รหัสผ่านปัจจุบันไม่ถูกต้อง' });
  }
  if (String(newPassword || '').length < 8) {
    return res.status(400).json({ error: 'รหัสผ่านใหม่ต้องมีอย่างน้อย 8 ตัวอักษร' });
  }
  req.user.passwordHash = hashPassword(String(newPassword));
  req.user.mustChangePassword = false;
  revokedTokens.set(req.tokenData.jti, req.tokenData.exp);
  const { token, exp } = signToken({ userId: req.user.id, role: req.user.role });
  addAuditLog(req.user.username, 'PASSWORD_CHANGED', req.user.id, 'Changed password and rotated session token');
  saveDb();
  res.json({ ok: true, token, exp });
});

// --- Public Routes ---
app.get('/api/public/places', (req, res) => {
  db.stats.totalVisitors += 1;
  res.json(getPublicData(req.query));
});

// --- Image Upload (Base64 PNG/JPEG/WEBP validated) ---
app.post('/api/uploads', authenticate, (req, res) => {
  const { dataUrl } = req.body;
  const match = String(dataUrl || '').match(/^data:image\/(png|jpeg|jpg|webp);base64,([A-Za-z0-9+/=]+)$/);
  if (!match) {
    return res.status(400).json({ error: 'รองรับเฉพาะไฟล์ภาพ PNG, JPG, WEBP เท่านั้น' });
  }
  const ext = match[1] === 'jpeg' ? 'jpg' : match[1];
  const buffer = Buffer.from(match[2], 'base64');
  if (buffer.length > 5 * 1024 * 1024) {
    return res.status(400).json({ error: 'ขนาดภาพต้องไม่เกิน 5 MB' });
  }
  const filename = `${Date.now()}_${crypto.randomUUID().slice(0, 8)}.${ext}`;
  fs.writeFileSync(path.join(UPLOAD_DIR, filename), buffer);
  res.status(201).json({ url: `/uploads/${filename}` });
});

// --- Submit New Place (Server-Enforced Approval) ---
app.post('/api/places', authenticate, (req, res) => {
  const { name, category, address, lat, lng, phone, hours, website, description, tags, images } = req.body;
  if (!name || !address || typeof Number(lat) !== 'number' || typeof Number(lng) !== 'number') {
    return res.status(400).json({ error: 'กรุณากรอกชื่อสถานที่ ที่อยู่ และพิกัดให้ครบถ้วน' });
  }
  // SECURITY: Never trust req.body.autoApprove from client!
  const enforcedStatus = req.user.role === 'admin' && !req.user.mustChangePassword ? 'approved' : 'pending';
  const slugBase = sanitizeText(name, 60).toLowerCase().replace(/[^a-z0-9ก-๙]+/g, '-').replace(/^-|-$/g, '');
  const place = {
    id: `p_${crypto.randomUUID().slice(0, 8)}`,
    slug: `${slugBase || 'place'}-${Date.now().toString(36)}`,
    name: sanitizeText(name, 120),
    category: sanitizeText(category || 'other', 30),
    address: sanitizeText(address, 250),
    lat: Number(lat),
    lng: Number(lng),
    phone: sanitizeText(phone, 30),
    hours: sanitizeText(hours, 60),
    website: sanitizeText(website, 200),
    description: sanitizeText(description, 1000),
    tags: Array.isArray(tags) ? tags.slice(0, 8).map((t) => sanitizeText(t, 30)) : [],
    images: Array.isArray(images) ? images.slice(0, 8).map((u) => sanitizeText(u, 300)) : [],
    featured: false,
    status: enforcedStatus,
    views: 0,
    createdBy: req.user.id,
    createdAt: new Date().toISOString()
  };
  db.places.unshift(place);
  addAuditLog(req.user.username, 'PLACE_SUBMIT', place.id, `Submitted "${place.name}" with status=${enforcedStatus}`);
  saveDb();
  res.status(201).json({ place, message: enforcedStatus === 'pending' ? 'ส่งข้อมูลสำเร็จ รอแอดมินตรวจสอบอนุมัติ' : 'ปักหมุดและเผยแพร่แล้ว' });
});

// --- Reviews with Anti-Spam & Duplicate Guard ---
app.post('/api/places/:id/reviews', authenticate, (req, res) => {
  const place = db.places.find((p) => p.id === req.params.id && p.status === 'approved');
  if (!place) return res.status(404).json({ error: 'ไม่พบสถานที่ หรือยังไม่ได้รับการอนุมัติ' });

  const rateKey = `${req.user.id}:${req.ip}`;
  const lastAt = reviewRateLimit.get(rateKey) || 0;
  if (Date.now() - lastAt < 30 * 1000) {
    return res.status(429).json({ error: 'กรุณารอ 30 วินาทีก่อนส่งรีวิวถัดไป (ป้องกันสแปม)' });
  }

  const rating = Math.min(5, Math.max(1, Number(req.body.rating) || 5));
  const comment = sanitizeText(req.body.comment, 800);
  if (comment.length < 5) {
    return res.status(400).json({ error: 'กรุณาเขียนรีวิวอย่างน้อย 5 ตัวอักษร' });
  }

  const isDuplicate = db.reviews.some(
    (r) => r.placeId === place.id && r.userId === req.user.id && r.comment.toLowerCase() === comment.toLowerCase()
  );
  if (isDuplicate) {
    return res.status(409).json({ error: 'ตรวจพบข้อความรีวิวซ้ำในสถานที่เดียวกัน' });
  }

  const review = {
    id: `rev_${crypto.randomUUID().slice(0, 8)}`,
    placeId: place.id,
    userId: req.user.id,
    author: req.user.displayName,
    rating,
    comment,
    photos: Array.isArray(req.body.photos) ? req.body.photos.slice(0, 4).map((u) => sanitizeText(u, 300)) : [],
    status: 'approved',
    createdAt: new Date().toISOString()
  };
  reviewRateLimit.set(rateKey, Date.now());
  db.reviews.unshift(review);
  addAuditLog(req.user.username, 'REVIEW_CREATE', review.id, `Reviewed ${place.name} (${rating}★)`);
  saveDb();
  res.status(201).json({ review });
});

// --- Google Maps Places API Proxy ---
app.get('/api/places/lookup', authenticate, async (req, res) => {
  const query = sanitizeText(req.query.q, 120);
  if (!query) return res.status(400).json({ error: 'ระบุคำค้นหาหรือ Place ID' });
  if (!GOOGLE_MAPS_API_KEY) {
    return res.json({
      mode: 'demo',
      message: 'ยังไม่ได้ตั้งค่า GOOGLE_MAPS_API_KEY ใน .env (แสดงโหมดจำลอง)',
      candidates: []
    });
  }
  const url = `https://maps.googleapis.com/maps/api/place/textsearch/json?query=${encodeURIComponent(query)}&language=th&key=${encodeURIComponent(GOOGLE_MAPS_API_KEY)}`;
  const response = await fetch(url);
  const data = await response.json();
  res.json({ mode: 'live', candidates: data.results || [] });
});

// --- Admin Endpoints ---
app.get('/api/admin/overview', authenticate, requireAdmin, (req, res) => {
  res.json({
    places: db.places,
    reviews: db.reviews,
    auditLogs: db.auditLogs.slice(0, 100),
    stats: db.stats
  });
});

app.patch('/api/admin/places/:id/status', authenticate, requireAdmin, (req, res) => {
  const { status } = req.body;
  if (!['approved', 'pending', 'rejected'].includes(status)) {
    return res.status(400).json({ error: 'สถานะไม่ถูกต้อง' });
  }
  const place = db.places.find((p) => p.id === req.params.id);
  if (!place) return res.status(404).json({ error: 'ไม่พบสถานที่' });
  const prev = place.status;
  place.status = status;
  addAuditLog(req.user.username, 'PLACE_STATUS_CHANGE', place.id, `${place.name}: ${prev} -> ${status}`);
  saveDb();
  res.json({ place });
});

app.patch('/api/admin/reviews/:id', authenticate, requireAdmin, (req, res) => {
  const { status } = req.body;
  if (!['approved', 'hidden'].includes(status)) return res.status(400).json({ error: 'สถานะรีวิวไม่ถูกต้อง' });
  const rev = db.reviews.find((r) => r.id === req.params.id);
  if (!rev) return res.status(404).json({ error: 'ไม่พบรีวิว' });
  rev.status = status;
  addAuditLog(req.user.username, 'REVIEW_MODERATE', rev.id, `Set review status to ${status}`);
  saveDb();
  res.json({ review: rev });
});

app.delete('/api/admin/reviews/:id', authenticate, requireAdmin, (req, res) => {
  const idx = db.reviews.findIndex((r) => r.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'ไม่พบรีวิว' });
  const [removed] = db.reviews.splice(idx, 1);
  addAuditLog(req.user.username, 'REVIEW_DELETE', removed.id, `Deleted review by ${removed.author}`);
  saveDb();
  res.json({ ok: true });
});

// --- Backup & Restore ---
function runAutoBackup() {
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const file = path.join(BACKUP_DIR, `backup_${stamp}.json`);
  fs.writeFileSync(file, JSON.stringify(db, null, 2), 'utf8');
  return file;
}

setInterval(() => {
  const file = runAutoBackup();
  addAuditLog('system', 'AUTO_BACKUP', path.basename(file), 'Scheduled automatic backup created');
  saveDb();
}, BACKUP_INTERVAL_MS).unref();

app.get('/api/admin/backup', authenticate, requireAdmin, (req, res) => {
  addAuditLog(req.user.username, 'MANUAL_BACKUP', 'db.json', 'Exported full JSON backup');
  saveDb();
  res.setHeader('Content-Disposition', `attachment; filename="pinmap-backup-${Date.now()}.json"`);
  res.json(db);
});

app.post('/api/admin/restore', authenticate, requireAdmin, (req, res) => {
  const payload = req.body;
  if (!payload || !Array.isArray(payload.places) || !Array.isArray(payload.users)) {
    return res.status(400).json({ error: 'ไฟล์สำรองข้อมูลไม่ถูกต้อง' });
  }
  runAutoBackup(); // Safety snapshot before restore
  db = payload;
  addAuditLog(req.user.username, 'RESTORE_BACKUP', 'db.json', `Restored ${payload.places.length} places`);
  saveDb();
  res.json({ ok: true, placesCount: db.places.length });
});

app.listen(PORT, () => {
  console.log(`PinMap Thailand Full-Stack Server running on http://localhost:${PORT}`);
});
