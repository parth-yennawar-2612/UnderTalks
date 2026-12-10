const http = require('http');
const https = require('https');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const ROOT = __dirname;
const BUNDLED_DATA_DIR = path.join(ROOT, 'data');

function isDirWritable(dirPath) {
  try {
    if (!fs.existsSync(dirPath)) {
      fs.mkdirSync(dirPath, { recursive: true });
    }
    const probe = path.join(dirPath, `.probe-${process.pid}-${Date.now()}`);
    fs.writeFileSync(probe, 'ok');
    fs.unlinkSync(probe);
    return true;
  } catch {
    return false;
  }
}

function resolveDataDir() {
  if (process.env.DATA_DIR) {
    return path.resolve(process.env.DATA_DIR);
  }
  if (isDirWritable(BUNDLED_DATA_DIR)) {
    return BUNDLED_DATA_DIR;
  }
  // Fallback for read-only deployments (e.g., serverless functions)
  const tmpDataDir = path.join(os.tmpdir(), 'undertalks-data');
  if (!fs.existsSync(tmpDataDir)) {
    fs.mkdirSync(tmpDataDir, { recursive: true });
  }
  const bundledStore = path.join(BUNDLED_DATA_DIR, 'store.json');
  const tmpStore = path.join(tmpDataDir, 'store.json');
  if (fs.existsSync(bundledStore) && !fs.existsSync(tmpStore)) {
    try {
      fs.copyFileSync(bundledStore, tmpStore);
    } catch {}
  }
  const bundledSecret = path.join(BUNDLED_DATA_DIR, 'secret.key');
  const tmpSecret = path.join(tmpDataDir, 'secret.key');
  if (fs.existsSync(bundledSecret) && !fs.existsSync(tmpSecret)) {
    try {
      fs.copyFileSync(bundledSecret, tmpSecret);
    } catch {}
  }
  return tmpDataDir;
}

const DATA_DIR = resolveDataDir();
const UPLOADS_DIR = path.join(DATA_DIR, 'uploads');
const STORE_PATH = path.join(DATA_DIR, 'store.json');
const SESSIONS_PATH = path.join(DATA_DIR, 'sessions.json');
const SECRET_PATH = path.join(DATA_DIR, 'secret.key');
const CONFIG_PATH = path.join(ROOT, 'config.json');

const COOKIE_NAME = 'ut_session';
const SITE_HOST_EMAIL = 'parthyennawar944@gmail.com';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

function isSiteHostEmail(email) {
  return String(email || '').trim().toLowerCase() === SITE_HOST_EMAIL;
}

function isSiteHostSession(session) {
  return !!(session && session.user && isSiteHostEmail(session.user.email));
}
const CAPTCHA_TTL_MS = 5 * 60 * 1000;
const UNLOCK_MAX_ATTEMPTS = 5;
const UNLOCK_COOLDOWN_MS = 60 * 1000;
const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;
const NOTE_YEARS = ['1st Year', '2nd Year', '3rd Year', '4th Year'];

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.pdf': 'application/pdf',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.bmp': 'image/bmp',
  '.webp': 'image/webp'
};

const UPLOAD_MIME_EXT = {
  'image/png': '.png',
  'image/jpeg': '.jpg',
  'image/jpg': '.jpg',
  'image/webp': '.webp',
  'image/gif': '.gif',
  'application/pdf': '.pdf'
};

// 5x7 pixel bitmap font for server-rendered CAPTCHA images (no external packages)
const FONT_5X7 = {
  '2': ['01110', '10001', '00001', '00110', '01000', '10000', '11111'],
  '3': ['11110', '00001', '00001', '01110', '00001', '00001', '11110'],
  '4': ['00010', '00110', '01010', '10010', '11111', '00010', '00010'],
  '5': ['11111', '10000', '11110', '00001', '00001', '10001', '01110'],
  '6': ['01110', '10000', '10000', '11110', '10001', '10001', '01110'],
  '7': ['11111', '00001', '00010', '00100', '01000', '01000', '01000'],
  '8': ['01110', '10001', '10001', '01110', '10001', '10001', '01110'],
  '9': ['01110', '10001', '10001', '01111', '00001', '00001', '01110'],
  'A': ['01110', '10001', '10001', '11111', '10001', '10001', '10001'],
  'B': ['11110', '10001', '10001', '11110', '10001', '10001', '11110'],
  'C': ['01110', '10001', '10000', '10000', '10000', '10001', '01110'],
  'D': ['11100', '10010', '10001', '10001', '10001', '10010', '11100'],
  'E': ['11111', '10000', '10000', '11110', '10000', '10000', '11111'],
  'F': ['11111', '10000', '10000', '11110', '10000', '10000', '10000'],
  'G': ['01110', '10001', '10000', '10111', '10001', '10001', '01110'],
  'H': ['10001', '10001', '10001', '11111', '10001', '10001', '10001'],
  'J': ['00111', '00010', '00010', '00010', '10010', '10010', '01100'],
  'K': ['10001', '10010', '10100', '11000', '10100', '10010', '10001'],
  'L': ['10000', '10000', '10000', '10000', '10000', '10000', '11111'],
  'M': ['10001', '11011', '10101', '10101', '10001', '10001', '10001'],
  'N': ['10001', '11001', '10101', '10011', '10001', '10001', '10001'],
  'P': ['11110', '10001', '10001', '11110', '10000', '10000', '10000'],
  'Q': ['01110', '10001', '10001', '10001', '10101', '10010', '01101'],
  'R': ['11110', '10001', '10001', '11110', '10100', '10010', '10001'],
  'S': ['01111', '10000', '10000', '01110', '00001', '00001', '11110'],
  'T': ['11111', '00100', '00100', '00100', '00100', '00100', '00100'],
  'U': ['10001', '10001', '10001', '10001', '10001', '10001', '01110'],
  'V': ['10001', '10001', '10001', '10001', '10001', '01010', '00100'],
  'W': ['10001', '10001', '10001', '10101', '10101', '11011', '10001'],
  'X': ['10001', '10001', '01010', '00100', '01010', '10001', '10001'],
  'Y': ['10001', '10001', '01010', '00100', '00100', '00100', '00100'],
  'Z': ['11111', '00001', '00010', '00100', '01000', '10000', '11111']
};
const CAPTCHA_CHARS = Object.keys(FONT_5X7).join('');

const captchaChallenges = new Map();
const unlockAttempts = new Map();
const loginAttempts = new Map();

function ensureStorage() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(UPLOADS_DIR)) {
    fs.mkdirSync(UPLOADS_DIR, { recursive: true });
  }
  if (!fs.existsSync(STORE_PATH)) {
    fs.writeFileSync(
      STORE_PATH,
      JSON.stringify({
        accounts: {},
        rooms: [],
        tips: [],
        messages: [],
        profiles: {},
        settings: {},
        tipUpvotes: {},
        msgUpvotes: {},
        tipReplies: {},
        msgReplies: {},
        behaviourPosts: [],
        behaviourUpvotes: {},
        behaviourReplies: {},
        facultySections: [],
        facultyPosts: [],
        facultyUpvotes: {},
        facultyReplies: {},
        notes: []
      }, null, 2)
    );
  }
  if (!fs.existsSync(SESSIONS_PATH)) {
    fs.writeFileSync(SESSIONS_PATH, JSON.stringify({}, null, 2));
  }
  if (!fs.existsSync(SECRET_PATH)) {
    fs.writeFileSync(SECRET_PATH, crypto.randomBytes(32).toString('hex'));
  }
}

function loadConfig() {
  let fileCfg = {};
  try {
    if (fs.existsSync(CONFIG_PATH)) {
      fileCfg = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
    }
  } catch {
    fileCfg = {};
  }
  return {
    port: Number(process.env.PORT) || Number(fileCfg.port) || 3000,
    host: (process.env.HOST || '0.0.0.0').trim(),
    googleClientId: (process.env.GOOGLE_CLIENT_ID || fileCfg.googleClientId || '').trim()
  };
}

function loadSecret() {
  if (process.env.SESSION_SECRET && process.env.SESSION_SECRET.trim()) {
    return process.env.SESSION_SECRET.trim();
  }
  if (process.env.VERCEL && !isDirWritable(BUNDLED_DATA_DIR)) {
    const seed = fs.existsSync(path.join(BUNDLED_DATA_DIR, 'store.json'))
      ? fs.readFileSync(path.join(BUNDLED_DATA_DIR, 'store.json'), 'utf8')
      : ROOT;
    const scope = process.env.VERCEL_PROJECT_PRODUCTION_URL || process.env.VERCEL_URL || 'vercel';
    return crypto.createHmac('sha256', scope).update(seed).digest('hex');
  }
  ensureStorage();
  return fs.readFileSync(SECRET_PATH, 'utf8').trim();
}

function readJsonFile(filePath, fallback) {
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return fallback;
  }
}

function writeJsonFile(filePath, data) {
  const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  const json = JSON.stringify(data, null, 2);
  try {
    fs.writeFileSync(tmpPath, json);
    fs.renameSync(tmpPath, filePath);
  } catch {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {}
    fs.writeFileSync(filePath, json);
  }
}

const DEFAULT_SITE_CONFIG = {
  title: 'Undertalks',
  subtitle: 'College Rooms & Student Hub',
  announcement: '',
  allowRegistration: true,
  lockdownMode: false
};

const DEFAULT_TAG_CATALOG = [
  // Room-only tags
  { id: 'tag-room-creator', name: 'Creator', scope: 'room', color: '#eab949', emoji: '👑', isSystem: true },
  { id: 'tag-room-leader', name: 'Leader', scope: 'room', color: '#3b82f6', emoji: '🛡️', isSystem: true },
  { id: 'tag-room-moderator', name: 'Moderator', scope: 'room', color: '#0d9488', emoji: '⚡', isSystem: true },
  { id: 'tag-room-contributor', name: 'Contributor', scope: 'room', color: '#8b5cf6', emoji: '✨', isSystem: true },
  { id: 'tag-room-participant', name: 'Participant', scope: 'room', color: '#64748b', emoji: '💬', isSystem: true },
  // Website-wide tags
  { id: 'tag-site-royal-host', name: 'Royal Host', scope: 'site', color: '#eab949', emoji: '👑', isSystem: true },
  { id: 'tag-site-ambassador', name: 'Campus Ambassador', scope: 'site', color: '#2563eb', emoji: '🌟', isSystem: true },
  { id: 'tag-site-mentor', name: 'Mentor', scope: 'site', color: '#059669', emoji: '🎓', isSystem: true },
  { id: 'tag-site-top-helper', name: 'Top Helper', color: '#e11d48', scope: 'site', emoji: '🔥', isSystem: true },
  { id: 'tag-site-verified', name: 'Verified Member', scope: 'site', color: '#0d9488', emoji: '✔', isSystem: true },
  { id: 'tag-site-vip', name: 'VIP Scholar', scope: 'site', color: '#7c3aed', emoji: '💎', isSystem: true }
];

function loadStore() {
  ensureStorage();
  const data = readJsonFile(STORE_PATH, {});
  const rawCfg = data.siteConfig && typeof data.siteConfig === 'object' ? data.siteConfig : {};
  const tagCatalog = Array.isArray(data.tagCatalog)
    ? data.tagCatalog
    : DEFAULT_TAG_CATALOG.map((t) => ({ ...t }));
  const userSiteTags = data.userSiteTags && typeof data.userSiteTags === 'object' ? data.userSiteTags : {};
  return {
    accounts: data.accounts && typeof data.accounts === 'object' ? data.accounts : {},
    blockedUsers: data.blockedUsers && typeof data.blockedUsers === 'object' ? data.blockedUsers : {},
    siteConfig: {
      title: String(rawCfg.title || DEFAULT_SITE_CONFIG.title).trim().slice(0, 48) || DEFAULT_SITE_CONFIG.title,
      subtitle: String(rawCfg.subtitle || DEFAULT_SITE_CONFIG.subtitle).trim().slice(0, 80) || DEFAULT_SITE_CONFIG.subtitle,
      announcement: String(rawCfg.announcement || '').trim().slice(0, 260),
      allowRegistration: rawCfg.allowRegistration !== false,
      lockdownMode: !!rawCfg.lockdownMode
    },
    tagCatalog,
    userSiteTags,
    rooms: Array.isArray(data.rooms) ? data.rooms : [],
    tips: Array.isArray(data.tips) ? data.tips : [],
    messages: Array.isArray(data.messages) ? data.messages : [],
    profiles: data.profiles && typeof data.profiles === 'object' ? data.profiles : {},
    settings: data.settings && typeof data.settings === 'object' ? data.settings : {},
    tipUpvotes: data.tipUpvotes && typeof data.tipUpvotes === 'object' ? data.tipUpvotes : {},
    msgUpvotes: data.msgUpvotes && typeof data.msgUpvotes === 'object' ? data.msgUpvotes : {},
    tipReplies: data.tipReplies && typeof data.tipReplies === 'object' ? data.tipReplies : {},
    msgReplies: data.msgReplies && typeof data.msgReplies === 'object' ? data.msgReplies : {},
    behaviourPosts: Array.isArray(data.behaviourPosts) ? data.behaviourPosts : [],
    behaviourUpvotes: data.behaviourUpvotes && typeof data.behaviourUpvotes === 'object' ? data.behaviourUpvotes : {},
    behaviourReplies: data.behaviourReplies && typeof data.behaviourReplies === 'object' ? data.behaviourReplies : {},
    facultySections: Array.isArray(data.facultySections) ? data.facultySections : [],
    facultyPosts: Array.isArray(data.facultyPosts) ? data.facultyPosts : [],
    facultyUpvotes: data.facultyUpvotes && typeof data.facultyUpvotes === 'object' ? data.facultyUpvotes : {},
    facultyReplies: data.facultyReplies && typeof data.facultyReplies === 'object' ? data.facultyReplies : {},
    notes: Array.isArray(data.notes) ? data.notes : [],
    chatInvites: Array.isArray(data.chatInvites) ? data.chatInvites : [],
    chatThreads: Array.isArray(data.chatThreads) ? data.chatThreads : [],
    chatMessages: Array.isArray(data.chatMessages) ? data.chatMessages : []
  };
}

function saveStore(store) {
  writeJsonFile(STORE_PATH, store);
}

function loadSessions() {
  ensureStorage();
  const raw = readJsonFile(SESSIONS_PATH, {});
  const now = Date.now();
  let changed = false;
  for (const sid of Object.keys(raw)) {
    if (!raw[sid] || raw[sid].expiresAt <= now) {
      delete raw[sid];
      changed = true;
    }
  }
  if (changed) writeJsonFile(SESSIONS_PATH, raw);
  return raw;
}

function saveSessions(sessions) {
  writeJsonFile(SESSIONS_PATH, sessions);
}

/* -----------------------------------------------------------
 * Crypto: Session Cookies & Scrypt Password Hashing
 * ----------------------------------------------------------- */
const SESSION_SECRET = loadSecret();

function signToken(payloadObj) {
  const payload = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  const sigBuf = Buffer.from(sig, 'utf8');
  const expBuf = Buffer.from(expected, 'utf8');
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!parsed || parsed.exp <= Date.now()) return null;
    return parsed;
  } catch {
    return null;
  }
}

function safeDecode(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function parseCookies(req) {
  const header = (req && req.headers && req.headers.cookie) || '';
  const result = {};
  header.split(';').forEach((pair) => {
    const idx = pair.indexOf('=');
    if (idx === -1) return;
    const k = pair.slice(0, idx).trim();
    const v = pair.slice(idx + 1).trim();
    if (k) result[k] = safeDecode(v);
  });
  return result;
}

function isHttpsRequest(req) {
  if (!req) return false;
  if (req.socket && req.socket.encrypted) return true;
  const proto = String((req.headers && req.headers['x-forwarded-proto']) || '').toLowerCase();
  return proto.split(',')[0].trim() === 'https';
}

function getSessionFromRequest(req) {
  const cookies = parseCookies(req);
  const token = cookies[COOKIE_NAME];
  const decoded = verifyToken(token);
  if (!decoded || !decoded.sid) return null;
  const sessions = loadSessions();
  let sess = sessions[decoded.sid];
  if (!sess && process.env.VERCEL && decoded.user && decoded.user.email) {
    sess = {
      user: decoded.user,
      unlockedRooms: {},
      expiresAt: decoded.exp || (Date.now() + SESSION_TTL_MS)
    };
    sessions[decoded.sid] = sess;
    saveSessions(sessions);
  }
  if (!sess || sess.expiresAt <= Date.now()) return null;
  return { sid: decoded.sid, ...sess };
}

function createSessionCookieHeader(sid, req, user) {
  const safeUser = user && user.email
    ? {
        sub: user.sub || '',
        email: user.email,
        name: user.name || '',
        isSiteHost: !!user.isSiteHost,
        authType: user.authType || 'password'
      }
    : undefined;
  const payload = safeUser ? { sid, user: safeUser, exp: Date.now() + SESSION_TTL_MS } : { sid, exp: Date.now() + SESSION_TTL_MS };
  const token = signToken(payload);
  const maxAge = Math.floor(SESSION_TTL_MS / 1000);
  const secureFlag = isHttpsRequest(req) ? '; Secure' : '';
  return `${COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secureFlag}`;
}

function clearSessionCookieHeader(req) {
  const secureFlag = isHttpsRequest(req) ? '; Secure' : '';
  return `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secureFlag}`;
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || typeof storedHash !== 'string') return false;
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, hexHash] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const original = Buffer.from(hexHash, 'hex');
  if (derived.length !== original.length) return false;
  return crypto.timingSafeEqual(derived, original);
}

function validatePasswordPair(password, confirmPassword) {
  if (typeof password !== 'string' || password.length < 8) {
    return 'Password must be at least 8 characters long.';
  }
  if (!/[a-zA-Z]/.test(password) || !/\d/.test(password)) {
    return 'Password must contain at least one letter and one number.';
  }
  if (password !== confirmPassword) {
    return 'Passwords do not match.';
  }
  return null;
}

/* -----------------------------------------------------------
 * CAPTCHA Generator (24-bit BMP image, single-use server token)
 * ----------------------------------------------------------- */
function pruneCaptchas() {
  const now = Date.now();
  for (const [id, entry] of captchaChallenges.entries()) {
    if (entry.expiresAt <= now) {
      captchaChallenges.delete(id);
    }
  }
}

function renderCaptchaBmp(code) {
  const width = 216;
  const height = 68;
  const rowSize = Math.ceil((width * 3) / 4) * 4;
  const pixelDataSize = rowSize * height;
  const fileSize = 54 + pixelDataSize;
  const buf = Buffer.alloc(fileSize);

  // BMP File Header (14 bytes)
  buf.write('BM', 0, 2, 'ascii');
  buf.writeUInt32LE(fileSize, 2);
  buf.writeUInt32LE(54, 10);
  // DIB Header BITMAPINFOHEADER (40 bytes)
  buf.writeUInt32LE(40, 14);
  buf.writeInt32LE(width, 18);
  buf.writeInt32LE(height, 22);
  buf.writeUInt16LE(1, 26);
  buf.writeUInt16LE(24, 28);
  buf.writeUInt32LE(pixelDataSize, 34);

  function setPixel(x, y, r, g, b) {
    const xi = Math.round(x);
    const yi = Math.round(y);
    if (xi < 0 || xi >= width || yi < 0 || yi >= height) return;
    const bmpRow = height - 1 - yi;
    const offset = 54 + bmpRow * rowSize + xi * 3;
    buf[offset] = b;
    buf[offset + 1] = g;
    buf[offset + 2] = r;
  }

  function drawLine(x0, y0, x1, y1, r, g, b) {
    const steps = Math.max(Math.abs(x1 - x0), Math.abs(y1 - y0), 1);
    for (let i = 0; i <= steps; i++) {
      const t = i / steps;
      setPixel(x0 + (x1 - x0) * t, y0 + (y1 - y0) * t, r, g, b);
    }
  }

  // Subtle textured background
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const wave = Math.sin(x * 0.05 + y * 0.08) * 6;
      const baseR = 244 + wave;
      const baseG = 241 + wave;
      const baseB = 234 + wave;
      setPixel(x, y, Math.min(255, baseR), Math.min(255, baseG), Math.min(255, baseB));
    }
  }

  // Background interference lines
  for (let i = 0; i < 6; i++) {
    const x0 = crypto.randomInt(0, 40);
    const y0 = crypto.randomInt(6, height - 6);
    const x1 = crypto.randomInt(width - 40, width);
    const y1 = crypto.randomInt(6, height - 6);
    const r = crypto.randomInt(140, 195);
    const g = crypto.randomInt(135, 190);
    const b = crypto.randomInt(125, 180);
    drawLine(x0, y0, x1, y1, r, g, b);
  }

  // Draw characters with jitter, shear, and distinct dark ink shades
  const startX = 16;
  const spacing = 32;
  for (let i = 0; i < code.length; i++) {
    const glyph = FONT_5X7[code[i]];
    if (!glyph) continue;
    const offsetX = startX + i * spacing + crypto.randomInt(-3, 4);
    const offsetY = 16 + crypto.randomInt(-5, 6);
    const shear = (crypto.randomInt(-35, 36)) / 100;
    const scale = 4;
    const inkR = crypto.randomInt(20, 75);
    const inkG = crypto.randomInt(25, 75);
    const inkB = crypto.randomInt(35, 115);

    for (let row = 0; row < 7; row++) {
      for (let col = 0; col < 5; col++) {
        if (glyph[row][col] !== '1') continue;
        const pxBase = offsetX + col * scale + Math.round((row - 3) * shear * scale);
        const pyBase = offsetY + row * scale;
        for (let dy = 0; dy < scale; dy++) {
          for (let dx = 0; dx < scale; dx++) {
            setPixel(pxBase + dx, pyBase + dy, inkR, inkG, inkB);
          }
        }
      }
    }
  }

  // Foreground noise dots & one thin slash line
  for (let i = 0; i < 180; i++) {
    const x = crypto.randomInt(0, width);
    const y = crypto.randomInt(0, height);
    const shade = crypto.randomInt(90, 190);
    setPixel(x, y, shade, shade - 5, shade - 10);
  }
  drawLine(
    crypto.randomInt(8, 30),
    crypto.randomInt(12, height - 12),
    crypto.randomInt(width - 30, width - 8),
    crypto.randomInt(12, height - 12),
    185, 85, 65
  );

  return buf;
}

function issueCaptcha() {
  pruneCaptchas();
  let code = '';
  for (let i = 0; i < 6; i++) {
    code += CAPTCHA_CHARS[crypto.randomInt(0, CAPTCHA_CHARS.length)];
  }
  const captchaId = crypto.randomUUID();
  captchaChallenges.set(captchaId, {
    code,
    expiresAt: Date.now() + CAPTCHA_TTL_MS
  });
  const bmp = renderCaptchaBmp(code);
  return {
    captchaId,
    imageDataUrl: 'data:image/bmp;base64,' + bmp.toString('base64')
  };
}

function verifyCaptcha(captchaId, answer) {
  pruneCaptchas();
  if (!captchaId || typeof answer !== 'string') return false;
  const entry = captchaChallenges.get(captchaId);
  // Single-use: invalidate immediately regardless of outcome
  captchaChallenges.delete(captchaId);
  if (!entry || entry.expiresAt <= Date.now()) return false;
  return entry.code === answer.trim().toUpperCase();
}

/* -----------------------------------------------------------
 * HTTP & Request/Response Helpers
 * ----------------------------------------------------------- */
function sendJson(res, status, data, extraHeaders) {
  const headers = Object.assign(
    { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
    extraHeaders || {}
  );
  res.writeHead(status, headers);
  res.end(JSON.stringify(data));
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;
    let done = false;
    const maxBytes = 14 * 1024 * 1024;
    req.on('data', (chunk) => {
      if (done) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
      totalBytes += buf.length;
      if (totalBytes > maxBytes) {
        done = true;
        const err = new Error('Request body too large (max 10 MB file upload).');
        err.statusCode = 413;
        reject(err);
        req.resume();
        return;
      }
      chunks.push(buf);
    });
    req.on('end', () => {
      if (done) return;
      done = true;
      if (!chunks.length) return resolve({});
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        const err = new Error('Invalid JSON body.');
        err.statusCode = 400;
        reject(err);
      }
    });
    req.on('error', (err) => {
      if (done) return;
      done = true;
      reject(err);
    });
  });
}

function streamFile(res, filePath, statusCode, headers, isHead) {
  res.writeHead(statusCode, headers);
  if (isHead) return res.end();
  const stream = fs.createReadStream(filePath);
  stream.on('error', () => {
    if (!res.headersSent) {
      res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
    }
    if (!res.writableEnded) res.end('Failed to read file');
  });
  return stream.pipe(res);
}

function verifyGoogleTokenRemote(idToken, expectedClientId) {
  return new Promise((resolve, reject) => {
    const url = 'https://oauth2.googleapis.com/tokeninfo?id_token=' + encodeURIComponent(idToken);
    https.get(url, (resp) => {
      let body = '';
      resp.on('data', (d) => { body += d; });
      resp.on('end', () => {
        if (resp.statusCode !== 200) {
          return reject(new Error('Google token verification failed.'));
        }
        try {
          const info = JSON.parse(body);
          if (info.aud !== expectedClientId) {
            return reject(new Error('Google token audience mismatch.'));
          }
          if (info.email_verified !== 'true' && info.email_verified !== true) {
            return reject(new Error('Google account email is not verified.'));
          }
          if (Number(info.exp) * 1000 <= Date.now()) {
            return reject(new Error('Google token has expired.'));
          }
          resolve({
            sub: info.sub,
            email: String(info.email || '').toLowerCase(),
            name: info.name || info.email,
            picture: info.picture || ''
          });
        } catch {
          reject(new Error('Invalid response from Google verification service.'));
        }
      });
    }).on('error', () => reject(new Error('Could not reach Google token verification service.')));
  });
}

function createOrUpdateSession(user) {
  const sessions = loadSessions();
  const sid = crypto.randomUUID();
  sessions[sid] = {
    user,
    unlockedRooms: {},
    expiresAt: Date.now() + SESSION_TTL_MS
  };
  saveSessions(sessions);
  return sid;
}

function ensureRoomSecurity(room) {
  if (!room || typeof room !== 'object') return false;
  let changed = false;
  if (!room.qrSecret || typeof room.qrSecret !== 'string') {
    room.qrSecret = crypto.randomBytes(16).toString('hex');
    changed = true;
  }
  if (!room.qrVersion || typeof room.qrVersion !== 'number') {
    room.qrVersion = 1;
    changed = true;
  }
  if (!room.passwordVersion || typeof room.passwordVersion !== 'number') {
    room.passwordVersion = 1;
    changed = true;
  }
  if (!room.members || typeof room.members !== 'object' || Array.isArray(room.members)) {
    room.members = {};
    changed = true;
  }
  if (!room.bannedEmails || typeof room.bannedEmails !== 'object' || Array.isArray(room.bannedEmails)) {
    room.bannedEmails = {};
    changed = true;
  }
  if (!room.userTags || typeof room.userTags !== 'object' || Array.isArray(room.userTags)) {
    room.userTags = {};
    changed = true;
  }
  if (!Array.isArray(room.tagCatalog)) {
    room.tagCatalog = [];
    changed = true;
  }
  if (room.hostEmail && !room.members[room.hostEmail]) {
    room.members[room.hostEmail] = {
      joinedAt: room.createdAt || new Date().toISOString(),
      passwordVersion: room.passwordVersion,
      joinedVia: 'creator'
    };
    changed = true;
  }
  return changed;
}

function computeRoomQrToken(room) {
  ensureRoomSecurity(room);
  return crypto
    .createHmac('sha256', loadSecret())
    .update(`${room.id}:${room.qrSecret}:${room.qrVersion || 1}`)
    .digest('hex')
    .slice(0, 32);
}

function verifyRoomQrToken(room, candidateToken) {
  if (!room || typeof candidateToken !== 'string' || !candidateToken.trim()) return false;
  const expected = computeRoomQrToken(room);
  const a = Buffer.from(candidateToken.trim(), 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function requireSiteUnlocked(store, session, res) {
  if (store && store.siteConfig && store.siteConfig.lockdownMode && !isSiteHostSession(session)) {
    sendJson(res, 403, { error: 'Website is currently in Host Maintenance/Lockdown mode.' });
    return false;
  }
  return true;
}

function hasRoomAccess(room, session) {
  if (!room || !session || !session.user) return false;
  if (isSiteHostSession(session)) return true;
  const email = String(session.user.email || '').toLowerCase();
  if (!email) return false;
  if (room.bannedEmails && room.bannedEmails[email]) return false;
  if (room.hostOnlyLock) {
    return room.hostEmail === email;
  }
  if (room.hostEmail === email) return true;
  const membership = room.members && room.members[email];
  return !!(membership && Number(membership.passwordVersion || 1) === Number(room.passwordVersion || 1));
}

function sanitizeRoom(room, store, session) {
  const roomBehaviour = store.behaviourPosts.filter((b) => b.roomId === room.id);
  const roomFaculty = store.facultySections.filter((f) => f.roomId === room.id);
  const roomNotes = store.notes.filter((n) => n.roomId === room.id);
  const siteHost = isSiteHostSession(session);
  const email = session && session.user ? String(session.user.email || '').toLowerCase() : '';
  const isCreator = !!(email && room.hostEmail === email);
  const isHost = !!(siteHost || isCreator);
  const accessGranted = hasRoomAccess(room, session);
  const memberCount = room.members && typeof room.members === 'object' ? Object.keys(room.members).length : 0;

  return {
    id: room.id,
    name: room.name,
    code: room.code,
    campusTag: room.campusTag,
    charter: room.charter,
    hostName: room.hostName,
    hostEmailMasked: isHost ? room.hostEmail : maskEmail(room.hostEmail),
    hostEmail: isHost ? room.hostEmail : undefined,
    hostOnlyLock: !!room.hostOnlyLock,
    hasPassword: !!room.passwordHash,
    requiresJoin: !accessGranted,
    isJoined: accessGranted,
    isCreator,
    isHost,
    hasAccess: accessGranted,
    isBannedFromRoom: !!(email && room.bannedEmails && room.bannedEmails[email]),
    memberCount,
    qrVersion: room.qrVersion || 1,
    createdAt: room.createdAt,
    behaviourCount: roomBehaviour.length,
    facultyCount: roomFaculty.length,
    notesCount: roomNotes.length
  };
}

function maskEmail(email) {
  const parts = String(email || '').split('@');
  if (parts.length !== 2) return 'host';
  const local = parts[0];
  const shown = local.slice(0, 2);
  return `${shown}***@${parts[1]}`;
}

const AVATAR_PALETTE = [
  '#1d4ed8',
  '#0d9488',
  '#4338ca',
  '#0284c7',
  '#7c3aed',
  '#b45309'
];

function ensureProfile(store, user) {
  const email = String(user.email || '').toLowerCase();
  const siteHost = isSiteHostEmail(email);
  let existing = store.profiles[email];
  if (!existing) {
    existing = {
      sub: user.sub,
      displayName: user.name || email.split('@')[0],
      handle: '',
      college: '',
      branch: '',
      phoneNumber: '',
      year: '1st Year',
      role: siteHost ? 'Host' : 'Fresher',
      hostelOrCity: '',
      bio: '',
      interests: [],
      avatarColor: AVATAR_PALETTE[0],
      avatarEmoji: '',
      picture: user.picture || '',
      updatedAt: new Date().toISOString()
    };
    store.profiles[email] = existing;
    saveStore(store);
  } else {
    let changed = false;
    if (!existing.sub && user.sub) {
      existing.sub = user.sub;
      changed = true;
    }
    if (typeof existing.phoneNumber !== 'string') {
      existing.phoneNumber = '';
      changed = true;
    }
    if (siteHost && existing.role !== 'Host') {
      existing.role = 'Host';
      changed = true;
    }
    if (changed) saveStore(store);
  }
  return existing;
}

const DEFAULT_SETTINGS = {
  theme: 'light',
  defaultRole: 'Fresher',
  defaultTag: 'Fresher Question',
  compactMode: false,
  showCollegePublic: true,
  showStatsPublic: true
};

function ensureSettings(store, email) {
  const existing = store.settings[email];
  if (!existing || typeof existing !== 'object') {
    store.settings[email] = { ...DEFAULT_SETTINGS };
    saveStore(store);
    return store.settings[email];
  }
  return {
    theme: existing.theme === 'dark' ? 'dark' : 'light',
    defaultRole: String(existing.defaultRole || 'Fresher'),
    defaultTag: String(existing.defaultTag || 'Fresher Question'),
    compactMode: !!existing.compactMode,
    showCollegePublic: existing.showCollegePublic !== false,
    showStatsPublic: existing.showStatsPublic !== false
  };
}

function computeProfileCompletion(profile) {
  const checks = {
    name: String(profile.displayName || '').trim().length >= 2,
    college: String(profile.college || '').trim().length >= 2,
    branch: String(profile.branch || '').trim().length >= 2,
    phoneNumber: String(profile.phoneNumber || '').replace(/\D/g, '').length >= 7,
    bio: String(profile.bio || '').trim().length >= 5,
    profilePic: String(profile.picture || '').trim().length > 0
  };
  const values = Object.values(checks);
  const completedCount = values.filter(Boolean).length;
  const totalCount = values.length;
  return {
    percent: Math.round((completedCount / totalCount) * 100),
    completedCount,
    totalCount,
    isComplete: completedCount === totalCount,
    checks
  };
}

function countRepliesByEmail(replyMap, email) {
  let count = 0;
  for (const list of Object.values(replyMap || {})) {
    if (Array.isArray(list)) count += list.filter((r) => r.authorEmail === email).length;
  }
  return count;
}

function countUpvotesByEmail(upvoteMap, email) {
  let count = 0;
  for (const map of Object.values(upvoteMap || {})) {
    if (map && map[email]) count += 1;
  }
  return count;
}

function computeUserStats(store, email) {
  const roomsHosted = store.rooms.filter((r) => r.hostEmail === email).length;
  const tipsPosted =
    store.behaviourPosts.filter((b) => b.authorEmail === email).length +
    store.tips.filter((t) => t.authorEmail === email).length +
    store.notes.filter((n) => n.authorEmail === email).length;
  const messagesPosted =
    store.facultyPosts.filter((f) => f.authorEmail === email).length +
    store.messages.filter((m) => m.authorEmail === email).length;

  const repliesPosted =
    countRepliesByEmail(store.behaviourReplies, email) +
    countRepliesByEmail(store.facultyReplies, email) +
    countRepliesByEmail(store.tipReplies, email) +
    countRepliesByEmail(store.msgReplies, email);

  const votesCast =
    countUpvotesByEmail(store.behaviourUpvotes, email) +
    countUpvotesByEmail(store.facultyUpvotes, email) +
    countUpvotesByEmail(store.tipUpvotes, email) +
    countUpvotesByEmail(store.msgUpvotes, email);

  return { roomsHosted, tipsPosted, messagesPosted, repliesPosted, votesCast };
}

function getUserSiteTagIds(store, email) {
  const em = String(email || '').trim().toLowerCase();
  if (!em) return [];
  const custom = store.userSiteTags && Array.isArray(store.userSiteTags[em]) ? store.userSiteTags[em] : null;
  if (custom) return custom;
  if (isSiteHostEmail(em)) return ['tag-site-royal-host'];
  return [];
}

function getUserSiteTagObjects(store, email) {
  const ids = getUserSiteTagIds(store, email);
  const catalog = Array.isArray(store.tagCatalog) ? store.tagCatalog : [];
  return ids
    .map((id) => catalog.find((t) => t && t.id === id && t.scope === 'site'))
    .filter(Boolean)
    .map((t) => ({ id: t.id, name: t.name, scope: 'site', color: t.color, emoji: t.emoji || '' }));
}

function getUserRoomTagIds(store, room, email) {
  const em = String(email || '').trim().toLowerCase();
  if (!room || !em) return [];
  const uTags = room.userTags && typeof room.userTags === 'object' ? room.userTags : {};
  if (Array.isArray(uTags[em])) return uTags[em];
  if (room.hostEmail === em) return ['tag-room-creator'];
  if (room.members && room.members[em]) return ['tag-room-participant'];
  return [];
}

function getUserRoomTagObjects(store, room, email) {
  const ids = getUserRoomTagIds(store, room, email);
  const catalog = getAvailableRoomTags(store, room);
  return ids
    .map((id) => catalog.find((t) => t && t.id === id))
    .filter(Boolean)
    .map((t) => ({
      id: t.id,
      name: t.name,
      scope: 'room',
      color: t.color,
      emoji: t.emoji || '',
      ...(t.roomId ? { roomId: t.roomId, isRoomCustom: true } : {})
    }));
}

function getAvailableRoomTags(store, room) {
  const globalTags = (Array.isArray(store.tagCatalog) ? store.tagCatalog : [])
    .filter((tag) => tag && tag.scope === 'room' && !tag.roomId);
  const localTags = room && Array.isArray(room.tagCatalog)
    ? room.tagCatalog.filter((tag) => tag && tag.scope === 'room' && tag.roomId === room.id)
    : [];
  return globalTags.concat(localTags.map((tag) => ({ ...tag, isRoomCustom: true })));
}

function sanitizeOwnerProfile(profile, store, email) {
  const account = store.accounts[email];
  const settings = ensureSettings(store, email);
  return {
    sub: profile.sub,
    displayName: profile.displayName,
    handle: profile.handle || '',
    college: profile.college || '',
    branch: profile.branch || '',
    phoneNumber: profile.phoneNumber || '',
    year: profile.year || '1st Year',
    role: isSiteHostEmail(email) ? 'Host' : (profile.role || 'Fresher'),
    isSiteHost: isSiteHostEmail(email),
    siteTags: getUserSiteTagObjects(store, email),
    hostelOrCity: profile.hostelOrCity || '',
    bio: profile.bio || '',
    interests: Array.isArray(profile.interests) ? profile.interests : [],
    avatarColor: profile.avatarColor || AVATAR_PALETTE[0],
    avatarEmoji: profile.avatarEmoji || '',
    picture: profile.picture || '',
    updatedAt: profile.updatedAt || '',
    hasPassword: !!(account && account.passwordHash),
    completion: computeProfileCompletion(profile),
    settings,
    stats: computeUserStats(store, email)
  };
}

function sanitizePublicProfile(profile, store, email) {
  const settings = ensureSettings(store, email);
  const completion = computeProfileCompletion(profile);
  return {
    sub: profile.sub,
    displayName: profile.displayName,
    handle: profile.handle || '',
    college: settings.showCollegePublic ? (profile.college || '') : '',
    branch: settings.showCollegePublic ? (profile.branch || '') : '',
    year: profile.year || '1st Year',
    role: isSiteHostEmail(email) ? 'Host' : (profile.role || 'Fresher'),
    siteTags: getUserSiteTagObjects(store, email),
    hostelOrCity: profile.hostelOrCity || '',
    bio: profile.bio || '',
    interests: Array.isArray(profile.interests) ? profile.interests : [],
    avatarColor: profile.avatarColor || AVATAR_PALETTE[0],
    avatarEmoji: profile.avatarEmoji || '',
    picture: profile.picture || '',
    isComplete: completion.isComplete,
    completionPercent: completion.percent,
    updatedAt: profile.updatedAt || '',
    stats: settings.showStatsPublic ? computeUserStats(store, email) : null
  };
}

function getAuthorBadge(store, email, fallbackName) {
  const p = email ? store.profiles[email] : null;
  if (!p) {
    return {
      sub: '',
      name: fallbackName || 'Student',
      avatarColor: AVATAR_PALETTE[0],
      avatarEmoji: '',
      picture: ''
    };
  }
  return {
    sub: p.sub || '',
    name: p.displayName || fallbackName || 'Student',
    avatarColor: p.avatarColor || AVATAR_PALETTE[0],
    avatarEmoji: p.avatarEmoji || '',
    picture: p.picture || ''
  };
}

function resolveUserEmailBySubOrEmail(store, subOrEmail) {
  const raw = String(subOrEmail || '').trim();
  if (!raw) return '';
  const lower = raw.toLowerCase();
  if (store.accounts[lower] || store.profiles[lower]) return lower;
  const entry = Object.entries(store.profiles).find(([, p]) => p && p.sub === raw);
  return entry ? entry[0].toLowerCase() : '';
}

function findDirectThread(store, emailA, emailB) {
  return (store.chatThreads || []).find(
    (t) =>
      t &&
      t.type === 'direct' &&
      Array.isArray(t.participantEmails) &&
      t.participantEmails.includes(emailA) &&
      t.participantEmails.includes(emailB)
  ) || null;
}

function getDirectChatRelation(store, viewerEmail, targetEmail) {
  const v = String(viewerEmail || '').toLowerCase();
  const t = String(targetEmail || '').toLowerCase();
  if (!v || !t) return { status: 'none', threadId: '', inviteId: '' };
  if (v === t) return { status: 'self', threadId: '', inviteId: '' };

  const directThread = findDirectThread(store, v, t);
  if (directThread) {
    return { status: 'connected', threadId: directThread.id, inviteId: '' };
  }
  const incoming = (store.chatInvites || []).find(
    (inv) => inv && inv.type === 'direct' && inv.status === 'pending' && inv.fromEmail === t && inv.toEmail === v
  );
  if (incoming) {
    return { status: 'incoming_invite', threadId: '', inviteId: incoming.id };
  }
  const outgoing = (store.chatInvites || []).find(
    (inv) => inv && inv.type === 'direct' && inv.status === 'pending' && inv.fromEmail === v && inv.toEmail === t
  );
  if (outgoing) {
    return { status: 'outgoing_invite', threadId: '', inviteId: outgoing.id };
  }
  return { status: 'none', threadId: '', inviteId: '' };
}

function formatChatMessage(msg, store, viewerEmail, isSiteHost) {
  const badge = getAuthorBadge(store, msg.senderEmail, msg.senderName);
  return {
    id: msg.id,
    threadId: msg.threadId,
    senderName: badge.name,
    senderSub: badge.sub,
    senderEmail: (isSiteHost || msg.senderEmail === viewerEmail) ? msg.senderEmail : undefined,
    senderAvatarColor: badge.avatarColor,
    senderAvatarEmoji: badge.avatarEmoji,
    senderPicture: badge.picture,
    senderSiteTags: getUserSiteTagObjects(store, msg.senderEmail),
    isOwn: msg.senderEmail === viewerEmail,
    canDelete: !!(isSiteHost || msg.senderEmail === viewerEmail),
    text: msg.text,
    time: msg.time,
    createdAt: msg.createdAt
  };
}

function formatChatThread(thread, store, viewerEmail, isSiteHost) {
  const msgs = (store.chatMessages || []).filter((m) => m.threadId === thread.id);
  const lastMsg = msgs.length ? msgs[msgs.length - 1] : null;
  const lastReadAt = (thread.readBy && thread.readBy[viewerEmail]) || '';
  const unreadCount = msgs.filter(
    (m) => m.senderEmail !== viewerEmail && (!lastReadAt || m.createdAt > lastReadAt)
  ).length;
  const participants = (thread.participantEmails || []).map((em) => {
    const prof = store.profiles[em] || {};
    const acct = store.accounts[em] || {};
    const badge = getAuthorBadge(store, em, acct.name);
    return {
      sub: badge.sub,
      displayName: badge.name,
      role: isSiteHostEmail(em) ? 'Host' : (prof.role || 'Fresher'),
      avatarColor: badge.avatarColor,
      avatarEmoji: badge.avatarEmoji,
      picture: badge.picture,
      isSelf: em === viewerEmail,
      isCreator: em === thread.creatorEmail,
      email: (isSiteHost || em === viewerEmail) ? em : undefined
    };
  });

  if (thread.type === 'direct') {
    const other = participants.find((p) => !p.isSelf) || participants[0] || { displayName: 'Student', avatarColor: AVATAR_PALETTE[0] };
    return {
      id: thread.id,
      type: 'direct',
      title: other.displayName,
      subtitle: other.role || 'Student',
      peerSub: other.sub || '',
      avatarColor: other.avatarColor,
      avatarEmoji: other.avatarEmoji || '',
      picture: other.picture || '',
      participants,
      memberCount: participants.length,
      unreadCount,
      lastMessage: lastMsg ? formatChatMessage(lastMsg, store, viewerEmail, isSiteHost) : null,
      updatedAt: (lastMsg && lastMsg.createdAt) || thread.updatedAt || thread.createdAt,
      canManage: true
    };
  }

  return {
    id: thread.id,
    type: 'group',
    title: thread.name || 'Study Group',
    subtitle: thread.description || (participants.length + ' member(s)'),
    description: thread.description || '',
    avatarColor: thread.avatarColor || AVATAR_PALETTE[1],
    avatarEmoji: thread.avatarEmoji || '👥',
    picture: '',
    isCreator: thread.creatorEmail === viewerEmail,
    canManage: !!(isSiteHost || thread.creatorEmail === viewerEmail),
    participants,
    memberCount: participants.length,
    unreadCount,
    lastMessage: lastMsg ? formatChatMessage(lastMsg, store, viewerEmail, isSiteHost) : null,
    updatedAt: (lastMsg && lastMsg.createdAt) || thread.updatedAt || thread.createdAt
  };
}

function formatChatInvite(inv, store) {
  const fromBadge = getAuthorBadge(store, inv.fromEmail, '');
  const toBadge = getAuthorBadge(store, inv.toEmail, '');
  const fromProf = store.profiles[inv.fromEmail] || {};
  const toProf = store.profiles[inv.toEmail] || {};
  const group = inv.type === 'group' && inv.groupId
    ? (store.chatThreads || []).find((t) => t.id === inv.groupId)
    : null;
  return {
    id: inv.id,
    type: inv.type || 'direct',
    status: inv.status,
    message: inv.message || '',
    groupId: inv.groupId || '',
    groupName: group ? group.name : '',
    fromSub: fromBadge.sub,
    fromName: fromBadge.name,
    fromRole: isSiteHostEmail(inv.fromEmail) ? 'Host' : (fromProf.role || 'Fresher'),
    fromCollege: fromProf.college || '',
    fromAvatarColor: fromBadge.avatarColor,
    fromAvatarEmoji: fromBadge.avatarEmoji,
    fromPicture: fromBadge.picture,
    toSub: toBadge.sub,
    toName: toBadge.name,
    toRole: isSiteHostEmail(inv.toEmail) ? 'Host' : (toProf.role || 'Fresher'),
    toAvatarColor: toBadge.avatarColor,
    toAvatarEmoji: toBadge.avatarEmoji,
    toPicture: toBadge.picture,
    createdAt: inv.createdAt
  };
}

function formatRepliesList(rawList, store, viewerEmail, isSiteHost, room) {
  return (rawList || []).map((rep) => {
    const isAnonymous = !!(rep.isAnonymous || rep.mode === 'private');
    const canDelete = !!(isSiteHost || (viewerEmail && rep.authorEmail === viewerEmail));
    if (isAnonymous) {
      return {
        id: rep.id,
        author: 'Anonymous',
        authorSub: 'Private Gossip',
        avatarColor: '#475569',
        avatarEmoji: '🕵️',
        avatarPicture: '',
        authorSiteTags: [],
        authorRoomTags: [],
        mode: 'private',
        isAnonymous: true,
        role: 'Anonymous',
        text: rep.text,
        time: rep.time,
        canDelete
      };
    }
    const badge = getAuthorBadge(store, rep.authorEmail, rep.author);
    return {
      id: rep.id,
      author: badge.name,
      authorSub: badge.sub,
      authorEmail: isSiteHost ? (rep.authorEmail || '') : undefined,
      avatarColor: badge.avatarColor,
      avatarEmoji: badge.avatarEmoji,
      avatarPicture: badge.picture,
      authorSiteTags: getUserSiteTagObjects(store, rep.authorEmail),
      authorRoomTags: room ? getUserRoomTagObjects(store, room, rep.authorEmail) : [],
      mode: 'normal',
      isAnonymous: false,
      role: rep.role,
      text: rep.text,
      time: rep.time,
      canDelete
    };
  });
}

function saveBase64Upload(dataUrl, allowPdf, prefix) {
  const match = String(dataUrl || '').match(/^data:([^;]+);base64,([A-Za-z0-9+/=]+)$/);
  if (!match) {
    throw new Error('Invalid file format. Please upload a valid image' + (allowPdf ? ' or PDF' : '') + '.');
  }
  const mimeType = match[1].toLowerCase();
  const ext = UPLOAD_MIME_EXT[mimeType];
  if (!ext || (!allowPdf && mimeType === 'application/pdf')) {
    throw new Error(allowPdf ? 'Only PDF, PNG, JPG, WEBP, or GIF files are supported.' : 'Only PNG, JPG, WEBP, or GIF images are supported.');
  }
  const buf = Buffer.from(match[2], 'base64');
  if (!buf.length || buf.length > MAX_UPLOAD_BYTES) {
    throw new Error('File size must be between 1 byte and 10 MB.');
  }
  ensureStorage();
  const storedFileName = `${prefix}-${Date.now()}-${crypto.randomBytes(6).toString('hex')}${ext}`;
  fs.writeFileSync(path.join(UPLOADS_DIR, storedFileName), buf);
  return { storedFileName, mimeType, fileSize: buf.length };
}

function deleteUploadedFile(storedFileName) {
  if (!storedFileName) return;
  const safeName = path.basename(String(storedFileName));
  const fullPath = path.join(UPLOADS_DIR, safeName);
  try {
    if (fs.existsSync(fullPath)) fs.unlinkSync(fullPath);
  } catch {}
}

function formatBehaviourPost(post, store, userEmail, isSiteHost) {
  const upvoteMap = store.behaviourUpvotes[post.id] || {};
  const authorBadge = getAuthorBadge(store, post.authorEmail, post.authorName);
  const canEdit = !!(isSiteHost || (userEmail && post.authorEmail === userEmail));
  const room = (store.rooms || []).find((r) => r.id === post.roomId) || null;
  return {
    id: post.id,
    roomId: post.roomId,
    author: authorBadge.name,
    authorSub: authorBadge.sub,
    authorEmail: isSiteHost ? (post.authorEmail || '') : undefined,
    authorAvatarColor: authorBadge.avatarColor,
    authorAvatarEmoji: authorBadge.avatarEmoji,
    authorPicture: authorBadge.picture,
    authorSiteTags: getUserSiteTagObjects(store, post.authorEmail),
    authorRoomTags: getUserRoomTagObjects(store, room, post.authorEmail),
    role: post.role || 'Fresher',
    tag: post.tag || 'Suggestion',
    text: post.text,
    imageUrl: post.storedImage ? `/api/uploads/${encodeURIComponent(post.storedImage)}` : '',
    time: post.time,
    createdAt: post.createdAt,
    votes: 1 + Object.keys(upvoteMap).length,
    upvoted: !!upvoteMap[userEmail],
    pinned: !!post.pinned,
    canEdit,
    replies: formatRepliesList(store.behaviourReplies[post.id], store, userEmail, isSiteHost, room)
  };
}

function formatFacultyPost(post, store, userEmail, isSiteHost) {
  const upvoteMap = store.facultyUpvotes[post.id] || {};
  const isAnonymous = !!(post.isAnonymous || post.mode === 'private');
  const canEdit = !!(isSiteHost || (userEmail && post.authorEmail === userEmail));
  const room = (store.rooms || []).find((r) => r.id === post.roomId) || null;
  const authorBadge = isAnonymous
    ? { name: 'Anonymous', sub: 'Private Mode', avatarColor: '#475569', avatarEmoji: '🕵️', picture: '' }
    : getAuthorBadge(store, post.authorEmail, post.authorName);
  return {
    id: post.id,
    roomId: post.roomId,
    facultyId: post.facultyId,
    author: authorBadge.name,
    authorSub: authorBadge.sub,
    authorEmail: isSiteHost ? (post.authorEmail || '') : undefined,
    authorAvatarColor: authorBadge.avatarColor,
    authorAvatarEmoji: authorBadge.avatarEmoji,
    authorPicture: authorBadge.picture,
    authorSiteTags: isAnonymous ? [] : getUserSiteTagObjects(store, post.authorEmail),
    authorRoomTags: isAnonymous ? [] : getUserRoomTagObjects(store, room, post.authorEmail),
    mode: isAnonymous ? 'private' : 'normal',
    isAnonymous,
    role: isAnonymous ? 'Anonymous' : (post.role || 'Fresher'),
    text: post.text,
    time: post.time,
    createdAt: post.createdAt,
    votes: 1 + Object.keys(upvoteMap).length,
    upvoted: !!upvoteMap[userEmail],
    canEdit,
    replies: formatRepliesList(store.facultyReplies[post.id], store, userEmail, isSiteHost, room)
  };
}

function formatFacultySection(section, store, userEmail, isSiteHost) {
  const posts = store.facultyPosts
    .filter((p) => p.facultyId === section.id)
    .map((p) => formatFacultyPost(p, store, userEmail, isSiteHost));
  const canEdit = !!(isSiteHost || (userEmail && section.createdByEmail === userEmail));
  return {
    id: section.id,
    roomId: section.roomId,
    name: section.name,
    department: section.department || '',
    createdByName: section.createdByName || 'Student',
    createdByEmail: isSiteHost ? (section.createdByEmail || '') : undefined,
    createdAt: section.createdAt,
    canEdit,
    posts
  };
}

function formatNoteForUser(note, store, userEmail, isSiteHost) {
  const authorBadge = getAuthorBadge(store, note.authorEmail, note.authorName);
  const isPdf = note.mimeType === 'application/pdf';
  const canEdit = !!(isSiteHost || (userEmail && note.authorEmail === userEmail));
  const room = (store.rooms || []).find((r) => r.id === note.roomId) || null;
  return {
    id: note.id,
    roomId: note.roomId,
    year: note.year,
    topic: note.topic,
    description: note.description || '',
    fileName: note.fileName,
    mimeType: note.mimeType,
    fileSize: note.fileSize,
    isPdf,
    downloadUrl: `/api/notes/${encodeURIComponent(note.id)}/download`,
    previewUrl: isPdf ? '' : `/api/notes/${encodeURIComponent(note.id)}/download?preview=1`,
    author: authorBadge.name,
    authorSub: authorBadge.sub,
    authorEmail: isSiteHost ? (note.authorEmail || '') : undefined,
    authorAvatarColor: authorBadge.avatarColor,
    authorAvatarEmoji: authorBadge.avatarEmoji,
    authorPicture: authorBadge.picture,
    authorSiteTags: getUserSiteTagObjects(store, note.authorEmail),
    authorRoomTags: getUserRoomTagObjects(store, room, note.authorEmail),
    time: note.time,
    createdAt: note.createdAt,
    canEdit
  };
}

function formatTipForUser(tip, store, userEmail) {
  const upvoteMap = store.tipUpvotes[tip.id] || {};
  const replies = (store.tipReplies[tip.id] || []).map((rep) => {
    const badge = getAuthorBadge(store, rep.authorEmail, rep.author);
    return {
      id: rep.id,
      author: badge.name,
      authorSub: badge.sub,
      avatarColor: badge.avatarColor,
      avatarEmoji: badge.avatarEmoji,
      avatarPicture: badge.picture,
      role: rep.role,
      text: rep.text,
      time: rep.time
    };
  });
  const authorBadge = getAuthorBadge(store, tip.authorEmail, tip.authorName);
  return {
    id: tip.id,
    roomId: tip.roomId,
    category: tip.category,
    course: tip.course,
    context: tip.context,
    authorName: authorBadge.name,
    authorSub: authorBadge.sub,
    authorAvatarColor: authorBadge.avatarColor,
    authorAvatarEmoji: authorBadge.avatarEmoji,
    authorPicture: authorBadge.picture,
    authorRole: tip.authorRole,
    strictness: tip.strictness,
    goldenRule: tip.goldenRule,
    notes: tip.notes,
    votes: 1 + Object.keys(upvoteMap).length,
    upvoted: !!upvoteMap[userEmail],
    replies
  };
}

function formatMessageForUser(msg, store, userEmail) {
  const upvoteMap = store.msgUpvotes[msg.id] || {};
  const replies = (store.msgReplies[msg.id] || []).map((rep) => {
    const badge = getAuthorBadge(store, rep.authorEmail, rep.author);
    return {
      id: rep.id,
      author: badge.name,
      authorSub: badge.sub,
      avatarColor: badge.avatarColor,
      avatarEmoji: badge.avatarEmoji,
      avatarPicture: badge.picture,
      role: rep.role,
      text: rep.text,
      time: rep.time
    };
  });
  const authorBadge = getAuthorBadge(store, msg.authorEmail, msg.author);
  return {
    id: msg.id,
    roomId: msg.roomId,
    author: authorBadge.name,
    authorSub: authorBadge.sub,
    authorAvatarColor: authorBadge.avatarColor,
    authorAvatarEmoji: authorBadge.avatarEmoji,
    authorPicture: authorBadge.picture,
    role: msg.role,
    tag: msg.tag,
    text: msg.text,
    time: msg.time,
    votes: 1 + Object.keys(upvoteMap).length,
    upvoted: !!upvoteMap[userEmail],
    replies
  };
}

function getAuthenticatedSession(req) {
  const existing = getSessionFromRequest(req);
  if (!existing || !existing.user || existing.user.authType === 'open') {
    return null;
  }
  const email = String(existing.user.email || '').toLowerCase();
  const store = loadStore();
  if (!isSiteHostEmail(email) && store.blockedUsers[email]) {
    const sessions = loadSessions();
    delete sessions[existing.sid];
    saveSessions(sessions);
    return null;
  }
  existing.user.isSiteHost = isSiteHostEmail(email);
  return existing;
}

function requireAuth(req, res) {
  const session = getAuthenticatedSession(req);
  if (!session) {
    sendJson(res, 401, {
      authRequired: true,
      error: 'Please sign in to your account to continue.'
    });
    return null;
  }
  return session;
}

function requireSiteHost(req, res) {
  const session = requireAuth(req, res);
  if (!session) return null;
  if (!isSiteHostSession(session)) {
    sendJson(res, 403, { error: 'Host privileges required for this action.' });
    return null;
  }
  return session;
}

/* -----------------------------------------------------------
 * API Router
 * ----------------------------------------------------------- */
async function handleApi(req, res, pathname, parsedUrl) {
  const config = loadConfig();
  const method = (req.method || 'GET').toUpperCase();

  if ((method === 'GET' || method === 'HEAD') && pathname === '/api/health') {
    if (method === 'HEAD') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      return res.end();
    }
    return sendJson(res, 200, { ok: true });
  }

  if (req.method === 'GET' && pathname === '/api/auth/config') {
    const store = loadStore();
    return sendJson(res, 200, {
      googleClientId: config.googleClientId,
      devFallbackEnabled: !config.googleClientId,
      siteConfig: store.siteConfig
    });
  }

  if (req.method === 'GET' && pathname === '/api/auth/me') {
    const store = loadStore();
    const session = getAuthenticatedSession(req);
    if (!session) {
      return sendJson(res, 200, {
        authenticated: false,
        user: null,
        profile: null,
        siteConfig: store.siteConfig
      });
    }
    const profile = ensureProfile(store, session.user);
    return sendJson(res, 200, {
      authenticated: true,
      user: { ...session.user, isSiteHost: isSiteHostEmail(session.user.email) },
      profile: sanitizeOwnerProfile(profile, store, session.user.email),
      siteConfig: store.siteConfig
    });
  }

  if (req.method === 'POST' && pathname === '/api/auth/google') {
    if (!config.googleClientId) {
      return sendJson(res, 400, { error: 'Google Client ID is not configured on the server.' });
    }
    const body = await readJsonBody(req);
    if (!body.credential) {
      return sendJson(res, 400, { error: 'Missing Google credential token.' });
    }
    try {
      const user = await verifyGoogleTokenRemote(body.credential, config.googleClientId);
      const store = loadStore();
      if (!isSiteHostEmail(user.email) && store.blockedUsers[user.email]) {
        return sendJson(res, 403, { error: 'This account has been suspended by the host.' });
      }
      const existingProfile = store.profiles[user.email];
      const userObj = {
        ...user,
        name: (existingProfile && existingProfile.displayName) || user.name,
        isSiteHost: isSiteHostEmail(user.email),
        authType: 'google-oauth'
      };
      const profile = ensureProfile(store, userObj);
      const sid = createOrUpdateSession(userObj);
      return sendJson(
        res,
        200,
        { user: userObj, profile: sanitizeOwnerProfile(profile, store, userObj.email), siteConfig: store.siteConfig },
        { 'Set-Cookie': createSessionCookieHeader(sid, req, userObj) }
      );
    } catch (err) {
      return sendJson(res, 401, { error: err.message || 'Google authentication failed.' });
    }
  }

  if (req.method === 'POST' && pathname === '/api/auth/register') {
    const body = await readJsonBody(req);
    const name = String(body.name || '').trim();
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    const confirmPassword = String(body.confirmPassword || '');

    if (name.length < 2 || name.length > 40) {
      return sendJson(res, 400, { error: 'Enter your full name (2–40 characters).' });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return sendJson(res, 400, { error: 'Enter a valid email address.' });
    }
    const pwError = validatePasswordPair(password, confirmPassword);
    if (pwError) {
      return sendJson(res, 400, { error: pwError });
    }

    const store = loadStore();
    if (!isSiteHostEmail(email) && store.siteConfig.allowRegistration === false) {
      return sendJson(res, 403, { error: 'New account registration is currently paused by the host.' });
    }
    if (!isSiteHostEmail(email) && store.blockedUsers[email]) {
      return sendJson(res, 403, { error: 'This email is blocked by the host.' });
    }
    if (store.accounts[email] && store.accounts[email].passwordHash) {
      return sendJson(res, 409, { error: 'An account with this email already exists. Please Sign In instead.' });
    }

    const existingProfile = store.profiles[email];
    const sub = (existingProfile && existingProfile.sub)
      || 'acct-' + crypto.createHash('sha256').update(email).digest('hex').slice(0, 16);
    store.accounts[email] = {
      sub,
      email,
      name,
      passwordHash: hashPassword(password),
      createdAt: new Date().toISOString()
    };
    saveStore(store);

    const userObj = {
      sub,
      email,
      name,
      picture: '',
      isSiteHost: isSiteHostEmail(email),
      authType: 'password'
    };
    const profile = ensureProfile(store, userObj);
    ensureSettings(store, email);
    const sid = createOrUpdateSession(userObj);

    return sendJson(
      res,
      201,
      { user: userObj, profile: sanitizeOwnerProfile(profile, store, email), siteConfig: store.siteConfig },
      { 'Set-Cookie': createSessionCookieHeader(sid, req, userObj) }
    );
  }

  if (req.method === 'POST' && pathname === '/api/auth/login') {
    const body = await readJsonBody(req);
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return sendJson(res, 400, { error: 'Enter a valid email address.' });
    }
    if (!password) {
      return sendJson(res, 400, { error: 'Enter your account password.' });
    }

    const tracker = loginAttempts.get(email) || { count: 0, lockedUntil: 0 };
    if (tracker.lockedUntil > Date.now()) {
      const secs = Math.ceil((tracker.lockedUntil - Date.now()) / 1000);
      return sendJson(res, 429, { error: `Too many failed login attempts. Try again in ${secs}s.` });
    }

    const store = loadStore();
    if (!isSiteHostEmail(email) && store.blockedUsers[email]) {
      return sendJson(res, 403, { error: 'This account has been suspended by the host.' });
    }
    const account = store.accounts[email];
    if (!account || !account.passwordHash) {
      if (store.profiles[email]) {
        return sendJson(res, 401, {
          needsAccountSetup: true,
          error: 'No password is set for this email yet. Switch to Create Account to set your password.'
        });
      }
      return sendJson(res, 401, {
        needsAccountSetup: true,
        error: 'No account found for this email. Switch to Create Account to register.'
      });
    }
    if (!verifyPassword(password, account.passwordHash)) {
      tracker.count += 1;
      if (tracker.count >= UNLOCK_MAX_ATTEMPTS) {
        tracker.lockedUntil = Date.now() + UNLOCK_COOLDOWN_MS;
        tracker.count = 0;
      }
      loginAttempts.set(email, tracker);
      return sendJson(res, 401, { error: 'Incorrect password. Please try again.' });
    }

    loginAttempts.delete(email);
    const existingProfile = store.profiles[email];
    const userObj = {
      sub: account.sub || 'acct-' + crypto.createHash('sha256').update(email).digest('hex').slice(0, 16),
      email,
      name: (existingProfile && existingProfile.displayName) || account.name,
      picture: (existingProfile && existingProfile.picture) || '',
      isSiteHost: isSiteHostEmail(email),
      authType: 'password'
    };
    const profile = ensureProfile(store, userObj);
    ensureSettings(store, email);
    const sid = createOrUpdateSession(userObj);

    return sendJson(
      res,
      200,
      { user: userObj, profile: sanitizeOwnerProfile(profile, store, email), siteConfig: store.siteConfig },
      { 'Set-Cookie': createSessionCookieHeader(sid, req, userObj) }
    );
  }

  if (req.method === 'POST' && pathname === '/api/auth/password') {
    const session = requireAuth(req, res);
    if (!session) return;
    const body = await readJsonBody(req);
    const currentPassword = String(body.currentPassword || '');
    const newPassword = String(body.newPassword || '');
    const confirmPassword = String(body.confirmPassword || '');

    const store = loadStore();
    const email = session.user.email;
    const existingAccount = store.accounts[email];
    if (existingAccount && existingAccount.passwordHash) {
      if (!verifyPassword(currentPassword, existingAccount.passwordHash)) {
        return sendJson(res, 403, { error: 'Current account password is incorrect.' });
      }
    }

    const pwError = validatePasswordPair(newPassword, confirmPassword);
    if (pwError) {
      return sendJson(res, 400, { error: pwError });
    }

    store.accounts[email] = {
      sub: session.user.sub,
      email,
      name: session.user.name,
      passwordHash: hashPassword(newPassword),
      createdAt: (existingAccount && existingAccount.createdAt) || new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };
    saveStore(store);

    const profile = ensureProfile(store, session.user);
    return sendJson(res, 200, {
      message: 'Account password updated securely.',
      profile: sanitizeOwnerProfile(profile, store, email)
    });
  }

  if (req.method === 'POST' && pathname === '/api/auth/logout') {
    const session = getSessionFromRequest(req);
    if (session) {
      const sessions = loadSessions();
      delete sessions[session.sid];
      saveSessions(sessions);
    }
    return sendJson(res, 200, { ok: true }, { 'Set-Cookie': clearSessionCookieHeader(req) });
  }

  if (req.method === 'GET' && pathname === '/api/profile') {
    const session = requireAuth(req, res);
    if (!session) return;
    const store = loadStore();
    const profile = ensureProfile(store, session.user);
    return sendJson(res, 200, {
      profile: sanitizeOwnerProfile(profile, store, session.user.email)
    });
  }

  if (req.method === 'PUT' && pathname === '/api/profile') {
    const session = requireAuth(req, res);
    if (!session) return;
    const body = await readJsonBody(req);
    const displayName = String(body.displayName || '').trim();
    if (displayName.length < 2 || displayName.length > 40) {
      return sendJson(res, 400, { error: 'Student name must be 2–40 characters.' });
    }

    const handleRaw = String(body.handle || '').trim().replace(/^@+/, '');
    if (handleRaw && !/^[a-zA-Z0-9_.-]{2,24}$/.test(handleRaw)) {
      return sendJson(res, 400, { error: 'Handle must be 2–24 letters, numbers, _, ., or -.' });
    }

    const college = String(body.college || '').trim().slice(0, 60);
    const branch = String(body.branch || '').trim().slice(0, 50);
    const phoneNumber = String(body.phoneNumber || '').trim().slice(0, 20);
    if (phoneNumber && !/^[+\d][\d\s().-]{5,19}$/.test(phoneNumber)) {
      return sendJson(res, 400, { error: 'Enter a valid phone number (7–15 digits).' });
    }

    const year = String(body.year || '1st Year').trim().slice(0, 24);
    const role = isSiteHostEmail(session.user.email) ? 'Host' : String(body.role || 'Fresher').trim().slice(0, 24);
    const hostelOrCity = String(body.hostelOrCity || '').trim().slice(0, 50);
    const bio = String(body.bio || '').trim().slice(0, 220);
    const avatarColor = AVATAR_PALETTE.includes(body.avatarColor) ? body.avatarColor : AVATAR_PALETTE[0];
    const avatarEmoji = String(body.avatarEmoji || '').trim().slice(0, 4);

    const rawProfilePic = typeof body.profilePic === 'string'
      ? body.profilePic
      : (typeof body.picture === 'string' ? body.picture : undefined);

    let picture = '';
    if (typeof rawProfilePic === 'string') {
      const trimmedPic = rawProfilePic.trim();
      if (trimmedPic === '') {
        picture = '';
      } else if (/^https:\/\/[^\s]+$/.test(trimmedPic) && trimmedPic.length <= 512) {
        picture = trimmedPic;
      } else if (/^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(trimmedPic) && trimmedPic.length <= 650000) {
        picture = trimmedPic;
      } else {
        return sendJson(res, 400, { error: 'Invalid profile picture format or image too large.' });
      }
    }

    let interests = [];
    if (Array.isArray(body.interests)) {
      interests = body.interests
        .map((s) => String(s || '').trim().slice(0, 24))
        .filter(Boolean)
        .slice(0, 6);
    }

    const store = loadStore();
    const email = session.user.email;
    const prev = ensureProfile(store, session.user);
    const finalPicture = typeof rawProfilePic === 'string' ? picture : (prev.picture || '');

    const updated = {
      ...prev,
      sub: session.user.sub,
      displayName,
      handle: handleRaw,
      college,
      branch,
      phoneNumber,
      year,
      role,
      hostelOrCity,
      bio,
      interests,
      avatarColor,
      avatarEmoji,
      picture: finalPicture,
      updatedAt: new Date().toISOString()
    };

    store.profiles[email] = updated;
    if (store.accounts[email]) {
      store.accounts[email].name = displayName;
    }
    store.rooms.forEach((r) => {
      if (r.hostEmail === email) r.hostName = displayName;
    });
    saveStore(store);

    const sessions = loadSessions();
    if (sessions[session.sid] && sessions[session.sid].user) {
      sessions[session.sid].user.name = displayName;
      sessions[session.sid].user.picture = finalPicture;
      saveSessions(sessions);
      session.user.name = displayName;
      session.user.picture = finalPicture;
    }

    return sendJson(res, 200, {
      user: session.user,
      profile: sanitizeOwnerProfile(updated, store, email)
    });
  }

  if (req.method === 'PUT' && pathname === '/api/settings') {
    const session = requireAuth(req, res);
    if (!session) return;
    const body = await readJsonBody(req);
    const store = loadStore();
    const email = session.user.email;
    const prevSettings = ensureSettings(store, email);

    const nextSettings = {
      theme: body.theme === 'dark' ? 'dark' : (body.theme === 'light' ? 'light' : prevSettings.theme),
      defaultRole: String(body.defaultRole || prevSettings.defaultRole).trim().slice(0, 24),
      defaultTag: String(body.defaultTag || prevSettings.defaultTag).trim().slice(0, 32),
      compactMode: typeof body.compactMode === 'boolean' ? body.compactMode : prevSettings.compactMode,
      showCollegePublic: typeof body.showCollegePublic === 'boolean' ? body.showCollegePublic : prevSettings.showCollegePublic,
      showStatsPublic: typeof body.showStatsPublic === 'boolean' ? body.showStatsPublic : prevSettings.showStatsPublic
    };

    store.settings[email] = nextSettings;
    saveStore(store);

    const profile = ensureProfile(store, session.user);
    return sendJson(res, 200, {
      settings: nextSettings,
      profile: sanitizeOwnerProfile(profile, store, email)
    });
  }

  // Host Control Center Endpoints (parthyennawar944@gmail.com)
  if (req.method === 'GET' && pathname === '/api/host/overview') {
    const session = requireSiteHost(req, res);
    if (!session) return;
    const store = loadStore();
    const sessions = loadSessions();
    const sessionCounts = {};
    for (const sess of Object.values(sessions)) {
      const em = sess && sess.user && String(sess.user.email || '').toLowerCase();
      if (em) sessionCounts[em] = (sessionCounts[em] || 0) + 1;
    }

    const emailSet = new Set([
      ...Object.keys(store.accounts),
      ...Object.keys(store.profiles)
    ]);
    const users = Array.from(emailSet).map((em) => {
      const acct = store.accounts[em] || {};
      const prof = store.profiles[em] || {};
      const settings = ensureSettings(store, em);
      return {
        email: em,
        sub: prof.sub || acct.sub || '',
        displayName: prof.displayName || acct.name || em.split('@')[0],
        handle: prof.handle || '',
        phoneNumber: prof.phoneNumber || '',
        college: prof.college || '',
        branch: prof.branch || '',
        year: prof.year || '1st Year',
        role: isSiteHostEmail(em) ? 'Host' : (prof.role || 'Fresher'),
        bio: prof.bio || '',
        avatarColor: prof.avatarColor || AVATAR_PALETTE[0],
        hasPassword: !!(acct && acct.passwordHash),
        isBlocked: !isSiteHostEmail(em) && !!store.blockedUsers[em],
        isSiteHost: isSiteHostEmail(em),
        siteTags: getUserSiteTagObjects(store, em),
        activeSessions: sessionCounts[em] || 0,
        createdAt: acct.createdAt || prof.updatedAt || '',
        updatedAt: prof.updatedAt || '',
        settings,
        stats: computeUserStats(store, em)
      };
    });

    return sendJson(res, 200, {
      siteConfig: store.siteConfig,
      tagCatalog: store.tagCatalog,
      users,
      rooms: store.rooms.map((r) => sanitizeRoom(r, store, session)),
      roomCustomTags: store.rooms.flatMap((r) =>
        (Array.isArray(r.tagCatalog) ? r.tagCatalog : [])
          .filter((t) => t && t.scope === 'room')
          .map((t) => ({ ...t, roomId: r.id, roomName: r.name, roomCode: r.code, isRoomCustom: true }))
      ),
      behaviourPosts: store.behaviourPosts.map((b) => formatBehaviourPost(b, store, session.user.email, true)),
      facultySections: store.facultySections.map((f) => formatFacultySection(f, store, session.user.email, true)),
      notes: store.notes.map((n) => formatNoteForUser(n, store, session.user.email, true))
    });
  }

  if (req.method === 'PUT' && pathname === '/api/host/site') {
    const session = requireSiteHost(req, res);
    if (!session) return;
    const body = await readJsonBody(req);
    const store = loadStore();
    const title = String(body.title !== undefined ? body.title : store.siteConfig.title).trim().slice(0, 48);
    const subtitle = String(body.subtitle !== undefined ? body.subtitle : store.siteConfig.subtitle).trim().slice(0, 80);
    const announcement = String(body.announcement !== undefined ? body.announcement : store.siteConfig.announcement).trim().slice(0, 260);
    const allowRegistration = typeof body.allowRegistration === 'boolean' ? body.allowRegistration : store.siteConfig.allowRegistration;
    const lockdownMode = typeof body.lockdownMode === 'boolean' ? body.lockdownMode : store.siteConfig.lockdownMode;

    if (title.length < 2) {
      return sendJson(res, 400, { error: 'Site title must be at least 2 characters.' });
    }
    store.siteConfig = { title, subtitle, announcement, allowRegistration, lockdownMode };
    saveStore(store);
    return sendJson(res, 200, { siteConfig: store.siteConfig });
  }

  const hostUserActionMatch = pathname.match(/^\/api\/host\/users\/([^/]+)\/(reset-password|revoke-sessions|activity)$/);
  if (hostUserActionMatch) {
    const session = requireSiteHost(req, res);
    if (!session) return;
    const targetEmail = safeDecode(hostUserActionMatch[1]).trim().toLowerCase();
    const action = hostUserActionMatch[2];
    const store = loadStore();

    if (!store.accounts[targetEmail] && !store.profiles[targetEmail]) {
      return sendJson(res, 404, { error: 'User account not found.' });
    }

    if (req.method === 'GET' && action === 'activity') {
      const collectReplies = (replyMap, kind) => {
        const list = [];
        for (const [parentId, reps] of Object.entries(replyMap || {})) {
          if (Array.isArray(reps)) {
            reps.forEach((r) => {
              if (r && r.authorEmail === targetEmail) {
                list.push({ kind, parentId, id: r.id, text: r.text, time: r.time, isAnonymous: !!(r.isAnonymous || r.mode === 'private') });
              }
            });
          }
        }
        return list;
      };
      return sendJson(res, 200, {
        email: targetEmail,
        roomsCreated: store.rooms.filter((r) => r.hostEmail === targetEmail).map((r) => ({ id: r.id, name: r.name, code: r.code })),
        roomsJoined: store.rooms.filter((r) => r.members && r.members[targetEmail]).map((r) => ({ id: r.id, name: r.name, code: r.code })),
        behaviourPosts: store.behaviourPosts.filter((b) => b.authorEmail === targetEmail).map((b) => ({ id: b.id, roomId: b.roomId, tag: b.tag, text: b.text, time: b.time })),
        facultyPosts: store.facultyPosts.filter((f) => f.authorEmail === targetEmail).map((f) => ({ id: f.id, roomId: f.roomId, mode: f.mode || 'normal', text: f.text, time: f.time })),
        replies: [
          ...collectReplies(store.behaviourReplies, 'behaviour'),
          ...collectReplies(store.facultyReplies, 'faculty')
        ],
        notes: store.notes.filter((n) => n.authorEmail === targetEmail).map((n) => ({ id: n.id, roomId: n.roomId, year: n.year, topic: n.topic, fileName: n.fileName }))
      });
    }

    if (req.method === 'POST' && action === 'reset-password') {
      const body = await readJsonBody(req);
      const newPassword = String(body.newPassword || '');
      if (newPassword.length < 8 || !/[a-zA-Z]/.test(newPassword) || !/\d/.test(newPassword)) {
        return sendJson(res, 400, { error: 'Password must be 8+ characters with at least one letter and one number.' });
      }
      if (!store.accounts[targetEmail]) {
        return sendJson(res, 404, { error: 'User does not have a local credential account.' });
      }
      store.accounts[targetEmail].passwordHash = hashPassword(newPassword);
      store.accounts[targetEmail].updatedAt = new Date().toISOString();
      saveStore(store);

      const sessions = loadSessions();
      let changed = false;
      for (const [sid, sess] of Object.entries(sessions)) {
        if (sess && sess.user && String(sess.user.email || '').toLowerCase() === targetEmail) {
          delete sessions[sid];
          changed = true;
        }
      }
      if (changed) saveSessions(sessions);
      return sendJson(res, 200, { ok: true, message: 'Password reset and existing sessions cleared.' });
    }

    if (req.method === 'POST' && action === 'revoke-sessions') {
      const sessions = loadSessions();
      let count = 0;
      for (const [sid, sess] of Object.entries(sessions)) {
        if (sess && sess.user && String(sess.user.email || '').toLowerCase() === targetEmail) {
          delete sessions[sid];
          count += 1;
        }
      }
      if (count > 0) saveSessions(sessions);
      return sendJson(res, 200, { ok: true, revokedCount: count });
    }
  }

  if (req.method === 'POST' && pathname === '/api/host/sessions/revoke-all') {
    const session = requireSiteHost(req, res);
    if (!session) return;
    const sessions = loadSessions();
    let revokedCount = 0;
    for (const [sid, sess] of Object.entries(sessions)) {
      const em = sess && sess.user && String(sess.user.email || '').toLowerCase();
      if (em && !isSiteHostEmail(em)) {
        delete sessions[sid];
        revokedCount += 1;
      }
    }
    if (revokedCount > 0) saveSessions(sessions);
    return sendJson(res, 200, { ok: true, revokedCount });
  }

  const hostRoomActionMatch = pathname.match(/^\/api\/host\/rooms\/([^/]+)\/(transfer|clear)$/);
  if (hostRoomActionMatch) {
    const session = requireSiteHost(req, res);
    if (!session) return;
    const roomId = safeDecode(hostRoomActionMatch[1]);
    const action = hostRoomActionMatch[2];
    const store = loadStore();
    const room = store.rooms.find((r) => r.id === roomId);
    if (!room) return sendJson(res, 404, { error: 'College room not found.' });
    ensureRoomSecurity(room);

    if (req.method === 'POST' && action === 'transfer') {
      const body = await readJsonBody(req);
      const newHostEmail = String(body.newHostEmail || '').trim().toLowerCase();
      if (!store.accounts[newHostEmail] && !store.profiles[newHostEmail]) {
        return sendJson(res, 404, { error: 'Target user email not found.' });
      }
      const newName = (store.profiles[newHostEmail] && store.profiles[newHostEmail].displayName) ||
        (store.accounts[newHostEmail] && store.accounts[newHostEmail].name) ||
        newHostEmail.split('@')[0];
      room.hostEmail = newHostEmail;
      room.hostName = newName;
      room.members[newHostEmail] = { joinedAt: new Date().toISOString(), passwordVersion: room.passwordVersion || 1, joinedVia: 'host-transfer' };
      saveStore(store);
      return sendJson(res, 200, { ok: true, room: sanitizeRoom(room, store, session) });
    }

    if (req.method === 'DELETE' && action === 'clear') {
      const removedBehaviour = store.behaviourPosts.filter((b) => b.roomId === roomId);
      const removedFacultyPosts = store.facultyPosts.filter((p) => p.roomId === roomId);
      const removedNotes = store.notes.filter((n) => n.roomId === roomId);
      removedBehaviour.forEach((b) => deleteUploadedFile(b.storedImage));
      removedNotes.forEach((n) => deleteUploadedFile(n.storedFileName));
      store.behaviourPosts = store.behaviourPosts.filter((b) => b.roomId !== roomId);
      store.facultySections = store.facultySections.filter((f) => f.roomId !== roomId);
      store.facultyPosts = store.facultyPosts.filter((p) => p.roomId !== roomId);
      store.notes = store.notes.filter((n) => n.roomId !== roomId);
      removedBehaviour.forEach((b) => { delete store.behaviourUpvotes[b.id]; delete store.behaviourReplies[b.id]; });
      removedFacultyPosts.forEach((p) => { delete store.facultyUpvotes[p.id]; delete store.facultyReplies[p.id]; });
      saveStore(store);
      return sendJson(res, 200, { ok: true });
    }
  }

  if (req.method === 'POST' && pathname === '/api/host/pin') {
    const session = requireSiteHost(req, res);
    if (!session) return;
    const body = await readJsonBody(req);
    const id = String(body.id || '');
    const store = loadStore();
    const post = store.behaviourPosts.find((b) => b.id === id);
    if (!post) return sendJson(res, 404, { error: 'Post not found.' });
    post.pinned = !post.pinned;
    saveStore(store);
    return sendJson(res, 200, { post: formatBehaviourPost(post, store, session.user.email, true) });
  }

  if (req.method === 'GET' && pathname === '/api/host/uploads') {
    const session = requireSiteHost(req, res);
    if (!session) return;
    ensureStorage();
    const files = fs.readdirSync(UPLOADS_DIR).map((name) => {
      const full = path.join(UPLOADS_DIR, name);
      const st = fs.statSync(full);
      return { name, size: st.size, modifiedAt: st.mtime.toISOString() };
    });
    return sendJson(res, 200, { files });
  }

  const hostUploadDelMatch = pathname.match(/^\/api\/host\/uploads\/([^/]+)$/);
  if (req.method === 'DELETE' && hostUploadDelMatch) {
    const session = requireSiteHost(req, res);
    if (!session) return;
    const safeName = path.basename(safeDecode(hostUploadDelMatch[1]));
    deleteUploadedFile(safeName);
    return sendJson(res, 200, { ok: true });
  }

  if (req.method === 'GET' && pathname === '/api/host/backup') {
    const session = requireSiteHost(req, res);
    if (!session) return;
    const store = loadStore();
    const sanitizedAccounts = {};
    for (const [em, acct] of Object.entries(store.accounts || {})) {
      sanitizedAccounts[em] = { sub: acct.sub, email: acct.email, name: acct.name, provider: acct.provider, createdAt: acct.createdAt, hasPassword: !!acct.passwordHash };
    }
    const sanitizedRooms = (store.rooms || []).map((r) => {
      const copy = { ...r };
      delete copy.passwordHash;
      delete copy.qrSecret;
      return copy;
    });
    const backup = {
      exportedAt: new Date().toISOString(),
      exportedBy: session.user.email,
      siteConfig: store.siteConfig,
      tagCatalog: store.tagCatalog,
      userSiteTags: store.userSiteTags,
      blockedUsers: store.blockedUsers,
      accounts: sanitizedAccounts,
      profiles: store.profiles,
      settings: store.settings,
      rooms: sanitizedRooms,
      behaviourPosts: store.behaviourPosts,
      facultySections: store.facultySections,
      facultyPosts: store.facultyPosts,
      notes: store.notes
    };
    return sendJson(res, 200, backup, {
      'Content-Disposition': 'attachment; filename="undertalks-host-backup.json"'
    });
  }

  /* ---- Custom Tags System (Host Full Control + Room Creator Room Assignment) ---- */
  if (req.method === 'GET' && pathname === '/api/tags') {
    const session = requireAuth(req, res);
    if (!session) return;
    const store = loadStore();
    return sendJson(res, 200, { tagCatalog: store.tagCatalog });
  }

  if (req.method === 'POST' && pathname === '/api/host/tags') {
    const session = requireSiteHost(req, res);
    if (!session) return;
    const body = await readJsonBody(req);
    const name = String(body.name || '').trim().slice(0, 28);
    const scope = body.scope === 'room' ? 'room' : 'site';
    const color = /^#[0-9a-fA-F]{6}$/.test(String(body.color || '').trim()) ? String(body.color).trim() : '#eab949';
    const emoji = String(body.emoji || '').trim().slice(0, 4);
    if (name.length < 2) {
      return sendJson(res, 400, { error: 'Tag name must be at least 2 characters.' });
    }
    const store = loadStore();
    const dup = store.tagCatalog.find(
      (t) => t && t.scope === scope && t.name.toLowerCase() === name.toLowerCase()
    );
    if (dup) {
      return sendJson(res, 409, { error: `A ${scope} tag named "${dup.name}" already exists.` });
    }
    const newTag = {
      id: `tag-${scope}-${Date.now()}-${crypto.randomInt(100, 999)}`,
      name,
      scope,
      color,
      emoji,
      isSystem: false,
      createdAt: new Date().toISOString()
    };
    store.tagCatalog.push(newTag);
    saveStore(store);
    return sendJson(res, 201, { tag: newTag, tagCatalog: store.tagCatalog });
  }

  const hostTagSingleMatch = pathname.match(/^\/api\/host\/tags\/([^/]+)$/);
  if (hostTagSingleMatch) {
    const session = requireSiteHost(req, res);
    if (!session) return;
    const tagId = safeDecode(hostTagSingleMatch[1]);
    const store = loadStore();
    const idx = store.tagCatalog.findIndex((t) => t && t.id === tagId);
    if (idx === -1) return sendJson(res, 404, { error: 'Tag not found.' });

    if (req.method === 'PUT') {
      const body = await readJsonBody(req);
      const tag = store.tagCatalog[idx];
      const nextName = body.name !== undefined ? String(body.name).trim().slice(0, 28) : tag.name;
      if (nextName.length < 2) {
        return sendJson(res, 400, { error: 'Tag name must be at least 2 characters.' });
      }
      const nextScope = (body.scope === 'room' || body.scope === 'site') ? body.scope : tag.scope;
      const nextColor = body.color !== undefined && /^#[0-9a-fA-F]{6}$/.test(String(body.color).trim())
        ? String(body.color).trim()
        : tag.color;
      const nextEmoji = body.emoji !== undefined ? String(body.emoji).trim().slice(0, 4) : (tag.emoji || '');
      const dup = store.tagCatalog.find(
        (t) => t && t.id !== tagId && t.scope === nextScope && t.name.toLowerCase() === nextName.toLowerCase()
      );
      if (dup) {
        return sendJson(res, 409, { error: `A ${nextScope} tag named "${dup.name}" already exists.` });
      }
      const oldScope = tag.scope;
      tag.name = nextName;
      tag.scope = nextScope;
      tag.color = nextColor;
      tag.emoji = nextEmoji;

      if (oldScope !== nextScope) {
        // Clean assignments from old scope cleanly
        if (oldScope === 'site') {
          for (const em of Object.keys(store.userSiteTags)) {
            store.userSiteTags[em] = (store.userSiteTags[em] || []).filter((id) => id !== tagId);
          }
        } else {
          store.rooms.forEach((r) => {
            if (r.userTags) {
              for (const em of Object.keys(r.userTags)) {
                r.userTags[em] = (r.userTags[em] || []).filter((id) => id !== tagId);
              }
            }
          });
        }
      }
      saveStore(store);
      return sendJson(res, 200, { tag, tagCatalog: store.tagCatalog });
    }

    if (req.method === 'DELETE') {
      store.tagCatalog.splice(idx, 1);
      for (const em of Object.keys(store.userSiteTags)) {
        store.userSiteTags[em] = (store.userSiteTags[em] || []).filter((id) => id !== tagId);
      }
      store.rooms.forEach((r) => {
        if (r.userTags) {
          for (const em of Object.keys(r.userTags)) {
            r.userTags[em] = (r.userTags[em] || []).filter((id) => id !== tagId);
          }
        }
      });
      saveStore(store);
      return sendJson(res, 200, { ok: true, tagCatalog: store.tagCatalog });
    }
  }

  const hostUserTagsMatch = pathname.match(/^\/api\/host\/users\/([^/]+)\/tags$/);
  if (req.method === 'PUT' && hostUserTagsMatch) {
    const session = requireSiteHost(req, res);
    if (!session) return;
    const targetEmail = safeDecode(hostUserTagsMatch[1]).trim().toLowerCase();
    const store = loadStore();
    if (!store.accounts[targetEmail] && !store.profiles[targetEmail]) {
      return sendJson(res, 404, { error: 'User account not found.' });
    }
    const body = await readJsonBody(req);
    if (Array.isArray(body.siteTagIds)) {
      const validSiteSet = new Set(store.tagCatalog.filter((t) => t && t.scope === 'site').map((t) => t.id));
      store.userSiteTags[targetEmail] = Array.from(new Set(body.siteTagIds.filter((id) => validSiteSet.has(id))));
    }
    if (body.roomId && Array.isArray(body.roomTagIds)) {
      const room = store.rooms.find((r) => r.id === String(body.roomId));
      if (room) {
        ensureRoomSecurity(room);
        const validRoomSet = new Set(getAvailableRoomTags(store, room).map((tag) => tag.id));
        room.userTags[targetEmail] = Array.from(new Set(body.roomTagIds.filter((id) => validRoomSet.has(id))));
      }
    }
    saveStore(store);
    return sendJson(res, 200, {
      ok: true,
      siteTags: getUserSiteTagObjects(store, targetEmail)
    });
  }

  const hostUserMatch = pathname.match(/^\/api\/host\/users\/([^/]+)$/);
  if (req.method === 'PUT' && hostUserMatch) {
    const session = requireSiteHost(req, res);
    if (!session) return;
    const targetEmail = safeDecode(hostUserMatch[1]).trim().toLowerCase();
    const body = await readJsonBody(req);
    const store = loadStore();
    if (!store.accounts[targetEmail] && !store.profiles[targetEmail]) {
      return sendJson(res, 404, { error: 'User account not found.' });
    }

    const prev = store.profiles[targetEmail] || {};
    const displayName = body.displayName !== undefined
      ? String(body.displayName).trim().slice(0, 40)
      : (prev.displayName || (store.accounts[targetEmail] && store.accounts[targetEmail].name) || targetEmail.split('@')[0]);
    if (displayName.length < 2) {
      return sendJson(res, 400, { error: 'Display name must be at least 2 characters.' });
    }

    store.profiles[targetEmail] = {
      ...prev,
      sub: prev.sub || (store.accounts[targetEmail] && store.accounts[targetEmail].sub) || ('acct-' + crypto.createHash('sha256').update(targetEmail).digest('hex').slice(0, 16)),
      displayName,
      handle: body.handle !== undefined ? String(body.handle).trim().replace(/^@+/, '').slice(0, 24) : (prev.handle || ''),
      college: body.college !== undefined ? String(body.college).trim().slice(0, 60) : (prev.college || ''),
      branch: body.branch !== undefined ? String(body.branch).trim().slice(0, 50) : (prev.branch || ''),
      phoneNumber: body.phoneNumber !== undefined ? String(body.phoneNumber).trim().slice(0, 20) : (prev.phoneNumber || ''),
      year: body.year !== undefined ? String(body.year).trim().slice(0, 24) : (prev.year || '1st Year'),
      role: isSiteHostEmail(targetEmail) ? 'Host' : (body.role !== undefined ? String(body.role).trim().slice(0, 24) : (prev.role || 'Fresher')),
      bio: body.bio !== undefined ? String(body.bio).trim().slice(0, 220) : (prev.bio || ''),
      updatedAt: new Date().toISOString()
    };

    if (store.accounts[targetEmail]) {
      store.accounts[targetEmail].name = displayName;
    }
    store.rooms.forEach((r) => {
      if (r.hostEmail === targetEmail) r.hostName = displayName;
    });

    if (!isSiteHostEmail(targetEmail) && typeof body.isBlocked === 'boolean') {
      if (body.isBlocked) {
        store.blockedUsers[targetEmail] = true;
      } else {
        delete store.blockedUsers[targetEmail];
      }
    }
    saveStore(store);

    const sessions = loadSessions();
    let sessChanged = false;
    for (const [sid, sess] of Object.entries(sessions)) {
      if (sess && sess.user && String(sess.user.email || '').toLowerCase() === targetEmail) {
        if (!isSiteHostEmail(targetEmail) && store.blockedUsers[targetEmail]) {
          delete sessions[sid];
          sessChanged = true;
        } else {
          sess.user.name = displayName;
          sessChanged = true;
        }
      }
    }
    if (sessChanged) saveSessions(sessions);

    return sendJson(res, 200, { ok: true, email: targetEmail });
  }

  if (req.method === 'DELETE' && hostUserMatch) {
    const session = requireSiteHost(req, res);
    if (!session) return;
    const targetEmail = safeDecode(hostUserMatch[1]).trim().toLowerCase();
    if (isSiteHostEmail(targetEmail)) {
      return sendJson(res, 400, { error: 'Cannot delete the primary host account.' });
    }
    const store = loadStore();
    if (!store.accounts[targetEmail] && !store.profiles[targetEmail]) {
      return sendJson(res, 404, { error: 'User account not found.' });
    }
    delete store.accounts[targetEmail];
    delete store.profiles[targetEmail];
    delete store.settings[targetEmail];
    delete store.blockedUsers[targetEmail];
    saveStore(store);

    const sessions = loadSessions();
    let sessChanged = false;
    for (const [sid, sess] of Object.entries(sessions)) {
      if (sess && sess.user && String(sess.user.email || '').toLowerCase() === targetEmail) {
        delete sessions[sid];
        sessChanged = true;
      }
    }
    if (sessChanged) saveSessions(sessions);

    return sendJson(res, 200, { ok: true });
  }

  const publicProfileMatch = pathname.match(/^\/api\/profiles\/([^/]+)$/);
  if (req.method === 'GET' && publicProfileMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const targetSub = safeDecode(publicProfileMatch[1]);
    const store = loadStore();
    const entry = Object.entries(store.profiles).find(([, p]) => p && p.sub === targetSub);
    if (!entry) {
      return sendJson(res, 404, { error: 'Student profile not found.' });
    }
    const [email, profile] = entry;
    const pub = sanitizePublicProfile(profile, store, email);
    pub.isSiteHost = isSiteHostEmail(email);
    pub.chatRelation = getDirectChatRelation(store, session.user.email, email);
    return sendJson(res, 200, {
      profile: pub
    });
  }

  if (req.method === 'GET' && pathname === '/api/captcha') {
    const session = requireAuth(req, res);
    if (!session) return;
    return sendJson(res, 200, issueCaptcha());
  }

  if (req.method === 'GET' && pathname === '/api/rooms') {
    const session = requireAuth(req, res);
    if (!session) return;
    const store = loadStore();
    let changed = false;
    store.rooms.forEach((r) => {
      if (ensureRoomSecurity(r)) changed = true;
    });
    if (changed) saveStore(store);
    return sendJson(res, 200, {
      rooms: store.rooms.map((r) => sanitizeRoom(r, store, session))
    });
  }

  if (req.method === 'POST' && pathname === '/api/rooms') {
    const session = requireAuth(req, res);
    if (!session) return;
    const body = await readJsonBody(req);

    const name = String(body.name || '').trim();
    const code = String(body.code || '').trim().toUpperCase();
    const campusTag = String(body.campusTag || '').trim();
    const charter = String(body.charter || '').trim();
    const roomPassword = String(body.roomPassword || '');

    if (name.length < 2 || name.length > 60) {
      return sendJson(res, 400, { error: 'Enter a valid college or university name (2–60 characters).' });
    }
    if (!/^[A-Z0-9-]{2,14}$/.test(code)) {
      return sendJson(res, 400, { error: 'Room code must be 2–14 characters (letters, numbers, or hyphens).' });
    }
    if (campusTag.length < 2 || campusTag.length > 50) {
      return sendJson(res, 400, { error: 'Enter a city or campus focus (2–50 characters).' });
    }
    if (charter.length < 10 || charter.length > 240) {
      return sendJson(res, 400, { error: 'Room charter must be 10–240 characters.' });
    }
    if (roomPassword.length < 4 || roomPassword.length > 64) {
      return sendJson(res, 400, { error: 'Set a room password (4–64 characters) to protect room access.' });
    }

    const store = loadStore();
    if (!requireSiteUnlocked(store, session, res)) return;
    const normName = name.toLowerCase().replace(/\s+/g, ' ');
    const duplicate = store.rooms.find(
      (r) => r.code === code || r.name.toLowerCase().replace(/\s+/g, ' ') === normName
    );
    if (duplicate) {
      return sendJson(res, 409, {
        error: `A dedicated room already exists for this college/code (${duplicate.name} · ${duplicate.code}). Enter that room instead.`
      });
    }

    const newRoom = {
      id: 'room-' + Date.now() + '-' + crypto.randomInt(100, 999),
      name,
      code,
      campusTag,
      charter,
      hostEmail: session.user.email,
      hostName: session.user.name,
      passwordHash: hashPassword(roomPassword),
      passwordVersion: 1,
      qrSecret: crypto.randomBytes(16).toString('hex'),
      qrVersion: 1,
      members: {
        [session.user.email]: {
          joinedAt: new Date().toISOString(),
          passwordVersion: 1,
          joinedVia: 'creator'
        }
      },
      bannedEmails: {},
      hostOnlyLock: false,
      createdAt: new Date().toISOString()
    };

    store.rooms.push(newRoom);
    store.messages.unshift({
      id: 'msg-' + Date.now(),
      roomId: newRoom.id,
      author: session.user.name,
      authorEmail: session.user.email,
      role: 'Host',
      tag: 'Heads Up',
      text: `Welcome to ${name}'s secure college room! Share opinions in Behaviour, post Normal or Private faculty gossip, and upload/download year-wise Notes.`,
      time: 'Just now'
    });
    saveStore(store);

    return sendJson(res, 201, { room: sanitizeRoom(newRoom, store, session) });
  }

  // Resolve scanned QR / invite link before secure join verification
  if (req.method === 'POST' && pathname === '/api/rooms/resolve-qr') {
    const session = requireAuth(req, res);
    if (!session) return;
    const body = await readJsonBody(req);
    const raw = String(body.qrPayload || '').trim();
    if (!raw) {
      return sendJson(res, 400, { error: 'Provide a scanned QR payload, room code, or invite link.' });
    }

    let roomId = '';
    let inviteToken = '';
    let codeLookup = '';
    try {
      if (raw.startsWith('{')) {
        const parsed = JSON.parse(raw);
        roomId = String(parsed.roomId || parsed.joinRoom || '');
        inviteToken = String(parsed.invite || parsed.inviteToken || '');
      } else if (/^https?:\/\//i.test(raw) || raw.startsWith('undertalks://') || raw.includes('?')) {
        const u = new URL(raw.startsWith('?') ? ('http://localhost/' + raw) : raw);
        roomId = String(u.searchParams.get('joinRoom') || u.searchParams.get('roomId') || '');
        inviteToken = String(u.searchParams.get('invite') || '');
        if (!roomId && u.hostname === 'room') {
          roomId = u.pathname.replace(/^\/+/, '');
        }
      } else {
        codeLookup = raw.toUpperCase();
      }
    } catch {
      codeLookup = raw.toUpperCase();
    }

    const store = loadStore();
    const room = roomId
      ? store.rooms.find((r) => r.id === roomId)
      : store.rooms.find((r) => r.code === codeLookup || r.id === raw);
    if (!room) {
      return sendJson(res, 404, { error: 'No matching college room found for this QR code.' });
    }
    ensureRoomSecurity(room);
    saveStore(store);

    if (inviteToken && !verifyRoomQrToken(room, inviteToken)) {
      return sendJson(res, 403, { error: 'This room QR code has been rotated or is invalid. Request the latest QR from the room creator.' });
    }

    return sendJson(res, 200, {
      qrValid: !!inviteToken,
      inviteToken,
      room: sanitizeRoom(room, store, session)
    });
  }

  // Room QR Code Payload & Rotation
  const roomQrMatch = pathname.match(/^\/api\/rooms\/([^/]+)\/qr(\/rotate)?$/);
  if (roomQrMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const roomId = safeDecode(roomQrMatch[1]);
    const isRotate = !!roomQrMatch[2];
    const store = loadStore();
    const room = store.rooms.find((r) => r.id === roomId);
    if (!room) return sendJson(res, 404, { error: 'College room not found.' });
    ensureRoomSecurity(room);

    if (isRotate && req.method === 'POST') {
      if (!isSiteHostSession(session) && room.hostEmail !== session.user.email) {
        return sendJson(res, 403, { error: 'Only the room creator or Site Host can rotate the QR code.' });
      }
      room.qrSecret = crypto.randomBytes(16).toString('hex');
      room.qrVersion = (room.qrVersion || 1) + 1;
      saveStore(store);
      const token = computeRoomQrToken(room);
      return sendJson(res, 200, {
        roomId: room.id,
        roomName: room.name,
        roomCode: room.code,
        qrVersion: room.qrVersion,
        hasPassword: !!room.passwordHash,
        inviteToken: token,
        qrPath: `/?joinRoom=${encodeURIComponent(room.id)}&invite=${encodeURIComponent(token)}`
      });
    }

    if (!isRotate && req.method === 'GET') {
      if (!hasRoomAccess(room, session)) {
        return sendJson(res, 403, { error: 'Join this room first to view or share its invite QR code.' });
      }
      saveStore(store);
      const token = computeRoomQrToken(room);
      return sendJson(res, 200, {
        roomId: room.id,
        roomName: room.name,
        roomCode: room.code,
        qrVersion: room.qrVersion || 1,
        hasPassword: !!room.passwordHash,
        inviteToken: token,
        qrPath: `/?joinRoom=${encodeURIComponent(room.id)}&invite=${encodeURIComponent(token)}`
      });
    }
  }

  // Change / Set Room Password (Creator or Site Host)
  const roomPasswordMatch = pathname.match(/^\/api\/rooms\/([^/]+)\/password$/);
  if (req.method === 'PUT' && roomPasswordMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const roomId = safeDecode(roomPasswordMatch[1]);
    const store = loadStore();
    const room = store.rooms.find((r) => r.id === roomId);
    if (!room) return sendJson(res, 404, { error: 'College room not found.' });
    if (!isSiteHostSession(session) && room.hostEmail !== session.user.email) {
      return sendJson(res, 403, { error: 'Only the creator of the room or Site Host can change the room password.' });
    }
    ensureRoomSecurity(room);

    const body = await readJsonBody(req);
    const newPassword = String(body.newPassword || '');
    if (newPassword.length < 4 || newPassword.length > 64) {
      return sendJson(res, 400, { error: 'Room password must be between 4 and 64 characters.' });
    }
    const revokeExisting = body.revokeExistingMembers !== false;
    room.passwordHash = hashPassword(newPassword);
    if (revokeExisting) {
      room.passwordVersion = (room.passwordVersion || 1) + 1;
      if (room.hostEmail && room.members[room.hostEmail]) {
        room.members[room.hostEmail].passwordVersion = room.passwordVersion;
      }
    } else {
      Object.values(room.members).forEach((m) => {
        if (m) m.passwordVersion = room.passwordVersion;
      });
    }
    saveStore(store);
    return sendJson(res, 200, {
      ok: true,
      room: sanitizeRoom(room, store, session)
    });
  }

  // Secure Join Room (CAPTCHA + Scrypt Password + Optional QR Token + Brute-Force Lockout)
  const roomJoinMatch = pathname.match(/^\/api\/rooms\/([^/]+)\/join$/);
  if (req.method === 'POST' && roomJoinMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const roomId = safeDecode(roomJoinMatch[1]);
    const email = String(session.user.email || '').toLowerCase();
    const store = loadStore();
    const room = store.rooms.find((r) => r.id === roomId);
    if (!room) return sendJson(res, 404, { error: 'College room not found.' });
    ensureRoomSecurity(room);

    if (room.bannedEmails && room.bannedEmails[email] && !isSiteHostSession(session)) {
      return sendJson(res, 403, { error: 'You have been removed/banned from this room by the host.' });
    }
    if (room.hostOnlyLock && !isSiteHostSession(session) && room.hostEmail !== email) {
      return sendJson(res, 403, { error: 'This room is locked by the host and is not accepting new joins.' });
    }

    const attemptKey = `${email}:${roomId}`;
    const prevAttempt = unlockAttempts.get(attemptKey);
    if (prevAttempt && prevAttempt.lockedUntil > Date.now()) {
      const waitSec = Math.ceil((prevAttempt.lockedUntil - Date.now()) / 1000);
      return sendJson(res, 429, { error: `Too many failed join attempts. Try again in ${waitSec} seconds.` });
    }

    const body = await readJsonBody(req);
    const captchaOk = verifyCaptcha(body.captchaId, body.captchaAnswer);
    if (!captchaOk) {
      return sendJson(res, 400, {
        captchaInvalid: true,
        error: 'CAPTCHA verification failed or expired. Please enter the new CAPTCHA characters.'
      });
    }

    if (body.inviteToken && !verifyRoomQrToken(room, String(body.inviteToken))) {
      return sendJson(res, 403, {
        error: 'This QR invite token is expired or rotated. Ask the host for the latest QR code.'
      });
    }

    if (room.passwordHash && !isSiteHostSession(session) && room.hostEmail !== email) {
      const candidatePw = String(body.password || '');
      if (!verifyPassword(candidatePw, room.passwordHash)) {
        const nextCount = (prevAttempt ? prevAttempt.count : 0) + 1;
        const lockedUntil = nextCount >= UNLOCK_MAX_ATTEMPTS ? Date.now() + UNLOCK_COOLDOWN_MS : 0;
        unlockAttempts.set(attemptKey, { count: nextCount, lockedUntil });
        const remaining = Math.max(0, UNLOCK_MAX_ATTEMPTS - nextCount);
        return sendJson(res, 403, {
          passwordInvalid: true,
          error: remaining > 0
            ? `Incorrect room password. ${remaining} attempt(s) remaining.`
            : 'Too many failed attempts. Please wait 60 seconds before trying again.'
        });
      }
    }

    unlockAttempts.delete(attemptKey);
    room.members[email] = {
      joinedAt: new Date().toISOString(),
      passwordVersion: room.passwordVersion || 1,
      joinedVia: body.inviteToken ? 'qr' : 'password'
    };
    saveStore(store);

    return sendJson(res, 200, {
      ok: true,
      room: sanitizeRoom(room, store, session)
    });
  }

  if (req.method === 'POST' && pathname.match(/^\/api\/rooms\/([^/]+)\/leave$/)) {
    const session = requireAuth(req, res);
    if (!session) return;
    const roomId = safeDecode(pathname.match(/^\/api\/rooms\/([^/]+)\/leave$/)[1]);
    const email = String(session.user.email || '').toLowerCase();
    const store = loadStore();
    const room = store.rooms.find((r) => r.id === roomId);
    if (!room) return sendJson(res, 404, { error: 'College room not found.' });
    if (room.hostEmail === email) {
      return sendJson(res, 400, { error: 'Room creator cannot leave their own room.' });
    }
    ensureRoomSecurity(room);
    delete room.members[email];
    saveStore(store);
    return sendJson(res, 200, { ok: true });
  }

  // Room creators manage tags only within their own room; the Site Host can manage any room.
  const roomTagCatalogMatch = pathname.match(/^\/api\/rooms\/([^/]+)\/tags(?:\/([^/]+))?$/);
  if (roomTagCatalogMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const roomId = safeDecode(roomTagCatalogMatch[1]);
    const tagId = roomTagCatalogMatch[2] ? safeDecode(roomTagCatalogMatch[2]) : '';
    const store = loadStore();
    const room = store.rooms.find((r) => r.id === roomId);
    if (!room) return sendJson(res, 404, { error: 'College room not found.' });
    if (!isSiteHostSession(session) && String(room.hostEmail || '').toLowerCase() !== String(session.user.email || '').toLowerCase()) {
      return sendJson(res, 403, { error: 'Only this room’s creator or the Site Host can manage its tags.' });
    }
    ensureRoomSecurity(room);

    if (!tagId && req.method === 'POST') {
      const body = await readJsonBody(req);
      const name = String(body.name || '').trim().slice(0, 28);
      if (name.length < 2) {
        return sendJson(res, 400, { error: 'Tag name must be 2–28 characters.' });
      }
      const availableTags = getAvailableRoomTags(store, room);
      if (availableTags.some((tag) => tag.name.toLowerCase() === name.toLowerCase())) {
        return sendJson(res, 409, { error: `A room tag named "${name}" already exists.` });
      }
      const color = /^#[0-9a-fA-F]{6}$/.test(String(body.color || '').trim())
        ? String(body.color).trim()
        : '#eab949';
      const tag = {
        id: `tag-room-${room.id}-${Date.now()}-${crypto.randomInt(100, 999)}`,
        name,
        scope: 'room',
        roomId: room.id,
        color,
        emoji: String(body.emoji || '').trim().slice(0, 4),
        isSystem: false,
        createdAt: new Date().toISOString()
      };
      room.tagCatalog.push(tag);
      saveStore(store);
      return sendJson(res, 201, { tag, availableRoomTags: getAvailableRoomTags(store, room) });
    }

    if (tagId && (req.method === 'PUT' || req.method === 'DELETE')) {
      const tagIndex = room.tagCatalog.findIndex((tag) => tag && tag.id === tagId && tag.roomId === room.id);
      if (tagIndex === -1) return sendJson(res, 404, { error: 'Room tag not found.' });

      if (req.method === 'PUT') {
        const body = await readJsonBody(req);
        const tag = room.tagCatalog[tagIndex];
        const name = body.name !== undefined ? String(body.name).trim().slice(0, 28) : tag.name;
        if (name.length < 2) {
          return sendJson(res, 400, { error: 'Tag name must be 2–28 characters.' });
        }
        if (getAvailableRoomTags(store, room).some((other) => other.id !== tagId && other.name.toLowerCase() === name.toLowerCase())) {
          return sendJson(res, 409, { error: `A room tag named "${name}" already exists.` });
        }
        tag.name = name;
        tag.color = body.color !== undefined && /^#[0-9a-fA-F]{6}$/.test(String(body.color).trim())
          ? String(body.color).trim()
          : tag.color;
        tag.emoji = body.emoji !== undefined ? String(body.emoji).trim().slice(0, 4) : (tag.emoji || '');
        saveStore(store);
        return sendJson(res, 200, { tag, availableRoomTags: getAvailableRoomTags(store, room) });
      }

      room.tagCatalog.splice(tagIndex, 1);
      Object.keys(room.userTags).forEach((email) => {
        room.userTags[email] = (room.userTags[email] || []).filter((id) => id !== tagId);
      });
      saveStore(store);
      return sendJson(res, 200, { ok: true, availableRoomTags: getAvailableRoomTags(store, room) });
    }
    return sendJson(res, 405, { error: 'Method not allowed for room tags.' });
  }

  // Room Member Management & Room Tag Assignment (Creator in their room & Site Host anywhere)
  const roomMembersMatch = pathname.match(/^\/api\/rooms\/([^/]+)\/members(\/kick|\/unban|\/tags)?$/);
  if (roomMembersMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const roomId = safeDecode(roomMembersMatch[1]);
    const subAction = roomMembersMatch[2] || '';
    const store = loadStore();
    const room = store.rooms.find((r) => r.id === roomId);
    if (!room) return sendJson(res, 404, { error: 'College room not found.' });
    if (!isSiteHostSession(session) && String(room.hostEmail || '').toLowerCase() !== String(session.user.email || '').toLowerCase()) {
      return sendJson(res, 403, { error: 'Only the room creator or Site Host can manage room members and room tags.' });
    }
    ensureRoomSecurity(room);

    if (!subAction && req.method === 'GET') {
      const members = Object.entries(room.members).map(([em, info]) => {
        const prof = store.profiles[em] || {};
        const acct = store.accounts[em] || {};
        return {
          email: em,
          sub: prof.sub || acct.sub || '',
          displayName: prof.displayName || acct.name || em.split('@')[0],
          role: isSiteHostEmail(em) ? 'Host' : (room.hostEmail === em ? 'Room Creator' : (prof.role || 'Fresher')),
          roomTags: getUserRoomTagObjects(store, room, em),
          siteTags: getUserSiteTagObjects(store, em),
          joinedAt: info && info.joinedAt ? info.joinedAt : '',
          joinedVia: info && info.joinedVia ? info.joinedVia : 'password',
          isCreator: room.hostEmail === em,
          isSiteHost: isSiteHostEmail(em)
        };
      });
      return sendJson(res, 200, {
        members,
        bannedEmails: Object.keys(room.bannedEmails || {}),
        availableRoomTags: getAvailableRoomTags(store, room),
        ...(isSiteHostSession(session) ? { roomUserTagsByEmail: room.userTags || {} } : {})
      });
    }

    if (subAction === '/tags' && req.method === 'PUT') {
      const body = await readJsonBody(req);
      const targetEmail = resolveUserEmailBySubOrEmail(store, body.targetEmail || body.targetSub || body.email);
      if (!targetEmail) return sendJson(res, 404, { error: 'Member account not found.' });
      if (!isSiteHostSession(session) && !room.members[targetEmail] && room.hostEmail !== targetEmail) {
        return sendJson(res, 403, { error: 'Only joined members of this room can be assigned room tags.' });
      }
      const rawTagIds = Array.isArray(body.tagIds) ? body.tagIds : [];
      const validRoomIds = new Set(getAvailableRoomTags(store, room).map((tag) => tag.id));
      room.userTags[targetEmail] = Array.from(new Set(rawTagIds.filter((id) => validRoomIds.has(id))));
      saveStore(store);
      return sendJson(res, 200, {
        ok: true,
        email: targetEmail,
        roomTags: getUserRoomTagObjects(store, room, targetEmail)
      });
    }

    if (subAction === '/kick' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const targetEmail = String(body.email || '').trim().toLowerCase();
      if (!targetEmail || targetEmail === room.hostEmail || isSiteHostEmail(targetEmail)) {
        return sendJson(res, 400, { error: 'Cannot kick the Site Host or room creator.' });
      }
      delete room.members[targetEmail];
      if (body.ban) room.bannedEmails[targetEmail] = true;
      saveStore(store);
      return sendJson(res, 200, { ok: true });
    }

    if (subAction === '/unban' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const targetEmail = String(body.email || '').trim().toLowerCase();
      delete room.bannedEmails[targetEmail];
      saveStore(store);
      return sendJson(res, 200, { ok: true });
    }
  }

  // Room-scoped endpoints
  const roomDeleteMatch = pathname.match(/^\/api\/rooms\/([^/]+)$/);
  if (req.method === 'PUT' && roomDeleteMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const roomId = safeDecode(roomDeleteMatch[1]);
    const store = loadStore();
    const room = store.rooms.find((r) => r.id === roomId);
    if (!room) return sendJson(res, 404, { error: 'College room not found.' });
    if (!isSiteHostSession(session) && room.hostEmail !== session.user.email) {
      return sendJson(res, 403, { error: 'Only the host can edit this room.' });
    }

    const body = await readJsonBody(req);
    const name = body.name !== undefined ? String(body.name).trim() : room.name;
    const code = body.code !== undefined ? String(body.code).trim().toUpperCase() : room.code;
    const campusTag = body.campusTag !== undefined ? String(body.campusTag).trim() : room.campusTag;
    const charter = body.charter !== undefined ? String(body.charter).trim() : room.charter;

    if (name.length < 2 || name.length > 60) {
      return sendJson(res, 400, { error: 'Enter a valid college or university name (2–60 characters).' });
    }
    if (!/^[A-Z0-9-]{2,14}$/.test(code)) {
      return sendJson(res, 400, { error: 'Room code must be 2–14 characters (letters, numbers, or hyphens).' });
    }
    if (campusTag.length < 2 || campusTag.length > 50) {
      return sendJson(res, 400, { error: 'Enter a city or campus focus (2–50 characters).' });
    }
    if (charter.length < 10 || charter.length > 240) {
      return sendJson(res, 400, { error: 'Room charter must be 10–240 characters.' });
    }

    room.name = name;
    room.code = code;
    room.campusTag = campusTag;
    room.charter = charter;
    if (typeof body.hostOnlyLock === 'boolean') {
      room.hostOnlyLock = body.hostOnlyLock;
    }
    saveStore(store);
    return sendJson(res, 200, { room: sanitizeRoom(room, store, session) });
  }

  if (req.method === 'DELETE' && roomDeleteMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const roomId = safeDecode(roomDeleteMatch[1]);
    const store = loadStore();
    const roomIdx = store.rooms.findIndex((r) => r.id === roomId);
    if (roomIdx === -1) return sendJson(res, 404, { error: 'College room not found.' });

    const room = store.rooms[roomIdx];
    if (!isSiteHostSession(session) && room.hostEmail !== session.user.email) {
      return sendJson(res, 403, { error: 'Only the room host can delete this room.' });
    }

    const removedTipIds = new Set(store.tips.filter((t) => t.roomId === roomId).map((t) => t.id));
    const removedMsgIds = new Set(store.messages.filter((m) => m.roomId === roomId).map((m) => m.id));
    const removedBehaviour = store.behaviourPosts.filter((b) => b.roomId === roomId);
    const removedFacultyPosts = store.facultyPosts.filter((f) => f.roomId === roomId);
    const removedNotes = store.notes.filter((n) => n.roomId === roomId);

    removedBehaviour.forEach((b) => deleteUploadedFile(b.storedImage));
    removedNotes.forEach((n) => deleteUploadedFile(n.storedFileName));

    store.rooms.splice(roomIdx, 1);
    store.tips = store.tips.filter((t) => t.roomId !== roomId);
    store.messages = store.messages.filter((m) => m.roomId !== roomId);
    store.behaviourPosts = store.behaviourPosts.filter((b) => b.roomId !== roomId);
    store.facultySections = store.facultySections.filter((f) => f.roomId !== roomId);
    store.facultyPosts = store.facultyPosts.filter((p) => p.roomId !== roomId);
    store.notes = store.notes.filter((n) => n.roomId !== roomId);
    for (const tid of removedTipIds) {
      delete store.tipUpvotes[tid];
      delete store.tipReplies[tid];
    }
    for (const mid of removedMsgIds) {
      delete store.msgUpvotes[mid];
      delete store.msgReplies[mid];
    }
    for (const b of removedBehaviour) {
      delete store.behaviourUpvotes[b.id];
      delete store.behaviourReplies[b.id];
    }
    for (const fp of removedFacultyPosts) {
      delete store.facultyUpvotes[fp.id];
      delete store.facultyReplies[fp.id];
    }
    saveStore(store);

    return sendJson(res, 200, { ok: true });
  }

  const roomContentMatch = pathname.match(/^\/api\/rooms\/([^/]+)\/content$/);
  if (req.method === 'GET' && roomContentMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const viewerEmail = session.user.email;
    const siteHost = isSiteHostSession(session);
    const roomId = safeDecode(roomContentMatch[1]);
    const store = loadStore();
    const room = store.rooms.find((r) => r.id === roomId);
    if (!room) return sendJson(res, 404, { error: 'College room not found.' });

    if (ensureRoomSecurity(room)) saveStore(store);

    if (!hasRoomAccess(room, session)) {
      return sendJson(res, 403, {
        locked: true,
        hostOnlyLock: !!room.hostOnlyLock,
        hasPassword: !!room.passwordHash,
        isBannedFromRoom: !!(room.bannedEmails && room.bannedEmails[viewerEmail]),
        error: (room.bannedEmails && room.bannedEmails[viewerEmail])
          ? 'You are banned from this room.'
          : (room.hostOnlyLock
            ? 'This room is currently locked by the host.'
            : 'Verify the room password and CAPTCHA to enter this room.')
      });
    }

    const behaviourPosts = store.behaviourPosts
      .filter((b) => b.roomId === roomId)
      .sort((a, b) => (b.pinned ? 1 : 0) - (a.pinned ? 1 : 0))
      .map((b) => formatBehaviourPost(b, store, viewerEmail, siteHost));
    const facultySections = store.facultySections
      .filter((f) => f.roomId === roomId)
      .map((f) => formatFacultySection(f, store, viewerEmail, siteHost));
    const notes = store.notes
      .filter((n) => n.roomId === roomId)
      .map((n) => formatNoteForUser(n, store, viewerEmail, siteHost));

    return sendJson(res, 200, {
      room: sanitizeRoom(room, store, session),
      behaviourPosts,
      facultySections,
      notes
    });
  }

  /* ---- Behaviour Section Routes ---- */
  const roomBehaviourMatch = pathname.match(/^\/api\/rooms\/([^/]+)\/behaviour$/);
  if (req.method === 'POST' && roomBehaviourMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const roomId = safeDecode(roomBehaviourMatch[1]);
    const store = loadStore();
    if (!requireSiteUnlocked(store, session, res)) return;
    const room = store.rooms.find((r) => r.id === roomId);
    if (!room) return sendJson(res, 404, { error: 'College room not found.' });
    if (!hasRoomAccess(room, session)) {
      return sendJson(res, 403, { error: 'Join this room first to post suggestions.' });
    }

    const body = await readJsonBody(req);
    const text = String(body.text || '').trim();
    const tag = String(body.tag || 'Suggestion').trim().slice(0, 32);
    const role = String(body.role || 'Fresher').trim().slice(0, 24);
    if (text.length < 3 || text.length > 600) {
      return sendJson(res, 400, { error: 'Opinion or suggestion must be 3–600 characters.' });
    }

    let storedImage = '';
    if (typeof body.imageDataUrl === 'string' && body.imageDataUrl.trim()) {
      try {
        const saved = saveBase64Upload(body.imageDataUrl.trim(), false, 'beh');
        storedImage = saved.storedFileName;
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }

    const newPost = {
      id: 'beh-' + Date.now() + '-' + crypto.randomInt(100, 999),
      roomId,
      authorName: session.user.name,
      authorEmail: session.user.email,
      role,
      tag,
      text,
      storedImage,
      time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      createdAt: new Date().toISOString()
    };

    store.behaviourPosts.unshift(newPost);
    saveStore(store);

    return sendJson(res, 201, {
      post: formatBehaviourPost(newPost, store, session.user.email, isSiteHostSession(session))
    });
  }

  const behaviourSingleMatch = pathname.match(/^\/api\/behaviour\/([^/]+)$/);
  if (req.method === 'PUT' && behaviourSingleMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const postId = safeDecode(behaviourSingleMatch[1]);
    const store = loadStore();
    const post = store.behaviourPosts.find((b) => b.id === postId);
    if (!post) return sendJson(res, 404, { error: 'Behaviour post not found.' });
    if (!isSiteHostSession(session) && post.authorEmail !== session.user.email) {
      return sendJson(res, 403, { error: 'Only the host or post author can edit this post.' });
    }
    const body = await readJsonBody(req);
    const text = body.text !== undefined ? String(body.text).trim() : post.text;
    const tag = body.tag !== undefined ? String(body.tag).trim().slice(0, 32) : post.tag;
    if (text.length < 3 || text.length > 600) {
      return sendJson(res, 400, { error: 'Opinion or suggestion must be 3–600 characters.' });
    }
    post.text = text;
    if (tag) post.tag = tag;
    post.editedAt = new Date().toISOString();
    saveStore(store);
    return sendJson(res, 200, {
      post: formatBehaviourPost(post, store, session.user.email, isSiteHostSession(session))
    });
  }

  if (req.method === 'DELETE' && behaviourSingleMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const postId = safeDecode(behaviourSingleMatch[1]);
    const store = loadStore();
    const idx = store.behaviourPosts.findIndex((b) => b.id === postId);
    if (idx === -1) return sendJson(res, 404, { error: 'Behaviour post not found.' });
    const post = store.behaviourPosts[idx];
    if (!isSiteHostSession(session) && post.authorEmail !== session.user.email) {
      return sendJson(res, 403, { error: 'Only the host or post author can delete this post.' });
    }
    deleteUploadedFile(post.storedImage);
    store.behaviourPosts.splice(idx, 1);
    delete store.behaviourUpvotes[postId];
    delete store.behaviourReplies[postId];
    saveStore(store);
    return sendJson(res, 200, { ok: true });
  }

  const behaviourUpvoteMatch = pathname.match(/^\/api\/behaviour\/([^/]+)\/upvote$/);
  if (req.method === 'POST' && behaviourUpvoteMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const postId = safeDecode(behaviourUpvoteMatch[1]);
    const store = loadStore();
    const post = store.behaviourPosts.find((b) => b.id === postId);
    if (!post) return sendJson(res, 404, { error: 'Behaviour post not found.' });
    const room = store.rooms.find((r) => r.id === post.roomId);
    if (!hasRoomAccess(room, session)) return sendJson(res, 403, { error: 'Room access required.' });

    store.behaviourUpvotes[postId] = store.behaviourUpvotes[postId] || {};
    if (store.behaviourUpvotes[postId][session.user.email]) {
      delete store.behaviourUpvotes[postId][session.user.email];
    } else {
      store.behaviourUpvotes[postId][session.user.email] = true;
    }
    saveStore(store);

    return sendJson(res, 200, {
      post: formatBehaviourPost(post, store, session.user.email, isSiteHostSession(session))
    });
  }

  const behaviourReplyMatch = pathname.match(/^\/api\/behaviour\/([^/]+)\/replies$/);
  if (req.method === 'POST' && behaviourReplyMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const postId = safeDecode(behaviourReplyMatch[1]);
    const store = loadStore();
    const post = store.behaviourPosts.find((b) => b.id === postId);
    if (!post) return sendJson(res, 404, { error: 'Behaviour post not found.' });
    const room = store.rooms.find((r) => r.id === post.roomId);
    if (!hasRoomAccess(room, session)) return sendJson(res, 403, { error: 'Room access required.' });

    const body = await readJsonBody(req);
    const text = String(body.text || '').trim();
    if (text.length < 2 || text.length > 240) {
      return sendJson(res, 400, { error: 'Reply must be 2–240 characters.' });
    }

    store.behaviourReplies[postId] = store.behaviourReplies[postId] || [];
    store.behaviourReplies[postId].push({
      id: 'br-' + Date.now(),
      author: session.user.name,
      authorEmail: session.user.email,
      role: isSiteHostSession(session) ? 'Host' : String(body.role || 'Fresher').trim(),
      text,
      time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
    });
    saveStore(store);

    return sendJson(res, 201, {
      post: formatBehaviourPost(post, store, session.user.email, isSiteHostSession(session))
    });
  }

  const behaviourReplyDeleteMatch = pathname.match(/^\/api\/behaviour\/([^/]+)\/replies\/([^/]+)$/);
  if (req.method === 'DELETE' && behaviourReplyDeleteMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const postId = safeDecode(behaviourReplyDeleteMatch[1]);
    const replyId = safeDecode(behaviourReplyDeleteMatch[2]);
    const store = loadStore();
    const list = store.behaviourReplies[postId] || [];
    const idx = list.findIndex((r) => r.id === replyId);
    if (idx === -1) return sendJson(res, 404, { error: 'Reply not found.' });
    if (!isSiteHostSession(session) && list[idx].authorEmail !== session.user.email) {
      return sendJson(res, 403, { error: 'Only the host or reply author can delete this reply.' });
    }
    list.splice(idx, 1);
    store.behaviourReplies[postId] = list;
    saveStore(store);
    return sendJson(res, 200, { ok: true });
  }

  /* ---- Faculty Gossip Section Routes ---- */
  const roomFacultyMatch = pathname.match(/^\/api\/rooms\/([^/]+)\/faculty$/);
  if (req.method === 'POST' && roomFacultyMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const roomId = safeDecode(roomFacultyMatch[1]);
    const store = loadStore();
    const room = store.rooms.find((r) => r.id === roomId);
    if (!room) return sendJson(res, 404, { error: 'College room not found.' });
    if (!hasRoomAccess(room, session)) {
      return sendJson(res, 403, { error: 'Unlock this room first to add a faculty section.' });
    }

    const body = await readJsonBody(req);
    const name = String(body.name || '').trim().slice(0, 60);
    const department = String(body.department || '').trim().slice(0, 50);
    if (name.length < 2) {
      return sendJson(res, 400, { error: 'Enter the faculty member\'s name (at least 2 characters).' });
    }

    const existing = store.facultySections.find(
      (f) => f.roomId === roomId && f.name.toLowerCase() === name.toLowerCase()
    );
    if (existing) {
      if (department && !existing.department) {
        existing.department = department;
        saveStore(store);
      }
      return sendJson(res, 200, {
        facultySection: formatFacultySection(existing, store, session.user.email),
        existed: true
      });
    }

    const newSection = {
      id: 'fac-' + Date.now() + '-' + crypto.randomInt(100, 999),
      roomId,
      name,
      department,
      createdByEmail: session.user.email,
      createdByName: session.user.name,
      createdAt: new Date().toISOString()
    };
    store.facultySections.unshift(newSection);
    saveStore(store);

    return sendJson(res, 201, {
      facultySection: formatFacultySection(newSection, store, session.user.email, isSiteHostSession(session)),
      existed: false
    });
  }

  const facultySectionSingleMatch = pathname.match(/^\/api\/faculty\/([^/]+)$/);
  if (req.method === 'PUT' && facultySectionSingleMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const facultyId = safeDecode(facultySectionSingleMatch[1]);
    const store = loadStore();
    if (!requireSiteUnlocked(store, session, res)) return;
    const section = store.facultySections.find((f) => f.id === facultyId);
    if (!section) return sendJson(res, 404, { error: 'Faculty section not found.' });
    if (!isSiteHostSession(session) && section.createdByEmail !== session.user.email) {
      return sendJson(res, 403, { error: 'Only the host or section creator can edit this faculty section.' });
    }
    const body = await readJsonBody(req);
    const name = body.name !== undefined ? String(body.name).trim().slice(0, 60) : section.name;
    const department = body.department !== undefined ? String(body.department).trim().slice(0, 50) : section.department;
    if (name.length < 2) {
      return sendJson(res, 400, { error: 'Enter the faculty member\'s name (at least 2 characters).' });
    }
    section.name = name;
    section.department = department;
    saveStore(store);
    return sendJson(res, 200, {
      facultySection: formatFacultySection(section, store, session.user.email, isSiteHostSession(session))
    });
  }

  if (req.method === 'DELETE' && facultySectionSingleMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const facultyId = safeDecode(facultySectionSingleMatch[1]);
    const store = loadStore();
    const idx = store.facultySections.findIndex((f) => f.id === facultyId);
    if (idx === -1) return sendJson(res, 404, { error: 'Faculty section not found.' });
    const section = store.facultySections[idx];
    if (!isSiteHostSession(session) && section.createdByEmail !== session.user.email) {
      return sendJson(res, 403, { error: 'Only the host or section creator can delete this faculty section.' });
    }
    const removedPosts = store.facultyPosts.filter((p) => p.facultyId === facultyId);
    store.facultySections.splice(idx, 1);
    store.facultyPosts = store.facultyPosts.filter((p) => p.facultyId !== facultyId);
    for (const fp of removedPosts) {
      delete store.facultyUpvotes[fp.id];
      delete store.facultyReplies[fp.id];
    }
    saveStore(store);
    return sendJson(res, 200, { ok: true });
  }

  const facultyPostsMatch = pathname.match(/^\/api\/faculty\/([^/]+)\/posts$/);
  if (req.method === 'POST' && facultyPostsMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const facultyId = safeDecode(facultyPostsMatch[1]);
    const store = loadStore();
    if (!requireSiteUnlocked(store, session, res)) return;
    const section = store.facultySections.find((f) => f.id === facultyId);
    if (!section) return sendJson(res, 404, { error: 'Faculty section not found.' });
    const room = store.rooms.find((r) => r.id === section.roomId);
    if (!hasRoomAccess(room, session)) return sendJson(res, 403, { error: 'Room access required.' });

    const body = await readJsonBody(req);
    const text = String(body.text || '').trim();
    const mode = String(body.mode || '').trim().toLowerCase() === 'private' ? 'private' : 'normal';
    const isAnonymous = mode === 'private';
    if (text.length < 3 || text.length > 500) {
      return sendJson(res, 400, { error: 'Gossip post must be 3–500 characters.' });
    }

    const newPost = {
      id: 'fp-' + Date.now() + '-' + crypto.randomInt(100, 999),
      roomId: section.roomId,
      facultyId,
      authorName: isAnonymous ? 'Anonymous' : session.user.name,
      authorEmail: isAnonymous ? '' : session.user.email,
      mode,
      isAnonymous,
      role: isAnonymous ? 'Anonymous' : (isSiteHostSession(session) ? 'Host' : String(body.role || 'Fresher').trim().slice(0, 24)),
      text,
      time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      createdAt: new Date().toISOString()
    };
    store.facultyPosts.unshift(newPost);
    saveStore(store);

    return sendJson(res, 201, {
      facultySection: formatFacultySection(section, store, session.user.email, isSiteHostSession(session))
    });
  }

  const facultyPostSingleMatch = pathname.match(/^\/api\/faculty-posts\/([^/]+)$/);
  if (req.method === 'PUT' && facultyPostSingleMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const postId = safeDecode(facultyPostSingleMatch[1]);
    const store = loadStore();
    const post = store.facultyPosts.find((p) => p.id === postId);
    if (!post) return sendJson(res, 404, { error: 'Faculty gossip post not found.' });
    if (!isSiteHostSession(session) && post.authorEmail !== session.user.email) {
      return sendJson(res, 403, { error: 'Only the host or post author can edit this post.' });
    }
    const body = await readJsonBody(req);
    const text = body.text !== undefined ? String(body.text).trim() : post.text;
    if (text.length < 3 || text.length > 500) {
      return sendJson(res, 400, { error: 'Gossip post must be 3–500 characters.' });
    }
    post.text = text;
    post.editedAt = new Date().toISOString();
    saveStore(store);
    return sendJson(res, 200, {
      post: formatFacultyPost(post, store, session.user.email, isSiteHostSession(session))
    });
  }

  if (req.method === 'DELETE' && facultyPostSingleMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const postId = safeDecode(facultyPostSingleMatch[1]);
    const store = loadStore();
    const idx = store.facultyPosts.findIndex((p) => p.id === postId);
    if (idx === -1) return sendJson(res, 404, { error: 'Faculty gossip post not found.' });
    const post = store.facultyPosts[idx];
    if (!isSiteHostSession(session) && post.authorEmail !== session.user.email) {
      return sendJson(res, 403, { error: 'Only the host or post author can delete this post.' });
    }
    store.facultyPosts.splice(idx, 1);
    delete store.facultyUpvotes[postId];
    delete store.facultyReplies[postId];
    saveStore(store);
    return sendJson(res, 200, { ok: true });
  }

  const facultyUpvoteMatch = pathname.match(/^\/api\/faculty-posts\/([^/]+)\/upvote$/);
  if (req.method === 'POST' && facultyUpvoteMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const postId = safeDecode(facultyUpvoteMatch[1]);
    const store = loadStore();
    const post = store.facultyPosts.find((p) => p.id === postId);
    if (!post) return sendJson(res, 404, { error: 'Faculty gossip post not found.' });
    const room = store.rooms.find((r) => r.id === post.roomId);
    if (!hasRoomAccess(room, session)) return sendJson(res, 403, { error: 'Room access required.' });

    store.facultyUpvotes[postId] = store.facultyUpvotes[postId] || {};
    if (store.facultyUpvotes[postId][session.user.email]) {
      delete store.facultyUpvotes[postId][session.user.email];
    } else {
      store.facultyUpvotes[postId][session.user.email] = true;
    }
    saveStore(store);

    return sendJson(res, 200, {
      post: formatFacultyPost(post, store, session.user.email, isSiteHostSession(session))
    });
  }

  const facultyReplyMatch = pathname.match(/^\/api\/faculty-posts\/([^/]+)\/replies$/);
  if (req.method === 'POST' && facultyReplyMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const postId = safeDecode(facultyReplyMatch[1]);
    const store = loadStore();
    const post = store.facultyPosts.find((p) => p.id === postId);
    if (!post) return sendJson(res, 404, { error: 'Faculty gossip post not found.' });
    const room = store.rooms.find((r) => r.id === post.roomId);
    if (!hasRoomAccess(room, session)) return sendJson(res, 403, { error: 'Room access required.' });

    const body = await readJsonBody(req);
    const text = String(body.text || '').trim();
    const mode = String(body.mode || '').trim().toLowerCase() === 'private' ? 'private' : 'normal';
    const isAnonymous = mode === 'private';
    if (text.length < 2 || text.length > 240) {
      return sendJson(res, 400, { error: 'Reply must be 2–240 characters.' });
    }

    store.facultyReplies[postId] = store.facultyReplies[postId] || [];
    store.facultyReplies[postId].push({
      id: 'fr-' + Date.now(),
      author: isAnonymous ? 'Anonymous' : session.user.name,
      authorEmail: isAnonymous ? '' : session.user.email,
      mode,
      isAnonymous,
      role: isAnonymous ? 'Anonymous' : (isSiteHostSession(session) ? 'Host' : String(body.role || 'Fresher').trim()),
      text,
      time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
    });
    saveStore(store);

    return sendJson(res, 201, {
      post: formatFacultyPost(post, store, session.user.email, isSiteHostSession(session))
    });
  }

  const facultyReplyDeleteMatch = pathname.match(/^\/api\/faculty-posts\/([^/]+)\/replies\/([^/]+)$/);
  if (req.method === 'DELETE' && facultyReplyDeleteMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const postId = safeDecode(facultyReplyDeleteMatch[1]);
    const replyId = safeDecode(facultyReplyDeleteMatch[2]);
    const store = loadStore();
    const list = store.facultyReplies[postId] || [];
    const idx = list.findIndex((r) => r.id === replyId);
    if (idx === -1) return sendJson(res, 404, { error: 'Reply not found.' });
    if (!isSiteHostSession(session) && list[idx].authorEmail !== session.user.email) {
      return sendJson(res, 403, { error: 'Only the host or reply author can delete this reply.' });
    }
    list.splice(idx, 1);
    store.facultyReplies[postId] = list;
    saveStore(store);
    return sendJson(res, 200, { ok: true });
  }

  /* ---- Notes Section Routes (1st, 2nd, 3rd, 4th Year) ---- */
  const roomNotesMatch = pathname.match(/^\/api\/rooms\/([^/]+)\/notes$/);
  if (req.method === 'POST' && roomNotesMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const roomId = safeDecode(roomNotesMatch[1]);
    const store = loadStore();
    const room = store.rooms.find((r) => r.id === roomId);
    if (!room) return sendJson(res, 404, { error: 'College room not found.' });
    if (!hasRoomAccess(room, session)) {
      return sendJson(res, 403, { error: 'Unlock this room first to upload notes.' });
    }

    const body = await readJsonBody(req);
    const year = String(body.year || '').trim();
    const topic = String(body.topic || '').trim().slice(0, 120);
    const description = String(body.description || '').trim().slice(0, 220);
    const rawFileName = path.basename(String(body.fileName || 'note').trim()).replace(/[^\w.\- ()]/g, '_') || 'note';

    if (!NOTE_YEARS.includes(year)) {
      return sendJson(res, 400, { error: 'Select a valid year (1st Year, 2nd Year, 3rd Year, or 4th Year).' });
    }
    if (topic.length < 2) {
      return sendJson(res, 400, { error: 'Topic name is compulsory (at least 2 characters).' });
    }
    if (typeof body.fileDataUrl !== 'string' || !body.fileDataUrl.trim()) {
      return sendJson(res, 400, { error: 'Attach an image or PDF file of the notes.' });
    }

    let saved;
    try {
      saved = saveBase64Upload(body.fileDataUrl.trim(), true, 'note');
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }

    const newNote = {
      id: 'note-' + Date.now() + '-' + crypto.randomInt(100, 999),
      roomId,
      year,
      topic,
      description,
      fileName: rawFileName,
      mimeType: saved.mimeType,
      fileSize: saved.fileSize,
      storedFileName: saved.storedFileName,
      authorName: session.user.name,
      authorEmail: session.user.email,
      time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      createdAt: new Date().toISOString()
    };
    store.notes.unshift(newNote);
    saveStore(store);

    return sendJson(res, 201, {
      note: formatNoteForUser(newNote, store, session.user.email, isSiteHostSession(session))
    });
  }

  const noteSingleMatch = pathname.match(/^\/api\/notes\/([^/]+)$/);
  if (req.method === 'PUT' && noteSingleMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const noteId = safeDecode(noteSingleMatch[1]);
    const store = loadStore();
    const note = store.notes.find((n) => n.id === noteId);
    if (!note) return sendJson(res, 404, { error: 'Note not found.' });
    if (!isSiteHostSession(session) && note.authorEmail !== session.user.email) {
      return sendJson(res, 403, { error: 'Only the host or uploader can edit this note.' });
    }
    const body = await readJsonBody(req);
    const year = body.year !== undefined ? String(body.year).trim() : note.year;
    const topic = body.topic !== undefined ? String(body.topic).trim().slice(0, 120) : note.topic;
    const description = body.description !== undefined ? String(body.description).trim().slice(0, 220) : note.description;
    if (!NOTE_YEARS.includes(year)) {
      return sendJson(res, 400, { error: 'Select a valid year (1st Year, 2nd Year, 3rd Year, or 4th Year).' });
    }
    if (topic.length < 2) {
      return sendJson(res, 400, { error: 'Topic name is compulsory (at least 2 characters).' });
    }
    note.year = year;
    note.topic = topic;
    note.description = description;
    saveStore(store);
    return sendJson(res, 200, {
      note: formatNoteForUser(note, store, session.user.email, isSiteHostSession(session))
    });
  }

  if (req.method === 'DELETE' && noteSingleMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const noteId = safeDecode(noteSingleMatch[1]);
    const store = loadStore();
    const idx = store.notes.findIndex((n) => n.id === noteId);
    if (idx === -1) return sendJson(res, 404, { error: 'Note not found.' });
    const note = store.notes[idx];
    if (!isSiteHostSession(session) && note.authorEmail !== session.user.email) {
      return sendJson(res, 403, { error: 'Only the host or uploader can delete this note.' });
    }
    deleteUploadedFile(note.storedFileName);
    store.notes.splice(idx, 1);
    saveStore(store);
    return sendJson(res, 200, { ok: true });
  }

  const noteDownloadMatch = pathname.match(/^\/api\/notes\/([^/]+)\/download$/);
  if ((method === 'GET' || method === 'HEAD') && noteDownloadMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const noteId = safeDecode(noteDownloadMatch[1]);
    const store = loadStore();
    const note = store.notes.find((n) => n.id === noteId);
    if (!note) return sendJson(res, 404, { error: 'Note not found.' });
    const room = store.rooms.find((r) => r.id === note.roomId);
    if (!hasRoomAccess(room, session)) return sendJson(res, 403, { error: 'Room access required to download notes.' });

    const filePath = path.join(UPLOADS_DIR, path.basename(note.storedFileName || ''));
    if (!fs.existsSync(filePath)) {
      return sendJson(res, 404, { error: 'Uploaded note file missing on server.' });
    }
    const isPreview = parsedUrl && parsedUrl.searchParams.get('preview') === '1';
    const safeDownloadName = String(note.fileName || 'notes').replace(/[\r\n"\\;]/g, '_');
    return streamFile(
      res,
      filePath,
      200,
      {
        'Content-Type': note.mimeType || 'application/octet-stream',
        'Content-Disposition': `${isPreview ? 'inline' : 'attachment'}; filename="${safeDownloadName}"`,
        'Cache-Control': 'private, max-age=3600'
      },
      method === 'HEAD'
    );
  }

  const uploadServeMatch = pathname.match(/^\/api\/uploads\/([^/]+)$/);
  if ((method === 'GET' || method === 'HEAD') && uploadServeMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const safeName = path.basename(safeDecode(uploadServeMatch[1]));
    const filePath = path.join(UPLOADS_DIR, safeName);
    if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      res.writeHead(404);
      return res.end('Not found');
    }
    const ext = path.extname(filePath).toLowerCase();
    return streamFile(
      res,
      filePath,
      200,
      {
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
        'Cache-Control': 'private, max-age=3600'
      },
      method === 'HEAD'
    );
  }

  const roomTipsMatch = pathname.match(/^\/api\/rooms\/([^/]+)\/tips$/);
  if (req.method === 'POST' && roomTipsMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const roomId = safeDecode(roomTipsMatch[1]);
    const store = loadStore();
    const room = store.rooms.find((r) => r.id === roomId);
    if (!room) return sendJson(res, 404, { error: 'College room not found.' });
    if (!hasRoomAccess(room, session)) {
      return sendJson(res, 403, { error: 'Unlock this room first to post behaviour ideas.' });
    }

    const body = await readJsonBody(req);
    const category = String(body.category || '').trim();
    const strictness = String(body.strictness || '').trim();
    const course = String(body.course || '').trim();
    const context = String(body.context || '').trim();
    const goldenRule = String(body.goldenRule || '').trim();
    const notes = String(body.notes || '').trim();
    const authorRole = String(body.authorRole || 'Fresher').trim();

    if (course.length < 2 || goldenRule.length < 8 || notes.length < 15) {
      return sendJson(res, 400, { error: 'Please complete all required fields cleanly.' });
    }

    const newTip = {
      id: 'tip-' + Date.now() + '-' + crypto.randomInt(100, 999),
      roomId,
      category,
      course,
      context,
      authorName: session.user.name,
      authorEmail: session.user.email,
      authorRole,
      strictness,
      goldenRule,
      notes
    };

    store.tips.unshift(newTip);
    saveStore(store);

    return sendJson(res, 201, {
      tip: formatTipForUser(newTip, store, session.user.email)
    });
  }

  const tipUpvoteMatch = pathname.match(/^\/api\/tips\/([^/]+)\/upvote$/);
  if (req.method === 'POST' && tipUpvoteMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const tipId = safeDecode(tipUpvoteMatch[1]);
    const store = loadStore();
    const tip = store.tips.find((t) => t.id === tipId);
    if (!tip) return sendJson(res, 404, { error: 'Behaviour idea not found.' });
    const room = store.rooms.find((r) => r.id === tip.roomId);
    if (!hasRoomAccess(room, session)) return sendJson(res, 403, { error: 'Room access required.' });

    store.tipUpvotes[tipId] = store.tipUpvotes[tipId] || {};
    if (store.tipUpvotes[tipId][session.user.email]) {
      delete store.tipUpvotes[tipId][session.user.email];
    } else {
      store.tipUpvotes[tipId][session.user.email] = true;
    }
    saveStore(store);

    return sendJson(res, 200, { tip: formatTipForUser(tip, store, session.user.email) });
  }

  const tipReplyMatch = pathname.match(/^\/api\/tips\/([^/]+)\/replies$/);
  if (req.method === 'POST' && tipReplyMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const tipId = safeDecode(tipReplyMatch[1]);
    const store = loadStore();
    const tip = store.tips.find((t) => t.id === tipId);
    if (!tip) return sendJson(res, 404, { error: 'Behaviour idea not found.' });
    const room = store.rooms.find((r) => r.id === tip.roomId);
    if (!hasRoomAccess(room, session)) return sendJson(res, 403, { error: 'Room access required.' });

    const body = await readJsonBody(req);
    const text = String(body.text || '').trim();
    if (text.length < 2 || text.length > 240) {
      return sendJson(res, 400, { error: 'Reply must be 2–240 characters.' });
    }

    store.tipReplies[tipId] = store.tipReplies[tipId] || [];
    store.tipReplies[tipId].push({
      id: 'tr-' + Date.now(),
      author: session.user.name,
      authorEmail: session.user.email,
      role: String(body.role || 'Fresher').trim(),
      text,
      time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
    });
    saveStore(store);

    return sendJson(res, 201, { tip: formatTipForUser(tip, store, session.user.email) });
  }

  const roomMessagesMatch = pathname.match(/^\/api\/rooms\/([^/]+)\/messages$/);
  if (req.method === 'POST' && roomMessagesMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const roomId = safeDecode(roomMessagesMatch[1]);
    const store = loadStore();
    const room = store.rooms.find((r) => r.id === roomId);
    if (!room) return sendJson(res, 404, { error: 'College room not found.' });
    if (!hasRoomAccess(room, session)) {
      return sendJson(res, 403, { error: 'Unlock this room first to post messages.' });
    }

    const body = await readJsonBody(req);
    const text = String(body.text || '').trim();
    if (text.length < 3 || text.length > 400) {
      return sendJson(res, 400, { error: 'Message must be 3–400 characters.' });
    }

    const newMsg = {
      id: 'msg-' + Date.now() + '-' + crypto.randomInt(100, 999),
      roomId,
      author: session.user.name,
      authorEmail: session.user.email,
      role: String(body.role || 'Fresher').trim(),
      tag: String(body.tag || 'Fresher Question').trim(),
      text,
      time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
    };

    store.messages.unshift(newMsg);
    saveStore(store);

    return sendJson(res, 201, { message: formatMessageForUser(newMsg, store, session.user.email) });
  }

  const msgUpvoteMatch = pathname.match(/^\/api\/messages\/([^/]+)\/upvote$/);
  if (req.method === 'POST' && msgUpvoteMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const msgId = safeDecode(msgUpvoteMatch[1]);
    const store = loadStore();
    const msg = store.messages.find((m) => m.id === msgId);
    if (!msg) return sendJson(res, 404, { error: 'Message not found.' });
    const room = store.rooms.find((r) => r.id === msg.roomId);
    if (!hasRoomAccess(room, session)) return sendJson(res, 403, { error: 'Room access required.' });

    store.msgUpvotes[msgId] = store.msgUpvotes[msgId] || {};
    if (store.msgUpvotes[msgId][session.user.email]) {
      delete store.msgUpvotes[msgId][session.user.email];
    } else {
      store.msgUpvotes[msgId][session.user.email] = true;
    }
    saveStore(store);

    return sendJson(res, 200, { message: formatMessageForUser(msg, store, session.user.email) });
  }

  const msgReplyMatch = pathname.match(/^\/api\/messages\/([^/]+)\/replies$/);
  if (req.method === 'POST' && msgReplyMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const msgId = safeDecode(msgReplyMatch[1]);
    const store = loadStore();
    const msg = store.messages.find((m) => m.id === msgId);
    if (!msg) return sendJson(res, 404, { error: 'Message not found.' });
    const room = store.rooms.find((r) => r.id === msg.roomId);
    if (!hasRoomAccess(room, session)) return sendJson(res, 403, { error: 'Room access required.' });

    const body = await readJsonBody(req);
    const text = String(body.text || '').trim();
    if (text.length < 2 || text.length > 240) {
      return sendJson(res, 400, { error: 'Reply must be 2–240 characters.' });
    }

    store.msgReplies[msgId] = store.msgReplies[msgId] || [];
    store.msgReplies[msgId].push({
      id: 'mr-' + Date.now(),
      author: session.user.name,
      authorEmail: session.user.email,
      role: String(body.role || 'Fresher').trim(),
      text,
      time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
    });
    saveStore(store);

    return sendJson(res, 201, { message: formatMessageForUser(msg, store, session.user.email) });
  }

  /* -----------------------------------------------------------
   * Chats, Chat Invitations & Group Chats (Profile-Connected)
   * ----------------------------------------------------------- */
  if (req.method === 'GET' && pathname === '/api/chats') {
    const session = requireAuth(req, res);
    if (!session) return;
    const viewerEmail = String(session.user.email || '').toLowerCase();
    const siteHost = isSiteHostSession(session);
    const store = loadStore();

    const threads = (store.chatThreads || [])
      .filter((t) => Array.isArray(t.participantEmails) && t.participantEmails.includes(viewerEmail))
      .map((t) => formatChatThread(t, store, viewerEmail, siteHost))
      .sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')));

    const incomingInvites = (store.chatInvites || [])
      .filter((inv) => inv && inv.status === 'pending' && inv.toEmail === viewerEmail)
      .map((inv) => formatChatInvite(inv, store))
      .sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));

    const outgoingInvites = (store.chatInvites || [])
      .filter((inv) => inv && inv.status === 'pending' && inv.fromEmail === viewerEmail)
      .map((inv) => formatChatInvite(inv, store))
      .sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));

    const unreadMessages = threads.reduce((acc, t) => acc + (t.unreadCount || 0), 0);

    return sendJson(res, 200, {
      threads,
      incomingInvites,
      outgoingInvites,
      unreadMessages,
      pendingInviteCount: incomingInvites.length
    });
  }

  if (req.method === 'GET' && pathname === '/api/chats/users') {
    const session = requireAuth(req, res);
    if (!session) return;
    const viewerEmail = String(session.user.email || '').toLowerCase();
    const store = loadStore();

    const emailSet = new Set([
      ...Object.keys(store.accounts || {}),
      ...Object.keys(store.profiles || {})
    ]);
    const users = [];
    for (const em of emailSet) {
      const target = String(em || '').toLowerCase();
      if (!target || target === viewerEmail || store.blockedUsers[target]) continue;
      const acct = store.accounts[target] || {};
      const prof = ensureProfile(store, { email: target, sub: acct.sub || '', name: acct.name || target.split('@')[0] });
      const pub = sanitizePublicProfile(prof, store, target);
      pub.isSiteHost = isSiteHostEmail(target);
      pub.chatRelation = getDirectChatRelation(store, viewerEmail, target);
      users.push(pub);
    }
    users.sort((a, b) => String(a.displayName || '').localeCompare(String(b.displayName || '')));
    return sendJson(res, 200, { users });
  }

  if (req.method === 'POST' && pathname === '/api/chats/invites') {
    const session = requireAuth(req, res);
    if (!session) return;
    const viewerEmail = String(session.user.email || '').toLowerCase();
    const body = await readJsonBody(req);
    const store = loadStore();
    if (!requireSiteUnlocked(store, session, res)) return;

    const targetEmail = resolveUserEmailBySubOrEmail(store, body.targetSub || body.targetEmail || body.target);
    if (!targetEmail) {
      return sendJson(res, 404, { error: 'User profile not found.' });
    }
    if (targetEmail === viewerEmail) {
      return sendJson(res, 400, { error: 'You cannot send a chat invitation to yourself.' });
    }
    if (store.blockedUsers[targetEmail]) {
      return sendJson(res, 403, { error: 'This user account is unavailable.' });
    }

    const existingThread = findDirectThread(store, viewerEmail, targetEmail);
    if (existingThread) {
      return sendJson(res, 409, {
        error: 'You are already connected in chat with this user.',
        threadId: existingThread.id
      });
    }

    const incomingFromTarget = (store.chatInvites || []).find(
      (inv) => inv && inv.type === 'direct' && inv.status === 'pending' && inv.fromEmail === targetEmail && inv.toEmail === viewerEmail
    );
    if (incomingFromTarget) {
      return sendJson(res, 409, {
        error: 'This user already sent you a chat invitation. Accept their invitation to start chatting!',
        inviteId: incomingFromTarget.id
      });
    }

    const duplicateOutgoing = (store.chatInvites || []).find(
      (inv) => inv && inv.type === 'direct' && inv.status === 'pending' && inv.fromEmail === viewerEmail && inv.toEmail === targetEmail
    );
    if (duplicateOutgoing) {
      return sendJson(res, 409, { error: 'You already sent a pending chat invitation to this user.' });
    }

    const message = String(body.message || '').trim().slice(0, 160);
    const newInvite = {
      id: 'cinv-' + Date.now() + '-' + crypto.randomInt(100, 999),
      type: 'direct',
      fromEmail: viewerEmail,
      toEmail: targetEmail,
      groupId: '',
      message,
      status: 'pending',
      createdAt: new Date().toISOString(),
      respondedAt: ''
    };
    store.chatInvites.unshift(newInvite);
    saveStore(store);

    return sendJson(res, 201, { invite: formatChatInvite(newInvite, store) });
  }

  const chatInviteRespondMatch = pathname.match(/^\/api\/chats\/invites\/([^/]+)\/respond$/);
  if (req.method === 'POST' && chatInviteRespondMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const viewerEmail = String(session.user.email || '').toLowerCase();
    const siteHost = isSiteHostSession(session);
    const inviteId = safeDecode(chatInviteRespondMatch[1]);
    const body = await readJsonBody(req);
    const action = String(body.action || '').trim().toLowerCase();
    if (!['accept', 'reject', 'cancel'].includes(action)) {
      return sendJson(res, 400, { error: 'Action must be accept, reject, or cancel.' });
    }

    const store = loadStore();
    const invIdx = store.chatInvites.findIndex((inv) => inv && inv.id === inviteId);
    if (invIdx === -1) {
      return sendJson(res, 404, { error: 'Chat invitation not found.' });
    }
    const inv = store.chatInvites[invIdx];
    if (inv.status !== 'pending') {
      return sendJson(res, 400, { error: 'This invitation has already been handled.' });
    }

    if (action === 'cancel') {
      if (inv.fromEmail !== viewerEmail && !siteHost) {
        return sendJson(res, 403, { error: 'Only the sender can cancel an invitation.' });
      }
      store.chatInvites.splice(invIdx, 1);
      saveStore(store);
      return sendJson(res, 200, { ok: true });
    }

    if (inv.toEmail !== viewerEmail) {
      return sendJson(res, 403, { error: 'Only the invited recipient can accept or decline this invitation.' });
    }

    if (action === 'reject') {
      inv.status = 'rejected';
      inv.respondedAt = new Date().toISOString();
      saveStore(store);
      return sendJson(res, 200, { ok: true });
    }

    // Accept invitation -> enable direct chat or add member to group chat
    inv.status = 'accepted';
    inv.respondedAt = new Date().toISOString();

    let thread = null;
    if (inv.type === 'group' && inv.groupId) {
      thread = store.chatThreads.find((t) => t.id === inv.groupId && t.type === 'group');
      if (!thread) {
        return sendJson(res, 404, { error: 'The group chat no longer exists.' });
      }
      if (!thread.participantEmails.includes(viewerEmail)) {
        thread.participantEmails.push(viewerEmail);
      }
      thread.readBy = thread.readBy || {};
      thread.readBy[viewerEmail] = new Date().toISOString();
      thread.updatedAt = new Date().toISOString();
    } else {
      thread = findDirectThread(store, inv.fromEmail, inv.toEmail);
      if (!thread) {
        thread = {
          id: 'cthr-' + Date.now() + '-' + crypto.randomInt(100, 999),
          type: 'direct',
          name: '',
          description: '',
          avatarColor: AVATAR_PALETTE[0],
          avatarEmoji: '',
          creatorEmail: inv.fromEmail,
          participantEmails: [inv.fromEmail, inv.toEmail].sort(),
          readBy: {
            [inv.fromEmail]: new Date().toISOString(),
            [inv.toEmail]: new Date().toISOString()
          },
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        };
        store.chatThreads.unshift(thread);
      }
    }

    saveStore(store);
    return sendJson(res, 200, {
      ok: true,
      thread: formatChatThread(thread, store, viewerEmail, siteHost)
    });
  }

  // Create Group Chat (Creator joins immediately; invitees join after accepting invitation)
  if (req.method === 'POST' && pathname === '/api/chats/groups') {
    const session = requireAuth(req, res);
    if (!session) return;
    const viewerEmail = String(session.user.email || '').toLowerCase();
    const siteHost = isSiteHostSession(session);
    const body = await readJsonBody(req);
    const store = loadStore();
    if (!requireSiteUnlocked(store, session, res)) return;

    const name = String(body.name || '').trim().slice(0, 50);
    const description = String(body.description || '').trim().slice(0, 180);
    const avatarEmoji = String(body.avatarEmoji || '👥').trim().slice(0, 4) || '👥';
    const rawTargets = Array.isArray(body.invitees) ? body.invitees : [];

    if (name.length < 2) {
      return sendJson(res, 400, { error: 'Group name must be at least 2 characters.' });
    }

    const groupId = 'cgrp-' + Date.now() + '-' + crypto.randomInt(100, 999);
    const nowIso = new Date().toISOString();
    const groupThread = {
      id: groupId,
      type: 'group',
      name,
      description,
      avatarColor: AVATAR_PALETTE[Math.floor(Math.random() * AVATAR_PALETTE.length)],
      avatarEmoji,
      creatorEmail: viewerEmail,
      participantEmails: [viewerEmail],
      readBy: { [viewerEmail]: nowIso },
      createdAt: nowIso,
      updatedAt: nowIso
    };
    store.chatThreads.unshift(groupThread);

    const invitedTargets = new Set();
    let invitesSent = 0;
    for (const rawTarget of rawTargets) {
      const targetEmail = resolveUserEmailBySubOrEmail(store, rawTarget);
      if (!targetEmail || targetEmail === viewerEmail || store.blockedUsers[targetEmail] || invitedTargets.has(targetEmail)) {
        continue;
      }
      invitedTargets.add(targetEmail);
      store.chatInvites.unshift({
        id: 'cinv-' + Date.now() + '-' + crypto.randomInt(100, 999),
        type: 'group',
        fromEmail: viewerEmail,
        toEmail: targetEmail,
        groupId,
        message: `Invited you to join group "${name}"`,
        status: 'pending',
        createdAt: nowIso,
        respondedAt: ''
      });
      invitesSent++;
    }

    saveStore(store);
    return sendJson(res, 201, {
      thread: formatChatThread(groupThread, store, viewerEmail, siteHost),
      invitesSent
    });
  }

  const chatGroupSubMatch = pathname.match(/^\/api\/chats\/groups\/([^/]+)(\/invite|\/leave|\/remove)?$/);
  if (chatGroupSubMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const viewerEmail = String(session.user.email || '').toLowerCase();
    const siteHost = isSiteHostSession(session);
    const groupId = safeDecode(chatGroupSubMatch[1]);
    const subAction = chatGroupSubMatch[2] || '';
    const store = loadStore();
    const group = store.chatThreads.find((t) => t.id === groupId && t.type === 'group');
    if (!group) return sendJson(res, 404, { error: 'Group chat not found.' });

    if (!subAction && req.method === 'PUT') {
      if (group.creatorEmail !== viewerEmail && !siteHost) {
        return sendJson(res, 403, { error: 'Only the group creator or Site Host can edit group details.' });
      }
      const body = await readJsonBody(req);
      const nextName = body.name !== undefined ? String(body.name).trim().slice(0, 50) : group.name;
      const nextDesc = body.description !== undefined ? String(body.description).trim().slice(0, 180) : group.description;
      if (nextName.length < 2) {
        return sendJson(res, 400, { error: 'Group name must be at least 2 characters.' });
      }
      group.name = nextName;
      group.description = nextDesc;
      saveStore(store);
      return sendJson(res, 200, { thread: formatChatThread(group, store, viewerEmail, siteHost) });
    }

    if (subAction === '/invite' && req.method === 'POST') {
      if (!group.participantEmails.includes(viewerEmail) && !siteHost) {
        return sendJson(res, 403, { error: 'Only group members can invite users to this group.' });
      }
      const body = await readJsonBody(req);
      const targetEmail = resolveUserEmailBySubOrEmail(store, body.targetSub || body.targetEmail || body.target);
      if (!targetEmail) return sendJson(res, 404, { error: 'Target user not found.' });
      if (store.blockedUsers[targetEmail]) return sendJson(res, 403, { error: 'Target user is blocked.' });
      if (group.participantEmails.includes(targetEmail)) {
        return sendJson(res, 409, { error: 'This user is already a member of the group.' });
      }
      const alreadyPending = store.chatInvites.find(
        (inv) => inv && inv.type === 'group' && inv.groupId === groupId && inv.toEmail === targetEmail && inv.status === 'pending'
      );
      if (alreadyPending) {
        return sendJson(res, 409, { error: 'An invitation to this group is already pending for this user.' });
      }
      const inv = {
        id: 'cinv-' + Date.now() + '-' + crypto.randomInt(100, 999),
        type: 'group',
        fromEmail: viewerEmail,
        toEmail: targetEmail,
        groupId,
        message: `Invited you to join group "${group.name}"`,
        status: 'pending',
        createdAt: new Date().toISOString(),
        respondedAt: ''
      };
      store.chatInvites.unshift(inv);
      saveStore(store);
      return sendJson(res, 201, { invite: formatChatInvite(inv, store) });
    }

    if (subAction === '/leave' && req.method === 'POST') {
      if (group.creatorEmail === viewerEmail) {
        return sendJson(res, 400, { error: 'Group creator cannot leave; delete the group instead if needed.' });
      }
      group.participantEmails = group.participantEmails.filter((e) => e !== viewerEmail);
      saveStore(store);
      return sendJson(res, 200, { ok: true });
    }

    if (subAction === '/remove' && req.method === 'POST') {
      if (group.creatorEmail !== viewerEmail && !siteHost) {
        return sendJson(res, 403, { error: 'Only the group creator or Site Host can remove members.' });
      }
      const body = await readJsonBody(req);
      const targetEmail = resolveUserEmailBySubOrEmail(store, body.targetSub || body.targetEmail || body.email);
      if (!targetEmail || targetEmail === group.creatorEmail) {
        return sendJson(res, 400, { error: 'Cannot remove the group creator.' });
      }
      group.participantEmails = group.participantEmails.filter((e) => e !== targetEmail);
      saveStore(store);
      return sendJson(res, 200, { thread: formatChatThread(group, store, viewerEmail, siteHost) });
    }
  }

  const chatThreadMessagesMatch = pathname.match(/^\/api\/chats\/threads\/([^/]+)\/messages$/);
  if (chatThreadMessagesMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const viewerEmail = String(session.user.email || '').toLowerCase();
    const siteHost = isSiteHostSession(session);
    const threadId = safeDecode(chatThreadMessagesMatch[1]);
    const store = loadStore();
    const thread = store.chatThreads.find((t) => t.id === threadId);
    if (!thread) return sendJson(res, 404, { error: 'Chat thread not found.' });

    const isParticipant = Array.isArray(thread.participantEmails) && thread.participantEmails.includes(viewerEmail);
    if (!isParticipant) {
      return sendJson(res, 403, { error: 'Chat invitation must be accepted before viewing or sending messages here.' });
    }

    if (req.method === 'GET') {
      thread.readBy = thread.readBy || {};
      thread.readBy[viewerEmail] = new Date().toISOString();
      saveStore(store);
      const messages = (store.chatMessages || [])
        .filter((m) => m.threadId === threadId)
        .map((m) => formatChatMessage(m, store, viewerEmail, siteHost));
      return sendJson(res, 200, {
        thread: formatChatThread(thread, store, viewerEmail, siteHost),
        messages
      });
    }

    if (req.method === 'POST') {
      if (!requireSiteUnlocked(store, session, res)) return;
      const body = await readJsonBody(req);
      const text = String(body.text || '').trim();
      if (text.length < 1 || text.length > 1000) {
        return sendJson(res, 400, { error: 'Message must be 1–1000 characters.' });
      }
      const nowIso = new Date().toISOString();
      const newMsg = {
        id: 'cmsg-' + Date.now() + '-' + crypto.randomInt(100, 999),
        threadId,
        senderEmail: viewerEmail,
        senderName: session.user.name,
        text,
        time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
        createdAt: nowIso
      };
      store.chatMessages.push(newMsg);
      thread.updatedAt = nowIso;
      thread.readBy = thread.readBy || {};
      thread.readBy[viewerEmail] = nowIso;
      saveStore(store);
      return sendJson(res, 201, {
        message: formatChatMessage(newMsg, store, viewerEmail, siteHost)
      });
    }
  }

  const chatThreadSingleMatch = pathname.match(/^\/api\/chats\/threads\/([^/]+)$/);
  if (req.method === 'DELETE' && chatThreadSingleMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const viewerEmail = String(session.user.email || '').toLowerCase();
    const siteHost = isSiteHostSession(session);
    const threadId = safeDecode(chatThreadSingleMatch[1]);
    const store = loadStore();
    const idx = store.chatThreads.findIndex((t) => t.id === threadId);
    if (idx === -1) return sendJson(res, 404, { error: 'Chat thread not found.' });
    const thread = store.chatThreads[idx];
    const isParticipant = Array.isArray(thread.participantEmails) && thread.participantEmails.includes(viewerEmail);
    if (!siteHost) {
      if (thread.type === 'group' && thread.creatorEmail !== viewerEmail) {
        return sendJson(res, 403, { error: 'Only the group creator or Site Host can delete a group chat.' });
      }
      if (thread.type === 'direct' && !isParticipant) {
        return sendJson(res, 403, { error: 'Not authorized to remove this chat.' });
      }
    }
    store.chatThreads.splice(idx, 1);
    store.chatMessages = store.chatMessages.filter((m) => m.threadId !== threadId);
    if (thread.type === 'group') {
      store.chatInvites = store.chatInvites.filter((inv) => inv.groupId !== threadId);
    } else if (thread.type === 'direct') {
      const pair = new Set(thread.participantEmails || []);
      store.chatInvites = store.chatInvites.filter(
        (inv) => !(inv.type === 'direct' && pair.has(inv.fromEmail) && pair.has(inv.toEmail))
      );
    }
    saveStore(store);
    return sendJson(res, 200, { ok: true });
  }

  const chatMessageSingleMatch = pathname.match(/^\/api\/chats\/messages\/([^/]+)$/);
  if (req.method === 'DELETE' && chatMessageSingleMatch) {
    const session = requireAuth(req, res);
    if (!session) return;
    const viewerEmail = String(session.user.email || '').toLowerCase();
    const siteHost = isSiteHostSession(session);
    const msgId = safeDecode(chatMessageSingleMatch[1]);
    const store = loadStore();
    const idx = store.chatMessages.findIndex((m) => m.id === msgId);
    if (idx === -1) return sendJson(res, 404, { error: 'Chat message not found.' });
    if (!siteHost && store.chatMessages[idx].senderEmail !== viewerEmail) {
      return sendJson(res, 403, { error: 'Only the sender or Site Host can delete this message.' });
    }
    store.chatMessages.splice(idx, 1);
    saveStore(store);
    return sendJson(res, 200, { ok: true });
  }

  return sendJson(res, 404, { error: 'API route not found.' });
}

/* -----------------------------------------------------------
 * Static Asset Server (never serves data/ or server files)
 * ----------------------------------------------------------- */
const BLOCKED_STATIC_FILES = new Set([
  'server.js',
  'config.json',
  'package.json',
  'package-lock.json',
  'vercel.json',
  'render.yaml',
  'Procfile'
]);

function serveStatic(req, res, pathname) {
  const method = (req.method || 'GET').toUpperCase();
  if (method !== 'GET' && method !== 'HEAD') {
    res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end('Method not allowed');
  }

  const rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
  const segments = rel.split('/').filter(Boolean);
  if (
    rel.startsWith('data') ||
    rel.startsWith('api') ||
    BLOCKED_STATIC_FILES.has(rel) ||
    segments.some((s) => s.startsWith('.'))
  ) {
    res.writeHead(404);
    return res.end('Not found');
  }

  const candidate = path.resolve(ROOT, rel);
  const insideRoot = candidate === ROOT || candidate.startsWith(ROOT + path.sep);
  const filePath = insideRoot && fs.existsSync(candidate) && !fs.statSync(candidate).isDirectory()
    ? candidate
    : path.join(ROOT, 'index.html');

  const ext = path.extname(filePath).toLowerCase();
  const headers = { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' };
  if (ext === '.html') {
    headers['Cache-Control'] = 'no-store';
  }
  return streamFile(res, filePath, 200, headers, method === 'HEAD');
}

async function requestHandler(req, res) {
  let parsedUrl;
  try {
    const rawUrl = req.url || '/';
    const safeUrl = rawUrl.startsWith('//') ? '/' + rawUrl.replace(/^\/+/, '') : rawUrl;
    parsedUrl = new URL(safeUrl, 'http://localhost');
    const utRewritePath = parsedUrl.searchParams.get('__utpath');
    if (utRewritePath !== null) {
      parsedUrl.searchParams.delete('__utpath');
      const qs = parsedUrl.searchParams.toString();
      const normalizedPath = utRewritePath.startsWith('/') ? utRewritePath : ('/' + utRewritePath);
      parsedUrl = new URL(normalizedPath + (qs ? '?' + qs : ''), 'http://localhost');
    }
  } catch {
    return sendJson(res, 400, { error: 'Invalid request URL.' });
  }

  const pathname = parsedUrl.pathname.replace(/\/+$/, '') || '/';

  if (pathname.startsWith('/api/')) {
    try {
      await handleApi(req, res, pathname, parsedUrl);
    } catch (err) {
      if (!res.headersSent) {
        sendJson(res, err.statusCode || 500, { error: err.message || 'Internal server error.' });
      } else if (!res.writableEnded) {
        res.end();
      }
    }
    return;
  }

  serveStatic(req, res, pathname);
}

if (require.main === module) {
  const cfg = loadConfig();
  ensureStorage();
  const server = http.createServer(requestHandler);

  server.on('error', (err) => {
    if (err.code === 'EADDRINUSE' && !process.env.PORT) {
      console.warn(`Port ${cfg.port} is already in use. Starting on an available port instead...`);
      server.listen(0, cfg.host);
    } else {
      console.error(err);
      process.exit(1);
    }
  });

  server.on('listening', () => {
    const addr = server.address();
    const displayHost = cfg.host === '0.0.0.0' ? 'localhost' : cfg.host;
    console.log(`Serving ${ROOT} at http://${displayHost}:${addr.port}`);
  });

  server.listen(cfg.port, cfg.host);
}

module.exports = requestHandler;
