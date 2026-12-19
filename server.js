// Catalyst 2026 Idea submission server.
// Zero external dependencies: Node >= 22.5 (node:sqlite, node:crypto, node:http).
// Security model:
//  - No third-party packages (no supply chain surface)
//  - Strict CSP, no inline scripts/styles, all user data rendered via textContent
//  - Prepared statements only (no SQL injection)
//  - Admin password stored as scrypt hash; random server-side sessions (hashed in DB)
//  - SameSite=Strict HttpOnly cookie + CSRF header on admin mutations
//  - Origin / Sec-Fetch-Site checks on all state-changing requests
//  - Server-side validation + whitelist for niches; body size limits; rate limiting
//  - Static file serving from a fixed whitelist (no path traversal)

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(__dirname, 'public');
const DATA_DIR = path.join(__dirname, 'data');
const DB_PATH = process.env.DB_PATH || path.join(DATA_DIR, 'niches.db');

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '127.0.0.1';
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const SECURE_COOKIES = process.env.SECURE_COOKIES === '1';
// Optional exact public origin, e.g. https://catalyst-niches.up.railway.app.
// Useful when a platform's proxy rewrites the Host header. Must have no path/trailing slash.
const PUBLIC_ORIGIN = (() => {
  const raw = (process.env.PUBLIC_ORIGIN || '').trim().replace(/\/+$/, '');
  if (!raw) return null;
  if (!/^https?:\/\/[a-zA-Z0-9.\-:\[\]]+$/.test(raw)) {
    console.error('PUBLIC_ORIGIN must be an origin like https://niches.example.com (no path).');
    process.exit(1);
  }
  return raw;
})();
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;

const COOKIE_NAME = 'catalyst_admin';

const TRACKS = {
  1: 'AI for Business and Industry',
  2: 'AI Agents and Workflow Automation',
  3: 'AI for Education and Everyday Life',
};

// Single source of truth for niches. Must match Catalyst_2026_Niche_Guide.pdf.
const NICHES = [
  { code: '1A', title: 'Local retail & shops', track: 1 },
  { code: '1B', title: 'Agriculture & food supply', track: 1 },
  { code: '1C', title: 'Health clinics & pharmacies', track: 1 },
  { code: '1D', title: 'Tourism, hospitality & events', track: 1 },
  { code: '2A', title: 'WhatsApp & chat agents for small businesses', track: 2 },
  { code: '2B', title: 'Back-office workflow agents', track: 2 },
  { code: '2C', title: 'Research & decision assistants', track: 2 },
  { code: '2D', title: 'Civic & government service guides', track: 2 },
  { code: '3A', title: 'AI tutor for Nepali students', track: 3 },
  { code: '3B', title: 'Nepali language & accessibility', track: 3 },
  { code: '3C', title: 'Daily life & local utilities', track: 3 },
  { code: '3D', title: 'Student money & wellbeing', track: 3 },
  { code: 'M', title: 'AI Marketing', track: null, anyTrack: true },
];
const NICHE_BY_CODE = new Map(NICHES.map((n) => [n.code, n]));

// ---------- Database ----------
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new DatabaseSync(DB_PATH);
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS teams (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    team_name TEXT NOT NULL,
    team_name_norm TEXT NOT NULL UNIQUE,
    track INTEGER NOT NULL CHECK (track IN (1, 2, 3)),
    niche TEXT NOT NULL,
    idea_title TEXT NOT NULL,
    idea_description TEXT NOT NULL,
    created_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS members (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    pos INTEGER NOT NULL CHECK (pos BETWEEN 0 AND 3)
  );
  CREATE INDEX IF NOT EXISTS idx_members_team ON members(team_id, pos);
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    csrf TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );
`);

const stmt = {
  insertTeam: db.prepare('INSERT INTO teams (team_name, team_name_norm, track, niche, idea_title, idea_description, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'),
  insertMember: db.prepare('INSERT INTO members (team_id, name, pos) VALUES (?, ?, ?)'),
  findTeamByNorm: db.prepare('SELECT id FROM teams WHERE team_name_norm = ?'),
  listTeams: db.prepare('SELECT id, team_name, track, niche, idea_title, idea_description, created_at FROM teams ORDER BY created_at DESC, id DESC'),
  listMembers: db.prepare('SELECT team_id, name FROM members ORDER BY team_id, pos'),
  getTeam: db.prepare('SELECT id FROM teams WHERE id = ?'),
  deleteMembers: db.prepare('DELETE FROM members WHERE team_id = ?'),
  deleteTeam: db.prepare('DELETE FROM teams WHERE id = ?'),
  metaGet: db.prepare('SELECT value FROM meta WHERE key = ?'),
  metaSet: db.prepare('INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'),
  insertSession: db.prepare('INSERT INTO sessions (token_hash, csrf, created_at, expires_at) VALUES (?, ?, ?, ?)'),
  getSession: db.prepare('SELECT token_hash, csrf, expires_at FROM sessions WHERE token_hash = ?'),
  deleteSession: db.prepare('DELETE FROM sessions WHERE token_hash = ?'),
  purgeSessions: db.prepare('DELETE FROM sessions WHERE expires_at <= ?'),
};

// ---------- Admin password ----------
function hashPassword(password, saltHex) {
  const salt = saltHex ? Buffer.from(saltHex, 'hex') : crypto.randomBytes(16);
  const derived = crypto.scryptSync(password, salt, 64);
  return `${salt.toString('hex')}:${derived.toString('hex')}`;
}
function verifyPassword(password, stored) {
  const parts = String(stored || '').split(':');
  if (parts.length !== 2) return false;
  const salt = Buffer.from(parts[0], 'hex');
  const expected = Buffer.from(parts[1], 'hex');
  if (expected.length !== 64) return false;
  let derived;
  try {
    derived = crypto.scryptSync(password, salt, 64);
  } catch {
    return false;
  }
  return crypto.timingSafeEqual(expected, derived);
}

let adminPasswordHash;
{
  const envPw = process.env.ADMIN_PASSWORD;
  const row = stmt.metaGet.get('admin_hash');
  if (envPw && envPw.length > 0) {
    if (envPw.length < 10) {
      console.error('ADMIN_PASSWORD must be at least 10 characters.');
      process.exit(1);
    }
    adminPasswordHash = hashPassword(envPw);
    stmt.metaSet.run('admin_hash', adminPasswordHash);
  } else if (row && row.value) {
    adminPasswordHash = row.value;
  } else {
    // First boot without ADMIN_PASSWORD: generate one, store only its hash, print once.
    const generated = crypto.randomBytes(12).toString('base64url');
    adminPasswordHash = hashPassword(generated);
    stmt.metaSet.run('admin_hash', adminPasswordHash);
    console.log('\n  Generated admin password (shown once, save it now): ' + generated + '\n');
  }
  stmt.purgeSessions.run(Date.now());
}

// ---------- Rate limiting (in-memory) ----------
const rateBuckets = new Map(); // key -> { count, resetAt }
function rateLimit(key, max, windowMs) {
  const now = Date.now();
  let b = rateBuckets.get(key);
  if (!b || b.resetAt <= now) {
    b = { count: 0, resetAt: now + windowMs };
    rateBuckets.set(key, b);
  }
  b.count += 1;
  return b.count <= max;
}
function clearRate(key) {
  rateBuckets.delete(key);
}
setInterval(() => {
  const now = Date.now();
  for (const [k, b] of rateBuckets) if (b.resetAt <= now) rateBuckets.delete(k);
}, 60_000).unref();

function clientIp(req) {
  if (TRUST_PROXY) {
    const xff = req.headers['x-forwarded-for'];
    if (typeof xff === 'string' && xff.length > 0) {
      const first = xff.split(',')[0].trim();
      if (first.length > 0 && first.length < 64) return first;
    }
  }
  return req.socket.remoteAddress || 'unknown';
}

// ---------- HTTP helpers ----------
const SECURITY_HEADERS = {
  'Content-Security-Policy':
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Cache-Control': 'no-store',
};
if (SECURE_COOKIES) {
  SECURITY_HEADERS['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
}

function setSecurityHeaders(res) {
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) res.setHeader(k, v);
}

function sendJson(res, status, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

function sendHtmlError(res, status, message) {
  const body = `<!doctype html><meta charset="utf-8"><title>${status}</title><p>${message}</p>`;
  res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(body);
}

const MAX_BODY = 128 * 1024;
// Idea submission closes after the Phase 1 window. Flip to true to reopen.
const SUBMISSIONS_OPEN = false;
function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const ct = String(req.headers['content-type'] || '').toLowerCase();
    if (!ct.startsWith('application/json')) {
      const e = new Error('Unsupported content type.');
      e.status = 415;
      return reject(e);
    }
    let size = 0;
    const chunks = [];
    let done = false;
    req.on('data', (chunk) => {
      if (done) return;
      size += chunk.length;
      if (size > MAX_BODY) {
        done = true;
        chunks.length = 0;
        const e = new Error('Request too large.');
        e.status = 413;
        reject(e);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (done) return;
      done = true;
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
          const e = new Error('Invalid JSON body.');
          e.status = 400;
          return reject(e);
        }
        resolve(parsed);
      } catch {
        const e = new Error('Invalid JSON body.');
        e.status = 400;
        reject(e);
      }
    });
    req.on('error', () => {
      if (done) return;
      done = true;
      const e = new Error('Request failed.');
      e.status = 400;
      reject(e);
    });
  });
}

function expectedOrigin(req) {
  const proto = TRUST_PROXY && req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http';
  const host = req.headers.host;
  if (PUBLIC_ORIGIN) {
    // When the public origin is pinned, also make sure the request arrived for that host
    // (reverse proxies forward the public Host; internal/localhost probes still can't POST cross-origin).
    return PUBLIC_ORIGIN;
  }
  if (typeof host !== 'string' || !/^[a-zA-Z0-9.\-:\[\]]+$/.test(host)) return null;
  return `${proto}://${host}`;
}

// Blocks cross-site browser requests (CSRF defence in depth). Non-browser clients
// without Origin/Sec-Fetch-Site still go through rate limits and auth.
function sameOriginRequest(req) {
  const sfs = req.headers['sec-fetch-site'];
  if (typeof sfs === 'string' && sfs !== 'same-origin' && sfs !== 'none') return false;
  const origin = req.headers.origin;
  if (typeof origin === 'string') {
    const exp = expectedOrigin(req);
    if (!exp || origin !== exp) return false;
  }
  return true;
}

function parseCookies(req) {
  const header = req.headers.cookie;
  const out = Object.create(null);
  if (typeof header !== 'string') return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k && !(k in out)) out[k] = v;
  }
  return out;
}

function sha256Hex(s) {
  return crypto.createHash('sha256').update(s).digest('hex');
}

function getSession(req) {
  const token = parseCookies(req)[COOKIE_NAME];
  if (!token || token.length < 20 || token.length > 200) return null;
  const row = stmt.getSession.get(sha256Hex(token));
  if (!row) return null;
  if (row.expires_at <= Date.now()) {
    stmt.deleteSession.run(row.token_hash);
    return null;
  }
  return row;
}

function sessionCookie(token, maxAgeSec) {
  const parts = [
    `${COOKIE_NAME}=${token}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Strict',
    `Max-Age=${maxAgeSec}`,
  ];
  if (SECURE_COOKIES) parts.push('Secure');
  return parts.join('; ');
}

// ---------- Validation ----------
// Control chars, line separators, and bidi/invisible formatting characters
// (prevents visual spoofing of team and member names in the admin table).
const CONTROL_RE = /[\u0000-\u001F\u007F-\u009F\u00AD\u200B-\u200F\u2028-\u202E\u2060-\u2069\uFEFF]/;

function cleanName(raw, { min = 2, max = 60 } = {}) {
  if (typeof raw !== 'string') return null;
  const collapsed = raw.normalize('NFC').replace(/[ \t]+/g, ' ').trim();
  if (collapsed.length < min || collapsed.length > max) return null;
  if (CONTROL_RE.test(collapsed)) return null;
  // Count characters (code points), not UTF-16 units.
  const len = [...collapsed].length;
  if (len < min || len > max) return null;
  return collapsed;
}

function normKey(name) {
  return name.normalize('NFKC').toLowerCase().replace(/\s+/g, ' ').trim();
}

// Multiline text (idea descriptions): allow newlines and tabs, reject other control
// and bidi/invisible characters, collapse excessive blank space.
const MULTILINE_CONTROL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u00AD\u200B-\u200F\u2028-\u202E\u2060-\u2069\uFEFF]/;
function cleanMultiline(raw, { min = 20, max = 10000 } = {}) {
  if (typeof raw !== 'string') return null;
  const normalized = raw
    .normalize('NFC')
    .replace(/\r\n?/g, '\n')
    .replace(/[ \t]+/g, ' ')
    .replace(/ *\n */g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
  if (MULTILINE_CONTROL_RE.test(normalized)) return null;
  const len = [...normalized].length;
  if (len < min || len > max) return null;
  return normalized;
}

function validateSubmission(body) {
  const errors = [];
  const teamName = cleanName(body.teamName, { min: 2, max: 60 });
  if (!teamName) errors.push('Team name must be 2 to 60 characters.');

  let members = [];
  if (!Array.isArray(body.members)) {
    errors.push('Team members must be a list of 2 to 4 names.');
  } else {
    const rawList = body.members;
    if (rawList.length < 2 || rawList.length > 4) {
      errors.push('Teams must list 2 to 4 members.');
    } else {
      for (const raw of rawList) {
        const name = cleanName(raw, { min: 2, max: 60 });
        if (!name) {
          errors.push('Each member name must be 2 to 60 characters.');
          break;
        }
        members.push(name);
      }
      // Reject "Member 1, Member 2, Member 3, [empty string]" style holes
      if (rawList.some((m) => typeof m !== 'string' || m.trim() === '')) {
        if (!errors.length) errors.push('Team members must be a list of 2 to 4 names.');
      }
    }
    if (members.length >= 2) {
      const seen = new Set();
      for (const m of members) {
        const k = normKey(m);
        if (seen.has(k)) {
          errors.push('Each member must have a different name.');
          break;
        }
        seen.add(k);
      }
    }
  }

  const nicheCode = typeof body.niche === 'string' ? body.niche : '';
  const niche = NICHE_BY_CODE.get(nicheCode);
  if (!niche) errors.push('Choose a valid niche.');

  let track = null;
  if (niche) {
    if (niche.track) {
      track = niche.track;
    } else {
      const t = Number(body.track);
      if (!Number.isInteger(t) || !TRACKS[t]) {
        errors.push('For the AI Marketing niche, choose which track you are building under.');
      } else {
        track = t;
      }
    }
  }

  const ideaTitle = cleanName(body.ideaTitle, { min: 3, max: 100 });
  if (!ideaTitle) errors.push('Idea title must be 3 to 100 characters.');

  const ideaDescription = cleanMultiline(body.ideaDescription, { min: 20, max: 10000 });
  if (!ideaDescription) errors.push('Idea description must be 20 to 10000 characters.');

  if (errors.length) return { ok: false, errors };
  return { ok: true, value: { teamName, members, niche, track, ideaTitle, ideaDescription } };
}

function csvCell(value) {
  let s = String(value ?? '');
  // Neutralise spreadsheet formula injection.
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return '"' + s.replace(/"/g, '""') + '"';
}

// ---------- Static files ----------
const STATIC = new Map([
  ['/', { file: 'index.html', type: 'text/html; charset=utf-8' }],
  ['/index.html', { file: 'index.html', type: 'text/html; charset=utf-8' }],
  ['/admin', { file: 'admin.html', type: 'text/html; charset=utf-8' }],
  ['/admin.html', { file: 'admin.html', type: 'text/html; charset=utf-8' }],
  ['/style.css', { file: 'style.css', type: 'text/css; charset=utf-8' }],
  ['/app.js', { file: 'app.js', type: 'text/javascript; charset=utf-8' }],
  ['/admin.js', { file: 'admin.js', type: 'text/javascript; charset=utf-8' }],
]);

async function serveStatic(req, res, pathname) {
  const entry = STATIC.get(pathname);
  if (!entry) return false;
  try {
    const buf = await fs.promises.readFile(path.join(PUBLIC_DIR, entry.file));
    res.writeHead(200, {
      'Content-Type': entry.type,
      'Content-Length': buf.length,
      'Cache-Control': 'no-cache',
    });
    res.end(buf);
  } catch {
    sendHtmlError(res, 500, 'File missing.');
  }
  return true;
}

// ---------- Route handlers ----------
async function handleSubmit(req, res) {
  if (!SUBMISSIONS_OPEN) return sendJson(res, 403, { error: 'Idea submissions are closed.' });
  if (!sameOriginRequest(req)) return sendJson(res, 403, { error: 'Cross-site request blocked.' });
  const ip = clientIp(req);
  // Generous per-IP limit: teams on the same venue WiFi share an IP.
  if (!rateLimit(`submit:${ip}`, 200, 10 * 60 * 1000)) {
    return sendJson(res, 429, { error: 'Too many submissions from this network. Wait a few minutes or ask an organiser.' });
  }
  const body = await readJsonBody(req);
  const result = validateSubmission(body);
  if (!result.ok) return sendJson(res, 400, { error: result.errors[0], errors: result.errors });
  const { teamName, members, niche, track, ideaTitle, ideaDescription } = result.value;
  const norm = normKey(teamName);

  if (stmt.findTeamByNorm.get(norm)) {
    return sendJson(res, 409, { error: 'This team name has already been submitted. If it is a mistake, ask an organiser to remove it.' });
  }

  const createdAt = new Date().toISOString();
  let teamId;
  try {
    db.exec('BEGIN IMMEDIATE');
    const info = stmt.insertTeam.run(teamName, norm, track, niche.code, ideaTitle, ideaDescription, createdAt);
    teamId = Number(info.lastInsertRowid);
    members.forEach((name, i) => stmt.insertMember.run(teamId, name, i));
    db.exec('COMMIT');
  } catch (err) {
    try { db.exec('ROLLBACK'); } catch { /* ignore */ }
    const msg = String(err && err.message);
    if (/UNIQUE/i.test(msg)) {
      return sendJson(res, 409, { error: 'This team name has already been submitted. If it is a mistake, ask an organiser to remove it.' });
    }
    console.error('submit error:', err);
    return sendJson(res, 500, { error: 'Could not save. Try again.' });
  }

  return sendJson(res, 201, {
    ok: true,
    team: {
      teamName,
      members,
      track,
      trackTitle: TRACKS[track],
      niche: niche.code,
      nicheTitle: niche.title,
      ideaTitle,
      ideaDescription,
      createdAt,
    },
  });
}

async function handleLogin(req, res) {
  if (!sameOriginRequest(req)) return sendJson(res, 403, { error: 'Cross-site request blocked.' });
  const ip = clientIp(req);
  if (!rateLimit(`login:${ip}`, 5, 15 * 60 * 1000)) {
    return sendJson(res, 429, { error: 'Too many attempts. Try again in 15 minutes.' });
  }
  const body = await readJsonBody(req);
  const password = typeof body.password === 'string' ? body.password : '';
  if (password.length === 0 || password.length > 200 || !verifyPassword(password, adminPasswordHash)) {
    return sendJson(res, 401, { error: 'Wrong password.' });
  }
  clearRate(`login:${ip}`);
  const token = crypto.randomBytes(32).toString('base64url');
  const csrf = crypto.randomBytes(32).toString('base64url');
  const now = Date.now();
  stmt.purgeSessions.run(now);
  stmt.insertSession.run(sha256Hex(token), csrf, now, now + SESSION_TTL_MS);
  return sendJson(res, 200, { ok: true, csrf }, {
    'Set-Cookie': sessionCookie(token, SESSION_TTL_MS / 1000),
  });
}

async function handleAdminSession(req, res) {
  const session = getSession(req);
  if (!session) return sendJson(res, 200, { authenticated: false });
  return sendJson(res, 200, { authenticated: true, csrf: session.csrf });
}

async function handleLogout(req, res) {
  if (!sameOriginRequest(req)) return sendJson(res, 403, { error: 'Cross-site request blocked.' });
  const token = parseCookies(req)[COOKIE_NAME];
  if (token) {
    const row = stmt.getSession.get(sha256Hex(token));
    if (row) {
      const headerCsrf = req.headers['x-csrf-token'];
      if (typeof headerCsrf !== 'string' || headerCsrf.length !== row.csrf.length ||
          !crypto.timingSafeEqual(Buffer.from(headerCsrf), Buffer.from(row.csrf))) {
        return sendJson(res, 403, { error: 'Invalid session token.' });
      }
      stmt.deleteSession.run(row.token_hash);
    }
  }
  return sendJson(res, 200, { ok: true }, { 'Set-Cookie': sessionCookie('', 0) });
}

async function handleListSubmissions(req, res) {
  const session = getSession(req);
  if (!session) return sendJson(res, 401, { error: 'Login required.' });
  const teams = stmt.listTeams.all().map((t) => ({
    id: t.id,
    teamName: t.team_name,
    track: t.track,
    trackTitle: TRACKS[t.track],
    niche: t.niche,
    nicheTitle: NICHE_BY_CODE.get(t.niche)?.title || t.niche,
    ideaTitle: t.idea_title || '',
    ideaDescription: t.idea_description || '',
    createdAt: t.created_at,
    members: [],
  }));
  const byId = new Map(teams.map((t) => [t.id, t]));
  for (const m of stmt.listMembers.all()) {
    byId.get(m.team_id)?.members.push(m.name);
  }
  return sendJson(res, 200, { teams });
}

async function handleDeleteSubmission(req, res, idRaw) {
  if (!sameOriginRequest(req)) return sendJson(res, 403, { error: 'Cross-site request blocked.' });
  const session = getSession(req);
  if (!session) return sendJson(res, 401, { error: 'Login required.' });
  const headerCsrf = req.headers['x-csrf-token'];
  if (typeof headerCsrf !== 'string' || headerCsrf.length !== session.csrf.length ||
      !crypto.timingSafeEqual(Buffer.from(headerCsrf), Buffer.from(session.csrf))) {
    return sendJson(res, 403, { error: 'Invalid session token.' });
  }
  if (!/^[1-9][0-9]{0,9}$/.test(idRaw)) return sendJson(res, 400, { error: 'Invalid team id.' });
  const id = Number(idRaw);
  if (!stmt.getTeam.get(id)) return sendJson(res, 404, { error: 'Team not found.' });
  try {
    db.exec('BEGIN IMMEDIATE');
    stmt.deleteMembers.run(id);
    stmt.deleteTeam.run(id);
    db.exec('COMMIT');
  } catch (err) {
    try { db.exec('ROLLBACK'); } catch { /* ignore */ }
    console.error('delete error:', err);
    return sendJson(res, 500, { error: 'Could not delete.' });
  }
  return sendJson(res, 200, { ok: true });
}

async function handleExportCsv(req, res) {
  const session = getSession(req);
  if (!session) return sendJson(res, 401, { error: 'Login required.' });
  const teams = stmt.listTeams.all().reverse(); // chronological
  const byTeam = new Map();
  for (const m of stmt.listMembers.all()) {
    if (!byTeam.has(m.team_id)) byTeam.set(m.team_id, []);
    byTeam.get(m.team_id).push(m.name);
  }
  const rows = [
    ['Team Name', 'Member 1', 'Member 2', 'Member 3', 'Member 4', 'Track', 'Niche Code', 'Niche', 'Idea Title', 'Idea Description', 'Submitted At (UTC)'],
  ];
  for (const t of teams) {
    const ms = byTeam.get(t.id) || [];
    rows.push([
      t.team_name, ms[0] || '', ms[1] || '', ms[2] || '', ms[3] || '',
      TRACKS[t.track], t.niche, NICHE_BY_CODE.get(t.niche)?.title || t.niche,
      t.idea_title || '', t.idea_description || '', t.created_at,
    ]);
  }
  const csv = '\uFEFF' + rows.map((r) => r.map(csvCell).join(',')).join('\r\n') + '\r\n';
  const date = new Date().toISOString().slice(0, 10);
  res.writeHead(200, {
    'Content-Type': 'text/csv; charset=utf-8',
    'Content-Disposition': `attachment; filename="catalyst-2026-niches-${date}.csv"`,
    'Content-Length': Buffer.byteLength(csv),
  });
  res.end(csv);
}

// ---------- Router ----------
const server = http.createServer(async (req, res) => {
  setSecurityHeaders(res);
  let url;
  try {
    url = new URL(req.url, 'http://localhost');
  } catch {
    return sendJson(res, 400, { error: 'Bad request.' });
  }
  const pathname = url.pathname;
  const method = req.method || 'GET';

  try {
    // API
    if (pathname === '/api/niches') {
      if (method !== 'GET') return sendJson(res, 405, { error: 'Method not allowed.' });
      return sendJson(res, 200, { tracks: TRACKS, niches: NICHES, submissionsOpen: SUBMISSIONS_OPEN });
    }
    if (pathname === '/api/submissions') {
      if (method !== 'POST') return sendJson(res, 405, { error: 'Method not allowed.' });
      return await handleSubmit(req, res);
    }
    if (pathname === '/api/admin/login') {
      if (method !== 'POST') return sendJson(res, 405, { error: 'Method not allowed.' });
      return await handleLogin(req, res);
    }
    if (pathname === '/api/admin/logout') {
      if (method !== 'POST') return sendJson(res, 405, { error: 'Method not allowed.' });
      return await handleLogout(req, res);
    }
    if (pathname === '/api/admin/session') {
      if (method !== 'GET') return sendJson(res, 405, { error: 'Method not allowed.' });
      return await handleAdminSession(req, res);
    }
    if (pathname === '/api/admin/submissions') {
      if (method !== 'GET') return sendJson(res, 405, { error: 'Method not allowed.' });
      return await handleListSubmissions(req, res);
    }
    const delMatch = /^\/api\/admin\/submissions\/([^/]+)$/.exec(pathname);
    if (delMatch) {
      if (method !== 'DELETE') return sendJson(res, 405, { error: 'Method not allowed.' });
      return await handleDeleteSubmission(req, res, delMatch[1]);
    }
    if (pathname === '/api/admin/export.csv') {
      if (method !== 'GET') return sendJson(res, 405, { error: 'Method not allowed.' });
      return await handleExportCsv(req, res);
    }
    if (pathname.startsWith('/api/')) {
      return sendJson(res, 404, { error: 'Not found.' });
    }

    // Static
    if (method === 'GET' || method === 'HEAD') {
      if (await serveStatic(req, res, pathname)) return;
      if (pathname === '/favicon.ico') {
        res.writeHead(204);
        return res.end();
      }
    }
    return sendHtmlError(res, 404, 'Not found.');
  } catch (err) {
    if (res.headersSent) {
      try { res.end(); } catch { /* ignore */ }
      return;
    }
    const status = err && Number.isInteger(err.status) ? err.status : 500;
    if (status === 500) console.error('request error:', err);
    if (status === 413) res.setHeader('Connection', 'close');
    return sendJson(res, status, { error: status === 500 ? 'Server error.' : err.message });
  }
});

server.requestTimeout = 15_000;
server.headersTimeout = 10_000;
server.keepAliveTimeout = 5_000;
server.maxHeadersCount = 50;

server.listen(PORT, HOST, () => {
  console.log(`Catalyst 2026 niche selector running at http://${HOST}:${PORT}`);
  console.log(`Admin dashboard: http://${HOST}:${PORT}/admin`);
  if (HOST === '127.0.0.1' || HOST === 'localhost') {
    console.log('Listening on loopback only. For teams on the venue network, start with HOST=0.0.0.0.');
  }
});

function shutdown() {
  server.close(() => {
    try { db.close(); } catch { /* ignore */ }
    process.exit(0);
  });
  setTimeout(() => process.exit(0), 3000).unref();
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
