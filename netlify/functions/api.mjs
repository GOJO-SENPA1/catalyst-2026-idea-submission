// Catalyst 2026 Idea submission API — Netlify Functions v2 port of server.js.
//
// Netlify has no persistent local filesystem / long-running Node process, so the
// SQLite storage layer is replaced with Netlify Blobs (strong consistency) and the
// HTTP layer is rewritten to the Functions v2 Request/Response API.
//
// Storage layout (store "catalyst-ideas"):
//  - name:<sha256(normalised team name)> -> { id }        (atomic create-only lock)
//  - team:<id>                           -> team record
//  - session:<sha256(token)>             -> { csrf, expiresAt }
//  - meta:admin_hash                     -> scrypt hash when ADMIN_PASSWORD is unset
//
// Security model is unchanged: strict validation, prepared-style key access,
// scrypt admin password, hashed sessions, SameSite=Strict HttpOnly cookie,
// CSRF header on mutations, Origin / Sec-Fetch-Site checks, rate limits,
// CSV formula-injection neutralisation.

import crypto from 'node:crypto';
import { getStore } from '@netlify/blobs';

export const config = { path: '/api/*' };

const STORE_NAME = 'catalyst-ideas';
// Do not cache the store client at module scope: Netlify injects a short-lived
// Blobs context token per invocation, and a warm instance reused a stale,
// expired token. Construct it fresh for each request.
function store() {
  return getStore({ name: STORE_NAME, consistency: 'strong' });
}

const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const COOKIE_NAME = 'catalyst_admin';
const META_ADMIN_HASH = 'meta:admin_hash';
const MAX_BODY = 128 * 1024;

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

// ---------- Crypto / password ----------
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
function sha256Hex(s) {
  return crypto.createHash('sha256').update(s).digest('hex');
}
function safeEq(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
}

async function getAdminHash() {
  const envPw = process.env.ADMIN_PASSWORD;
  if (envPw && envPw.length > 0) {
    if (envPw.length < 10) return null;
    return hashPassword(envPw);
  }
  const stored = await store().get(META_ADMIN_HASH, { type: 'text' });
  if (stored) return stored;
  const generated = crypto.randomBytes(12).toString('base64url');
  const hash = hashPassword(generated);
  const res = await store().set(META_ADMIN_HASH, hash, { onlyIfNew: true });
  if (res && res.modified) {
    console.log('Generated admin password (shown once, save it now): ' + generated);
    return hash;
  }
  const raced = await store().get(META_ADMIN_HASH, { type: 'text' });
  return raced || hash;
}

// ---------- Rate limiting (best-effort, per warm function instance) ----------
const rateBuckets = new Map();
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

function clientIp(request) {
  const nf = request.headers.get('x-nf-client-connection-ip');
  if (nf && nf.length < 64) return nf.trim();
  const xff = request.headers.get('x-forwarded-for');
  if (typeof xff === 'string' && xff.length > 0) {
    const first = xff.split(',')[0].trim();
    if (first.length > 0 && first.length < 64) return first;
  }
  return 'unknown';
}

// ---------- HTTP helpers ----------
function sendJson(status, obj, extraHeaders = {}) {
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  };
  return new Response(JSON.stringify(obj), { status, headers });
}

function readJsonBody(request) {
  const ct = String(request.headers.get('content-type') || '').toLowerCase();
  if (!ct.startsWith('application/json')) {
    const e = new Error('Unsupported content type.');
    e.status = 415;
    return Promise.reject(e);
  }
  return request.text().then((text) => {
    if (Buffer.byteLength(text, 'utf8') > MAX_BODY) {
      const e = new Error('Request too large.');
      e.status = 413;
      throw e;
    }
    let parsed;
    try {
      parsed = JSON.parse(text || '{}');
    } catch {
      const e = new Error('Invalid JSON body.');
      e.status = 400;
      throw e;
    }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      const e = new Error('Invalid JSON body.');
      e.status = 400;
      throw e;
    }
    return parsed;
  });
}

function isHttps(request) {
  const proto = (request.headers.get('x-forwarded-proto') || '').split(',')[0].trim();
  if (proto) return proto === 'https';
  return new URL(request.url).protocol === 'https:';
}

function expectedOrigin(request) {
  const raw = (process.env.PUBLIC_ORIGIN || '').trim().replace(/\/+$/, '');
  if (raw) return raw;
  const host = request.headers.get('host');
  if (typeof host !== 'string' || !/^[a-zA-Z0-9.\-:\[\]]+$/.test(host)) return null;
  return `${isHttps(request) ? 'https' : 'http'}://${host}`;
}

function sameOriginRequest(request) {
  const sfs = request.headers.get('sec-fetch-site');
  if (typeof sfs === 'string' && sfs !== 'same-origin' && sfs !== 'none') return false;
  const origin = request.headers.get('origin');
  if (typeof origin === 'string') {
    const exp = expectedOrigin(request);
    if (!exp || origin !== exp) return false;
  }
  return true;
}

function parseCookies(request) {
  const header = request.headers.get('cookie');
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

async function getSession(request) {
  const token = parseCookies(request)[COOKIE_NAME];
  if (!token || token.length < 20 || token.length > 200) return null;
  const tokenHash = sha256Hex(token);
  const key = `session:${tokenHash}`;
  const row = await store().get(key, { type: 'json' });
  if (!row) return null;
  if (!Number.isFinite(row.expiresAt) || row.expiresAt <= Date.now()) {
    try { await store().delete(key); } catch { /* ignore */ }
    return null;
  }
  return { tokenHash, csrf: row.csrf, expiresAt: row.expiresAt };
}

function sessionCookie(request, token, maxAgeSec) {
  const parts = [
    `${COOKIE_NAME}=${token}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Strict',
    `Max-Age=${maxAgeSec}`,
  ];
  if (isHttps(request)) parts.push('Secure');
  return parts.join('; ');
}

// ---------- Validation ----------
const CONTROL_RE = /[\u0000-\u001F\u007F-\u009F\u00AD\u200B-\u200F\u2028-\u202E\u2060-\u2069\uFEFF]/;

function cleanName(raw, { min = 2, max = 60 } = {}) {
  if (typeof raw !== 'string') return null;
  const collapsed = raw.normalize('NFC').replace(/[ \t]+/g, ' ').trim();
  if (collapsed.length < min || collapsed.length > max) return null;
  if (CONTROL_RE.test(collapsed)) return null;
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
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return '"' + s.replace(/"/g, '""') + '"';
}

// ---------- Team storage ----------
function newTeamId() {
  return String(crypto.randomInt(1_000_000_000, 10_000_000_000));
}

async function listTeams() {
  const { blobs } = await store().list({ prefix: 'team:' });
  const records = await Promise.all(
    blobs.map((b) => store().get(b.key, { type: 'json' }).catch(() => null)),
  );
  const teams = records.filter((r) => r && typeof r === 'object' && r.id);
  teams.sort((a, b) => {
    const ta = String(a.createdAt || '');
    const tb = String(b.createdAt || '');
    if (ta !== tb) return ta < tb ? 1 : -1;
    return String(b.id).localeCompare(String(a.id));
  });
  return teams;
}

function teamToPublic(t) {
  return {
    id: t.id,
    teamName: t.teamName,
    track: t.track,
    trackTitle: TRACKS[t.track],
    niche: t.niche,
    nicheTitle: NICHE_BY_CODE.get(t.niche)?.title || t.niche,
    ideaTitle: t.ideaTitle || '',
    ideaDescription: t.ideaDescription || '',
    createdAt: t.createdAt,
    members: Array.isArray(t.members) ? t.members : [],
  };
}

// ---------- Route handlers ----------
async function handleSubmit(request) {
  if (!sameOriginRequest(request)) return sendJson(403, { error: 'Cross-site request blocked.' });
  const ip = clientIp(request);
  if (!rateLimit(`submit:${ip}`, 200, 10 * 60 * 1000)) {
    return sendJson(429, { error: 'Too many submissions from this network. Wait a few minutes or ask an organiser.' });
  }
  const body = await readJsonBody(request);
  const result = validateSubmission(body);
  if (!result.ok) return sendJson(400, { error: result.errors[0], errors: result.errors });
  const { teamName, members, niche, track, ideaTitle, ideaDescription } = result.value;
  const norm = normKey(teamName);

  const duplicateErr = 'This team name has already been submitted. If it is a mistake, ask an organiser to remove it.';

  const id = newTeamId();
  const nameKey = `name:${sha256Hex(norm)}`;
  let claim;
  try {
    claim = await store().setJSON(nameKey, { id }, { onlyIfNew: true });
  } catch (err) {
    console.error('submit claim error:', err);
    return sendJson(500, { error: 'Could not save. Try again.' });
  }
  if (!claim || !claim.modified) {
    return sendJson(409, { error: duplicateErr });
  }

  const createdAt = new Date().toISOString();
  const record = {
    id,
    teamName,
    teamNameNorm: norm,
    members,
    niche: niche.code,
    track,
    ideaTitle,
    ideaDescription,
    createdAt,
  };
  try {
    await store().setJSON(`team:${id}`, record);
  } catch (err) {
    try { await store().delete(nameKey); } catch { /* ignore */ }
    console.error('submit save error:', err);
    return sendJson(500, { error: 'Could not save. Try again.' });
  }

  return sendJson(201, {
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

async function handleLogin(request) {
  if (!sameOriginRequest(request)) return sendJson(403, { error: 'Cross-site request blocked.' });
  const ip = clientIp(request);
  if (!rateLimit(`login:${ip}`, 5, 15 * 60 * 1000)) {
    return sendJson(429, { error: 'Too many attempts. Try again in 15 minutes.' });
  }
  const body = await readJsonBody(request);
  const password = typeof body.password === 'string' ? body.password : '';
  const adminHash = await getAdminHash();
  if (!adminHash || password.length === 0 || password.length > 200 || !verifyPassword(password, adminHash)) {
    return sendJson(401, { error: 'Wrong password.' });
  }
  clearRate(`login:${ip}`);
  const token = crypto.randomBytes(32).toString('base64url');
  const csrf = crypto.randomBytes(32).toString('base64url');
  const now = Date.now();
  const expiresAt = now + SESSION_TTL_MS;
  await store().setJSON(`session:${sha256Hex(token)}`, { csrf, expiresAt });
  return sendJson(200, { ok: true, csrf }, {
    'Set-Cookie': sessionCookie(request, token, SESSION_TTL_MS / 1000),
  });
}

async function handleAdminSession(request) {
  const session = await getSession(request);
  if (!session) return sendJson(200, { authenticated: false });
  return sendJson(200, { authenticated: true, csrf: session.csrf });
}

async function handleLogout(request) {
  if (!sameOriginRequest(request)) return sendJson(403, { error: 'Cross-site request blocked.' });
  const token = parseCookies(request)[COOKIE_NAME];
  if (token) {
    const session = await getSession(request);
    if (session) {
      const headerCsrf = request.headers.get('x-csrf-token');
      if (!safeEq(headerCsrf, session.csrf)) {
        return sendJson(403, { error: 'Invalid session token.' });
      }
      await store().delete(`session:${session.tokenHash}`);
    }
  }
  return sendJson(200, { ok: true }, { 'Set-Cookie': sessionCookie(request, '', 0) });
}

async function handleListSubmissions(request) {
  const session = await getSession(request);
  if (!session) return sendJson(401, { error: 'Login required.' });
  const teams = (await listTeams()).map(teamToPublic);
  return sendJson(200, { teams });
}

async function handleDeleteSubmission(request, idRaw) {
  if (!sameOriginRequest(request)) return sendJson(403, { error: 'Cross-site request blocked.' });
  const session = await getSession(request);
  if (!session) return sendJson(401, { error: 'Login required.' });
  const headerCsrf = request.headers.get('x-csrf-token');
  if (!safeEq(headerCsrf, session.csrf)) {
    return sendJson(403, { error: 'Invalid session token.' });
  }
  if (!/^[1-9][0-9]{0,9}$/.test(idRaw)) return sendJson(400, { error: 'Invalid team id.' });
  const record = await store().get(`team:${idRaw}`, { type: 'json' });
  if (!record) return sendJson(404, { error: 'Team not found.' });
  try {
    await store().delete(`team:${idRaw}`);
    const norm = record.teamNameNorm || normKey(record.teamName || '');
    if (norm) await store().delete(`name:${sha256Hex(norm)}`);
  } catch (err) {
    console.error('delete error:', err);
    return sendJson(500, { error: 'Could not delete.' });
  }
  return sendJson(200, { ok: true });
}

// Temporary admin restore endpoint: re-inserts backed-up team records verbatim.
async function handleRestore(request) {
  if (!sameOriginRequest(request)) return sendJson(403, { error: 'Cross-site request blocked.' });
  const session = await getSession(request);
  if (!session) return sendJson(401, { error: 'Login required.' });
  const headerCsrf = request.headers.get('x-csrf-token');
  if (!safeEq(headerCsrf, session.csrf)) {
    return sendJson(403, { error: 'Invalid session token.' });
  }
  const body = await readJsonBody(request);
  const list = Array.isArray(body && body.teams) ? body.teams : null;
  if (!list) return sendJson(400, { error: 'teams array required.' });
  const restored = [];
  const skipped = [];
  for (const t of list) {
    if (!t || typeof t !== 'object') continue;
    const id = String(t.id || '');
    if (!/^[1-9][0-9]{0,9}$/.test(id)) { skipped.push(id); continue; }
    const teamName = String(t.teamName || '').normalize('NFC').trim();
    const norm = normKey(teamName);
    const record = {
      id,
      teamName,
      teamNameNorm: norm,
      members: Array.isArray(t.members) ? t.members.map(String) : [],
      niche: String(t.niche || ''),
      track: t.track ?? null,
      ideaTitle: String(t.ideaTitle || ''),
      ideaDescription: String(t.ideaDescription || ''),
      createdAt: String(t.createdAt || new Date().toISOString()),
    };
    await store().setJSON(`team:${id}`, record);
    try {
      await store().setJSON(`name:${sha256Hex(norm)}`, { id }, { onlyIfNew: true });
    } catch { /* ignore lock collision */ }
    restored.push(id);
  }
  return sendJson(200, { ok: true, restored: restored.length, skipped });
}

async function handleExportCsv(request) {
  const session = await getSession(request);
  if (!session) return sendJson(401, { error: 'Login required.' });
  const teams = (await listTeams()).reverse(); // chronological
  const rows = [
    ['Team Name', 'Member 1', 'Member 2', 'Member 3', 'Member 4', 'Track', 'Niche Code', 'Niche', 'Idea Title', 'Idea Description', 'Submitted At (UTC)'],
  ];
  for (const t of teams) {
    const ms = Array.isArray(t.members) ? t.members : [];
    rows.push([
      t.teamName, ms[0] || '', ms[1] || '', ms[2] || '', ms[3] || '',
      TRACKS[t.track], t.niche, NICHE_BY_CODE.get(t.niche)?.title || t.niche,
      t.ideaTitle || '', t.ideaDescription || '', t.createdAt,
    ]);
  }
  const csv = '\uFEFF' + rows.map((r) => r.map(csvCell).join(',')).join('\r\n') + '\r\n';
  const date = new Date().toISOString().slice(0, 10);
  return new Response(csv, {
    status: 200,
    headers: {
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': `attachment; filename="catalyst-2026-niches-${date}.csv"`,
      'Cache-Control': 'no-store',
    },
  });
}

// ---------- Router ----------
export default async (request) => {
  let pathname;
  try {
    pathname = new URL(request.url).pathname;
  } catch {
    return sendJson(400, { error: 'Bad request.' });
  }
  // Tolerate direct invocation at /.netlify/functions/api/... as well as /api/...
  const fnMatch = /^\/\.netlify\/functions\/api(\/.*)?$/.exec(pathname);
  if (fnMatch) pathname = fnMatch[1] || '/';

  const method = request.method || 'GET';

  try {
    if (pathname === '/api/niches') {
      if (method !== 'GET') return sendJson(405, { error: 'Method not allowed.' });
      return sendJson(200, { tracks: TRACKS, niches: NICHES });
    }
    if (pathname === '/api/submissions') {
      if (method !== 'POST') return sendJson(405, { error: 'Method not allowed.' });
      return await handleSubmit(request);
    }
    if (pathname === '/api/admin/login') {
      if (method !== 'POST') return sendJson(405, { error: 'Method not allowed.' });
      return await handleLogin(request);
    }
    if (pathname === '/api/admin/logout') {
      if (method !== 'POST') return sendJson(405, { error: 'Method not allowed.' });
      return await handleLogout(request);
    }
    if (pathname === '/api/admin/session') {
      if (method !== 'GET') return sendJson(405, { error: 'Method not allowed.' });
      return await handleAdminSession(request);
    }
    if (pathname === '/api/admin/submissions') {
      if (method !== 'GET') return sendJson(405, { error: 'Method not allowed.' });
      return await handleListSubmissions(request);
    }
    const delMatch = /^\/api\/admin\/submissions\/([^/]+)$/.exec(pathname);
    if (delMatch) {
      if (method !== 'DELETE') return sendJson(405, { error: 'Method not allowed.' });
      return await handleDeleteSubmission(request, delMatch[1]);
    }
    if (pathname === '/api/admin/restore') {
      if (method !== 'POST') return sendJson(405, { error: 'Method not allowed.' });
      return await handleRestore(request);
    }
    if (pathname === '/api/admin/export.csv') {
      if (method !== 'GET') return sendJson(405, { error: 'Method not allowed.' });
      return await handleExportCsv(request);
    }
    if (pathname.startsWith('/api/')) {
      return sendJson(404, { error: 'Not found.' });
    }
    return sendJson(404, { error: 'Not found.' });
  } catch (err) {
    const status = err && Number.isInteger(err.status) ? err.status : 500;
    if (status === 500) console.error('request error:', err);
    return sendJson(status, { error: status === 500 ? 'Server error.' : err.message });
  }
};
