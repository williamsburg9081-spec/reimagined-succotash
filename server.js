// server.js — Demo Bank backend. Built on Node's built-in http module only
// (no npm dependencies), so it runs anywhere Node runs with zero install step.
//
// IMPORTANT: This is a labeled DEMO application. All money is simulated.
// There is no real payment processing, no KYC document collection, and no
// connection to any real financial rail. See README.md.

const http = require('http');
const fs = require('fs');
const path = require('path');
const url = require('url');
const db = require('./db');

const PORT = process.env.PORT || 3000;
const PUBLIC_DIR = path.join(__dirname, 'public');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
};

function sendJSON(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'X-Content-Type-Options': 'nosniff'
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    let size = 0;
    req.on('data', chunk => {
      size += chunk.length;
      if (size > 1e6) { // 1MB cap
        reject(new Error('Payload too large'));
        req.destroy();
        return;
      }
      data += chunk;
    });
    req.on('end', () => {
      if (!data) return resolve({});
      try { resolve(JSON.parse(data)); }
      catch (e) { reject(new Error('Invalid JSON body')); }
    });
    req.on('error', reject);
  });
}

function getCookie(req, name) {
  const header = req.headers.cookie;
  if (!header) return null;
  const parts = header.split(';').map(p => p.trim());
  for (const p of parts) {
    const idx = p.indexOf('=');
    if (idx === -1) continue;
    if (p.slice(0, idx) === name) return decodeURIComponent(p.slice(idx + 1));
  }
  return null;
}

function setSessionCookie(res, token) {
  res.setHeader('Set-Cookie',
    `session=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${12 * 60 * 60}`);
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', 'session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0');
}

// crude in-memory rate limiter for auth endpoints (per IP)
const attempts = new Map();
function rateLimited(ip) {
  const now = Date.now();
  const windowMs = 60 * 1000;
  const max = 20;
  const rec = attempts.get(ip) || { count: 0, reset: now + windowMs };
  if (now > rec.reset) { rec.count = 0; rec.reset = now + windowMs; }
  rec.count += 1;
  attempts.set(ip, rec);
  return rec.count > max;
}

function requireAuth(req, res) {
  const token = getCookie(req, 'session');
  if (!token) { sendJSON(res, 401, { error: 'Not signed in.' }); return null; }
  const database = db.load();
  const session = db.getSession(database, token);
  if (!session) { sendJSON(res, 401, { error: 'Session expired. Please sign in again.' }); return null; }
  const user = db.findUserById(database, session.userId);
  if (!user) { sendJSON(res, 401, { error: 'Account not found.' }); return null; }
  return { database, user, token };
}

function requireAdmin(req, res) {
  const ctx = requireAuth(req, res);
  if (!ctx) return null;
  if (ctx.user.role !== 'admin') {
    sendJSON(res, 403, { error: 'Admin access only.' });
    return null;
  }
  return ctx;
}

function isValidEmail(e) {
  return typeof e === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
}

async function api(req, res, pathname) {
  const ip = req.socket.remoteAddress || 'unknown';

  // ---- AUTH ----
  if (pathname === '/api/signup' && req.method === 'POST') {
    if (rateLimited(ip)) return sendJSON(res, 429, { error: 'Too many attempts. Try again shortly.' });
    const body = await readBody(req);
    const name = String(body.name || '').trim();
    const email = String(body.email || '').trim();
    const password = String(body.password || '');
    if (name.length < 2) return sendJSON(res, 400, { error: 'Please enter your full name.' });
    if (!isValidEmail(email)) return sendJSON(res, 400, { error: 'Please enter a valid email.' });
    if (password.length < 8) return sendJSON(res, 400, { error: 'Password must be at least 8 characters.' });
    const database = db.load();
    try {
      const user = db.createUser(database, { name, email, password, currency: body.currency });
      const token = db.createSession(database, user.id);
      setSessionCookie(res, token);
      return sendJSON(res, 201, { user: db.publicUser(user) });
    } catch (e) {
      return sendJSON(res, 400, { error: e.message });
    }
  }

  if (pathname === '/api/login' && req.method === 'POST') {
    if (rateLimited(ip)) return sendJSON(res, 429, { error: 'Too many attempts. Try again shortly.' });
    const body = await readBody(req);
    const email = String(body.email || '').trim();
    const password = String(body.password || '');
    const database = db.load();
    const user = db.findUserByEmail(database, email);
    if (!user || !db.verifyPassword(password, user.salt, user.hash)) {
      return sendJSON(res, 401, { error: 'Incorrect email or password.' });
    }
    const token = db.createSession(database, user.id);
    setSessionCookie(res, token);
    return sendJSON(res, 200, { user: db.publicUser(user) });
  }

  if (pathname === '/api/logout' && req.method === 'POST') {
    const token = getCookie(req, 'session');
    if (token) { const database = db.load(); db.destroySession(database, token); }
    clearSessionCookie(res);
    return sendJSON(res, 200, { ok: true });
  }

  if (pathname === '/api/me' && req.method === 'GET') {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    return sendJSON(res, 200, { user: db.publicUser(ctx.user) });
  }

  // ---- ACCOUNT / TRANSACTIONS ----
  if (pathname === '/api/transactions' && req.method === 'GET') {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const txs = db.txForUser(ctx.database, ctx.user.id);
    return sendJSON(res, 200, { transactions: txs });
  }

  if (pathname === '/api/deposit' && req.method === 'POST') {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const body = await readBody(req);
    const amount = Number(body.amount);
    try {
      const user = db.simulatedDeposit(ctx.database, ctx.user.id, amount, body.description);
      return sendJSON(res, 200, { user: db.publicUser(user) });
    } catch (e) {
      return sendJSON(res, 400, { error: e.message });
    }
  }

  if (pathname === '/api/transfer' && req.method === 'POST') {
    const ctx = requireAuth(req, res);
    if (!ctx) return;
    const body = await readBody(req);
    const amount = Number(body.amount);
    const toEmail = String(body.toEmail || '').trim();
    try {
      const { from } = db.transferBetweenUsers(ctx.database, ctx.user.id, toEmail, amount, body.note);
      return sendJSON(res, 200, { user: db.publicUser(from) });
    } catch (e) {
      return sendJSON(res, 400, { error: e.message });
    }
  }

  // ---- ADMIN ----
  if (pathname === '/api/admin/users' && req.method === 'GET') {
    const ctx = requireAdmin(req, res);
    if (!ctx) return;
    const users = ctx.database.users.map(db.publicUser);
    return sendJSON(res, 200, { users });
  }

  const balanceMatch = pathname.match(/^\/api\/admin\/users\/([^/]+)\/balance$/);
  if (balanceMatch && req.method === 'POST') {
    const ctx = requireAdmin(req, res);
    if (!ctx) return;
    const targetId = decodeURIComponent(balanceMatch[1]);
    const body = await readBody(req);
    const newBalance = Number(body.balance);
    try {
      const target = db.adminSetBalance(ctx.database, ctx.user.id, targetId, newBalance, body.reason);
      return sendJSON(res, 200, { user: db.publicUser(target) });
    } catch (e) {
      return sendJSON(res, 400, { error: e.message });
    }
  }

  if (pathname === '/api/admin/reset-demo' && req.method === 'POST') {
    const ctx = requireAdmin(req, res);
    if (!ctx) return;
    db.resetToSeed();
    return sendJSON(res, 200, { ok: true });
  }

  sendJSON(res, 404, { error: 'Not found.' });
}

function serveStatic(req, res, pathname) {
  let filePath = pathname === '/' ? '/index.html' : pathname;
  filePath = path.normalize(filePath).replace(/^(\.\.[/\\])+/, '');
  const fullPath = path.join(PUBLIC_DIR, filePath);

  fs.readFile(fullPath, (err, content) => {
    if (err) {
      // SPA fallback for client-side routes
      fs.readFile(path.join(PUBLIC_DIR, 'index.html'), (err2, indexContent) => {
        if (err2) {
          res.writeHead(404);
          res.end('Not found');
          return;
        }
        res.writeHead(200, { 'Content-Type': MIME['.html'] });
        res.end(indexContent);
      });
      return;
    }
    const ext = path.extname(fullPath);
    res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
    res.end(content);
  });
}

const server = http.createServer(async (req, res) => {
  const parsed = url.parse(req.url, true);
  const pathname = parsed.pathname;

  // basic security headers
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');

  if (pathname.startsWith('/api/')) {
    try {
      await api(req, res, pathname);
    } catch (e) {
      sendJSON(res, 500, { error: 'Server error.' });
    }
    return;
  }

  serveStatic(req, res, pathname);
});

server.listen(PORT, () => {
  console.log(`Demo Bank server running at http://localhost:${PORT}`);
  console.log('Seeded accounts:');
  console.log('  Admin: admin@demobank.local / admin123');
  console.log('  User:  jordan@demobank.local / demo123');
});
