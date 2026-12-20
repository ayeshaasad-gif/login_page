'use strict';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { UserStore } = require('./lib/store');
const { hashPassword, verifyPassword } = require('./lib/password');
const { RateLimiter } = require('./lib/ratelimit');
const { normalizeUsername, validateUsername, validatePassword } = require('./lib/validate');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.png': 'image/png',
};

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function sha256(s) {
  return crypto.createHash('sha256').update(s).digest('hex');
}

function parseCookies(header) {
  const out = {};
  for (const part of (header || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function readJson(req, limit = 10 * 1024) {
  return new Promise((resolve, reject) => {
    const type = (req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
    if (type !== 'application/json') {
      req.resume();
      return reject(new HttpError(415, 'Content-Type must be application/json.'));
    }
    let size = 0;
    let tooBig = false;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) tooBig = true; // keep draining, stop storing
      else chunks.push(c);
    });
    req.on('end', () => {
      if (tooBig) return reject(new HttpError(413, 'Request body too large.'));
      try {
        const v = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('not an object');
        resolve(v);
      } catch {
        reject(new HttpError(400, 'Invalid JSON body.'));
      }
    });
    req.on('error', reject);
  });
}

function createApp(options = {}) {
  const dataFile = options.dataFile || path.join(__dirname, 'data', 'users.json');
  const publicDir = path.resolve(options.publicDir || path.join(__dirname, 'public'));
  const secureCookie = options.secureCookie ?? process.env.COOKIE_SECURE === 'true';
  const sessionMs = options.sessionMs ?? 2 * 60 * 60 * 1000; // 2 hours
  const now = options.now || Date.now;

  const store = new UserStore(dataFile);
  const loginLimiter = new RateLimiter({
    max: options.maxAttempts ?? 5,
    windowMs: options.attemptWindowMs ?? 15 * 60 * 1000,
    lockMs: options.lockMs ?? 15 * 60 * 1000,
    now,
  });
  const registerLimiter = new RateLimiter({
    max: options.maxRegistrations ?? 20,
    windowMs: 60 * 60 * 1000,
    lockMs: 60 * 60 * 1000,
    now,
  });
  const sessions = new Map(); // sha256(token) -> { username, expires }
  const dummyHash = hashPassword('dummy-Password-for-timing-1!');

  function setSecurityHeaders(res) {
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    );
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
  }

  function sendJson(res, status, body, headers = {}) {
    const payload = JSON.stringify(body);
    res.writeHead(status, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': Buffer.byteLength(payload),
      'Cache-Control': 'no-store',
      ...headers,
    });
    res.end(payload);
  }

  function cookieString(value, maxAgeSec) {
    return `sid=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAgeSec}${secureCookie ? '; Secure' : ''}`;
  }

  function startSession(res, username) {
    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(sha256(token), { username, expires: now() + sessionMs });
    return cookieString(token, Math.floor(sessionMs / 1000));
  }

  function currentSession(req) {
    const token = parseCookies(req.headers.cookie).sid;
    if (!token) return null;
    const key = sha256(token);
    const s = sessions.get(key);
    if (!s) return null;
    if (s.expires <= now()) {
      sessions.delete(key);
      return null;
    }
    return { key, ...s };
  }

  function publicUser(key) {
    const u = store.get(key);
    return { username: u.username, createdAt: u.createdAt };
  }

  function checkOrigin(req) {
    const origin = req.headers.origin;
    if (!origin) return;
    let host;
    try {
      host = new URL(origin).host;
    } catch {
      throw new HttpError(403, 'Cross-origin request blocked.');
    }
    if (host !== req.headers.host) throw new HttpError(403, 'Cross-origin request blocked.');
  }

  async function handleApi(req, res, url) {
    const route = url.pathname;
    const method = req.method;
    const ip = req.socket.remoteAddress || 'unknown';
    const allowed = { '/api/register': 'POST', '/api/login': 'POST', '/api/logout': 'POST', '/api/me': 'GET' };

    if (!(route in allowed)) throw new HttpError(404, 'Not found.');
    if (method !== allowed[route]) {
      return sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: allowed[route] });
    }
    if (method === 'POST') checkOrigin(req);

    if (route === '/api/me') {
      const s = currentSession(req);
      if (!s) return sendJson(res, 401, { error: 'Not signed in.' });
      return sendJson(res, 200, { user: publicUser(s.username) });
    }

    if (route === '/api/logout') {
      const s = currentSession(req);
      if (s) sessions.delete(s.key);
      return sendJson(res, 200, { ok: true }, { 'Set-Cookie': cookieString('', 0) });
    }

    const body = await readJson(req);

    if (route === '/api/register') {
      const wait = registerLimiter.check(`reg|${ip}`);
      if (wait) throw tooMany(wait);
      registerLimiter.fail(`reg|${ip}`);

      const { username, password } = body;
      const uErr = validateUsername(username);
      if (uErr) throw new HttpError(400, uErr);
      const pErr = validatePassword(password, username);
      if (pErr) throw new HttpError(400, pErr);

      const key = normalizeUsername(username);
      if (store.get(key)) throw new HttpError(409, 'That username is already taken.');
      const passwordHash = await hashPassword(password);
      const created = store.create(key, {
        username: username.trim(),
        passwordHash,
        createdAt: new Date(now()).toISOString(),
      });
      if (!created) throw new HttpError(409, 'That username is already taken.');
      const cookie = startSession(res, key);
      return sendJson(res, 201, { user: publicUser(key) }, { 'Set-Cookie': cookie });
    }

    // /api/login
    const { username, password } = body;
    if (typeof username !== 'string' || typeof password !== 'string' || !username.trim() || !password) {
      throw new HttpError(400, 'Enter your username and password.');
    }
    if (username.length > 64 || password.length > 128) {
      throw new HttpError(401, 'Incorrect username or password.');
    }
    const key = normalizeUsername(username);
    const limitKey = `login|${ip}|${key}`;
    const wait = loginLimiter.check(limitKey);
    if (wait) throw tooMany(wait);

    const user = store.get(key);
    const ok = await verifyPassword(password, user ? user.passwordHash : await dummyHash);
    if (!user || !ok) {
      loginLimiter.fail(limitKey);
      throw new HttpError(401, 'Incorrect username or password.');
    }
    loginLimiter.reset(limitKey);
    const cookie = startSession(res, key);
    return sendJson(res, 200, { user: publicUser(key) }, { 'Set-Cookie': cookie });
  }

  function tooMany(ms) {
    const err = new HttpError(429, `Too many attempts. Try again in ${Math.ceil(ms / 60000)} minute(s).`);
    err.retryAfter = Math.ceil(ms / 1000);
    return err;
  }

  function serveStatic(req, res, url) {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.writeHead(405, { Allow: 'GET, HEAD' });
      return res.end();
    }
    let rel;
    try {
      rel = decodeURIComponent(url.pathname);
    } catch {
      throw new HttpError(400, 'Bad request.');
    }
    if (rel.includes('\0')) throw new HttpError(400, 'Bad request.');
    if (rel === '/') rel = '/index.html';
    const file = path.resolve(publicDir, '.' + rel);
    if (file !== publicDir && !file.startsWith(publicDir + path.sep)) throw new HttpError(404, 'Not found.');
    let stat;
    try {
      stat = fs.statSync(file);
    } catch {
      throw new HttpError(404, 'Not found.');
    }
    if (!stat.isFile()) throw new HttpError(404, 'Not found.');
    const type = MIME[path.extname(file).toLowerCase()] || 'application/octet-stream';
    res.writeHead(200, { 'Content-Type': type, 'Content-Length': stat.size, 'Cache-Control': 'no-cache' });
    if (req.method === 'HEAD') return res.end();
    fs.createReadStream(file).pipe(res);
  }

  const server = http.createServer(async (req, res) => {
    setSecurityHeaders(res);
    try {
      const url = new URL(req.url, 'http://localhost');
      if (url.pathname.startsWith('/api/')) await handleApi(req, res, url);
      else serveStatic(req, res, url);
    } catch (err) {
      if (res.headersSent) return res.end();
      if (err instanceof HttpError) {
        const headers = err.retryAfter ? { 'Retry-After': String(err.retryAfter) } : {};
        return sendJson(res, err.status, { error: err.message }, headers);
      }
      console.error(err);
      sendJson(res, 500, { error: 'Something went wrong on our side. Please try again.' });
    }
  });
  server.requestTimeout = 15000;
  server.headersTimeout = 10000;

  const sweeper = setInterval(() => {
    loginLimiter.sweep();
    registerLimiter.sweep();
    for (const [k, s] of sessions) if (s.expires <= now()) sessions.delete(k);
  }, 60 * 1000);
  sweeper.unref();

  return {
    server,
    store,
    listen(port = 0, host = '127.0.0.1') {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => resolve(server.address().port));
      });
    },
    close() {
      clearInterval(sweeper);
      return new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections?.();
      });
    },
  };
}

if (require.main === module) {
  const app = createApp();
  const port = Number(process.env.PORT) || 3000;
  const host = process.env.HOST || '127.0.0.1';
  app.listen(port, host).then(
    () => console.log(`Login app running at http://localhost:${port}`),
    (err) => {
      console.error(err.code === 'EADDRINUSE' ? `Port ${port} is already in use. Try: PORT=3001 npm start` : err);
      process.exit(1);
    }
  );
  for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => app.close().then(() => process.exit(0)));
}

module.exports = { createApp };
