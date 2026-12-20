'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createApp } = require('../server');

const GOOD = 'Str0ng!Pass';

function request(port, { method = 'GET', path: p = '/', headers = {}, body, raw } = {}) {
  return new Promise((resolve, reject) => {
    const payload = raw !== undefined ? raw : body !== undefined ? JSON.stringify(body) : undefined;
    const h = { ...headers };
    if (body !== undefined && !h['Content-Type']) h['Content-Type'] = 'application/json';
    if (payload !== undefined) h['Content-Length'] = Buffer.byteLength(payload);
    const req = http.request({ host: '127.0.0.1', port, method, path: p, headers: h }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch { /* not json */ }
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

function cookieOf(res) {
  const sc = res.headers['set-cookie'];
  assert.ok(sc && sc.length, 'expected Set-Cookie');
  return sc[0].split(';')[0];
}

async function setup(opts = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'login-'));
  const dataFile = path.join(dir, 'users.json');
  const app = createApp({ dataFile, maxRegistrations: 1000, ...opts });
  const port = await app.listen(0);
  return {
    app, port, dir, dataFile,
    r: (o) => request(port, o),
    async done() { await app.close(); fs.rmSync(dir, { recursive: true, force: true }); },
  };
}

test('registration: success, cookie flags, auto sign-in', async (t) => {
  const s = await setup(); t.after(s.done);
  const res = await s.r({ method: 'POST', path: '/api/register', body: { username: 'Ali_K', password: GOOD } });
  assert.equal(res.status, 201);
  assert.equal(res.json.user.username, 'Ali_K');
  assert.ok(!('passwordHash' in res.json.user));
  const sc = res.headers['set-cookie'][0];
  assert.match(sc, /HttpOnly/);
  assert.match(sc, /SameSite=Strict/);
  assert.match(sc, /Path=\//);
  const me = await s.r({ path: '/api/me', headers: { Cookie: cookieOf(res) } });
  assert.equal(me.status, 200);
  assert.equal(me.json.user.username, 'Ali_K');
});

test('registration: weak passwords and bad usernames are rejected with 400', async (t) => {
  const s = await setup(); t.after(s.done);
  const weak = ['Sh0rt!A', 'alllowercase1!', 'ALLUPPERCASE1!', 'NoDigitsHere!', 'NoSpecial123', 'Password123', 'Has Space1!a', '', 'a'.repeat(200) + 'A1!'];
  for (const password of weak) {
    const res = await s.r({ method: 'POST', path: '/api/register', body: { username: 'someone', password } });
    assert.equal(res.status, 400, `password ${JSON.stringify(password.slice(0, 20))} should fail`);
    assert.ok(res.json.error);
  }
  for (const username of ['', 'ab', 'bad name', '<b>x</b>', 'x'.repeat(21), 5, null]) {
    const res = await s.r({ method: 'POST', path: '/api/register', body: { username, password: GOOD } });
    assert.equal(res.status, 400, `username ${JSON.stringify(username)} should fail`);
  }
  const containsName = await s.r({ method: 'POST', path: '/api/register', body: { username: 'johnny', password: 'Johnny#2024x' } });
  assert.equal(containsName.status, 400);
  const missing = await s.r({ method: 'POST', path: '/api/register', body: {} });
  assert.equal(missing.status, 400);
  const nonString = await s.r({ method: 'POST', path: '/api/register', body: { username: 'valid_user', password: 12345678 } });
  assert.equal(nonString.status, 400);
});

test('registration: duplicate usernames are rejected, case-insensitively', async (t) => {
  const s = await setup(); t.after(s.done);
  assert.equal((await s.r({ method: 'POST', path: '/api/register', body: { username: 'Sara', password: GOOD } })).status, 201);
  assert.equal((await s.r({ method: 'POST', path: '/api/register', body: { username: 'sara', password: GOOD } })).status, 409);
  assert.equal((await s.r({ method: 'POST', path: '/api/register', body: { username: 'SARA', password: GOOD } })).status, 409);
});

test('password is never stored in plain text', async (t) => {
  const s = await setup(); t.after(s.done);
  await s.r({ method: 'POST', path: '/api/register', body: { username: 'hidden', password: GOOD } });
  const raw = fs.readFileSync(s.dataFile, 'utf8');
  assert.ok(!raw.includes(GOOD));
  assert.match(raw, /scrypt\$/);
});

test('login: success, wrong password, unknown user (same message), username is case-insensitive', async (t) => {
  const s = await setup(); t.after(s.done);
  await s.r({ method: 'POST', path: '/api/register', body: { username: 'Omar', password: GOOD } });

  const ok = await s.r({ method: 'POST', path: '/api/login', body: { username: 'omar', password: GOOD } });
  assert.equal(ok.status, 200);
  assert.equal(ok.json.user.username, 'Omar');

  const wrong = await s.r({ method: 'POST', path: '/api/login', body: { username: 'Omar', password: GOOD + 'x' } });
  const unknown = await s.r({ method: 'POST', path: '/api/login', body: { username: 'ghost', password: GOOD } });
  assert.equal(wrong.status, 401);
  assert.equal(unknown.status, 401);
  assert.equal(wrong.json.error, unknown.json.error, 'must not reveal which part was wrong');
  assert.ok(!wrong.headers['set-cookie']);
});

test('login: malformed input returns 400/401 and never crashes', async (t) => {
  const s = await setup(); t.after(s.done);
  const bodies = [{}, { username: 'a' }, { password: 'a' }, { username: 5, password: 6 }, { username: {}, password: [] }, { username: '', password: '' }, { username: null, password: null }];
  for (const body of bodies) {
    const res = await s.r({ method: 'POST', path: '/api/login', body });
    assert.equal(res.status, 400, JSON.stringify(body));
  }
  const huge = await s.r({ method: 'POST', path: '/api/login', body: { username: 'x'.repeat(500), password: 'y'.repeat(500) } });
  assert.equal(huge.status, 401);
  // server still healthy
  assert.equal((await s.r({ path: '/' })).status, 200);
});

test('login: brute force lockout after 5 failures, even the correct password is then refused', async (t) => {
  const s = await setup(); t.after(s.done);
  await s.r({ method: 'POST', path: '/api/register', body: { username: 'victim', password: GOOD } });
  for (let i = 0; i < 5; i++) {
    const res = await s.r({ method: 'POST', path: '/api/login', body: { username: 'victim', password: 'Wrong!Pass1' } });
    assert.equal(res.status, 401, `attempt ${i + 1}`);
  }
  const locked = await s.r({ method: 'POST', path: '/api/login', body: { username: 'victim', password: GOOD } });
  assert.equal(locked.status, 429);
  assert.ok(locked.headers['retry-after']);
  // a different username is not affected
  await s.r({ method: 'POST', path: '/api/register', body: { username: 'bystander', password: GOOD } });
  assert.equal((await s.r({ method: 'POST', path: '/api/login', body: { username: 'bystander', password: GOOD } })).status, 200);
});

test('login: lockout expires and a successful login resets the counter', async (t) => {
  let clock = 1_000_000;
  const s = await setup({ now: () => clock, lockMs: 60_000 }); t.after(s.done);
  await s.r({ method: 'POST', path: '/api/register', body: { username: 'timed', password: GOOD } });
  for (let i = 0; i < 4; i++) await s.r({ method: 'POST', path: '/api/login', body: { username: 'timed', password: 'Wrong!Pass1' } });
  assert.equal((await s.r({ method: 'POST', path: '/api/login', body: { username: 'timed', password: GOOD } })).status, 200, 'success resets counter');
  for (let i = 0; i < 5; i++) await s.r({ method: 'POST', path: '/api/login', body: { username: 'timed', password: 'Wrong!Pass1' } });
  assert.equal((await s.r({ method: 'POST', path: '/api/login', body: { username: 'timed', password: GOOD } })).status, 429);
  clock += 61_000;
  assert.equal((await s.r({ method: 'POST', path: '/api/login', body: { username: 'timed', password: GOOD } })).status, 200);
});

test('sessions: /api/me needs a cookie, logout invalidates, tampered/expired cookies fail', async (t) => {
  let clock = 5_000_000;
  const s = await setup({ now: () => clock, sessionMs: 60_000 }); t.after(s.done);
  assert.equal((await s.r({ path: '/api/me' })).status, 401);
  assert.equal((await s.r({ path: '/api/me', headers: { Cookie: 'sid=deadbeef' } })).status, 401);

  const reg = await s.r({ method: 'POST', path: '/api/register', body: { username: 'sess', password: GOOD } });
  const cookie = cookieOf(reg);
  assert.equal((await s.r({ path: '/api/me', headers: { Cookie: cookie } })).status, 200);

  const out = await s.r({ method: 'POST', path: '/api/logout', headers: { Cookie: cookie }, body: {} });
  assert.equal(out.status, 200);
  assert.match(out.headers['set-cookie'][0], /Max-Age=0/);
  assert.equal((await s.r({ path: '/api/me', headers: { Cookie: cookie } })).status, 401, 'old cookie dead after logout');

  const login = await s.r({ method: 'POST', path: '/api/login', body: { username: 'sess', password: GOOD } });
  const c2 = cookieOf(login);
  assert.equal((await s.r({ path: '/api/me', headers: { Cookie: c2 } })).status, 200);
  clock += 61_000;
  assert.equal((await s.r({ path: '/api/me', headers: { Cookie: c2 } })).status, 401, 'expired');
});

test('logout without a session is harmless', async (t) => {
  const s = await setup(); t.after(s.done);
  assert.equal((await s.r({ method: 'POST', path: '/api/logout', body: {} })).status, 200);
});

test('request hardening: content type, bad JSON, size limit, cross-origin, methods, unknown routes', async (t) => {
  const s = await setup(); t.after(s.done);
  const base = { method: 'POST', path: '/api/login' };
  assert.equal((await s.r({ ...base, headers: { 'Content-Type': 'text/plain' }, raw: 'a=b' })).status, 415);
  assert.equal((await s.r({ ...base, headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, raw: 'username=a&password=b' })).status, 415);
  assert.equal((await s.r({ ...base, headers: { 'Content-Type': 'application/json' }, raw: '{broken' })).status, 400);
  assert.equal((await s.r({ ...base, headers: { 'Content-Type': 'application/json' }, raw: '[1,2]' })).status, 400);
  assert.equal((await s.r({ ...base, headers: { 'Content-Type': 'application/json' }, raw: 'null' })).status, 400);
  const big = await s.r({ ...base, headers: { 'Content-Type': 'application/json' }, raw: JSON.stringify({ username: 'a', password: 'x'.repeat(50_000) }) });
  assert.equal(big.status, 413);
  const evil = await s.r({ ...base, headers: { Origin: 'http://evil.example' }, body: { username: 'a', password: 'b' } });
  assert.equal(evil.status, 403);
  const same = await s.r({ ...base, headers: { Origin: `http://127.0.0.1:${s.port}` }, body: { username: 'a', password: 'b' } });
  assert.equal(same.status, 401, 'same-origin passes the origin check');
  const badOrigin = await s.r({ ...base, headers: { Origin: 'not a url' }, body: { username: 'a', password: 'b' } });
  assert.equal(badOrigin.status, 403);
  assert.equal((await s.r({ method: 'GET', path: '/api/login' })).status, 405);
  assert.equal((await s.r({ method: 'POST', path: '/api/me', body: {} })).status, 405);
  assert.equal((await s.r({ method: 'GET', path: '/api/nope' })).status, 404);
  assert.equal((await s.r({ method: 'DELETE', path: '/' })).status, 405);
});

test('static files: served with security headers; traversal and missing files blocked', async (t) => {
  const s = await setup(); t.after(s.done);
  const home = await s.r({ path: '/' });
  assert.equal(home.status, 200);
  assert.match(home.headers['content-type'], /text\/html/);
  assert.match(home.text, /Sign in/);
  assert.match(home.headers['content-security-policy'], /default-src 'self'/);
  assert.equal(home.headers['x-content-type-options'], 'nosniff');
  assert.equal(home.headers['x-frame-options'], 'DENY');
  assert.equal((await s.r({ path: '/style.css' })).status, 200);
  assert.match((await s.r({ path: '/app.js' })).headers['content-type'], /javascript/);
  assert.equal((await s.r({ method: 'HEAD', path: '/' })).status, 200);

  for (const p of ['/../package.json', '/%2e%2e/package.json', '/..%2fpackage.json', '/%2e%2e%2f%2e%2e%2fetc/passwd', '/..\\package.json', '/%00', '/missing.html', '/data/users.json', '/lib', '/server.js']) {
    const res = await s.r({ path: p });
    assert.ok([400, 404].includes(res.status), `${p} -> ${res.status}`);
    assert.ok(!res.text.includes('"name": "gatehouse-login"'), `${p} leaked package.json`);
  }
});

test('data survives a restart', async (t) => {
  const s = await setup(); t.after(s.done);
  await s.r({ method: 'POST', path: '/api/register', body: { username: 'persist', password: GOOD } });
  await s.app.close();
  const app2 = createApp({ dataFile: s.dataFile });
  const port2 = await app2.listen(0);
  t.after(() => app2.close());
  const res = await request(port2, { method: 'POST', path: '/api/login', body: { username: 'persist', password: GOOD } });
  assert.equal(res.status, 200);
});

test('concurrent registrations of the same username: exactly one wins', async (t) => {
  const s = await setup(); t.after(s.done);
  const results = await Promise.all(Array.from({ length: 8 }, () =>
    s.r({ method: 'POST', path: '/api/register', body: { username: 'racer', password: GOOD } })));
  const codes = results.map((r) => r.status).sort();
  assert.equal(codes.filter((c) => c === 201).length, 1);
  assert.equal(codes.filter((c) => c === 409).length, 7);
});

test('secure cookie flag is set when enabled', async (t) => {
  const s = await setup({ secureCookie: true }); t.after(s.done);
  const res = await s.r({ method: 'POST', path: '/api/register', body: { username: 'secure1', password: GOOD } });
  assert.match(res.headers['set-cookie'][0], /; Secure/);
});

test('registration flood is rate limited per IP', async (t) => {
  const s = await setup({ maxRegistrations: 3 }); t.after(s.done);
  const codes = [];
  for (let i = 0; i < 5; i++) {
    codes.push((await s.r({ method: 'POST', path: '/api/register', body: { username: `flood${i}`, password: GOOD } })).status);
  }
  assert.deepEqual(codes, [201, 201, 201, 429, 429]);
});
