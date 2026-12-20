'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { validateUsername, validatePassword, passwordChecks, normalizeUsername } = require('../lib/validate');
const { hashPassword, verifyPassword } = require('../lib/password');
const { RateLimiter } = require('../lib/ratelimit');
const { UserStore } = require('../lib/store');

test('username validation', () => {
  assert.equal(validateUsername('ali_123'), null);
  assert.equal(validateUsername('  ali  '), null);
  for (const bad of ['', '  ', 'ab', 'a'.repeat(21), 'has space', 'ali-khan', 'ali@x', '<script>', "o'neil", undefined, null, 123, {}, []]) {
    assert.ok(validateUsername(bad), `should reject ${JSON.stringify(bad)}`);
  }
  assert.equal(normalizeUsername('  AliKhan '), 'alikhan');
});

test('password validation accepts a strong password', () => {
  assert.equal(validatePassword('Str0ng!Pass', 'ali'), null);
  assert.equal(validatePassword('Tr1cky#Pa55word', 'bob'), null);
});

test('password validation rejects each weakness', () => {
  const cases = {
    short: 'Ab1!xyz',
    noLower: 'ABCDEFG1!',
    noUpper: 'abcdefg1!',
    noDigit: 'Abcdefgh!',
    noSpecial: 'Abcdefg12',
    spaces: 'Abcd 1234!x',
    containsUser: 'Zaliabc1!X',
    common: 'Password123',
    tooLong: 'Aa1!' + 'x'.repeat(130),
    empty: '',
    notString: 12345678,
    nullish: null,
  };
  for (const [name, pw] of Object.entries(cases)) {
    assert.ok(validatePassword(pw, 'ali'), `case "${name}" should be rejected`);
  }
});

test('"Password@123" and similar common passwords are blocked', () => {
  assert.ok(validatePassword('Password@123', 'zed'));
  assert.ok(validatePassword('P@ssw0rd', 'zed'));
});

test('passwordChecks reports individual rules', () => {
  const c = passwordChecks('abc', 'x');
  assert.equal(c.find((r) => r.id === 'length').ok, false);
  assert.equal(c.find((r) => r.id === 'lower').ok, true);
  assert.equal(c.find((r) => r.id === 'upper').ok, false);
});

test('hash and verify password', async () => {
  const h = await hashPassword('Str0ng!Pass');
  assert.match(h, /^scrypt\$/);
  assert.ok(!h.includes('Str0ng'));
  assert.equal(await verifyPassword('Str0ng!Pass', h), true);
  assert.equal(await verifyPassword('str0ng!Pass', h), false);
  assert.equal(await verifyPassword('', h), false);
  const h2 = await hashPassword('Str0ng!Pass');
  assert.notEqual(h, h2, 'salts must differ');
});

test('verifyPassword handles garbage hashes safely', async () => {
  for (const bad of ['', 'x', 'scrypt$1$2', 'bcrypt$1$2$3$4$5', null, undefined, 'scrypt$a$b$c$d$e']) {
    assert.equal(await verifyPassword('whatever', bad), false);
  }
});

test('rate limiter locks after max failures, then unlocks', () => {
  let t = 1000;
  const rl = new RateLimiter({ max: 3, windowMs: 60000, lockMs: 10000, now: () => t });
  assert.equal(rl.check('k'), 0);
  rl.fail('k'); rl.fail('k');
  assert.equal(rl.check('k'), 0);
  rl.fail('k');
  assert.equal(rl.check('k'), 10000);
  t += 4000;
  assert.equal(rl.check('k'), 6000);
  t += 6001;
  assert.equal(rl.check('k'), 0);
  rl.fail('k');
  assert.equal(rl.check('k'), 0, 'counter restarts after unlock');
});

test('rate limiter window expiry and reset', () => {
  let t = 0;
  const rl = new RateLimiter({ max: 3, windowMs: 1000, lockMs: 5000, now: () => t });
  rl.fail('a'); rl.fail('a');
  t = 2000;
  rl.fail('a');
  assert.equal(rl.check('a'), 0, 'old failures expired, so no lock');
  rl.fail('b'); rl.fail('b'); rl.fail('b');
  assert.ok(rl.check('b') > 0);
  rl.reset('b');
  assert.equal(rl.check('b'), 0);
  rl.sweep();
});

test('user store persists, rejects duplicates, and detects corruption', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'store-'));
  const file = path.join(dir, 'sub', 'users.json');
  const s = new UserStore(file);
  assert.equal(s.create('ali', { username: 'Ali', passwordHash: 'h' }), true);
  assert.equal(s.create('ali', { username: 'Ali2', passwordHash: 'h2' }), false);
  const s2 = new UserStore(file);
  assert.equal(s2.get('ali').username, 'Ali');
  assert.equal(s2.get('nobody'), null);
  fs.writeFileSync(file, '{not json');
  assert.throws(() => new UserStore(file), /corrupted/);
  fs.rmSync(dir, { recursive: true, force: true });
});
