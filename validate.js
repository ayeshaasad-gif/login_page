'use strict';

const USERNAME_RE = /^[a-zA-Z0-9_]{3,20}$/;
const COMMON = new Set([
  'password', 'password1', 'password123', 'password@123', 'qwerty123', 'qwertyuiop',
  '12345678', '123456789', '1234567890', 'iloveyou', 'admin123', 'welcome123',
  'letmein123', 'abc12345', 'pakistan123', 'passw0rd', 'p@ssw0rd', 'p@ssword1',
]);

function normalizeUsername(u) {
  return String(u).trim().toLowerCase();
}

function validateUsername(u) {
  if (typeof u !== 'string' || u.trim() === '') return 'Username is required.';
  if (!USERNAME_RE.test(u.trim())) {
    return 'Username must be 3 to 20 characters: letters, numbers or underscore.';
  }
  return null;
}

// Each check: { id, label, ok }
function passwordChecks(pw, username) {
  const p = typeof pw === 'string' ? pw : '';
  const u = typeof username === 'string' ? username.trim().toLowerCase() : '';
  return [
    { id: 'length', label: 'At least 8 characters', ok: p.length >= 8 && p.length <= 128 },
    { id: 'lower', label: 'One lowercase letter', ok: /[a-z]/.test(p) },
    { id: 'upper', label: 'One uppercase letter', ok: /[A-Z]/.test(p) },
    { id: 'digit', label: 'One number', ok: /[0-9]/.test(p) },
    { id: 'special', label: 'One special character (!@#$...)', ok: /[^A-Za-z0-9]/.test(p) },
    { id: 'nospace', label: 'No spaces', ok: p.length > 0 && !/\s/.test(p) },
    {
      id: 'notuser',
      label: 'Does not contain your username',
      ok: !(u.length >= 3 && p.toLowerCase().includes(u)),
    },
    { id: 'common', label: 'Not a commonly used password', ok: p.length > 0 && !COMMON.has(p.toLowerCase()) },
  ];
}

function validatePassword(pw, username) {
  if (typeof pw !== 'string' || pw === '') return 'Password is required.';
  if (pw.length > 128) return 'Password must be at most 128 characters.';
  const failed = passwordChecks(pw, username).find((c) => !c.ok);
  return failed ? `Password rule not met: ${failed.label.toLowerCase()}.` : null;
}

module.exports = { USERNAME_RE, normalizeUsername, validateUsername, passwordChecks, validatePassword };
