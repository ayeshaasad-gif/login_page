'use strict';
(function () {
  const $ = (id) => document.getElementById(id);

  const views = { loading: $('view-loading'), auth: $('view-auth'), home: $('view-home') };
  function show(name) {
    for (const [k, el] of Object.entries(views)) el.hidden = k !== name;
  }

  // ---- API helper ----
  async function api(method, url, body) {
    let res;
    try {
      res = await fetch(url, {
        method,
        credentials: 'same-origin',
        headers: body ? { 'Content-Type': 'application/json' } : undefined,
        body: body ? JSON.stringify(body) : undefined,
      });
    } catch {
      return { ok: false, status: 0, error: 'Cannot reach the server. Check that it is running and try again.' };
    }
    let data = {};
    try { data = await res.json(); } catch { /* non-JSON response */ }
    return { ok: res.ok, status: res.status, data, error: data.error || 'Something went wrong. Please try again.' };
  }

  // ---- Password rules (server re-checks everything) ----
  const COMMON = ['password', 'password1', 'password123', 'password@123', 'qwerty123', 'qwertyuiop', '12345678',
    '123456789', '1234567890', 'iloveyou', 'admin123', 'welcome123', 'letmein123', 'abc12345', 'pakistan123',
    'passw0rd', 'p@ssw0rd', 'p@ssword1'];
  function checks(pw, username) {
    const u = username.trim().toLowerCase();
    return [
      ['At least 8 characters', pw.length >= 8 && pw.length <= 128],
      ['One lowercase letter', /[a-z]/.test(pw)],
      ['One uppercase letter', /[A-Z]/.test(pw)],
      ['One number', /[0-9]/.test(pw)],
      ['One special character (!@#$...)', /[^A-Za-z0-9]/.test(pw)],
      ['No spaces', pw.length > 0 && !/\s/.test(pw)],
      ['Does not contain your username', !(u.length >= 3 && pw.toLowerCase().includes(u))],
      ['Not a commonly used password', pw.length > 0 && !COMMON.includes(pw.toLowerCase())],
    ];
  }

  const rulesList = $('rules');
  const meterBar = $('meter-bar');
  function renderRules() {
    const list = checks($('reg-password').value, $('reg-username').value);
    rulesList.textContent = '';
    for (const [label, ok] of list) {
      const li = document.createElement('li');
      li.textContent = label;
      if (ok) li.className = 'ok';
      rulesList.appendChild(li);
    }
    const passed = list.filter((c) => c[1]).length;
    meterBar.style.width = `${(passed / list.length) * 100}%`;
    meterBar.style.backgroundColor = passed === list.length ? '#17703f' : passed >= 6 ? '#b86e00' : '#b3261e';
    return passed === list.length;
  }

  // ---- Tabs ----
  function selectTab(which) {
    const login = which === 'login';
    $('tab-login').setAttribute('aria-selected', String(login));
    $('tab-register').setAttribute('aria-selected', String(!login));
    $('login-form').hidden = !login;
    $('register-form').hidden = login;
    $('login-msg').textContent = '';
    $('register-msg').textContent = '';
    (login ? $('login-username') : $('reg-username')).focus();
  }
  $('tab-login').addEventListener('click', () => selectTab('login'));
  $('tab-register').addEventListener('click', () => selectTab('register'));

  // ---- Show / hide password ----
  document.querySelectorAll('.reveal').forEach((btn) => {
    btn.addEventListener('click', () => {
      const input = $(btn.dataset.target);
      const showing = input.type === 'text';
      input.type = showing ? 'password' : 'text';
      btn.textContent = showing ? 'Show' : 'Hide';
      btn.setAttribute('aria-pressed', String(!showing));
    });
  });

  // ---- Helpers ----
  function setMsg(el, text) { el.textContent = text; }
  function formatDate(iso) {
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? 'today' : d.toLocaleDateString(undefined, { year: 'numeric', month: 'long', day: 'numeric' });
  }
  function showHome(user) {
    $('home-name').textContent = user.username;
    $('home-since').textContent = formatDate(user.createdAt);
    document.title = 'Gatehouse | Account';
    show('home');
    $('logout-btn').focus();
  }
  function showAuth() {
    document.title = 'Gatehouse | Sign in';
    $('login-form').reset();
    $('register-form').reset();
    renderRules();
    show('auth');
    selectTab('login');
  }

  // ---- Login ----
  $('login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const msg = $('login-msg');
    const btn = $('login-submit');
    const username = $('login-username').value.trim();
    const password = $('login-password').value;
    if (!username || !password) return setMsg(msg, 'Enter your username and password.');
    btn.disabled = true;
    setMsg(msg, '');
    const r = await api('POST', '/api/login', { username, password });
    btn.disabled = false;
    if (!r.ok) {
      $('login-password').value = '';
      return setMsg(msg, r.error);
    }
    showHome(r.data.user);
  });

  // ---- Register ----
  $('reg-password').addEventListener('input', renderRules);
  $('reg-username').addEventListener('input', renderRules);

  $('register-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const msg = $('register-msg');
    const btn = $('register-submit');
    const username = $('reg-username').value.trim();
    const password = $('reg-password').value;
    const confirm = $('reg-confirm').value;
    if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) {
      return setMsg(msg, 'Username must be 3 to 20 characters: letters, numbers or underscore.');
    }
    if (!renderRules()) return setMsg(msg, 'Your password does not meet all the rules listed above.');
    if (password !== confirm) return setMsg(msg, 'The two passwords do not match.');
    btn.disabled = true;
    setMsg(msg, '');
    const r = await api('POST', '/api/register', { username, password });
    btn.disabled = false;
    if (!r.ok) return setMsg(msg, r.error);
    showHome(r.data.user);
  });

  // ---- Logout ----
  $('logout-btn').addEventListener('click', async () => {
    const btn = $('logout-btn');
    btn.disabled = true;
    await api('POST', '/api/logout');
    btn.disabled = false;
    showAuth();
  });

  // ---- Start ----
  (async function init() {
    const r = await api('GET', '/api/me');
    if (r.ok && r.data && r.data.user) showHome(r.data.user);
    else showAuth();
  })();
})();
