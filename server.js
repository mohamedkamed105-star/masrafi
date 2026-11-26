const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const DATA_FILE = path.join(__dirname, 'data.json');

// ---------- tiny JSON store ----------
function loadDB() {
  try { return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); }
  catch { return { users: {}, sessions: {} }; }
}
function saveDB(db) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(db));
}

// ---------- auth helpers ----------
function hashPassword(password, salt) {
  salt = salt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 32).toString('hex');
  return { salt, hash };
}
function verifyPassword(password, salt, hash) {
  const test = crypto.scryptSync(password, salt, 32);
  const real = Buffer.from(hash, 'hex');
  return test.length === real.length && crypto.timingSafeEqual(test, real);
}
function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach(p => {
    const i = p.indexOf('=');
    if (i > -1) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}
function getUser(req, db) {
  const token = parseCookies(req).masrafi_session;
  if (!token) return null;
  const s = db.sessions[token];
  if (!s || s.expires < Date.now()) return null;
  return s.username;
}
function monthData(user, mk) {
  user.months = user.months || {};
  if (!user.months[mk]) user.months[mk] = { budget: 0, expenses: [], plans: [] };
  return user.months[mk];
}

// ---------- http helpers ----------
function send(res, code, obj, headers) {
  res.writeHead(code, Object.assign({ 'Content-Type': 'application/json; charset=utf-8' }, headers || {}));
  res.end(JSON.stringify(obj));
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', c => { body += c; if (body.length > 1e6) req.destroy(); });
    req.on('end', () => { try { resolve(body ? JSON.parse(body) : {}); } catch (e) { reject(e); } });
    req.on('error', reject);
  });
}
const validMonth = mk => /^\d{4}-(0[1-9]|1[0-2])$/.test(mk || '');
const validDate = d => /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/.test(d || '');

const server = http.createServer(async (req, res) => {
  const url = req.url.split('?')[0];
  const db = loadDB();

  // ----- static -----
  if (req.method === 'GET' && (url === '/' || url === '/index.html')) {
    fs.readFile(path.join(__dirname, 'index.html'), (err, data) => {
      if (err) { res.writeHead(500); res.end('Server error'); return; }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(data);
    });
    return;
  }

  // ----- auth -----
  if (url === '/api/signup' && req.method === 'POST') {
    const b = await readBody(req).catch(() => null);
    const username = String(b && b.username || '').trim();
    const password = String(b && b.password || '');
    if (!/^[\u0621-\u064Aa-zA-Z0-9_.-]{2,30}$/.test(username))
      return send(res, 400, { error: 'اسم المستخدم لازم يبقى من 2 لـ 30 حرف (حروف أو أرقام)' });
    if (password.length < 4)
      return send(res, 400, { error: 'كلمة السر لازم تبقى 4 حروف على الأقل' });
    if (db.users[username])
      return send(res, 409, { error: 'اسم المستخدم ده متاخد، جرّب اسم تاني' });
    const { salt, hash } = hashPassword(password);
    db.users[username] = { salt, hash, months: {} };
    const token = crypto.randomBytes(24).toString('hex');
    db.sessions[token] = { username, expires: Date.now() + 30 * 24 * 3600 * 1000 };
    saveDB(db);
    return send(res, 200, { ok: true, username }, {
      'Set-Cookie': `masrafi_session=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${30 * 24 * 3600}`
    });
  }

  if (url === '/api/login' && req.method === 'POST') {
    const b = await readBody(req).catch(() => null);
    const username = String(b && b.username || '').trim();
    const password = String(b && b.password || '');
    const u = db.users[username];
    if (!u || !verifyPassword(password, u.salt, u.hash))
      return send(res, 401, { error: 'اسم المستخدم أو كلمة السر غلط' });
    const token = crypto.randomBytes(24).toString('hex');
    db.sessions[token] = { username, expires: Date.now() + 30 * 24 * 3600 * 1000 };
    saveDB(db);
    return send(res, 200, { ok: true, username }, {
      'Set-Cookie': `masrafi_session=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${30 * 24 * 3600}`
    });
  }

  if (url === '/api/logout' && req.method === 'POST') {
    const token = parseCookies(req).masrafi_session;
    if (token && db.sessions[token]) { delete db.sessions[token]; saveDB(db); }
    return send(res, 200, { ok: true }, {
      'Set-Cookie': 'masrafi_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0'
    });
  }

  if (url === '/api/me' && req.method === 'GET') {
    const uname = getUser(req, db);
    return send(res, 200, { username: uname });
  }

  // ----- data (auth required) -----
  if (url.startsWith('/api/')) {
    const uname = getUser(req, db);
    if (!uname) return send(res, 401, { error: 'سجّل دخول الأول' });
    const user = db.users[uname];

    if (url === '/api/month' && req.method === 'GET') {
      const mk = new URL(req.url, 'http://x').searchParams.get('m');
      if (!validMonth(mk)) return send(res, 400, { error: 'شهر غلط' });
      return send(res, 200, monthData(user, mk));
    }

    if (url === '/api/budget' && req.method === 'POST') {
      const b = await readBody(req).catch(() => null);
      if (!b || !validMonth(b.m)) return send(res, 400, { error: 'شهر غلط' });
      const v = Number(b.budget);
      if (isNaN(v) || v < 0) return send(res, 400, { error: 'مبلغ غلط' });
      monthData(user, b.m).budget = v;
      saveDB(db);
      return send(res, 200, { ok: true });
    }

    if (url === '/api/expense' && req.method === 'POST') {
      const b = await readBody(req).catch(() => null);
      if (!b || !validMonth(b.m)) return send(res, 400, { error: 'شهر غلط' });
      const name = String(b.name || '').trim().slice(0, 100);
      const amt = Number(b.amt);
      if (!name) return send(res, 400, { error: 'اكتب اسم الحاجة' });
      if (isNaN(amt) || amt <= 0) return send(res, 400, { error: 'مبلغ غلط' });
      if (!validDate(b.date) || b.date.slice(0, 7) !== b.m) return send(res, 400, { error: 'تاريخ غلط' });
      const md = monthData(user, b.m);
      const exp = { id: Date.now() + Math.floor(Math.random() * 1000), name, amt, cat: String(b.cat || 'other'), date: b.date, ts: Date.now() };
      md.expenses.push(exp);
      saveDB(db);
      return send(res, 200, { ok: true, expense: exp });
    }

    if (url === '/api/expense' && req.method === 'DELETE') {
      const b = await readBody(req).catch(() => null);
      if (!b || !validMonth(b.m)) return send(res, 400, { error: 'شهر غلط' });
      const md = monthData(user, b.m);
      md.expenses = md.expenses.filter(e => e.id !== b.id);
      saveDB(db);
      return send(res, 200, { ok: true });
    }

    if (url === '/api/plan' && req.method === 'POST') {
      const b = await readBody(req).catch(() => null);
      if (!b || !validMonth(b.m)) return send(res, 400, { error: 'شهر غلط' });
      const name = String(b.name || '').trim().slice(0, 100);
      if (!name) return send(res, 400, { error: 'اكتب اسم الحاجة' });
      const amt = Number(b.amt);
      const md = monthData(user, b.m);
      const plan = { id: Date.now() + Math.floor(Math.random() * 1000), name, amt: isNaN(amt) || amt < 0 ? 0 : amt, done: false };
      md.plans.push(plan);
      saveDB(db);
      return send(res, 200, { ok: true, plan });
    }

    if (url === '/api/plan' && req.method === 'PUT') {
      const b = await readBody(req).catch(() => null);
      if (!b || !validMonth(b.m)) return send(res, 400, { error: 'شهر غلط' });
      const md = monthData(user, b.m);
      const p = md.plans.find(x => x.id === b.id);
      if (!p) return send(res, 404, { error: 'مش موجود' });
      p.done = !!b.done;
      if (p.done && b.convert && p.amt > 0 && validDate(b.date) && b.date.slice(0, 7) === b.m) {
        md.expenses.push({ id: Date.now() + Math.floor(Math.random() * 1000), name: p.name, amt: p.amt, cat: 'other', date: b.date, ts: Date.now() });
      }
      saveDB(db);
      return send(res, 200, { ok: true });
    }

    if (url === '/api/plan' && req.method === 'DELETE') {
      const b = await readBody(req).catch(() => null);
      if (!b || !validMonth(b.m)) return send(res, 400, { error: 'شهر غلط' });
      const md = monthData(user, b.m);
      md.plans = md.plans.filter(x => x.id !== b.id);
      saveDB(db);
      return send(res, 200, { ok: true });
    }

    if (url === '/api/year' && req.method === 'GET') {
      const y = new URL(req.url, 'http://x').searchParams.get('y');
      if (!/^\d{4}$/.test(y || '')) return send(res, 400, { error: 'سنة غلط' });
      const months = user.months || {};
      const out = [];
      for (let mo = 1; mo <= 12; mo++) {
        const mk = y + '-' + String(mo).padStart(2, '0');
        const md = months[mk] || { budget: 0, expenses: [] };
        out.push({
          m: mk,
          budget: md.budget || 0,
          spent: (md.expenses || []).reduce((s, e) => s + e.amt, 0),
          count: (md.expenses || []).length,
          byCat: (md.expenses || []).reduce((acc, e) => { acc[e.cat] = (acc[e.cat] || 0) + e.amt; return acc; }, {})
        });
      }
      return send(res, 200, { months: out });
    }

    return send(res, 404, { error: 'Not found' });
  }

  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('Not found');
});

server.listen(PORT, () => console.log('Masrafi listening on ' + PORT));
