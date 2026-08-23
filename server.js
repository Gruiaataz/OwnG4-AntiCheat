const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const { Pool } = require('pg');
const crypto = require('crypto');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false });

function normalizeEmail(v) { return String(v || '').trim().toLowerCase(); }
function gravatar(email) {
  const hash = crypto.createHash('md5').update(normalizeEmail(email)).digest('hex');
  return `https://www.gravatar.com/avatar/${hash}?s=256&d=identicon`;
}
function publicUser(row) { return row ? { id: row.id, email: row.email, avatarUrl: row.avatar_url, createdAt: row.created_at } : null; }

async function initDb() {
  await pool.query(`CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    avatar_url TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
  )`);
}

app.use(express.json({ limit: '100kb' }));
app.use(express.urlencoded({ extended: true }));
app.use(session({
  secret: process.env.SESSION_SECRET || 'owng4-dev-secret-change-me',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 1000 * 60 * 60 * 24 * 30 }
}));

app.get('/api/me', async (req, res) => {
  if (!req.session.userId) return res.json({ user: null });
  const { rows } = await pool.query('SELECT * FROM users WHERE id = $1', [req.session.userId]);
  if (!rows[0]) { req.session.destroy(() => {}); return res.json({ user: null }); }
  res.json({ user: publicUser(rows[0]) });
});

app.post('/api/register', async (req, res) => {
  try {
    const email = normalizeEmail(req.body.email), password = String(req.body.password || '');
    if (!/^\S+@\S+\.\S+$/.test(email)) return res.status(400).json({ error: 'Enter a valid email address.' });
    if (password.length < 6) return res.status(400).json({ error: 'Password must contain at least 6 characters.' });
    const exists = await pool.query('SELECT id FROM users WHERE email = $1', [email]);
    if (exists.rows[0]) return res.status(409).json({ error: 'An account with this email already exists.' });
    const hash = await bcrypt.hash(password, 12), createdAt = new Date();
    const avatarUrl = gravatar(email);
    const result = await pool.query('INSERT INTO users (email,password_hash,avatar_url,created_at) VALUES ($1,$2,$3,$4) RETURNING *', [email, hash, avatarUrl, createdAt]);
    req.session.userId = result.rows[0].id;
    res.status(201).json({ user: publicUser(result.rows[0]) });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Account creation failed. Please try again.' }); }
});

app.post('/api/login', async (req, res) => {
  try {
    const email = normalizeEmail(req.body.email), password = String(req.body.password || '');
    const result = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
    const row = result.rows[0];
    if (!row || !(await bcrypt.compare(password, row.password_hash))) return res.status(401).json({ error: 'Incorrect email or password.' });
    req.session.userId = row.id;
    res.json({ user: publicUser(row) });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Login failed. Please try again.' }); }
});

app.post('/api/logout', (req, res) => req.session.destroy(() => res.json({ ok: true })));
app.get('/health', async (req, res) => { try { await pool.query('SELECT 1'); res.json({ ok: true, service: 'OwnG4 Anti Cheat' }); } catch { res.status(503).json({ ok: false }); } });
app.use(express.static(path.join(__dirname, 'public')));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

initDb().then(() => app.listen(PORT, () => console.log(`OwnG4 running on port ${PORT}`))).catch(err => { console.error('Database initialization failed:', err); process.exit(1); });
