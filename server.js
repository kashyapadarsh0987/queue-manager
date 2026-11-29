const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');

const PORT = process.env.PORT || 3000;
const SECRET = process.env.JWT_SECRET || 'dev-secret-change-me';

const db = new Database(process.env.DB_FILE || path.join(__dirname, 'queue.db'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
CREATE TABLE IF NOT EXISTS managers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS queues (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  manager_id INTEGER NOT NULL REFERENCES managers(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  queue_id INTEGER NOT NULL REFERENCES queues(id) ON DELETE CASCADE,
  number INTEGER NOT NULL,                 -- human-friendly token number, per queue
  name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'waiting',  -- waiting | serving | served | cancelled
  position INTEGER NOT NULL,               -- ordering among waiting tokens
  created_at INTEGER NOT NULL,
  started_at INTEGER,
  ended_at INTEGER
);
CREATE TABLE IF NOT EXISTS queue_events (    -- queue length history for trends
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  queue_id INTEGER NOT NULL REFERENCES queues(id) ON DELETE CASCADE,
  ts INTEGER NOT NULL,
  length INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tokens_queue ON tokens(queue_id, status, position);
CREATE INDEX IF NOT EXISTS idx_events_queue ON queue_events(queue_id, ts);
`);

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ---------- helpers ----------
const bad = (res, msg, code = 400) => res.status(code).json({ error: msg });
const cleanName = (s, max) => (typeof s === 'string' ? s.trim().slice(0, max) : '');

function auth(req, res, next) {
  const h = req.headers.authorization || '';
  try {
    req.user = jwt.verify(h.replace('Bearer ', ''), SECRET);
    next();
  } catch {
    bad(res, 'Unauthorized', 401);
  }
}
const ownQueue = (req) =>
  db.prepare('SELECT * FROM queues WHERE id = ? AND manager_id = ?').get(req.params.id, req.user.id);
const ownToken = (req) =>
  db.prepare(`SELECT t.* FROM tokens t JOIN queues q ON q.id = t.queue_id
              WHERE t.id = ? AND q.manager_id = ?`).get(req.params.id, req.user.id);
const waitingCount = (qid) =>
  db.prepare("SELECT COUNT(*) c FROM tokens WHERE queue_id = ? AND status = 'waiting'").get(qid).c;
const snapshot = (qid) =>
  db.prepare('INSERT INTO queue_events (queue_id, ts, length) VALUES (?, ?, ?)')
    .run(qid, Date.now(), waitingCount(qid));

// ---------- auth ----------
function credentials(req, res) {
  const username = cleanName(req.body.username, 40).toLowerCase();
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  if (username.length < 3) return bad(res, 'Username must be at least 3 characters');
  if (password.length < 6) return bad(res, 'Password must be at least 6 characters');
  return { username, password };
}
const issue = (m) => ({
  token: jwt.sign({ id: m.id, username: m.username }, SECRET, { expiresIn: '12h' }),
  username: m.username,
});

app.post('/api/register', (req, res) => {
  const c = credentials(req, res);
  if (!c) return;
  if (db.prepare('SELECT 1 FROM managers WHERE username = ?').get(c.username))
    return bad(res, 'Username already taken', 409);
  const id = db.prepare('INSERT INTO managers (username, password_hash) VALUES (?, ?)')
    .run(c.username, bcrypt.hashSync(c.password, 10)).lastInsertRowid;
  res.status(201).json(issue({ id, username: c.username }));
});

app.post('/api/login', (req, res) => {
  const username = cleanName(req.body.username, 40).toLowerCase();
  const m = db.prepare('SELECT * FROM managers WHERE username = ?').get(username);
  if (!m || !bcrypt.compareSync(String(req.body.password || ''), m.password_hash))
    return bad(res, 'Invalid username or password', 401);
  res.json(issue(m));
});

// ---------- queues ----------
app.get('/api/queues', auth, (req, res) => {
  const rows = db.prepare('SELECT * FROM queues WHERE manager_id = ? ORDER BY id').all(req.user.id);
  res.json(rows.map((q) => ({ ...q, waiting: waitingCount(q.id) })));
});

app.post('/api/queues', auth, (req, res) => {
  const name = cleanName(req.body.name, 60);
  if (!name) return bad(res, 'Queue name is required');
  const id = db.prepare('INSERT INTO queues (manager_id, name, created_at) VALUES (?, ?, ?)')
    .run(req.user.id, name, Date.now()).lastInsertRowid;
  snapshot(id);
  res.status(201).json({ id, name, waiting: 0 });
});

app.delete('/api/queues/:id', auth, (req, res) => {
  if (!ownQueue(req)) return bad(res, 'Queue not found', 404);
  db.prepare('DELETE FROM queues WHERE id = ?').run(req.params.id);
  res.json({ ok: true });
});

// ---------- tokens ----------
app.get('/api/queues/:id/tokens', auth, (req, res) => {
  const queue = ownQueue(req);
  if (!queue) return bad(res, 'Queue not found', 404);
  const waiting = db.prepare("SELECT * FROM tokens WHERE queue_id = ? AND status = 'waiting' ORDER BY position")
    .all(queue.id);
  const serving = db.prepare("SELECT * FROM tokens WHERE queue_id = ? AND status = 'serving' ORDER BY started_at")
    .all(queue.id);
  res.json({ queue, waiting, serving, now: Date.now() });
});

app.post('/api/queues/:id/tokens', auth, (req, res) => {
  const queue = ownQueue(req);
  if (!queue) return bad(res, 'Queue not found', 404);
  const name = cleanName(req.body.name, 60);
  if (!name) return bad(res, 'Person name is required');
  const token = db.transaction(() => {
    const { n } = db.prepare('SELECT COALESCE(MAX(number), 0) + 1 n FROM tokens WHERE queue_id = ?').get(queue.id);
    const { p } = db.prepare("SELECT COALESCE(MAX(position), 0) + 1 p FROM tokens WHERE queue_id = ? AND status = 'waiting'").get(queue.id);
    const id = db.prepare('INSERT INTO tokens (queue_id, number, name, position, created_at) VALUES (?, ?, ?, ?, ?)')
      .run(queue.id, n, name, p, Date.now()).lastInsertRowid;
    snapshot(queue.id);
    return db.prepare('SELECT * FROM tokens WHERE id = ?').get(id);
  })();
  res.status(201).json(token);
});

app.post('/api/tokens/:id/move', auth, (req, res) => {
  const t = ownToken(req);
  if (!t) return bad(res, 'Token not found', 404);
  if (t.status !== 'waiting') return bad(res, 'Only waiting tokens can be moved', 409);
  const dir = req.body.direction;
  if (dir !== 'up' && dir !== 'down') return bad(res, 'direction must be "up" or "down"');
  const sql = dir === 'up'
    ? "SELECT * FROM tokens WHERE queue_id = ? AND status = 'waiting' AND position < ? ORDER BY position DESC LIMIT 1"
    : "SELECT * FROM tokens WHERE queue_id = ? AND status = 'waiting' AND position > ? ORDER BY position ASC LIMIT 1";
  db.transaction(() => {
    const other = db.prepare(sql).get(t.queue_id, t.position);
    if (!other) return; // already at the edge
    const set = db.prepare('UPDATE tokens SET position = ? WHERE id = ?');
    set.run(other.position, t.id);
    set.run(t.position, other.id);
  })();
  res.json({ ok: true });
});

app.post('/api/queues/:id/serve-next', auth, (req, res) => {
  const queue = ownQueue(req);
  if (!queue) return bad(res, 'Queue not found', 404);
  const result = db.transaction(() => {
    const top = db.prepare("SELECT * FROM tokens WHERE queue_id = ? AND status = 'waiting' ORDER BY position LIMIT 1")
      .get(queue.id);
    if (!top) return null;
    db.prepare("UPDATE tokens SET status = 'serving', started_at = ? WHERE id = ?").run(Date.now(), top.id);
    snapshot(queue.id);
    return top;
  })();
  if (!result) return bad(res, 'The queue is empty', 409);
  res.json(result);
});

app.post('/api/tokens/:id/complete', auth, (req, res) => {
  const t = ownToken(req);
  if (!t) return bad(res, 'Token not found', 404);
  if (t.status !== 'serving') return bad(res, 'Token is not being served', 409);
  db.prepare("UPDATE tokens SET status = 'served', ended_at = ? WHERE id = ?").run(Date.now(), t.id);
  res.json({ ok: true });
});

app.post('/api/tokens/:id/cancel', auth, (req, res) => {
  const t = ownToken(req);
  if (!t) return bad(res, 'Token not found', 404);
  if (t.status !== 'waiting') return bad(res, 'Only waiting tokens can be cancelled', 409);
  db.transaction(() => {
    db.prepare("UPDATE tokens SET status = 'cancelled', ended_at = ? WHERE id = ?").run(Date.now(), t.id);
    snapshot(t.queue_id);
  })();
  res.json({ ok: true });
});

// ---------- analytics ----------
app.get('/api/queues/:id/analytics', auth, (req, res) => {
  const queue = ownQueue(req);
  if (!queue) return bad(res, 'Queue not found', 404);
  const avg = (a) => (a.length ? a.reduce((s, x) => s + x, 0) / a.length : 0);

  const started = db.prepare(`SELECT number, created_at, started_at, ended_at FROM tokens
                              WHERE queue_id = ? AND started_at IS NOT NULL ORDER BY started_at`).all(queue.id);
  const waits = started.map((t) => t.started_at - t.created_at);
  const services = started.filter((t) => t.ended_at).map((t) => t.ended_at - t.started_at);

  const counts = Object.fromEntries(
    db.prepare('SELECT status, COUNT(*) c FROM tokens WHERE queue_id = ? GROUP BY status').all(queue.id)
      .map((r) => [r.status, r.c])
  );
  const events = db.prepare('SELECT ts, length FROM queue_events WHERE queue_id = ? ORDER BY ts DESC LIMIT 60')
    .all(queue.id).reverse();

  res.json({
    currentLength: waitingCount(queue.id),
    totalTokens: Object.values(counts).reduce((s, x) => s + x, 0),
    served: (counts.served || 0) + (counts.serving || 0),
    cancelled: counts.cancelled || 0,
    avgWaitMs: avg(waits),
    maxWaitMs: waits.length ? Math.max(...waits) : 0,
    avgServiceMs: avg(services),
    peakLength: events.length ? Math.max(...events.map((e) => e.length)) : 0,
    statusCounts: {
      waiting: counts.waiting || 0, serving: counts.serving || 0,
      served: counts.served || 0, cancelled: counts.cancelled || 0,
    },
    recentWaits: started.slice(-20).map((t) => ({ number: t.number, waitMs: t.started_at - t.created_at })),
    trend: events,
  });
});

// ---------- errors ----------
app.use('/api', (req, res) => bad(res, 'Not found', 404));
app.use((err, req, res, next) => {
  console.error(err);
  bad(res, 'Internal server error', 500);
});

app.listen(PORT, () => console.log(`Queue Manager running at http://localhost:${PORT}`));