const express = require('express');
const cors = require('cors');
const multer = require('multer');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const UPLOADS_DIR = path.join(DATA_DIR, 'uploads');

fs.mkdirSync(UPLOADS_DIR, { recursive: true });

// --- SQLite Database ---
const db = new Database(path.join(DATA_DIR, 'vault.db'));
db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS albums (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    name TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS media (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    album_id TEXT DEFAULT '',
    original_name TEXT NOT NULL,
    stored_name TEXT NOT NULL,
    kind TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    size INTEGER NOT NULL,
    width INTEGER DEFAULT 0,
    height INTEGER DEFAULT 0,
    duration REAL DEFAULT 0,
    favorite INTEGER DEFAULT 0,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
  );
`);

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// --- Auth Middleware ---
function authMiddleware(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : (req.query.token || '');
  if (!token) return res.status(401).json({ error: 'Требуется авторизация' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (e) {
    return res.status(401).json({ error: 'Сессия истекла' });
  }
}

// --- Auth Routes ---
app.post('/api/auth/register', async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const username = String(req.body.username || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    if (!name || !username || password.length < 4) {
      return res.status(400).json({ error: 'Заполните все поля (пароль от 4 символов)' });
    }
    const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
    if (existing) {
      return res.status(409).json({ error: 'Пользователь с таким логином уже существует' });
    }

    const id = 'usr_' + crypto.randomUUID();
    const password_hash = await bcrypt.hash(password, 10);
    const created_at = Date.now();

    db.prepare('INSERT INTO users (id, name, username, password_hash, created_at) VALUES (?, ?, ?, ?, ?)')
      .run(id, name, username, password_hash, created_at);

    const token = jwt.sign({ id, username, name }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user: { id, name, username } });
  } catch (err) {
    res.status(500).json({ error: 'Ошибка регистрации' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const username = String(req.body.username || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: 'Неверный логин или пароль' });
    }

    const token = jwt.sign({ id: user.id, username: user.username, name: user.name }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user: { id: user.id, name: user.name, username: user.username } });
  } catch (err) {
    res.status(500).json({ error: 'Ошибка входа' });
  }
});

app.get('/api/auth/me', authMiddleware, (req, res) => {
  res.json({ user: req.user });
});

// --- Albums Routes ---
app.get('/api/albums', authMiddleware, (req, res) => {
  const rows = db.prepare('SELECT id, owner_id AS ownerId, name, created_at AS createdAt FROM albums WHERE owner_id = ? ORDER BY created_at ASC')
    .all(req.user.id);
  res.json(rows);
});

app.post('/api/albums', authMiddleware, (req, res) => {
  const name = String(req.body.name || '').trim().slice(0, 40);
  if (!name) return res.status(400).json({ error: 'Введите название альбома' });
  const id = 'alb_' + crypto.randomUUID();
  const createdAt = Date.now();
  db.prepare('INSERT INTO albums (id, owner_id, name, created_at) VALUES (?, ?, ?, ?)').run(id, req.user.id, name, createdAt);
  res.json({ id, ownerId: req.user.id, name, createdAt });
});

app.delete('/api/albums/:id', authMiddleware, (req, res) => {
  db.prepare('UPDATE media SET album_id = "" WHERE owner_id = ? AND album_id = ?').run(req.user.id, req.params.id);
  db.prepare('DELETE FROM albums WHERE id = ? AND owner_id = ?').run(req.params.id, req.user.id);
  res.json({ ok: true });
});

// --- Lossless Disk Upload (Multer Streaming) ---
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    const userDir = path.join(UPLOADS_DIR, req.user.id);
    fs.mkdirSync(userDir, { recursive: true });
    cb(null, userDir);
  },
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname);
    cb(null, crypto.randomUUID() + ext);
  }
});
const upload = multer({ storage });

app.get('/api/media', authMiddleware, (req, res) => {
  const rows = db.prepare(`
    SELECT id, owner_id AS ownerId, album_id AS albumId, original_name AS name,
           kind, mime_type AS mimeType, size, width, height, duration,
           favorite, created_at AS createdAt
    FROM media WHERE owner_id = ? ORDER BY created_at DESC
  `).all(req.user.id);
  res.json(rows.map(r => ({ ...r, favorite: Boolean(r.favorite) })));
});

app.post('/api/media', authMiddleware, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Файл не получен' });

  const id = 'med_' + crypto.randomUUID();
  const originalName = Buffer.from(req.file.originalname, 'latin1').toString('utf8');
  const ext = (path.extname(originalName).slice(1) || '').toLowerCase();
  const videoExts = new Set(['mp4', 'mov', 'm4v', 'webm', 'mkv', 'avi', '3gp', 'ogv', 'ts', 'flv', 'wmv', 'mpg', 'mpeg']);
  const isVid = (req.file.mimetype || '').startsWith('video/') || req.body.kind === 'video' || videoExts.has(ext);
  const kind = isVid ? 'video' : 'image';
  let mimeType = req.file.mimetype || '';
  if (!mimeType || mimeType === 'application/octet-stream') {
    const mimeMap = { mp4: 'video/mp4', mov: 'video/quicktime', m4v: 'video/x-m4v', webm: 'video/webm', mkv: 'video/x-matroska', avi: 'video/x-msvideo', '3gp': 'video/3gpp' };
    mimeType = mimeMap[ext] || (isVid ? 'video/mp4' : 'image/jpeg');
  }
  const albumId = String(req.body.albumId || '');
  const width = Number(req.body.width || 0);
  const height = Number(req.body.height || 0);
  const duration = Number(req.body.duration || 0);
  const createdAt = Date.now();

  db.prepare(`
    INSERT INTO media (id, owner_id, album_id, original_name, stored_name, kind, mime_type, size, width, height, duration, favorite, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
  `).run(id, req.user.id, albumId, originalName, req.file.filename, kind, mimeType, req.file.size, width, height, duration, createdAt);

  res.json({
    id, ownerId: req.user.id, albumId, name: originalName, kind,
    mimeType, size: req.file.size, width, height, duration,
    favorite: false, createdAt
  });
});

app.patch('/api/media/:id', authMiddleware, (req, res) => {
  const item = db.prepare('SELECT id FROM media WHERE id = ? AND owner_id = ?').get(req.params.id, req.user.id);
  if (!item) return res.status(404).json({ error: 'Файл не найден' });

  if (typeof req.body.favorite === 'boolean') {
    db.prepare('UPDATE media SET favorite = ? WHERE id = ? AND owner_id = ?')
      .run(req.body.favorite ? 1 : 0, req.params.id, req.user.id);
  }
  if (typeof req.body.albumId === 'string') {
    db.prepare('UPDATE media SET album_id = ? WHERE id = ? AND owner_id = ?')
      .run(req.body.albumId, req.params.id, req.user.id);
  }
  res.json({ ok: true });
});

app.delete('/api/media/:id', authMiddleware, (req, res) => {
  const item = db.prepare('SELECT stored_name FROM media WHERE id = ? AND owner_id = ?').get(req.params.id, req.user.id);
  if (!item) return res.status(404).json({ error: 'Файл не найден' });

  const filePath = path.join(UPLOADS_DIR, req.user.id, item.stored_name);
  try { if (fs.existsSync(filePath)) fs.unlinkSync(filePath); } catch (e) {}
  db.prepare('DELETE FROM media WHERE id = ? AND owner_id = ?').run(req.params.id, req.user.id);
  res.json({ ok: true });
});

app.get('/api/media/:id/file', authMiddleware, (req, res) => {
  const item = db.prepare('SELECT * FROM media WHERE id = ? AND owner_id = ?').get(req.params.id, req.user.id);
  if (!item) return res.status(404).json({ error: 'Файл не найден' });

  const filePath = path.join(UPLOADS_DIR, req.user.id, item.stored_name);
  if (!fs.existsSync(filePath)) return res.status(404).json({ error: 'Файл отсутствует на диске' });

  if (req.query.download === '1') {
    res.setHeader('Content-Disposition', `attachment; filename*=UTF-8''${encodeURIComponent(item.original_name)}`);
  }
  res.setHeader('Content-Type', item.mime_type);
  res.sendFile(filePath);
});

app.listen(PORT, () => {
  console.log(`LuminaVault server running on http://localhost:${PORT}`);
});
