const express = require('express');
const session = require('express-session');
const bodyParser = require('body-parser');
const bcrypt = require('bcryptjs');
const initSqlJs = require('sql.js');
const path = require('path');
const multer = require('multer');
const fs = require('fs');
const Module = require('module');

const app = express();
let db;

// Initialize SQL.js database
(async () => {
  const SQL = await initSqlJs();
  const buffer = fs.existsSync('./database.db') ? fs.readFileSync('./database.db') : null;
  db = new SQL.Database(buffer);
})();

// File upload setup
const uploadDir = path.join(__dirname, 'public', 'uploads');
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });
const storage = multer.diskStorage({
  destination: function (req, file, cb) { cb(null, uploadDir); },
  filename: function (req, file, cb) {
    const unique = Date.now() + '-' + Math.round(Math.random()*1E9);
    const safe = file.originalname.replace(/[^a-zA-Z0-9.-]/g, '_');
    cb(null, unique + '-' + safe);
  }
});
const upload = multer({ storage: storage });

app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.use(express.static('public'));
app.use(session({
  secret: 'secretkey123',
  resave: false,
  saveUninitialized: false
}));

// Create tables
db.exec(`CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE,
  password TEXT
)`);
db.exec(`CREATE TABLE IF NOT EXISTS notes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER,
  content TEXT,
  image TEXT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(user_id) REFERENCES users(id)
)`);

// Function to save database to file
function saveDatabase() {
  const data = db.export();
  const buffer = Buffer.from(data);
  fs.writeFileSync('./database.db', buffer);
}

// Helpers
function ensureLoggedIn(req, res, next) {
  if (!req.session.user) return res.status(401).json({ error: 'Not authenticated' });
  next();
}

// Routes (page redirects)
app.get('/', (req, res) => res.redirect('/login.html'));
app.get('/me', (req, res) => {
  if (!req.session.user) return res.json({ user: null });
  res.json({ user: { id: req.session.user.id, username: req.session.user.username } });
});

// Signup/Login
app.post('/signup', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.send('Missing fields.');
  const hash = bcrypt.hashSync(password, 10);
  try {
    db.run('INSERT INTO users (username, password) VALUES (?, ?)', [username, hash]);
    saveDatabase();
    res.redirect('/login.html');
  } catch (err) {
    res.send('Username already exists.');
  }
});

app.post('/login', (req, res) => {
  const { username, password } = req.body;
  try {
    const stmt = db.prepare('SELECT * FROM users WHERE username = ?');
    const result = stmt.getAsObject([username]);
    if (!result.username) return res.send('User not found.');
    if (!bcrypt.compareSync(password, result.password)) return res.send('Invalid password.');
    req.session.user = { id: result.id, username: result.username };
    res.redirect('/notes.html');
  } catch (err) {
    res.status(500).send('Database error');
  }
});

app.get('/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/login.html'));
});

// API: list all notes (shared) with username
app.get('/api/notes', (req, res) => {
  try {
    const stmt = db.prepare(`SELECT notes.id, notes.user_id, notes.content, notes.image, notes.created_at, users.username
                            FROM notes LEFT JOIN users ON notes.user_id = users.id
                            ORDER BY notes.created_at DESC`);
    const rows = [];
    while (stmt.step()) {
      rows.push(stmt.getAsObject());
    }
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: 'DB error' });
  }
});

// API: create note (with optional image)
app.post('/api/notes', ensureLoggedIn, upload.single('image'), (req, res) => {
  try {
    const userId = req.session.user.id;
    const content = req.body.content || '';
    const image = req.file ? path.join('uploads', path.basename(req.file.path)).replace(/\\/g, '/') : null;
    
    db.run('INSERT INTO notes (user_id, content, image) VALUES (?, ?, ?)', [userId, content, image]);
    const lastId = db.exec('SELECT last_insert_rowid()')[0].values[0][0];
    saveDatabase();
    
    const stmt = db.prepare('SELECT notes.id, notes.user_id, notes.content, notes.image, notes.created_at, users.username FROM notes LEFT JOIN users ON notes.user_id = users.id WHERE notes.id = ?');
    const row = stmt.getAsObject([lastId]);
    res.json(row);
  } catch (err) {
    res.status(500).json({ error: 'DB insert error' });
  }
});

// API: edit note (owner only)
app.put('/api/notes/:id', ensureLoggedIn, upload.single('image'), (req, res) => {
  try {
    const noteId = req.params.id;
    const userId = req.session.user.id;
    
    const stmt = db.prepare('SELECT * FROM notes WHERE id = ?');
    const note = stmt.getAsObject([noteId]);
    
    if (!note.id) return res.status(404).json({ error: 'Note not found' });
    if (note.user_id !== userId) return res.status(403).json({ error: 'Not allowed' });
    
    const content = req.body.content !== undefined ? req.body.content : note.content;
    let image = note.image;
    
    if (req.file) {
      // delete old image if exists
      if (note.image) {
        try { fs.unlinkSync(path.join(__dirname, 'public', note.image)); } catch(e) {}
      }
      image = path.join('uploads', path.basename(req.file.path)).replace(/\\/g, '/');
    }
    
    db.run('UPDATE notes SET content = ?, image = ? WHERE id = ?', [content, image, noteId]);
    saveDatabase();
    
    const resultStmt = db.prepare('SELECT notes.id, notes.user_id, notes.content, notes.image, notes.created_at, users.username FROM notes LEFT JOIN users ON notes.user_id = users.id WHERE notes.id = ?');
    const row = resultStmt.getAsObject([noteId]);
    res.json(row);
  } catch (err) {
    res.status(500).json({ error: 'DB update error' });
  }
});

// API: delete note (owner only)
app.delete('/api/notes/:id', ensureLoggedIn, (req, res) => {
  try {
    const noteId = req.params.id;
    const userId = req.session.user.id;
    
    const stmt = db.prepare('SELECT * FROM notes WHERE id = ?');
    const note = stmt.getAsObject([noteId]);
    
    if (!note.id) return res.status(404).json({ error: 'Note not found' });
    if (note.user_id !== userId) return res.status(403).json({ error: 'Not allowed' });
    
    if (note.image) {
      try { fs.unlinkSync(path.join(__dirname, 'public', note.image)); } catch(e) {}
    }
    
    db.run('DELETE FROM notes WHERE id = ?', [noteId]);
    saveDatabase();
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'DB delete error' });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log('Server running on http://localhost:' + PORT));



module.exports = app;