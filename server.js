const express = require('express');
const session = require('express-session');
const bodyParser = require('body-parser');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');
const path = require('path');
const multer = require('multer');
const fs = require('fs');
const Module = require('module');

const app = express();
const db = new Database('./database.db');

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
db.run(`CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE,
  password TEXT
)`);
db.run(`CREATE TABLE IF NOT EXISTS notes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER,
  content TEXT,
  image TEXT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(user_id) REFERENCES users(id)
)`);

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
  db.run('INSERT INTO users (username, password) VALUES (?, ?)', [username, hash], function(err) {
    if (err) return res.send('Username already exists.');
    res.redirect('/login.html');
  });
});

app.post('/login', (req, res) => {
  const { username, password } = req.body;
  db.get('SELECT * FROM users WHERE username = ?', [username], (err, user) => {
    if (!user) return res.send('User not found.');
    if (!bcrypt.compareSync(password, user.password)) return res.send('Invalid password.');
    req.session.user = { id: user.id, username: user.username };
    res.redirect('/notes.html');
  });
});

app.get('/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/login.html'));
});

// API: list all notes (shared) with username
app.get('/api/notes', (req, res) => {
  db.all(`SELECT notes.id, notes.user_id, notes.content, notes.image, notes.created_at, users.username
          FROM notes LEFT JOIN users ON notes.user_id = users.id
          ORDER BY notes.created_at DESC`, [], (err, rows) => {
    if (err) return res.status(500).json({ error: 'DB error' });
    res.json(rows);
  });
});

// API: create note (with optional image)
app.post('/api/notes', ensureLoggedIn, upload.single('image'), (req, res) => {
  const userId = req.session.user.id;
  const content = req.body.content || '';
  const image = req.file ? path.join('uploads', path.basename(req.file.path)).replace(/\\/g, '/') : null;
  db.run('INSERT INTO notes (user_id, content, image) VALUES (?, ?, ?)', [userId, content, image], function(err) {
    if (err) return res.status(500).json({ error: 'DB insert error' });
    db.get('SELECT notes.id, notes.user_id, notes.content, notes.image, notes.created_at, users.username FROM notes LEFT JOIN users ON notes.user_id = users.id WHERE notes.id = ?', [this.lastID], (e, row) => {
      res.json(row);
    });
  });
});

// API: edit note (owner only)
app.put('/api/notes/:id', ensureLoggedIn, upload.single('image'), (req, res) => {
  const noteId = req.params.id;
  const userId = req.session.user.id;
  db.get('SELECT * FROM notes WHERE id = ?', [noteId], (err, note) => {
    if (err || !note) return res.status(404).json({ error: 'Note not found' });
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
    db.run('UPDATE notes SET content = ?, image = ? WHERE id = ?', [content, image, noteId], function(err2) {
      if (err2) return res.status(500).json({ error: 'DB update error' });
      db.get('SELECT notes.id, notes.user_id, notes.content, notes.image, notes.created_at, users.username FROM notes LEFT JOIN users ON notes.user_id = users.id WHERE notes.id = ?', [noteId], (e, row) => {
        res.json(row);
      });
    });
  });
});

// API: delete note (owner only)
app.delete('/api/notes/:id', ensureLoggedIn, (req, res) => {
  const noteId = req.params.id;
  const userId = req.session.user.id;
  db.get('SELECT * FROM notes WHERE id = ?', [noteId], (err, note) => {
    if (err || !note) return res.status(404).json({ error: 'Note not found' });
    if (note.user_id !== userId) return res.status(403).json({ error: 'Not allowed' });
    if (note.image) {
      try { fs.unlinkSync(path.join(__dirname, 'public', note.image)); } catch(e) {}
    }
    db.run('DELETE FROM notes WHERE id = ?', [noteId], function(err2) {
      if (err2) return res.status(500).json({ error: 'DB delete error' });
      res.json({ success: true });
    });
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log('Server running on http://localhost:' + PORT));



module.exports = app;