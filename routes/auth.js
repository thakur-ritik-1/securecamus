const express = require('express');
const bcrypt = require('bcryptjs');
const rateLimit = require('express-rate-limit');
const db = require('../db/database');
const { record } = require('../middleware/auth');

const router = express.Router();

// Throttle login attempts per-IP to blunt brute-force / credential-stuffing.
// This is a defensive control that pairs naturally with the accounting log:
// the log shows *what* happened, the limiter shapes *how often* it can happen.
const loginLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: 'Too many login attempts from this address. Try again in a few minutes.'
});

router.get('/register', (req, res) => {
  if (req.session.user) return res.redirect('/dashboard');
  res.render('register', { error: null, form: {} });
});

router.post('/register', (req, res) => {
  const { username, email, password, confirm } = req.body;

  if (!username || !email || !password || password.length < 8) {
    return res.render('register', {
      error: 'Please fill every field. Passwords must be at least 8 characters.',
      form: { username, email }
    });
  }
  if (password !== confirm) {
    return res.render('register', { error: 'Passwords do not match.', form: { username, email } });
  }

  const exists = db.prepare('SELECT id FROM users WHERE username = ? OR email = ?').get(username, email);
  if (exists) {
    record({ req, username, action: 'REGISTER', status: 'failure', details: 'Duplicate username or email' });
    return res.render('register', { error: 'That username or email is already registered.', form: { username, email } });
  }

  const hash = bcrypt.hashSync(password, 12); // one-way hash — plaintext password is never stored
  const info = db
    .prepare('INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)')
    .run(username, email, hash, 'student');

  record({ req, userId: info.lastInsertRowid, username, action: 'REGISTER', status: 'success', details: 'New student account created' });

  req.session.user = { id: info.lastInsertRowid, username, role: 'student' };
  res.redirect('/dashboard');
});

router.get('/login', (req, res) => {
  if (req.session.user) return res.redirect('/dashboard');
  res.render('login', { error: null, next: req.query.next || '' });
});

router.post('/login', loginLimiter, (req, res) => {
  const { username, password } = req.body;
  const next = req.body.next || '/dashboard';
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);

  // Compare against the stored hash — never store or compare plaintext.
  const valid = user && bcrypt.compareSync(password, user.password_hash);

  if (!valid) {
    record({ req, username: username || 'unknown', action: 'LOGIN', status: 'failure', details: 'Invalid username or password' });
    return res.render('login', { error: 'Invalid username or password.', next });
  }

  db.prepare('UPDATE users SET last_login = datetime(\'now\') WHERE id = ?').run(user.id);
  record({ req, userId: user.id, username: user.username, action: 'LOGIN', status: 'success', details: `Role: ${user.role}` });

  req.session.regenerate((err) => { // rotate session id on privilege change to resist fixation
    if (err) return res.redirect('/login');
    req.session.user = { id: user.id, username: user.username, role: user.role };
    res.redirect(next && next !== '/' ? next : '/dashboard');
  });
});

router.post('/logout', (req, res) => {
  const user = req.session.user;
  if (user) record({ req, userId: user.id, username: user.username, action: 'LOGOUT', status: 'success' });
  req.session.destroy(() => res.redirect('/'));
});

module.exports = router;
