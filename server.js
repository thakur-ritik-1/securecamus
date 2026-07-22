require('dotenv').config();
const express = require('express');
const session = require('express-session');
const path = require('path');
const db = require('./db/database');

const authRoutes = require('./routes/auth');
const dashboardRoutes = require('./routes/dashboard');
const adminRoutes = require('./routes/admin');

const app = express();
const PORT = process.env.PORT || 3000;

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.set('trust proxy', 1);

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Minimal security headers — the kind of hardening a AAA lab report should
// mention alongside the auth logic itself.
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer-when-downgrade');
  next();
});

app.use(
  session({
    name: 'sc.sid',
    secret: process.env.SESSION_SECRET || 'change-this-in-a-.env-file-before-any-real-deployment',
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: 'lax',
      maxAge: 1000 * 60 * 60 * 2 // 2 hours
    }
  })
);

// Make the logged-in user available to every view without repeating res.render(..., {user})
app.use((req, res, next) => {
  res.locals.user = req.session.user || null;
  next();
});

app.get('/', (req, res) => res.render('landing', { user: req.session.user || null }));

// Public project write-up — no login required, so a teacher/evaluator can
// open it straight from the login page without needing an account.
app.get('/project-details', (req, res) => {
  const stats = {
    totalUsers: db.prepare('SELECT COUNT(*) AS c FROM users').get().c,
    eventsTotal: db.prepare('SELECT COUNT(*) AS c FROM audit_log').get().c,
    failuresTotal: db.prepare("SELECT COUNT(*) AS c FROM audit_log WHERE status = 'failure'").get().c
  };
  res.render('project-details', { user: req.session.user || null, stats });
});

app.use(authRoutes);
app.use(dashboardRoutes);
app.use(adminRoutes);

app.use((req, res) => {
  res.status(404).render('error', { code: 404, message: 'That page does not exist.', user: req.session.user || null });
});

app.listen(PORT, () => {
  console.log(`SecureCampus running at http://localhost:${PORT}`);
  console.log(`Seeded accounts -> admin / Admin@12345   |   alice / Student@123`);
});
