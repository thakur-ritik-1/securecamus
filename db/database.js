const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const path = require('path');

const db = new Database(path.join(__dirname, 'securecampus.db'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

// ---------- Schema ----------
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT UNIQUE NOT NULL,
  email         TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL DEFAULT 'student' CHECK(role IN ('student','admin')),
  created_at    TEXT NOT NULL DEFAULT (datetime('now')),
  last_login    TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id     INTEGER,
  username    TEXT NOT NULL,
  action      TEXT NOT NULL,
  status      TEXT NOT NULL CHECK(status IN ('success','failure','warning')),
  ip_address  TEXT,
  details     TEXT,
  created_at  TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS resources (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  title       TEXT NOT NULL,
  description TEXT NOT NULL,
  category    TEXT NOT NULL,
  min_role    TEXT NOT NULL DEFAULT 'student'
);
`);

// ---------- Seed: default admin + demo resources (idempotent) ----------
const userCount = db.prepare('SELECT COUNT(*) AS c FROM users').get().c;
if (userCount === 0) {
  const insertUser = db.prepare(
    'INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)'
  );
  insertUser.run('admin', 'admin@securecampus.local', bcrypt.hashSync('Admin@12345', 12), 'admin');
  insertUser.run('alice', 'alice@securecampus.local', bcrypt.hashSync('Student@123', 12), 'student');

  const insertResource = db.prepare(
    'INSERT INTO resources (title, description, category, min_role) VALUES (?, ?, ?, ?)'
  );
  insertResource.run('Intro to Network Security', 'Foundations of firewalls, VPNs, and segmentation.', 'Networking', 'student');
  insertResource.run('Cryptography Primer', 'Symmetric vs asymmetric encryption, hashing, and digital signatures.', 'Cryptography', 'student');
  insertResource.run('Incident Response Playbook', 'Step-by-step containment and recovery procedures.', 'Operations', 'student');
  insertResource.run('Threat Intel Briefing (Restricted)', 'Internal analysis of current attack campaigns.', 'Intelligence', 'admin');
}

module.exports = db;
