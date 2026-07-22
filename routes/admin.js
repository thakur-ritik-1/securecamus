const express = require('express');
const db = require('../db/database');
const { requireAuth, requireRole } = require('../middleware/auth');

const router = express.Router();

router.get('/admin', requireAuth, requireRole('admin'), (req, res) => {
  const logs = db.prepare('SELECT * FROM audit_log ORDER BY id DESC LIMIT 200').all();
  const users = db.prepare('SELECT id, username, email, role, created_at, last_login FROM users ORDER BY id').all();

  const stats = {
    totalUsers: users.length,
    admins: users.filter((u) => u.role === 'admin').length,
    failuresLast24h: db
      .prepare("SELECT COUNT(*) AS c FROM audit_log WHERE status = 'failure' AND created_at >= datetime('now','-1 day')")
      .get().c,
    eventsTotal: db.prepare('SELECT COUNT(*) AS c FROM audit_log').get().c
  };

  res.render('admin', { user: req.session.user, logs, users, stats });
});

// Role change — an authorization action that is itself accounted for.
router.post('/admin/users/:id/role', requireAuth, requireRole('admin'), (req, res) => {
  const { role } = req.body;
  const targetId = Number(req.params.id);
  if (!['student', 'admin'].includes(role)) return res.redirect('/admin');

  const target = db.prepare('SELECT * FROM users WHERE id = ?').get(targetId);
  if (target) {
    db.prepare('UPDATE users SET role = ? WHERE id = ?').run(role, targetId);
    const { record } = require('../middleware/auth');
    record({
      req,
      userId: req.session.user.id,
      username: req.session.user.username,
      action: 'ROLE_CHANGE',
      status: 'success',
      details: `Set ${target.username} (#${targetId}) role -> ${role}`
    });
  }
  res.redirect('/admin');
});

module.exports = router;
