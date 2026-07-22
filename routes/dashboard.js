const express = require('express');
const db = require('../db/database');
const { requireAuth, record } = require('../middleware/auth');

const router = express.Router();

router.get('/dashboard', requireAuth, (req, res) => {
  const resources = db
    .prepare("SELECT * FROM resources WHERE min_role = 'student' OR ? = 'admin' ORDER BY id")
    .all(req.session.user.role);

  record({
    req,
    userId: req.session.user.id,
    username: req.session.user.username,
    action: 'VIEW_RESOURCES',
    status: 'success'
  });

  res.render('dashboard', { user: req.session.user, resources });
});

module.exports = router;
