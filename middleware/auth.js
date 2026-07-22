const db = require('../db/database');

// ---------- ACCOUNTING ----------
// Every security-relevant event (login, logout, access denied, admin action)
// is written here. This is the "A" for Accounting in AAA: a durable,
// queryable record of who did what, when, from where, and with what result.
const logEvent = db.prepare(`
  INSERT INTO audit_log (user_id, username, action, status, ip_address, details)
  VALUES (@user_id, @username, @action, @status, @ip_address, @details)
`);

function record({ req, userId = null, username, action, status, details = '' }) {
  logEvent.run({
    user_id: userId,
    username,
    action,
    status,
    ip_address: req.ip,
    details
  });
}

// ---------- AUTHENTICATION ----------
// Confirms the request carries a valid session, i.e. the user proved who
// they are at login time.
function requireAuth(req, res, next) {
  if (req.session && req.session.user) {
    return next();
  }
  record({ req, username: 'anonymous', action: 'ACCESS_DENIED', status: 'failure', details: `Unauthenticated access to ${req.originalUrl}` });
  return res.redirect('/login?next=' + encodeURIComponent(req.originalUrl));
}

// ---------- AUTHORIZATION ----------
// Confirms the authenticated user's role is allowed to perform the
// requested action. Authentication proves identity; authorization decides
// what that identity is permitted to do.
function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.session || !req.session.user) {
      return res.redirect('/login');
    }
    if (roles.includes(req.session.user.role)) {
      return next();
    }
    record({
      req,
      userId: req.session.user.id,
      username: req.session.user.username,
      action: 'AUTHORIZATION_DENIED',
      status: 'failure',
      details: `Role '${req.session.user.role}' attempted ${req.originalUrl} (requires: ${roles.join(', ')})`
    });
    return res.status(403).render('error', {
      code: 403,
      message: "You're authenticated, but your role doesn't have access to this resource.",
      user: req.session.user
    });
  };
}

module.exports = { requireAuth, requireRole, record };
