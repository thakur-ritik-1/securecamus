# SecureCampus — an AAA (Authentication, Authorization, Accounting) demo

A resource portal built for a cybersecurity lab exercise. It demonstrates all three
pillars of the **AAA security model** end-to-end, in one small, readable Node.js codebase.

## Run it

```bash
npm install
npm start
```

Then open **http://localhost:3000**.

Seeded demo accounts:

| Role    | Username | Password      |
|---------|----------|---------------|
| Admin   | admin    | Admin@12345   |
| Student | alice    | Student@123   |

The SQLite database file is created automatically on first run at `db/securecampus.db`.
Delete it any time to reset to the seed data.

## How the three pillars map to the code

### 1. Authentication — "who are you?"
- `routes/auth.js` — registration hashes passwords with **bcrypt** (12 salt rounds,
  `bcryptjs` package) before they ever touch the database. Login re-hashes the
  submitted password and compares digests — the plaintext password is never stored
  or logged.
- On successful login, `req.session.regenerate()` issues a **new session ID**,
  which prevents session-fixation attacks.
- `express-session` cookies are `httpOnly` (unreachable from JavaScript, blocking
  XSS-based theft) and `sameSite: 'lax'` (blocks basic CSRF vectors).
- `express-rate-limit` throttles login attempts per IP to slow brute-force and
  credential-stuffing attacks.

### 2. Authorization — "what are you allowed to do?"
- `middleware/auth.js` exports `requireAuth` (must be logged in) and
  `requireRole(...roles)` (must be logged in **and** hold one of the given roles).
- `routes/admin.js` protects every admin route with `requireRole('admin')`. A
  logged-in student who requests `/admin` gets an explicit **403**, not a silent
  redirect — the distinction between "not authenticated" (401/redirect-to-login)
  and "authenticated but not permitted" (403) is intentional and worth calling out
  in a lab report.
- The student dashboard queries only resources where `min_role = 'student'`
  (or all resources, if the caller is an admin) — authorization is enforced at the
  **data layer**, not just by hiding a UI link.

### 3. Accounting — "what did you do, and can we prove it?"
- `middleware/auth.js`'s `record()` function writes every security-relevant event
  to the `audit_log` SQLite table: timestamp, actor, action, success/failure
  status, source IP, and free-text detail.
- Logged events include: registration, login (success **and** failure), logout,
  denied authentication, denied authorization, resource views, and admin role
  changes.
- The admin dashboard (`/admin`) renders this table live as the **Access Ledger**,
  with summary stats (total users, failed logins in the last 24h, total events).

## Suggested things to try / extend for your report
- Attempt 11 rapid logins with a wrong password and show the rate limiter kick in.
- Log in as `alice`, hit `/admin` directly, and show the 403 plus the resulting
  `AUTHORIZATION_DENIED` row in the ledger.
- Use the admin panel to promote a student to admin, then show the `ROLE_CHANGE`
  audit entry.
- Ideas for going further: email verification, 2FA (TOTP), password reset flow,
  account lockout after N failures, exporting the audit log as CSV/PDF evidence.

## Stack
Node.js, Express, EJS templates, `better-sqlite3`, `bcryptjs`, `express-session`,
`express-rate-limit`. No frontend framework or build step — plain HTML/CSS so the
whole request/response cycle stays easy to trace for the lab writeup.
