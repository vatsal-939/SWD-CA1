# MedVault — Secure Patient Medical Records Portal

**MedVault** is a defense-in-depth, role-based web application built with Python (Flask) and SQLite for managing sensitive patient medical records. Designed around the **OWASP Top 10** and **Secure Software Development Lifecycle (SSDLC)** principles, it demonstrates full CRUD functionality alongside built-in protections against SQL Injection, Cross-Site Scripting (XSS), Cross-Site Request Forgery (CSRF), Insecure Direct Object References (IDOR), and brute-force credential attacks.

> **Video Presentation:** *Unlisted YouTube link will be added here upon final recording (≤7 minutes).*

---

## 1. Project Overview & Security Objectives

Healthcare records require strict confidentiality, integrity, and auditability. MedVault enforces a clean **3-tier layered architecture** (Presentation Layer, Application/Security Layer, and Data Storage Layer) with three distinct user roles (`patient`, `doctor`, and `admin`).

### Core Security Objectives
- **Confidentiality & Access Control:** Enforce server-side Role-Based Access Control (RBAC) and strict resource ownership checks to eliminate horizontal (IDOR) and vertical privilege escalation.
- **Injection & XSS Resistance:** Eliminate SQL Injection via parameterized queries (`?` placeholders) and neutralize XSS using `bleach` input sanitization, Jinja2 auto-escaping, and Content Security Policy (CSP) headers.
- **Authentication & Session Integrity:** Protect credentials with `bcrypt` hashing (12 rounds), enforce a 12-character password complexity policy, mitigate brute-force attacks with rate limiting and a 5-attempt account lockout, and prevent session hijacking/fixation with `HttpOnly`, `SameSite=Strict` cookies and session regeneration.
- **Non-Repudiation & Safe Failure:** Maintain an immutable `audit_logs` trail for all authentication, CRUD, and blocked access events; suppress stack traces via custom HTTP error handlers (`400`, `403`, `404`, `429`, `500`).

---

## 2. Features & Role Privileges

| Feature / Capability | Patient | Doctor | Admin |
|---|:---:|:---:|:---:|
| Register account (defaults to `patient`) | ✅ | — | — |
| Login / Logout with brute-force lockout | ✅ | ✅ | ✅ |
| View own medical records & prescriptions | ✅ | — | ✅ |
| Create, edit & archive own authored records | — | ✅ | ✅ |
| Search medical records (parameterized) | ✅ (own) | ✅ (authored) | ✅ (all) |
| Manage user roles & unlock locked accounts | — | — | ✅ |
| Inspect & filter Security Audit Trail | — | — | ✅ |

---

## 3. Repository Structure

```text
SWD-CA1/
├── .env.example                 # Example environment configuration
├── .gitignore                   # Excludes venv, .db files, .env, and local reports
├── config.py                    # App, session cookie, lockout, and rate-limit configs
├── init_db.py                   # SQLite schema creation & bcrypt-hashed seed data
├── requirements.txt             # Python dependencies
├── run.py                       # Application entrypoint (binds 127.0.0.1, debug=False)
├── docs/
│   ├── ARCHITECTURE.md          # Layered architecture, Use Case, DFD, and ERD diagrams
│   └── SECURITY_TESTING.md      # Formal security test cases & Bandit SAST summary
├── app/
│   ├── __init__.py              # App factory, CSRFProtect, Limiter, CSP headers, error handlers
│   ├── database.py              # Thread-safe SQLite connection & parameterized query wrappers
│   ├── security_utils.py        # @login_required, @role_required, bleach & password policy
│   ├── logger.py                # Security audit event logger
│   ├── auth.py                  # Registration, login, lockout, logout, role dashboard
│   ├── records.py               # Medical records CRUD & anti-IDOR ownership checks
│   ├── admin.py                 # Admin user management, unlock, role change, audit viewer
│   ├── static/css/style.css     # Responsive UI styling
│   └── templates/               # Jinja2 templates (auto-escaped)
│       ├── base.html
│       ├── login.html
│       ├── register.html
│       ├── dashboard.html
│       ├── records/             # list.html, view.html, create.html, edit.html
│       ├── admin/               # users.html, audit_logs.html
│       └── errors/              # 400.html, 403.html, 404.html, 429.html, 500.html
└── tests/
    ├── conftest.py              # Isolated temporary DB fixture per test
    ├── test_auth.py             # Headers, bcrypt login, lockout, password complexity
    ├── test_records.py          # CRUD, IDOR blocking, soft-delete, SQLi, XSS
    ├── test_rbac.py             # Vertical privilege escalation & admin controls
    ├── test_hardening.py        # CSRF missing-token rejection & stack-trace suppression
    └── test_injection.py        # Login SQLi, UNION SELECT, admin filter SQLi, XSS
```

---

## 4. Setup & Installation Instructions

### Prerequisites
- Python **3.10+** (tested on Python 3.13)
- `git`

### Step-by-Step Setup

1. **Clone the repository:**
   ```bash
   git clone https://github.com/vatsal-939/SWD-CA1.git
   cd SWD-CA1
   ```

2. **Create and activate a virtual environment:**
   - **Windows (PowerShell):**
     ```powershell
     python -m venv venv
     .\venv\Scripts\Activate.ps1
     ```
   - **macOS / Linux:**
     ```bash
     python3 -m venv venv
     source venv/bin/activate
     ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure environment variables (optional for local dev):**
   Copy `.env.example` to `.env` and set a strong random `SECRET_KEY` if deploying beyond local testing.

5. **Initialize and seed the SQLite database:**
   ```bash
   python init_db.py
   ```
   This creates `medvault.db` with foreign keys enabled and seeds demonstration accounts.

6. **Run the application:**
   ```bash
   python run.py
   ```
   Open your browser to `http://127.0.0.1:5000`.

---

## 5. Usage Guide & Demo Credentials

For evaluation and video walkthrough purposes, `init_db.py` seeds the following accounts (also visible in the collapsible drawer on the Login page):

| Role | Username | Password | Capabilities |
|---|---|---|---|
| **Admin** | `admin` | `AdminPass123!@#` | Full oversight, user role management, account unlock, Security Audit Trail |
| **Doctor** | `dr_smith` | `DoctorPass123!@#` | Create, view, edit, and archive authored medical records |
| **Doctor** | `dr_patel` | `DoctorPass123!@#` | Isolated doctor view (cannot modify `dr_smith`'s records) |
| **Patient** | `john_doe` | `PatientPass123!@#` | View only John Doe's own medical records |
| **Patient** | `jane_roe` | `PatientPass123!@#` | View only Jane Roe's own medical records |

---

## 6. Security Improvements & Defensive Controls

1. **Parameterized SQL Everywhere:** All queries route through `query_db()` and `execute_db()` in `app/database.py` using `?` placeholders—eliminating string-concatenated SQL.
2. **Defense-in-Depth XSS Mitigation:** User inputs are stripped of HTML/scripts via `bleach.clean()` in `app/security_utils.py`, rendered via Jinja2 auto-escaping, and protected by strict `Content-Security-Policy` headers.
3. **CSRF Protection:** `Flask-WTF` `CSRFProtect` validates tokens on every state-changing `POST` request; missing or invalid tokens return custom `400 Bad Request` via `CSRFError` handler.
4. **Brute-Force & Rate Limiting:** `Flask-Limiter` restricts login requests (`15 per minute`) and registrations (`10 per hour`). Five consecutive failed logins lock the account for 15 minutes.
5. **Strict RBAC & Anti-IDOR:** `@role_required(...)` guards administrative and clinical routes; record endpoints explicitly verify `patient_id == session['user_id']` (or `doctor_id == session['user_id']`) before returning data, returning `403 Forbidden` and logging `IDOR_ATTEMPT_BLOCKED` otherwise.
6. **Hardened Sessions & Headers:** `SESSION_COOKIE_HTTPONLY = True`, `SESSION_COOKIE_SAMESITE = 'Strict'`, `session.clear()` on login/logout, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Permissions-Policy`.
7. **Soft-Delete & Audit Trail:** Archiving a medical record sets `is_deleted = 1` instead of destroying clinical history, preserving forensic and medical auditability.

---

## 7. Testing Process

### Automated Functional & Security Tests (`pytest`)
Run the full test suite (28 tests across 5 modules):
```bash
python -m pytest -v
```
**Latest Verified Result:** `28 passed in 4.72s` (covering authentication, lockout, RBAC, IDOR, CSRF, custom error pages, SQLi, and XSS).

### Static Application Security Testing (SAST — `bandit`)
Run Bandit static analysis across the application package:
```bash
bandit -r app/
```
**Latest Verified Result:** **754 lines of code scanned — 0 High, 0 Medium, 0 Low issues identified** (`0` `#nosec` suppressions).

See [docs/SECURITY_TESTING.md](docs/SECURITY_TESTING.md) for the complete formal security test cases (`SEC-TC-01`, `SEC-TC-02`, `SEC-TC-03`).

---

## 8. References & Credits

1. OWASP Foundation, *"OWASP Top Ten 2021,"* [Online]. Available: https://owasp.org/Top10/
2. Pallets Projects, *"Flask Web Development Framework Documentation (v3.1),"* [Online]. Available: https://flask.palletsprojects.com/
3. PyCQA, *"Bandit — Security Linter for Python,"* [Online]. Available: https://bandit.readthedocs.io/
4. NIST, *"Digital Identity Guidelines: Authentication and Lifecycle Management (SP 800-63B),"* National Institute of Standards and Technology, Gaithersburg, MD, USA.
5. Bootstrap Team, *"Bootstrap 5.3 Documentation,"* [Online]. Available: https://getbootstrap.com/
