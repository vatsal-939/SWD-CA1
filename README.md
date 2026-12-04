# PulseDesk — Secure Clinical Records Portal

**PulseDesk** is a defense-in-depth, closed-enrollment web application built with Python (Flask) and SQLite for managing sensitive patient medical records. Designed around the **OWASP Top 10** and **Secure Software Development Lifecycle (SSDLC)** principles, it demonstrates full CRUD functionality (including soft-delete archival and restoration), staff-provisioned onboarding with mandatory first-time password rotation, and built-in protections against SQL Injection, Cross-Site Scripting (XSS), Cross-Site Request Forgery (CSRF), Insecure Direct Object References (IDOR), and brute-force credential attacks.

> **Video Presentation:** *Unlisted YouTube link will be added here upon final recording (≤7 minutes).*

---

## 1. Project Overview & Security Objectives

Healthcare records require strict confidentiality, integrity, and auditability. PulseDesk enforces a **3-tier layered architecture** (Presentation Layer, Application/Security Layer, and Data Storage Layer) with a **closed hospital-provisioned enrollment model** across three user roles (`patient`, `doctor`, and `admin`).

### Core Security Objectives
- **Closed-Enrollment Access Control:** Public self-registration is disabled. Clinic Administrators provision `doctor` and `patient` accounts, while Doctors can enroll `patient` accounts only. Each new account receives a cryptographically generated (`secrets`) temporary password shown once for verbal handover, and is forced to set a personal 12+ character password on first sign-in (`must_change_password`).
- **Confidentiality & Anti-IDOR:** Enforce server-side Role-Based Access Control (RBAC) and strict resource ownership checks to eliminate horizontal (IDOR) and vertical privilege escalation.
- **Injection & XSS Resistance:** Eliminate SQL Injection via parameterized queries (`?` placeholders) and neutralize XSS using `bleach` input sanitization, Jinja2 auto-escaping, and Content Security Policy (CSP) headers.
- **Authentication & Session Integrity:** Protect credentials with `bcrypt` hashing (12 rounds), mitigate brute-force attacks with rate limiting and a 5-attempt account lockout, and prevent session hijacking/fixation with `HttpOnly`, `SameSite=Strict` cookies and session regeneration.
- **Non-Repudiation & Safe Failure:** Maintain an immutable `audit_logs` trail for all authentication, provisioning, password change, CRUD, archival/restore, and blocked access events; suppress stack traces via custom HTTP error handlers (`400`, `403`, `404`, `429`, `500`).

---

## 2. Features & Role Privileges

| Feature / Capability | Patient | Doctor | Admin |
|---|:---:|:---:|:---:|
| Login / Logout with brute-force lockout | ✅ | ✅ | ✅ |
| Mandatory first-time password change & voluntary updates | ✅ | ✅ | ✅ |
| View & search own active medical records | ✅ | — | ✅ |
| Enroll new `patient` account (one-time temp password pop-up) | — | ✅ | ✅ |
| Provision new `doctor` or `patient` account | — | — | ✅ |
| Create, edit, archive & restore authored medical records | — | ✅ | ✅ |
| Unlock locked-out accounts | — | — | ✅ |
| Inspect & filter Security Audit Trail | — | — | ✅ |

---

## 3. Repository Structure

```text
SWD-CA1/
├── .env.example                 # Example environment configuration
├── .gitignore                   # Excludes venv, .db files, .env, and local reports
├── config.py                    # App, session cookie, lockout, and rate-limit configs
├── init_db.py                   # SQLite schema creation & bcrypt-hashed clinical seed data
├── requirements.txt             # Python dependencies
├── run.py                       # Application entrypoint (binds 127.0.0.1, debug=False)
├── docs/
│   ├── ARCHITECTURE.md          # Layered architecture, Use Case, DFD, and ERD diagrams
│   └── SECURITY_TESTING.md      # Formal security test cases & Bandit SAST summary
├── app/
│   ├── __init__.py              # App factory, CSRFProtect, Limiter, CSP headers, error handlers
│   ├── database.py              # Thread-safe SQLite connection & parameterized query wrappers
│   ├── security_utils.py        # @login_required, @role_required, temp password gen, bleach
│   ├── logger.py                # Security audit event logger
│   ├── auth.py                  # Login, lockout, mandatory password change, logout, dashboard
│   ├── records.py               # Medical records CRUD, archive/restore, patient enrollment
│   ├── admin.py                 # Admin user provisioning, account unlock, audit log viewer
│   ├── static/css/style.css     # Flat teal clinical UI styling
│   └── templates/               # Jinja2 templates (auto-escaped)
│       ├── base.html
│       ├── login.html
│       ├── change_password.html
│       ├── dashboard.html
│       ├── records/             # list.html, view.html, create.html, edit.html, archived.html, create_patient.html
│       ├── admin/               # users.html, create_user.html, audit_logs.html
│       └── errors/              # 400.html, 403.html, 404.html, 429.html, 500.html
└── tests/
    ├── conftest.py              # Isolated temporary DB fixture per test
    ├── test_auth.py             # Headers, closed enrollment, lockout, first-time password flow
    ├── test_records.py          # CRUD, patient enrollment, archive/restore, IDOR, SQLi, XSS
    ├── test_rbac.py             # Vertical privilege escalation & admin provisioning/unlock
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

4. **Initialize and seed the SQLite database:**
   ```bash
   python init_db.py
   ```
   This creates `pulsedesk.db` with foreign keys enabled and seeds realistic clinical accounts.

5. **Run the application:**
   ```bash
   python run.py
   ```
   Open your browser to `http://127.0.0.1:5000`.

---

## 5. Usage Guide & Demo Credentials

For evaluation and video walkthrough purposes, `init_db.py` seeds the following accounts (also visible in the collapsible drawer on the Login page):

| Role | Username | Password | Capabilities |
|---|---|---|---|
| **Admin** | `nadia.brennan` | `AdminClinic99!@#` | Provision Doctors/Patients, unlock accounts, Audit Trail, Records |
| **Doctor** | `dr.mehta` | `MehtaDoc99!@#` | Enroll Patients, create/edit/archive/restore authored records |
| **Doctor** | `dr.murphy` | `MurphyDoc99!@#` | Isolated doctor view (cannot edit/restore `dr.mehta`'s records) |
| **Patient** | `liam.oconnor` | `OConnorPat99!@#` | View only Liam O'Connor's own medical records |
| **Patient** | `priya.nair` | `NairPat99!@#` | View only Priya Nair's own medical records |

---

## 6. Security Improvements & Defensive Controls

1. **Closed Enrollment & First-Time Password Rotation:** No public signup; staff provision accounts with a `secrets`-generated temporary password shown once in a modal. First sign-in forces `/auth/change-password`, clears `must_change_password = 0` in SQLite and session, and never loops on subsequent logins.
2. **Parameterized SQL Everywhere:** All queries route through `query_db()` and `execute_db()` in `app/database.py` using `?` placeholders.
3. **Defense-in-Depth XSS Mitigation:** User inputs are stripped via `bleach.clean()`, rendered via Jinja2 auto-escaping, and protected by strict `Content-Security-Policy` headers.
4. **CSRF Protection:** `Flask-WTF` `CSRFProtect` validates tokens on every `POST` request; missing tokens return custom `400 Bad Request` via `CSRFError`.
5. **Brute-Force & Rate Limiting:** `Flask-Limiter` restricts login requests (`15 per minute`). Five consecutive failed logins lock the account for 15 minutes.
6. **Strict RBAC & Anti-IDOR:** `@role_required(...)` guards administrative and clinical routes; record endpoints verify `patient_id == session['user_id']` (or `doctor_id == session['user_id']`), returning `403 Forbidden` and logging `IDOR_ATTEMPT_BLOCKED` otherwise.
7. **Soft-Delete & Restore with Audit Trail:** Archiving sets `is_deleted = 1` instead of destroying clinical history; authorized staff can restore records (`is_deleted = 0`) with full `RECORD_DELETED` and `RECORD_RESTORED` audit logging.

---

## 7. Testing Process

### Automated Functional & Security Tests (`pytest`)
Run the full test suite (32 tests across 5 modules):
```bash
python -m pytest -v
```
**Latest Verified Result:** `32 passed in 13.25s` (covering authentication, closed enrollment, first-time password rotation, lockout, RBAC, IDOR, archive/restore, CSRF, custom error pages, SQLi, and XSS).

### Static Application Security Testing (SAST — `bandit`)
Run Bandit static analysis across the application package:
```bash
bandit -r app/
```
**Latest Verified Result:** **988 lines of code scanned — 0 High, 0 Medium, 0 Low issues identified** (`0` `#nosec` suppressions).

See [docs/SECURITY_TESTING.md](docs/SECURITY_TESTING.md) for the complete formal security test cases (`SEC-TC-01`, `SEC-TC-02`, `SEC-TC-03`).

---

## 8. References & Credits

1. OWASP Foundation, *"OWASP Top Ten 2021,"* [Online]. Available: https://owasp.org/Top10/
2. Pallets Projects, *"Flask Web Development Framework Documentation (v3.1),"* [Online]. Available: https://flask.palletsprojects.com/
3. PyCQA, *"Bandit — Security Linter for Python,"* [Online]. Available: https://bandit.readthedocs.io/
4. NIST, *"Digital Identity Guidelines: Authentication and Lifecycle Management (SP 800-63B),"* National Institute of Standards and Technology, Gaithersburg, MD, USA.
5. Bootstrap Team, *"Bootstrap 5.3 Documentation,"* [Online]. Available: https://getbootstrap.com/
