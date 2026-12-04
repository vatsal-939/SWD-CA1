# PulseDesk — Security Testing & SAST Verification Report

This document summarizes the automated security verification, Static Application Security Testing (SAST), and formal security test cases for **PulseDesk**, supporting Section 7 (*Testing*) of the technical report and the live video demonstration.

---

## 1. Static Application Security Testing (SAST)

**Tool Used:** Bandit (`bandit -r app/`)  
**Target Scope:** All application source modules under `app/` (`__init__.py`, `auth.py`, `records.py`, `admin.py`, `database.py`, `logger.py`, `security_utils.py`)  
**Total Lines of Code Scanned:** 988  
**Suppressed Lines (`#nosec`):** 0  

### Bandit SAST Summary Metrics

| Severity / Confidence | Issues Identified |
|---|---|
| High | 0 |
| Medium | 0 |
| Low | 0 |
| Undefined | 0 |

Exported SAST artifacts (`bandit_report.txt` and `bandit_report.json`) can be regenerated at any time using:
```bash
.\venv\Scripts\bandit -r app/ -f txt -o bandit_report.txt
.\venv\Scripts\bandit -r app/ -f json -o bandit_report.json
```

---

## 2. Automated Functional & Security Test Suite

**Test Runner:** `pytest` (`python -m pytest -v`)  
**Total Test Cases:** 32  
**Pass Rate:** 32 / 32 Passed (100%) in 13.25s  

| Test Module | Coverage Scope | Count |
|---|---|---|
| `tests/test_auth.py` | Security headers, disabled `/auth/register`, bcrypt login, 5-attempt lockout, first-time password rotation (no loop) | 6 |
| `tests/test_hardening.py` | CSRF missing token rejection (400), custom 403/404/500 pages, stack-trace suppression | 4 |
| `tests/test_injection.py` | Login SQLi bypass, UNION SELECT search SQLi, Admin filter SQLi, Reflected & Stored XSS | 5 |
| `tests/test_rbac.py` | Vertical privilege escalation prevention, admin provisioning (`doctor`/`patient` only), account unlock | 7 |
| `tests/test_records.py` | Doctor CRUD, doctor-only patient enrollment, patient data isolation, IDOR blocking, soft-delete & restore | 10 |

---

## 3. Formally Documented Security Test Cases (For Technical Report)

### Security Test Case 1: SQL Injection (SQLi) Resistance
- **Test ID:** `SEC-TC-01`
- **Target Vulnerability:** CWE-89 / OWASP A03:2021 (Injection)
- **Automated Reference:** `tests/test_injection.py` (`test_sqli_login_bypass_rejected`, `test_sqli_union_select_in_records_search`) & `tests/test_records.py` (`test_sql_injection_resistance_in_search`)
- **Preconditions:** Application database seeded with clinical users (`nadia.brennan`, `dr.mehta`, `liam.oconnor`, `priya.nair`) and medical records.
- **Test Inputs / Attack Payloads:**
  1. Login username field: `' OR '1'='1' --` and `nadia.brennan' --`
  2. Records search query (`/records/?q=`): `' OR '1'='1' --` and `' UNION SELECT id, username, password_hash, email, role, full_name, '', '', '', '', '' FROM users --`
- **Expected Outcome:** Parameterized SQLite placeholders (`?`) bind all user-supplied inputs strictly as literal strings. Login must reject the payload with a generic invalid-credentials message; search must return zero matching records without exposing `priya.nair`'s medical records or `users` password hashes.
- **Actual Observed Result:** **PASS.** Authentication returned HTTP 200 with `"Invalid username or password."` and logged `LOGIN_FAILURE_UNKNOWN_USER`. Search returned `"No medical records found."` with zero leaked rows or `$2b$` bcrypt hashes.

---

### Security Test Case 2: Broken Access Control — IDOR & Vertical Privilege Escalation
- **Test ID:** `SEC-TC-02`
- **Target Vulnerability:** CWE-639 / CWE-284 / OWASP A01:2021 (Broken Access Control)
- **Automated Reference:** `tests/test_records.py` (`test_idor_blocked_on_view_record`, `test_doctor_cannot_restore_other_doctors_archived_record`) & `tests/test_rbac.py` (`test_patient_cannot_access_admin_panel`)
- **Preconditions:** Logged in as patient `liam.oconnor` (Record `#1` belongs to `liam.oconnor`; Record `#2` belongs to `priya.nair`).
- **Test Inputs / Attack Payloads:**
  1. **Horizontal Escalation (IDOR):** Authenticated as `liam.oconnor`, send HTTP `GET /records/view/2` (tampering with the numeric record ID).
  2. **Vertical Escalation (RBAC Bypass):** Authenticated as `liam.oconnor` (role `patient`), send HTTP `GET /admin/users`, `GET /admin/audit-logs`, and `GET /records/patients/create`.
- **Expected Outcome:** Server-side ownership checks and `@role_required(...)` must deny access with HTTP `403 Forbidden` (custom `403.html` template) and write a `BLOCKED` event into `audit_logs`.
- **Actual Observed Result:** **PASS.** All endpoints returned HTTP `403 Forbidden` displaying `"Access Denied"`. Audit log entries `IDOR_ATTEMPT_BLOCKED` and `UNAUTHORIZED_ACCESS_ATTEMPT` with status `BLOCKED` were recorded in SQLite.

---

### Security Test Case 3: Brute-Force Authentication & Account Lockout Defense
- **Test ID:** `SEC-TC-03`
- **Target Vulnerability:** CWE-307 / OWASP A07:2021 (Identification and Authentication Failures)
- **Automated Reference:** `tests/test_auth.py` (`test_account_lockout_after_consecutive_failures`)
- **Preconditions:** Active user account `liam.oconnor` with `failed_login_attempts = 0` and `lockout_until = NULL`.
- **Test Inputs / Attack Payloads:**
  1. Submit 5 consecutive `POST /auth/login` requests for `liam.oconnor` with incorrect passwords (`WrongPass_0` through `WrongPass_4`).
  2. Immediately submit a 6th `POST /auth/login` request with the **correct** password (`OConnorPat99!@#`).
- **Expected Outcome:** Attempts 1–4 decrement remaining attempt count; the 5th failure locks the account for 15 minutes (`lockout_until` populated) and logs `ACCOUNT_LOCKOUT`. The 6th attempt with valid credentials must still be rejected while the lockout window is active, logging `LOGIN_BLOCKED_LOCKOUT`.
- **Actual Observed Result:** **PASS.** The 5th failed attempt displayed `"Your account has been locked for 15 minutes."`, and the 6th attempt with the valid password was blocked with `"Account is temporarily locked"`.

---

## 4. Live Video Demo Security Walkthrough Cheatsheet

During the 7-minute video presentation, demonstrate these live in the browser:
1. **Closed Enrollment & First-Time Password Rotation:** Log in as `dr.mehta` (`MehtaDoc99!@#`) $\rightarrow$ click **Enroll Patient** $\rightarrow$ show the one-time pop-up with username & temp password $\rightarrow$ sign in as the new patient $\rightarrow$ show forced password change $\rightarrow$ sign out and sign back in to prove there is no loop.
2. **Archive & Restore:** Archive a record as `dr.mehta` $\rightarrow$ open **Archived** $\rightarrow$ click **Restore Record**.
3. **SQL Injection Demo:** Log in as `liam.oconnor` (`OConnorPat99!@#`), go to **Medical Records**, and enter `' OR '1'='1' --` into the search bar $\rightarrow$ show `0` records returned.
4. **IDOR & RBAC Demo:** Change `/records/view/1` to `/records/view/2` $\rightarrow$ **403 Access Denied**. Visit `/admin/audit-logs` $\rightarrow$ **403 Access Denied**. Then log in as `nadia.brennan` (`AdminClinic99!@#`) and open **Audit Trail** to show `IDOR_ATTEMPT_BLOCKED` and `UNAUTHORIZED_ACCESS_ATTEMPT` logged live.
5. **Automated Tests & Bandit Terminal Run:** Run `.\venv\Scripts\python.exe -m pytest -v` (32 passed) and `.\venv\Scripts\bandit -r app/` (0 issues) in the terminal.
