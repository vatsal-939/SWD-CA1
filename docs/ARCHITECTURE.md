# PulseDesk — Architecture, Requirements & Data Flow Diagrams

This document provides the visual architectural and security diagrams for **Sections 4 (Requirements)** and **5 (Design & Architecture)** of the technical report.

---

## 1. Use Case Diagram (Closed-Enrollment Role Capabilities)

```mermaid
flowchart LR
    Patient(["Patient"])
    Doctor(["Doctor"])
    Admin(["Administrator"])

    subgraph PulseDesk["PulseDesk Clinical Portal"]
        UC1["Sign In / Logout"]
        UC2["First-Time Forced Password Change"]
        UC3["View & Search Own Medical Records"]
        UC4["Enroll New Patient (Temp Password)"]
        UC5["Create / Edit / Archive / Restore Record"]
        UC6["Provision Doctor or Patient Account"]
        UC7["Unlock Locked Accounts"]
        UC8["Inspect Security Audit Logs"]
    end

    Patient --> UC1
    Patient --> UC2
    Patient --> UC3

    Doctor --> UC1
    Doctor --> UC2
    Doctor --> UC4
    Doctor --> UC5

    Admin --> UC1
    Admin --> UC2
    Admin --> UC3
    Admin --> UC5
    Admin --> UC6
    Admin --> UC7
    Admin --> UC8
```

---

## 2. Layered Architecture Diagram

```mermaid
flowchart TB
    subgraph Presentation["Presentation / View Layer (Jinja2 + Flat Teal Clinical CSS)"]
        UI1["Auth Views (login.html, change_password.html)"]
        UI2["Clinical CRUD Views (records/*.html, archived.html, create_patient.html)"]
        UI3["Admin Views (users.html, create_user.html, audit_logs.html)"]
        UI4["Generic Error Views (400, 403, 404, 429, 500)"]
    end

    subgraph SecurityMiddleware["Security & Cross-Cutting Controls"]
        SEC1["CSRFProtect (Flask-WTF)"]
        SEC2["Rate Limiter (Flask-Limiter)"]
        SEC3["HTTP Security Headers (CSP, XFO, nosniff)"]
        SEC4["Decorators (@login_required + must_change_password, @role_required)"]
        SEC5["Input Sanitizer (bleach), secrets Temp PW & Audit Logger"]
    end

    subgraph Application["Application / Business Logic Layer (Blueprints)"]
        APP1["auth_bp (app/auth.py)"]
        APP2["records_bp (app/records.py)"]
        APP3["admin_bp (app/admin.py)"]
    end

    subgraph Data["Data / Storage Layer (app/database.py + SQLite)"]
        DB1["Parameterized Query Wrappers (query_db / execute_db)"]
        DB2[("pulsedesk.db (users, medical_records, audit_logs)")]
    end

    Presentation --> SecurityMiddleware
    SecurityMiddleware --> Application
    Application --> DB1
    DB1 --> DB2
```

---

## 3. Level-1 Data Flow Diagram (DFD) with Trust Boundaries

```mermaid
flowchart LR
    User(["External User\n(Patient / Doctor / Admin)"])

    subgraph TB1["Trust Boundary 1: Web Perimeter"]
        P1(("1.0\nInput Validation,\nCSRF & Rate Limit"))
    end

    subgraph TB2["Trust Boundary 2: Application Core"]
        P2(("2.0\nAuth, Lockout &\nPassword Rotation"))
        P3(("3.0\nRBAC & Anti-IDOR\nEnforcer"))
        P4(("4.0\nMedical Records CRUD,\nArchive & Restore"))
        P5(("5.0\nSecurity Audit\nLogger"))
    end

    subgraph TB3["Trust Boundary 3: Data Persistence"]
        DS1[("D1: users")]
        DS2[("D2: medical_records")]
        DS3[("D3: audit_logs")]
    end

    User -- "HTTP Request + CSRF Token" --> P1
    P1 -- "Sanitized Credentials" --> P2
    P1 -- "Sanitized Action Request" --> P3
    P2 -- "bcrypt Verify & must_change_password" --> DS1
    P2 -- "Auth & Password Events" --> P5
    P3 -- "Authorized Role & Ownership" --> P4
    P3 -- "Blocked / 403 Events" --> P5
    P4 -- "Parameterized SQL (?)" --> DS2
    P4 -- "CRUD & Restore Events" --> P5
    P5 -- "Immutable Insert" --> DS3
    P4 -- "Auto-escaped HTML Response" --> User
```

---

## 4. Database Entity-Relationship Diagram (ERD)

```mermaid
erDiagram
    USERS ||--o{ MEDICAL_RECORDS : "patient_id / doctor_id"
    USERS ||--o{ AUDIT_LOGS : "user_id"

    USERS {
        int id PK
        text username UK
        text email UK
        text password_hash
        text role "admin | doctor | patient"
        text full_name
        int must_change_password "0 = personal set, 1 = temp pending"
        int failed_login_attempts
        text lockout_until
        text created_at
    }

    MEDICAL_RECORDS {
        int id PK
        int patient_id FK
        int doctor_id FK
        text diagnosis
        text treatment_notes
        text prescription
        int is_deleted "0 = active, 1 = archived"
        text record_date
        text created_at
        text updated_at
    }

    AUDIT_LOGS {
        int id PK
        int user_id FK
        text action
        text details
        text ip_address
        text status "SUCCESS | FAILURE | WARNING | BLOCKED"
        text timestamp
    }
```
