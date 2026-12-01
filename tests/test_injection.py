import pytest
from app.database import query_db


def login_as(client, username, password):
    """Helper to authenticate test client."""
    return client.post('/auth/login', data={
        'username': username,
        'password': password
    }, follow_redirects=True)


def test_sqli_login_bypass_rejected(client, app):
    """
    SQL Injection Test (Authentication Bypass):
    Classic SQLi payloads in the login username field must fail authentication,
    not bypass password verification, and trigger a logged failure.
    """
    payloads = [
        "' OR '1'='1' --",
        "admin' --",
        "' OR 1=1#",
        "admin' OR '1'='1"
    ]

    for payload in payloads:
        res = login_as(client, payload, "anything")
        assert res.status_code == 200
        assert b"Invalid username or password" in res.data
        assert b"Welcome back" not in res.data

    with app.app_context():
        log = query_db(
            "SELECT * FROM audit_logs WHERE action = 'LOGIN_FAILURE_UNKNOWN_USER' ORDER BY id DESC LIMIT 1",
            one=True
        )
        assert log is not None


def test_sqli_union_select_in_records_search(client):
    """
    SQL Injection Test (UNION-based Data Exfiltration):
    Attempting a UNION SELECT injection in the search bar must be treated
    as literal text via parameterized placeholders and return zero leaked rows.
    """
    login_as(client, 'john_doe', 'PatientPass123!@#')

    union_payload = "' UNION SELECT id, username, password_hash, email, role, full_name, '', '', '', '', '' FROM users --"
    res = client.get(f'/records/?q={union_payload}')
    assert res.status_code == 200
    assert b"No medical records found" in res.data
    assert b"$2b$" not in res.data  # Ensure no bcrypt hashes leaked
    assert b"AdminPass" not in res.data


def test_sqli_in_admin_audit_search(client):
    """
    SQL Injection Test (Admin Audit Log Filter):
    Verify parameterized query safety on admin audit-log filtering endpoints.
    """
    login_as(client, 'admin', 'AdminPass123!@#')

    res = client.get("/admin/audit-logs?q=' OR 1=1 --")
    assert res.status_code == 200
    assert b"No security audit logs match the specified criteria" in res.data


def test_reflected_xss_in_search_parameter(client):
    """
    Reflected XSS Test:
    Script tags and event handlers passed via GET query parameters must be
    sanitized by bleach and auto-escaped by Jinja2.
    """
    login_as(client, 'john_doe', 'PatientPass123!@#')

    xss_payload = '<script>alert("XSS")</script><img src=x onerror=alert(1)>'
    res = client.get(f'/records/?q={xss_payload}')
    assert res.status_code == 200
    assert b'<script>alert("XSS")</script>' not in res.data
    assert b'<img src=x onerror=alert(1)>' not in res.data


def test_stored_xss_sanitized_on_registration(client, app):
    """
    Stored XSS Test:
    Malicious HTML/JS injected into user profile fields during registration
    must be stripped before persistence in SQLite.
    """
    res = client.post('/auth/register', data={
        'full_name': '<script>fetch("http://evil.local")</script>Alice Safe',
        'username': 'alice_safe',
        'email': 'alice@example.com',
        'password': 'StrongPassword123!@#',
        'confirm_password': 'StrongPassword123!@#'
    }, follow_redirects=True)

    assert res.status_code == 200
    assert b"Account registered successfully" in res.data

    with app.app_context():
        user = query_db("SELECT full_name FROM users WHERE username = 'alice_safe'", one=True)
        assert user is not None
        assert "<script>" not in user['full_name']
        assert "Alice Safe" in user['full_name']
