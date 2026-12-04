import re
import pytest
from app.database import query_db


def test_security_headers_present(client):
    """Ensure essential security headers are sent in every response."""
    response = client.get('/auth/login')
    assert response.status_code == 200
    assert response.headers.get('X-Frame-Options') == 'DENY'
    assert response.headers.get('X-Content-Type-Options') == 'nosniff'
    assert 'Content-Security-Policy' in response.headers
    assert response.headers.get('Referrer-Policy') == 'strict-origin-when-cross-origin'


def test_public_registration_disabled(client):
    """Closed Enrollment: Public /auth/register endpoint must not exist."""
    response = client.get('/auth/register')
    assert response.status_code == 404


def test_successful_login(client):
    """Test valid credential authentication and session establishment."""
    response = client.post('/auth/login', data={
        'username': 'dr.mehta',
        'password': 'MehtaDoc99!@#'
    }, follow_redirects=True)

    assert response.status_code == 200
    assert b"Dr. Kabir Mehta, MD" in response.data

    cookies = response.headers.getlist('Set-Cookie')
    assert any('HttpOnly' in c for c in cookies)
    assert any('SameSite=Strict' in c for c in cookies)


def test_invalid_password_generic_error(client):
    """Verify system does not disclose account existence and returns generic error."""
    response = client.post('/auth/login', data={
        'username': 'dr.mehta',
        'password': 'WrongPassword123!'
    }, follow_redirects=True)

    assert response.status_code == 200
    assert b"Invalid username or password" in response.data


def test_account_lockout_after_consecutive_failures(client):
    """Verify account locks out after 5 consecutive failed attempts."""
    username = 'liam.oconnor'

    for i in range(4):
        res = client.post('/auth/login', data={
            'username': username,
            'password': f'WrongPass_{i}'
        }, follow_redirects=True)
        assert b"Invalid username or password" in res.data
        assert b"attempt(s) remaining" in res.data

    res_locked = client.post('/auth/login', data={
        'username': username,
        'password': 'WrongPass_4'
    }, follow_redirects=True)
    assert b"Your account has been locked for 15 minutes" in res_locked.data

    # Attempt with valid password during lockout must still be blocked
    res_blocked = client.post('/auth/login', data={
        'username': username,
        'password': 'OConnorPat99!@#'
    }, follow_redirects=True)
    assert b"Account is temporarily locked" in res_blocked.data


def test_first_time_login_forced_password_change_no_loop(client, app):
    """
    Closed Enrollment Workflow Test:
    1. Admin provisions a new user and receives a one-time temporary password.
    2. First login redirects to /auth/change-password and blocks dashboard access until changed.
    3. Changing password clears must_change_password=0 and opens the dashboard.
    4. Subsequent logins go straight to the dashboard with zero loop.
    """
    # 1. Admin logs in and provisions a new patient
    client.post('/auth/login', data={'username': 'nadia.brennan', 'password': 'AdminClinic99!@#'}, follow_redirects=True)
    res_create = client.post('/admin/users/create', data={
        'full_name': 'Maya Silva',
        'username': 'maya.silva',
        'email': 'maya.silva@mail.example',
        'role': 'patient'
    }, follow_redirects=True)
    assert res_create.status_code == 200
    assert b"maya.silva" in res_create.data

    # Extract temp password from the one-time credential pop-up modal HTML
    match = re.search(rb'Temporary Password \(Shown Once\)</span>\s*<span[^>]*>([^<]+)</span>', res_create.data)
    assert match is not None
    temp_password = match.group(1).decode('utf-8').strip()

    client.get('/auth/logout')

    # 2. First-time login with temporary password -> forced to change password
    res_first = client.post('/auth/login', data={
        'username': 'maya.silva',
        'password': temp_password
    }, follow_redirects=True)
    assert res_first.status_code == 200
    assert b"First-Time Password Setup" in res_first.data

    # Attempting to bypass directly to dashboard must redirect back to change-password
    res_bypass = client.get('/auth/dashboard', follow_redirects=True)
    assert b"First-Time Password Setup" in res_bypass.data

    # Weak password must be rejected
    res_weak = client.post('/auth/change-password', data={
        'current_password': temp_password,
        'new_password': 'short',
        'confirm_password': 'short'
    }, follow_redirects=True)
    assert b"at least 12 characters" in res_weak.data

    # 3. Valid personal password change succeeds and reaches dashboard
    new_personal_pw = "MayaPersonal2026!@#"
    res_changed = client.post('/auth/change-password', data={
        'current_password': temp_password,
        'new_password': new_personal_pw,
        'confirm_password': new_personal_pw
    }, follow_redirects=True)
    assert res_changed.status_code == 200
    assert b"Password updated successfully" in res_changed.data
    assert b"Maya Silva" in res_changed.data

    # Verify DB flag is now 0
    with app.app_context():
        user = query_db("SELECT must_change_password FROM users WHERE username = 'maya.silva'", one=True)
        assert user['must_change_password'] == 0

    # 4. Logout and log back in: must go straight to dashboard (NO loop!)
    client.get('/auth/logout')
    res_second_login = client.post('/auth/login', data={
        'username': 'maya.silva',
        'password': new_personal_pw
    }, follow_redirects=True)
    assert res_second_login.status_code == 200
    assert b"First-Time Password Setup" not in res_second_login.data
    assert b"My Medical Records" in res_second_login.data
