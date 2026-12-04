import pytest
from app.database import query_db, execute_db


def login_as(client, username, password):
    """Helper to authenticate test client."""
    return client.post('/auth/login', data={
        'username': username,
        'password': password
    }, follow_redirects=True)


def test_patient_cannot_access_admin_panel(client, app):
    """Verify that a patient attempting vertical privilege escalation is blocked with 403."""
    login_as(client, 'liam.oconnor', 'OConnorPat99!@#')

    res1 = client.get('/admin/users')
    assert res1.status_code == 403
    assert b"Access Denied" in res1.data

    res2 = client.get('/admin/audit-logs')
    assert res2.status_code == 403
    assert b"Access Denied" in res2.data

    res3 = client.get('/admin/users/create')
    assert res3.status_code == 403

    with app.app_context():
        log = query_db(
            "SELECT * FROM audit_logs WHERE action = 'UNAUTHORIZED_ACCESS_ATTEMPT' AND status = 'BLOCKED' ORDER BY id DESC LIMIT 1",
            one=True
        )
        assert log is not None
        assert "liam.oconnor" in log['details']


def test_doctor_cannot_access_admin_panel(client):
    """Verify doctor role is blocked from admin endpoints."""
    login_as(client, 'dr.mehta', 'MehtaDoc99!@#')

    res = client.get('/admin/users')
    assert res.status_code == 403
    assert b"Access Denied" in res.data


def test_patient_cannot_enroll_patients_or_view_archive(client):
    """Verify patient cannot access doctor/admin enrollment or archive routes."""
    login_as(client, 'liam.oconnor', 'OConnorPat99!@#')

    assert client.get('/records/patients/create').status_code == 403
    assert client.get('/records/archived').status_code == 403


def test_admin_can_access_user_management_and_audit_logs(client):
    """Verify admin role has full access to user management and audit trails."""
    login_as(client, 'nadia.brennan', 'AdminClinic99!@#')

    res1 = client.get('/admin/users')
    assert res1.status_code == 200
    assert b"User Management" in res1.data
    assert b"liam.oconnor" in res1.data

    res2 = client.get('/admin/audit-logs')
    assert res2.status_code == 200
    assert b"Security Audit Trail" in res2.data


def test_admin_provision_doctor_account(client, app):
    """Verify admin can provision a doctor account with temporary password."""
    login_as(client, 'nadia.brennan', 'AdminClinic99!@#')

    res = client.post('/admin/users/create', data={
        'full_name': 'Dr. Elena Vance',
        'username': 'dr.vance',
        'email': 'elena.vance@pulsedesk.clinic',
        'role': 'doctor'
    }, follow_redirects=True)

    assert res.status_code == 200
    assert b"New User Credentials" in res.data
    assert b"dr.vance" in res.data

    with app.app_context():
        user = query_db("SELECT role, must_change_password FROM users WHERE username = 'dr.vance'", one=True)
        assert user['role'] == 'doctor'
        assert user['must_change_password'] == 1


def test_admin_cannot_provision_admin_role(client):
    """Verify admin provisioning endpoint rejects unauthorized role values."""
    login_as(client, 'nadia.brennan', 'AdminClinic99!@#')

    res = client.post('/admin/users/create', data={
        'full_name': 'Rogue Admin',
        'username': 'rogue.admin',
        'email': 'rogue@pulsedesk.clinic',
        'role': 'admin'
    }, follow_redirects=True)

    assert res.status_code == 200
    assert b"Invalid role selected" in res.data


def test_admin_unlock_account(client, app):
    """Verify admin can reset failed login attempts and unlock a locked user."""
    with app.app_context():
        execute_db(
            "UPDATE users SET failed_login_attempts = 5, lockout_until = '2099-01-01 00:00:00' WHERE username = 'liam.oconnor'"
        )

    login_as(client, 'nadia.brennan', 'AdminClinic99!@#')

    with app.app_context():
        user = query_db("SELECT id FROM users WHERE username = 'liam.oconnor'", one=True)
        user_id = user['id']

    res = client.post(f'/admin/users/{user_id}/unlock', follow_redirects=True)
    assert res.status_code == 200
    assert b"has been unlocked" in res.data

    with app.app_context():
        updated_user = query_db("SELECT failed_login_attempts, lockout_until FROM users WHERE id = ?", (user_id,), one=True)
        assert updated_user['failed_login_attempts'] == 0
        assert updated_user['lockout_until'] is None
