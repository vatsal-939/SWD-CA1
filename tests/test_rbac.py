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
    login_as(client, 'john_doe', 'PatientPass123!@#')

    res1 = client.get('/admin/users')
    assert res1.status_code == 403
    assert b"Access Denied" in res1.data

    res2 = client.get('/admin/audit-logs')
    assert res2.status_code == 403
    assert b"Access Denied" in res2.data

    # Check that a security audit event was logged
    with app.app_context():
        log = query_db(
            "SELECT * FROM audit_logs WHERE action = 'UNAUTHORIZED_ACCESS_ATTEMPT' AND status = 'BLOCKED' ORDER BY id DESC LIMIT 1",
            one=True
        )
        assert log is not None
        assert "john_doe" in log['details']


def test_doctor_cannot_access_admin_panel(client):
    """Verify doctor role is also blocked from admin endpoints."""
    login_as(client, 'dr_smith', 'DoctorPass123!@#')

    res = client.get('/admin/users')
    assert res.status_code == 403
    assert b"Access Denied" in res.data


def test_admin_can_access_user_management_and_audit_logs(client):
    """Verify admin role has full access to user management and audit trails."""
    login_as(client, 'admin', 'AdminPass123!@#')

    res1 = client.get('/admin/users')
    assert res1.status_code == 200
    assert b"User Management" in res1.data
    assert b"john_doe" in res1.data

    res2 = client.get('/admin/audit-logs')
    assert res2.status_code == 200
    assert b"Security Audit Trail" in res2.data


def test_admin_unlock_account(client, app):
    """Verify admin can reset failed login attempts and unlock a locked user."""
    # Simulate a locked user in DB
    with app.app_context():
        execute_db(
            "UPDATE users SET failed_login_attempts = 5, lockout_until = '2099-01-01 00:00:00' WHERE username = 'john_doe'"
        )

    login_as(client, 'admin', 'AdminPass123!@#')

    with app.app_context():
        user = query_db("SELECT id FROM users WHERE username = 'john_doe'", one=True)
        user_id = user['id']

    # Submit unlock request
    res = client.post(f'/admin/users/{user_id}/unlock', follow_redirects=True)
    assert res.status_code == 200
    assert b"has been unlocked" in res.data

    # Verify DB state has cleared lockout
    with app.app_context():
        updated_user = query_db("SELECT failed_login_attempts, lockout_until FROM users WHERE id = ?", (user_id,), one=True)
        assert updated_user['failed_login_attempts'] == 0
        assert updated_user['lockout_until'] is None


def test_admin_change_user_role(client, app):
    """Verify admin can promote/change a user's role."""
    login_as(client, 'admin', 'AdminPass123!@#')

    with app.app_context():
        user = query_db("SELECT id FROM users WHERE username = 'jane_roe'", one=True)
        user_id = user['id']

    # Change Jane from patient to doctor
    res = client.post(f'/admin/users/{user_id}/change-role', data={'role': 'doctor'}, follow_redirects=True)
    assert res.status_code == 200
    assert b"updated to" in res.data

    with app.app_context():
        updated = query_db("SELECT role FROM users WHERE id = ?", (user_id,), one=True)
        assert updated['role'] == 'doctor'


def test_admin_cannot_demote_only_admin(client, app):
    """Safety Control: Prevent removing the only system administrator."""
    login_as(client, 'admin', 'AdminPass123!@#')

    with app.app_context():
        admin_user = query_db("SELECT id FROM users WHERE username = 'admin'", one=True)
        admin_id = admin_user['id']

    res = client.post(f'/admin/users/{admin_id}/change-role', data={'role': 'patient'}, follow_redirects=True)
    assert res.status_code == 200
    assert b"Cannot demote the only remaining system administrator" in res.data

    with app.app_context():
        still_admin = query_db("SELECT role FROM users WHERE id = ?", (admin_id,), one=True)
        assert still_admin['role'] == 'admin'
