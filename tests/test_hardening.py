import pytest
from app import create_app
from config import TestingConfig
from init_db import get_db_connection, create_schema, seed_database
import tempfile
import os

def test_csrf_protection_rejects_missing_token():
    """
    CSRF Security Test:
    When CSRF is enabled (production mode), any state-changing POST request
    lacking a valid CSRF token must be rejected with HTTP 400 Bad Request.
    """
    db_fd, db_path = tempfile.mkstemp(suffix='.db')

    class CSRFTestingConfig(TestingConfig):
        DATABASE_PATH = db_path
        WTF_CSRF_ENABLED = True  # Strict CSRF enforcement
        SECRET_KEY = 'test-csrf-secret-key-1234567890'

    conn = get_db_connection(db_path)
    create_schema(conn)
    seed_database(conn, rounds=4)
    conn.close()

    app = create_app(CSRFTestingConfig)
    client = app.test_client()

    # Attempt to post login without CSRF token
    response = client.post('/auth/login', data={
        'username': 'dr_smith',
        'password': 'DoctorPass123!@#'
    })

    assert response.status_code == 400
    assert b"CSRF Validation Failed" in response.data or b"The CSRF token is missing" in response.data

    os.close(db_fd)
    if os.path.exists(db_path):
        os.unlink(db_path)


def test_custom_404_page(client):
    """Verify requesting non-existent endpoint renders 404 without leaking server internals."""
    response = client.get('/non-existent-secret-path')
    assert response.status_code == 404
    assert b"Page Not Found" in response.data
    # Ensure no internal python stack traces or directory paths are exposed
    assert b"Traceback" not in response.data
    assert b"werkzeug" not in response.data


def test_custom_403_page(client):
    """Verify unauthorized access triggers custom 403 page."""
    # Attempting to access admin without login
    response = client.get('/admin/users')
    # Should redirect to login with warning, or abort 403 when authenticated without role
    client.post('/auth/login', data={'username': 'john_doe', 'password': 'PatientPass123!@#'}, follow_redirects=True)
    res = client.get('/admin/users')
    assert res.status_code == 403
    assert b"Access Denied" in res.data
    assert b"Traceback" not in res.data


def test_custom_500_error_suppresses_stack_trace():
    """
    Information Leakage Defense Test:
    Even if an unhandled internal exception is raised, the application must
    suppress stack traces and display the generic 500 template.
    """
    db_fd, db_path = tempfile.mkstemp(suffix='.db')

    class ErrorTestingConfig(TestingConfig):
        DATABASE_PATH = db_path
        TESTING = False  # Set to False so Flask error handlers catch exceptions instead of propagating
        PROPAGATE_EXCEPTIONS = False

    conn = get_db_connection(db_path)
    create_schema(conn)
    seed_database(conn, rounds=4)
    conn.close()

    app = create_app(ErrorTestingConfig)

    # Add a temporary test route that triggers an unhandled zero division
    @app.route('/test-crash')
    def test_crash():
        return 1 / 0

    client = app.test_client()
    response = client.get('/test-crash')

    assert response.status_code == 500
    assert b"Internal Server Error" in response.data
    assert b"ZeroDivisionError" not in response.data
    assert b"Traceback" not in response.data

    os.close(db_fd)
    if os.path.exists(db_path):
        os.unlink(db_path)
