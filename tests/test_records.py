import pytest
from app.database import query_db, execute_db


def login_as(client, username, password):
    """Helper to authenticate test client as a specific user."""
    return client.post('/auth/login', data={
        'username': username,
        'password': password
    }, follow_redirects=True)


def test_doctor_create_medical_record(client, app):
    """Verify that a doctor can successfully create a new medical record."""
    login_as(client, 'dr.mehta', 'MehtaDoc99!@#')

    with app.app_context():
        patient = query_db("SELECT id FROM users WHERE username = 'liam.oconnor'", one=True)
        patient_id = str(patient['id'])

    response = client.post('/records/create', data={
        'patient_id': patient_id,
        'diagnosis': 'Acute Bronchitis',
        'treatment_notes': 'Persistent cough for 5 days. Prescribed rest and fluids.',
        'prescription': 'Amoxicillin 500mg tid x 7 days'
    }, follow_redirects=True)

    assert response.status_code == 200
    assert b"Medical record created successfully" in response.data
    assert b"Acute Bronchitis" in response.data


def test_doctor_can_enroll_patient_only(client, app):
    """Verify a doctor can enroll a new patient and role is forced to patient."""
    login_as(client, 'dr.mehta', 'MehtaDoc99!@#')

    res = client.post('/records/patients/create', data={
        'full_name': 'Noah Byrne',
        'username': 'noah.byrne',
        'email': 'noah.byrne@mail.example',
        'role': 'admin'  # Attempted parameter tampering must be ignored
    }, follow_redirects=True)

    assert res.status_code == 200
    assert b"Patient Account Provisioned" in res.data
    assert b"noah.byrne" in res.data

    with app.app_context():
        user = query_db("SELECT role, must_change_password FROM users WHERE username = 'noah.byrne'", one=True)
        assert user['role'] == 'patient'
        assert user['must_change_password'] == 1


def test_patient_can_only_read_own_records(client):
    """Verify patient views only their own records and not other patients' records."""
    login_as(client, 'liam.oconnor', 'OConnorPat99!@#')

    response = client.get('/records/')
    assert response.status_code == 200
    assert b"Hypertension (Stage 1)" in response.data
    assert b"Seasonal Allergic Rhinitis" not in response.data


def test_idor_blocked_on_view_record(client):
    """
    IDOR Security Test:
    Verify that patient 'liam.oconnor' attempting to access record #2
    (belonging to 'priya.nair') receives 403 Forbidden.
    """
    login_as(client, 'liam.oconnor', 'OConnorPat99!@#')

    response = client.get('/records/view/2')
    assert response.status_code == 403
    assert b"Access Denied" in response.data


def test_doctor_edit_record_success(client):
    """Verify doctor can edit records authored by them."""
    login_as(client, 'dr.mehta', 'MehtaDoc99!@#')

    response = client.post('/records/edit/1', data={
        'diagnosis': 'Hypertension (Controlled)',
        'treatment_notes': 'Blood pressure stabilized at 120/80. Continue regimen.',
        'prescription': 'Lisinopril 10mg once daily.'
    }, follow_redirects=True)

    assert response.status_code == 200
    assert b"Medical record updated successfully" in response.data
    assert b"Hypertension (Controlled)" in response.data


def test_doctor_cannot_edit_other_doctors_record(client, app):
    """Verify doctor cannot tamper with another doctor's consultation notes (RBAC/IDOR)."""
    with app.app_context():
        murphy = query_db("SELECT id FROM users WHERE username = 'dr.murphy'", one=True)
        liam = query_db("SELECT id FROM users WHERE username = 'liam.oconnor'", one=True)
        rec_id, _ = execute_db(
            """
            INSERT INTO medical_records (patient_id, doctor_id, diagnosis, treatment_notes, prescription)
            VALUES (?, ?, 'Migraine', 'Rest in dark room', 'Sumatriptan 50mg')
            """,
            (liam['id'], murphy['id'])
        )

    login_as(client, 'dr.mehta', 'MehtaDoc99!@#')
    response = client.post(f'/records/edit/{rec_id}', data={
        'diagnosis': 'Tampered Diagnosis',
        'treatment_notes': 'Hacked notes',
        'prescription': 'Hacked prescription'
    })

    assert response.status_code == 403


def test_soft_delete_and_restore_preserves_audit_trail(client, app):
    """Verify soft-delete archives record and authorized doctor can restore it."""
    login_as(client, 'dr.mehta', 'MehtaDoc99!@#')

    # Archive record 1
    response = client.post('/records/delete/1', follow_redirects=True)
    assert response.status_code == 200
    assert b"archived" in response.data

    # Verify record 1 is absent from active list, present in archived list
    list_res = client.get('/records/')
    assert b"Hypertension (Stage 1)" not in list_res.data

    archived_res = client.get('/records/archived')
    assert archived_res.status_code == 200
    assert b"Hypertension (Stage 1)" in archived_res.data

    # Restore record 1
    restore_res = client.post('/records/restore/1', follow_redirects=True)
    assert restore_res.status_code == 200
    assert b"restored to active records" in restore_res.data
    assert b"Hypertension (Stage 1)" in restore_res.data

    with app.app_context():
        record = query_db("SELECT is_deleted FROM medical_records WHERE id = 1", one=True)
        assert record['is_deleted'] == 0


def test_doctor_cannot_restore_other_doctors_archived_record(client, app):
    """Verify doctor cannot restore an archived record authored by another doctor."""
    with app.app_context():
        murphy = query_db("SELECT id FROM users WHERE username = 'dr.murphy'", one=True)
        liam = query_db("SELECT id FROM users WHERE username = 'liam.oconnor'", one=True)
        rec_id, _ = execute_db(
            """
            INSERT INTO medical_records (patient_id, doctor_id, diagnosis, treatment_notes, prescription, is_deleted)
            VALUES (?, ?, 'Archived Migraine', 'Notes', 'Rx', 1)
            """,
            (liam['id'], murphy['id'])
        )

    login_as(client, 'dr.mehta', 'MehtaDoc99!@#')
    res = client.post(f'/records/restore/{rec_id}')
    assert res.status_code == 403


def test_sql_injection_resistance_in_search(client):
    """SQL Injection Test in search bar."""
    login_as(client, 'liam.oconnor', 'OConnorPat99!@#')

    sqli_payload = "' OR '1'='1' --"
    response = client.get(f'/records/?q={sqli_payload}')
    assert response.status_code == 200
    assert b"No medical records found" in response.data
    assert b"Seasonal Allergic Rhinitis" not in response.data


def test_xss_sanitization_in_medical_notes(client, app):
    """XSS Prevention Test in medical notes."""
    login_as(client, 'dr.mehta', 'MehtaDoc99!@#')

    with app.app_context():
        liam = query_db("SELECT id FROM users WHERE username = 'liam.oconnor'", one=True)

    xss_payload = "<script>alert('XSS-TEST')</script>Normal Diagnosis"
    response = client.post('/records/create', data={
        'patient_id': str(liam['id']),
        'diagnosis': xss_payload,
        'treatment_notes': '<b>Bold note</b><img src=x onerror=alert(1)>',
        'prescription': 'None'
    }, follow_redirects=True)

    assert response.status_code == 200
    assert b"<script>" not in response.data
    assert b"alert('XSS-TEST')" not in response.data
    assert b"Normal Diagnosis" in response.data
