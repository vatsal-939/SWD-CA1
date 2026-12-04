import re
import bcrypt
from flask import (
    Blueprint, render_template, request, redirect,
    url_for, flash, session, abort
)
from app.database import query_db, execute_db
from app.logger import log_security_event
from app.security_utils import (
    login_required, role_required, sanitize_input, generate_temp_password
)

records_bp = Blueprint('records', __name__, url_prefix='/records')


@records_bp.route('/', methods=['GET'])
@login_required
def list_records():
    """
    List active medical records filtered strictly by role:
    - Admin: sees all active records
    - Doctor: sees records authored by themselves
    - Patient: sees ONLY their own records (Anti-IDOR)
    """
    user_id = session.get('user_id')
    user_role = session.get('role')
    search_query = sanitize_input(request.args.get('q', '')).strip()
    provisioned_creds = session.pop('provisioned_creds', None)

    sql = """
        SELECT r.id, r.patient_id, r.doctor_id, r.diagnosis, r.treatment_notes,
               r.prescription, r.record_date, r.updated_at,
               p.full_name AS patient_name, p.email AS patient_email,
               d.full_name AS doctor_name
        FROM medical_records r
        JOIN users p ON r.patient_id = p.id
        JOIN users d ON r.doctor_id = d.id
        WHERE r.is_deleted = 0
    """
    params = []

    if user_role == 'patient':
        sql += " AND r.patient_id = ?"
        params.append(user_id)
    elif user_role == 'doctor':
        sql += " AND r.doctor_id = ?"
        params.append(user_id)

    if search_query:
        sql += " AND (r.diagnosis LIKE ? OR r.treatment_notes LIKE ? OR p.full_name LIKE ?)"
        wildcard = f"%{search_query}%"
        params.extend([wildcard, wildcard, wildcard])

    sql += " ORDER BY r.record_date DESC, r.id DESC"
    records = query_db(sql, params)

    return render_template(
        'records/list.html',
        records=records,
        search_query=search_query,
        provisioned_creds=provisioned_creds
    )


@records_bp.route('/archived', methods=['GET'])
@login_required
@role_required('doctor', 'admin')
def list_archived_records():
    """
    List soft-deleted (archived) medical records for recovery/audit.
    Doctors see only their own authored archived records; Admins see all.
    """
    user_id = session.get('user_id')
    user_role = session.get('role')

    sql = """
        SELECT r.id, r.patient_id, r.doctor_id, r.diagnosis, r.treatment_notes,
               r.prescription, r.record_date, r.updated_at,
               p.full_name AS patient_name, d.full_name AS doctor_name
        FROM medical_records r
        JOIN users p ON r.patient_id = p.id
        JOIN users d ON r.doctor_id = d.id
        WHERE r.is_deleted = 1
    """
    params = []

    if user_role == 'doctor':
        sql += " AND r.doctor_id = ?"
        params.append(user_id)

    sql += " ORDER BY r.updated_at DESC, r.id DESC"
    records = query_db(sql, params)

    return render_template('records/archived.html', records=records)


@records_bp.route('/restore/<int:record_id>', methods=['POST'])
@login_required
@role_required('doctor', 'admin')
def restore_record(record_id: int):
    """
    Restore an archived (soft-deleted) medical record back to active state.
    Enforces ownership checks for doctors.
    """
    user_id = session.get('user_id')
    user_role = session.get('role')

    record = query_db(
        "SELECT id, doctor_id, patient_id FROM medical_records WHERE id = ? AND is_deleted = 1",
        (record_id,),
        one=True
    )

    if not record:
        flash("Archived record not found or already active.", "warning")
        return redirect(url_for('records.list_archived_records'))

    if user_role == 'doctor' and record['doctor_id'] != user_id:
        log_security_event(
            action="UNAUTHORIZED_RESTORE_ATTEMPT",
            details=f"Doctor {session.get('username')} attempted to restore record ID {record_id} authored by doctor ID {record['doctor_id']}",
            status="BLOCKED",
            user_id=user_id
        )
        abort(403)

    execute_db(
        "UPDATE medical_records SET is_deleted = 0, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        (record_id,)
    )

    log_security_event(
        action="RECORD_RESTORED",
        details=f"Medical record ID {record_id} restored from archive by {session.get('username')}",
        status="SUCCESS",
        user_id=user_id
    )

    flash(f"Medical record #{record_id} has been restored to active records.", "success")
    return redirect(url_for('records.list_records'))


@records_bp.route('/patients/create', methods=['GET', 'POST'])
@login_required
@role_required('doctor', 'admin')
def create_patient():
    """
    Closed hospital-provisioned patient enrollment.
    Doctors and Admins can enroll new patients; role is strictly forced to 'patient'.
    Generates a secure one-time temporary password shown once for verbal handover.
    """
    if request.method == 'POST':
        full_name = sanitize_input(request.form.get('full_name', ''))
        username = sanitize_input(request.form.get('username', '')).lower()
        email = sanitize_input(request.form.get('email', '')).lower()

        if not full_name or not username or not email:
            flash("Full name, username, and email are all required.", "danger")
            return render_template('records/create_patient.html')

        if not re.match(r'^[a-zA-Z0-9._-]{3,30}$', username):
            flash("Username must be 3–30 characters (letters, numbers, dots, hyphens, or underscores).", "danger")
            return render_template('records/create_patient.html')

        if not re.match(r'^[\w\.-]+@[\w\.-]+\.\w+$', email):
            flash("Please enter a valid email address.", "danger")
            return render_template('records/create_patient.html')

        existing = query_db(
            "SELECT id FROM users WHERE username = ? OR email = ?",
            (username, email),
            one=True
        )
        if existing:
            flash("An account with that username or email already exists.", "warning")
            return render_template('records/create_patient.html')

        temp_password = generate_temp_password()
        salt = bcrypt.gensalt(rounds=12)
        password_hash = bcrypt.hashpw(temp_password.encode('utf-8'), salt).decode('utf-8')

        execute_db(
            """
            INSERT INTO users (username, email, password_hash, role, full_name, must_change_password)
            VALUES (?, ?, ?, 'patient', ?, 1)
            """,
            (username, email, password_hash, full_name)
        )

        log_security_event(
            action="PATIENT_ENROLLED",
            details=f"Staff {session.get('username')} enrolled patient '{username}' ({email})",
            status="SUCCESS",
            user_id=session.get('user_id')
        )

        session['provisioned_creds'] = {
            'full_name': full_name,
            'username': username,
            'temp_password': temp_password,
            'role': 'patient'
        }
        return redirect(url_for('records.list_records'))

    return render_template('records/create_patient.html')


@records_bp.route('/view/<int:record_id>', methods=['GET'])
@login_required
def view_record(record_id: int):
    """
    View a specific medical record with strict authorization checks:
    - Admin can view
    - Doctor can view only if authored by them
    - Patient can view only if the record belongs to them
    """
    user_id = session.get('user_id')
    user_role = session.get('role')

    record = query_db(
        """
        SELECT r.id, r.patient_id, r.doctor_id, r.diagnosis, r.treatment_notes,
               r.prescription, r.record_date, r.created_at, r.updated_at,
               p.full_name AS patient_name, p.email AS patient_email,
               d.full_name AS doctor_name
        FROM medical_records r
        JOIN users p ON r.patient_id = p.id
        JOIN users d ON r.doctor_id = d.id
        WHERE r.id = ? AND r.is_deleted = 0
        """,
        (record_id,),
        one=True
    )

    if not record:
        flash("Record not found or has been archived.", "warning")
        return redirect(url_for('records.list_records'))

    if user_role == 'patient' and record['patient_id'] != user_id:
        log_security_event(
            action="IDOR_ATTEMPT_BLOCKED",
            details=f"Patient {session.get('username')} (ID: {user_id}) attempted to view record ID {record_id} belonging to patient ID {record['patient_id']}",
            status="BLOCKED",
            user_id=user_id
        )
        abort(403)

    if user_role == 'doctor' and record['doctor_id'] != user_id:
        log_security_event(
            action="UNAUTHORIZED_RECORD_ACCESS",
            details=f"Doctor {session.get('username')} attempted to view record ID {record_id} authored by doctor ID {record['doctor_id']}",
            status="WARNING",
            user_id=user_id
        )
        abort(403)

    return render_template('records/view.html', record=record)


@records_bp.route('/create', methods=['GET', 'POST'])
@login_required
@role_required('doctor', 'admin')
def create_record():
    """
    Create a new medical record (Restricted to Doctors and Admins).
    Input is sanitized and stored using parameterized queries.
    """
    user_id = session.get('user_id')
    user_role = session.get('role')

    patients = query_db("SELECT id, full_name, email FROM users WHERE role = 'patient' ORDER BY full_name ASC")
    doctors = []
    if user_role == 'admin':
        doctors = query_db("SELECT id, full_name FROM users WHERE role = 'doctor' ORDER BY full_name ASC")

    if request.method == 'POST':
        patient_id_raw = request.form.get('patient_id')
        doctor_id_raw = request.form.get('doctor_id') if user_role == 'admin' else user_id
        diagnosis = sanitize_input(request.form.get('diagnosis', ''))
        treatment_notes = sanitize_input(request.form.get('treatment_notes', ''))
        prescription = sanitize_input(request.form.get('prescription', ''))

        if not patient_id_raw or not diagnosis or not treatment_notes or not prescription:
            flash("All fields (patient, diagnosis, treatment notes, prescription) are required.", "danger")
            return render_template('records/create.html', patients=patients, doctors=doctors)

        try:
            patient_id = int(patient_id_raw)
            doctor_id = int(doctor_id_raw)
        except (ValueError, TypeError):
            flash("Invalid patient or doctor identifier.", "danger")
            return render_template('records/create.html', patients=patients, doctors=doctors)

        patient_exists = query_db("SELECT id FROM users WHERE id = ? AND role = 'patient'", (patient_id,), one=True)
        if not patient_exists:
            flash("Selected patient does not exist.", "danger")
            return render_template('records/create.html', patients=patients, doctors=doctors)

        new_record_id, _ = execute_db(
            """
            INSERT INTO medical_records (patient_id, doctor_id, diagnosis, treatment_notes, prescription)
            VALUES (?, ?, ?, ?, ?)
            """,
            (patient_id, doctor_id, diagnosis, treatment_notes, prescription)
        )

        log_security_event(
            action="RECORD_CREATED",
            details=f"Medical record ID {new_record_id} created for patient ID {patient_id} by {session.get('username')}",
            status="SUCCESS",
            user_id=user_id
        )

        flash("Medical record created successfully.", "success")
        return redirect(url_for('records.view_record', record_id=new_record_id))

    return render_template('records/create.html', patients=patients, doctors=doctors)


@records_bp.route('/edit/<int:record_id>', methods=['GET', 'POST'])
@login_required
@role_required('doctor', 'admin')
def edit_record(record_id: int):
    """
    Update an existing medical record.
    Doctors can only edit records they authored. Admins can edit any record.
    """
    user_id = session.get('user_id')
    user_role = session.get('role')

    record = query_db(
        """
        SELECT r.*, p.full_name AS patient_name, d.full_name AS doctor_name
        FROM medical_records r
        JOIN users p ON r.patient_id = p.id
        JOIN users d ON r.doctor_id = d.id
        WHERE r.id = ? AND r.is_deleted = 0
        """,
        (record_id,),
        one=True
    )

    if not record:
        flash("Record not found or has been archived.", "warning")
        return redirect(url_for('records.list_records'))

    if user_role == 'doctor' and record['doctor_id'] != user_id:
        log_security_event(
            action="UNAUTHORIZED_EDIT_ATTEMPT",
            details=f"Doctor {session.get('username')} attempted to edit record ID {record_id} authored by doctor ID {record['doctor_id']}",
            status="BLOCKED",
            user_id=user_id
        )
        abort(403)

    if request.method == 'POST':
        diagnosis = sanitize_input(request.form.get('diagnosis', ''))
        treatment_notes = sanitize_input(request.form.get('treatment_notes', ''))
        prescription = sanitize_input(request.form.get('prescription', ''))

        if not diagnosis or not treatment_notes or not prescription:
            flash("All fields are required.", "danger")
            return render_template('records/edit.html', record=record)

        execute_db(
            """
            UPDATE medical_records
            SET diagnosis = ?, treatment_notes = ?, prescription = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (diagnosis, treatment_notes, prescription, record_id)
        )

        log_security_event(
            action="RECORD_UPDATED",
            details=f"Medical record ID {record_id} updated by {session.get('username')}",
            status="SUCCESS",
            user_id=user_id
        )

        flash("Medical record updated successfully.", "success")
        return redirect(url_for('records.view_record', record_id=record_id))

    return render_template('records/edit.html', record=record)


@records_bp.route('/delete/<int:record_id>', methods=['POST'])
@login_required
@role_required('doctor', 'admin')
def delete_record(record_id: int):
    """
    Soft-delete an existing medical record.
    Preserves audit integrity by retaining the record with is_deleted = 1.
    """
    user_id = session.get('user_id')
    user_role = session.get('role')

    record = query_db(
        "SELECT id, doctor_id, patient_id FROM medical_records WHERE id = ? AND is_deleted = 0",
        (record_id,),
        one=True
    )

    if not record:
        flash("Record not found or already archived.", "warning")
        return redirect(url_for('records.list_records'))

    if user_role == 'doctor' and record['doctor_id'] != user_id:
        log_security_event(
            action="UNAUTHORIZED_DELETE_ATTEMPT",
            details=f"Doctor {session.get('username')} attempted to delete record ID {record_id} authored by doctor ID {record['doctor_id']}",
            status="BLOCKED",
            user_id=user_id
        )
        abort(403)

    execute_db(
        "UPDATE medical_records SET is_deleted = 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        (record_id,)
    )

    log_security_event(
        action="RECORD_DELETED",
        details=f"Medical record ID {record_id} archived (soft-deleted) by {session.get('username')}",
        status="SUCCESS",
        user_id=user_id
    )

    flash("Medical record has been securely archived.", "info")
    return redirect(url_for('records.list_records'))
