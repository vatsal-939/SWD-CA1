import re
import bcrypt
from flask import (
    Blueprint, render_template, request, redirect,
    url_for, flash, session
)
from app.database import query_db, execute_db
from app.logger import log_security_event
from app.security_utils import (
    login_required, role_required, sanitize_input, generate_temp_password
)

admin_bp = Blueprint('admin', __name__, url_prefix='/admin')


@admin_bp.before_request
@login_required
@role_required('admin')
def enforce_admin_access():
    """Ensure every route in this blueprint is strictly restricted to Admin role."""
    pass


@admin_bp.route('/users', methods=['GET'])
def list_users():
    """List all registered system users with account status and roles."""
    search_query = sanitize_input(request.args.get('q', '')).strip()
    provisioned_creds = session.pop('provisioned_creds', None)

    sql = """
        SELECT id, username, email, role, full_name, must_change_password,
               failed_login_attempts, lockout_until, created_at
        FROM users
    """
    params = []

    if search_query:
        sql += " WHERE (username LIKE ? OR email LIKE ? OR full_name LIKE ?)"
        wildcard = f"%{search_query}%"
        params.extend([wildcard, wildcard, wildcard])

    sql += " ORDER BY id ASC"
    users = query_db(sql, params)

    return render_template(
        'admin/users.html',
        users=users,
        search_query=search_query,
        provisioned_creds=provisioned_creds
    )


@admin_bp.route('/users/create', methods=['GET', 'POST'])
def create_user():
    """
    Admin-only closed enrollment endpoint.
    Allows Admin to provision a new Doctor or Patient account with an
    auto-generated temporary password shown once for verbal handover.
    """
    if request.method == 'POST':
        full_name = sanitize_input(request.form.get('full_name', ''))
        username = sanitize_input(request.form.get('username', '')).lower()
        email = sanitize_input(request.form.get('email', '')).lower()
        role = sanitize_input(request.form.get('role', '')).lower()

        if not full_name or not username or not email or not role:
            flash("All fields (full name, username, email, role) are required.", "danger")
            return render_template('admin/create_user.html')

        if role not in ['doctor', 'patient']:
            flash("Invalid role selected. Administrators may provision Doctor or Patient accounts.", "danger")
            return render_template('admin/create_user.html')

        if not re.match(r'^[a-zA-Z0-9._-]{3,30}$', username):
            flash("Username must be 3–30 characters (letters, numbers, dots, hyphens, or underscores).", "danger")
            return render_template('admin/create_user.html')

        if not re.match(r'^[\w\.-]+@[\w\.-]+\.\w+$', email):
            flash("Please enter a valid email address.", "danger")
            return render_template('admin/create_user.html')

        existing = query_db(
            "SELECT id FROM users WHERE username = ? OR email = ?",
            (username, email),
            one=True
        )
        if existing:
            flash("An account with that username or email already exists.", "warning")
            return render_template('admin/create_user.html')

        temp_password = generate_temp_password()
        salt = bcrypt.gensalt(rounds=12)
        password_hash = bcrypt.hashpw(temp_password.encode('utf-8'), salt).decode('utf-8')

        execute_db(
            """
            INSERT INTO users (username, email, password_hash, role, full_name, must_change_password)
            VALUES (?, ?, ?, ?, ?, 1)
            """,
            (username, email, password_hash, role, full_name)
        )

        log_security_event(
            action="ADMIN_USER_PROVISIONED",
            details=f"Admin {session.get('username')} provisioned {role} account '{username}' ({email})",
            status="SUCCESS",
            user_id=session.get('user_id')
        )

        session['provisioned_creds'] = {
            'full_name': full_name,
            'username': username,
            'temp_password': temp_password,
            'role': role
        }
        return redirect(url_for('admin.list_users'))

    return render_template('admin/create_user.html')


@admin_bp.route('/users/<int:user_id>/unlock', methods=['POST'])
def unlock_user(user_id: int):
    """Admin function to unlock a locked account after security review."""
    target_user = query_db(
        "SELECT id, username, failed_login_attempts, lockout_until FROM users WHERE id = ?",
        (user_id,),
        one=True
    )
    if not target_user:
        flash("Target user not found.", "warning")
        return redirect(url_for('admin.list_users'))

    execute_db(
        "UPDATE users SET failed_login_attempts = 0, lockout_until = NULL WHERE id = ?",
        (user_id,)
    )

    log_security_event(
        action="ADMIN_ACCOUNT_UNLOCK",
        details=f"Admin {session.get('username')} manually unlocked account for user '{target_user['username']}' (ID: {user_id})",
        status="SUCCESS",
        user_id=session.get('user_id')
    )

    flash(f"Account '{target_user['username']}' has been unlocked.", "success")
    return redirect(url_for('admin.list_users'))


@admin_bp.route('/audit-logs', methods=['GET'])
def list_audit_logs():
    """
    Searchable and filterable security audit trail.
    Supports filtering by action, status (SUCCESS/FAILURE/WARNING/BLOCKED), and search keywords.
    """
    status_filter = sanitize_input(request.args.get('status', '')).strip().upper()
    action_filter = sanitize_input(request.args.get('action', '')).strip()
    search_query = sanitize_input(request.args.get('q', '')).strip()

    sql = """
        SELECT a.id, a.user_id, a.action, a.details, a.ip_address, a.status, a.timestamp,
               u.username, u.role
        FROM audit_logs a
        LEFT JOIN users u ON a.user_id = u.id
        WHERE 1=1
    """
    params = []

    if status_filter and status_filter in ['SUCCESS', 'FAILURE', 'WARNING', 'BLOCKED']:
        sql += " AND a.status = ?"
        params.append(status_filter)

    if action_filter:
        sql += " AND a.action = ?"
        params.append(action_filter)

    if search_query:
        sql += " AND (a.details LIKE ? OR a.ip_address LIKE ? OR u.username LIKE ?)"
        wildcard = f"%{search_query}%"
        params.extend([wildcard, wildcard, wildcard])

    sql += " ORDER BY a.id DESC LIMIT 150"
    logs = query_db(sql, params)

    distinct_actions = query_db("SELECT DISTINCT action FROM audit_logs ORDER BY action ASC")

    return render_template(
        'admin/audit_logs.html',
        logs=logs,
        status_filter=status_filter,
        action_filter=action_filter,
        search_query=search_query,
        distinct_actions=distinct_actions
    )
