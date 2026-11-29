from flask import (
    Blueprint, render_template, request, redirect,
    url_for, flash, session, abort
)
from app.database import query_db, execute_db
from app.logger import log_security_event
from app.security_utils import login_required, role_required, sanitize_input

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
    
    sql = """
        SELECT id, username, email, role, full_name, failed_login_attempts,
               lockout_until, created_at
        FROM users
    """
    params = []

    if search_query:
        sql += " WHERE (username LIKE ? OR email LIKE ? OR full_name LIKE ?)"
        wildcard = f"%{search_query}%"
        params.extend([wildcard, wildcard, wildcard])

    sql += " ORDER BY id ASC"
    users = query_db(sql, params)

    return render_template('admin/users.html', users=users, search_query=search_query)


@admin_bp.route('/users/<int:user_id>/unlock', methods=['POST'])
def unlock_user(user_id: int):
    """Admin function to unlock a locked account after security review."""
    target_user = query_db("SELECT id, username, failed_login_attempts, lockout_until FROM users WHERE id = ?", (user_id,), one=True)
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


@admin_bp.route('/users/<int:user_id>/change-role', methods=['POST'])
def change_user_role(user_id: int):
    """Admin function to promote or reassign user roles."""
    new_role = sanitize_input(request.form.get('role', '')).lower()
    
    if new_role not in ['patient', 'doctor', 'admin']:
        flash("Invalid role selection.", "danger")
        return redirect(url_for('admin.list_users'))

    target_user = query_db("SELECT id, username, role FROM users WHERE id = ?", (user_id,), one=True)
    if not target_user:
        flash("Target user not found.", "warning")
        return redirect(url_for('admin.list_users'))

    # Security check: Prevent demoting the current logged-in admin if they are the only admin
    if target_user['role'] == 'admin' and new_role != 'admin':
        admin_count = query_db("SELECT COUNT(*) FROM users WHERE role = 'admin'", one=True)[0]
        if admin_count <= 1:
            flash("Cannot demote the only remaining system administrator.", "danger")
            return redirect(url_for('admin.list_users'))

    execute_db("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))

    log_security_event(
        action="ADMIN_ROLE_CHANGE",
        details=f"Admin {session.get('username')} changed role of '{target_user['username']}' from '{target_user['role']}' to '{new_role}'",
        status="SUCCESS",
        user_id=session.get('user_id')
    )

    flash(f"Role for '{target_user['username']}' updated to '{new_role}'.", "success")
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

    # Distinct actions for filter dropdown
    distinct_actions = query_db("SELECT DISTINCT action FROM audit_logs ORDER BY action ASC")

    return render_template(
        'admin/audit_logs.html',
        logs=logs,
        status_filter=status_filter,
        action_filter=action_filter,
        search_query=search_query,
        distinct_actions=distinct_actions
    )
