from datetime import datetime, timedelta, timezone
import time
from flask import render_template, redirect, url_for, flash, request, session
from flask_login import login_user, logout_user, current_user, login_required
from app.auth import bp
from app.extensions import db
from app.models import User
from app.audit_utils import record_audit
from app.auth.totp import new_secret, verify_code, provisioning_uri

MAX_ATTEMPTS = 5
LOCK_MINUTES = 15

def _locked(user):
    if not user or not user.locked_until:
        return False
    until = user.locked_until
    if until.tzinfo is None:
        until = until.replace(tzinfo=timezone.utc)
    return until > datetime.now(timezone.utc)

def _record_failure(user, action):
    if user:
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= MAX_ATTEMPTS:
            user.locked_until = datetime.now(timezone.utc) + timedelta(minutes=LOCK_MINUTES)
            user.failed_login_attempts = 0
        record_audit(user.id, action, "Authentication attempt failed")
        db.session.commit()

def _complete_login(user):
    user.failed_login_attempts = 0
    user.locked_until = None
    login_user(user, fresh=True)
    session.permanent = True
    session.pop("pending_auth_user_id", None)
    session.pop("pending_auth_at", None)
    record_audit(user.id, "auth.login", "Successful MFA login")
    db.session.commit()
    return redirect(url_for("main.dashboard"))

def _pending_user():
    user_id = session.get("pending_auth_user_id")
    started = session.get("pending_auth_at", 0)
    if not started or time.time() - started > 300:
        session.pop("pending_auth_user_id", None)
        session.pop("pending_auth_at", None)
        flash("Your sign-in verification expired. Please start again.", "danger")
        return None
    return db.session.get(User, user_id) if user_id else None

@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = User.query.filter_by(username=username).first()
        if not user or not user.is_active or _locked(user) or not user.check_password(password):
            if user and user.is_active and not _locked(user):
                _record_failure(user, "auth.password_failed")
            flash("Unable to sign in. Check your details or try again later.", "danger")
        else:
            session.clear()
            session["pending_auth_user_id"] = user.id
            session["pending_auth_at"] = int(time.time())
            if not user.mfa_enabled:
                user.totp_secret = new_secret()
                db.session.commit()
                record_audit(user.id, "auth.mfa_enrollment_started", "Authenticator setup started")
                db.session.commit()
                return redirect(url_for("auth.setup_authenticator"))
            return redirect(url_for("auth.security_code"))
    return render_template("auth/login.html")

@bp.route("/security/setup", methods=["GET", "POST"])
def setup_authenticator():
    user = _pending_user()
    if not user or not user.is_active or user.mfa_enabled or not user.totp_secret:
        session.pop("pending_auth_user_id", None)
        return redirect(url_for("auth.login"))
    if request.method == "POST":
        if verify_code(user.totp_secret, request.form.get("code", "").strip()):
            user.mfa_enabled = True
            db.session.commit()
            record_audit(user.id, "auth.mfa_enabled", "Authenticator app enabled")
            db.session.commit()
            flash("Authenticator security is now enabled.", "success")
            return _complete_login(user)
        _record_failure(user, "auth.mfa_setup_failed")
        flash("That code was not valid. Try the current six-digit code.", "danger")
        if _locked(user):
            session.pop("pending_auth_user_id", None)
            return redirect(url_for("auth.login"))
    return render_template("auth/setup.html", secret=user.totp_secret, uri=provisioning_uri(user.totp_secret, user.username))

@bp.route("/security/code", methods=["GET", "POST"])
def security_code():
    user = _pending_user()
    if not user or not user.is_active or not user.mfa_enabled or not user.totp_secret:
        session.pop("pending_auth_user_id", None)
        return redirect(url_for("auth.login"))
    if _locked(user):
        session.pop("pending_auth_user_id", None)
        flash("This account is temporarily locked. Try again later.", "danger")
        return redirect(url_for("auth.login"))
    if request.method == "POST":
        if verify_code(user.totp_secret, request.form.get("code", "").strip()):
            return _complete_login(user)
        _record_failure(user, "auth.mfa_failed")
        flash("Incorrect security code. Check your authenticator app.", "danger")
        if _locked(user):
            session.pop("pending_auth_user_id", None)
            return redirect(url_for("auth.login"))
    return render_template("auth/code.html")

@bp.post("/logout")
@login_required
def logout():
    record_audit(current_user.id, "auth.logout", "User logged out")
    db.session.commit()
    logout_user()
    session.clear()
    return redirect(url_for("auth.login"))
