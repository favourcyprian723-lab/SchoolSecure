import ipaddress
import re
from flask import render_template, request, redirect, url_for, flash, abort, current_app
from flask_login import current_user
from app.admin import bp
from app.extensions import db
from app.models import NVRConnection
from app.security import roles_required
from app.audit_utils import record_audit
from app.integrations import encrypt_secret

_HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
_VENDORS = {"hikvision", "dahua", "uniview", "tiandy", "axis", "other"}


def valid_host(value):
    if not value or not _HOST_RE.fullmatch(value) or ".." in value or value.startswith(".") or value.endswith("."):
        return False
    # Accept a hostname or a literal IP address; URLs and paths are rejected.
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return all(label and len(label) <= 63 and not label.startswith("-") and not label.endswith("-") for label in value.split("."))


@bp.route("/integrations", methods=["GET", "POST"])
@roles_required("administrator")
def integrations():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        vendor = request.form.get("vendor", "other").strip().lower()
        host = request.form.get("host", "").strip()
        port = request.form.get("port", type=int)
        protocol = request.form.get("protocol", "https").strip().lower()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        errors = []
        if not name or len(name) > 100: errors.append("Enter a connection name (maximum 100 characters).")
        if vendor not in _VENDORS: errors.append("Select a supported vendor option.")
        if not valid_host(host): errors.append("Enter a hostname or IP address only; do not include a URL, path or credentials.")
        if port is None or not 1 <= port <= 65535: errors.append("Port must be between 1 and 65535.")
        if protocol not in {"https", "http"}: errors.append("Select HTTP or HTTPS.")
        if len(username) > 200 or len(password) > 500: errors.append("Credential fields are too long.")
        if (username or password) and not current_app.config.get("CREDENTIAL_ENCRYPTION_KEY"):
            errors.append("Credentials were not saved: configure CREDENTIAL_ENCRYPTION_KEY on the server first.")
        if errors:
            for error in errors: flash(error, "danger")
        else:
            record = NVRConnection(
                name=name, vendor=vendor, host=host, port=port, protocol=protocol,
                username_encrypted=encrypt_secret(username or None),
                password_encrypted=encrypt_secret(password or None),
                connection_mode="simulator", enabled=False, created_by_id=current_user.id,
            )
            db.session.add(record)
            db.session.flush()
            record_audit(current_user.id, "nvr.profile_created", f"Added simulator-only NVR/VMS profile {name} ({vendor})")
            db.session.commit()
            flash("Integration profile saved. No connection or camera device was contacted.", "success")
            return redirect(url_for("admin.integrations"))
    records = NVRConnection.query.order_by(NVRConnection.created_at.desc()).all()
    return render_template("integrations.html", records=records, encryption_ready=bool(current_app.config.get("CREDENTIAL_ENCRYPTION_KEY")))


@bp.post("/integrations/<int:connection_id>/disable")
@roles_required("administrator")
def disable_integration(connection_id):
    record = db.session.get(NVRConnection, connection_id)
    if record is None: abort(404)
    record.enabled = False
    record.connection_mode = "simulator"
    record_audit(current_user.id, "nvr.profile_disabled", f"Disabled integration profile {record.name}")
    db.session.commit()
    flash("Profile remains disabled in simulator mode.", "success")
    return redirect(url_for("admin.integrations"))
