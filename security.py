from functools import wraps
from flask import abort
from flask_login import current_user, login_required
def roles_required(*names):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if not any(current_user.has_role(name) for name in names):
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator
