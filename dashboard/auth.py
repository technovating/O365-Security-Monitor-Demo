"""Session-based login for the dashboard.

Deliberately not JWT/OAuth2: this is a single small admin surface with a
login form in a browser, not an API with external clients, so a signed
session cookie (Starlette's SessionMiddleware) is the simpler fit. The
cookie is set SameSite=Lax, which browsers exclude from cross-site POST
requests -- that's what actually stops CSRF on the travel-exceptions
write endpoints once they sit behind login, so no separate CSRF token
scheme is needed here.
"""

import os
from pathlib import Path

import bcrypt
from dotenv import load_dotenv
from fastapi import Request

# Same isolation rule as db_session.py: load exactly dashboard/.env, never
# whatever .env python-dotenv would find by walking up from the cwd.
load_dotenv(Path(__file__).parent / ".env")

DASHBOARD_USERNAME = os.getenv("DASHBOARD_USERNAME", "")
DASHBOARD_PASSWORD_HASH = os.getenv("DASHBOARD_PASSWORD_HASH", "")
SESSION_SECRET_KEY = os.getenv("DASHBOARD_SESSION_SECRET", "")

# Only "false" opts out -- production should always leave this unset/true;
# it exists so local testing over plain http://127.0.0.1 can still receive
# the session cookie (browsers drop Secure cookies on non-https origins).
COOKIE_SECURE = os.getenv("DASHBOARD_COOKIE_SECURE", "true").strip().lower() != "false"

SESSION_KEY = "dashboard_user"

# Absolute session lifetime, not an idle timeout: the session is only ever
# re-signed at login (see log_in below) -- require_login just reads it on
# every later request without writing, so Starlette never refreshes the
# cookie's embedded timestamp on activity. That makes this the real expiry,
# enforced both by the browser (cookie Max-Age) and server-side (itsdangerous
# rejects an expired signature even if a client ignores Max-Age).
SESSION_MAX_AGE_SECONDS = 8 * 60 * 60


class NotAuthenticated(Exception):
    """Raised by require_login; app.py maps this to a redirect to /login."""

    def __init__(self, next_path: str):
        self.next_path = next_path


def verify_credentials(username: str, password: str) -> bool:
    if not DASHBOARD_USERNAME or not DASHBOARD_PASSWORD_HASH:
        return False
    # Username isn't secret, so a plain comparison is fine here -- it's the
    # password check below that needs to be a real hash comparison.
    if username != DASHBOARD_USERNAME:
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), DASHBOARD_PASSWORD_HASH.encode("utf-8"))
    except ValueError:
        # Malformed/unset hash in .env -- treat as "cannot authenticate", not a 500.
        return False


def log_in(request: Request, username: str) -> None:
    request.session[SESSION_KEY] = username


def log_out(request: Request) -> None:
    request.session.clear()


def require_login(request: Request) -> str:
    user = request.session.get(SESSION_KEY)
    if not user:
        raise NotAuthenticated(next_path=request.url.path)
    return user
