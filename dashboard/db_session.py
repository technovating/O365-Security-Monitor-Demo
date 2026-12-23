"""Dashboard's own SQLAlchemy engine/session -- entirely separate from the
monitoring application's db/session.py, and never uses its DATABASE_URL.
"""

import os
from pathlib import Path
from typing import Iterator

from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

# Load exactly dashboard/.env -- never the monitoring app's root .env. Passing
# an explicit path (rather than calling load_dotenv() with no argument) is
# deliberate: python-dotenv's default search walks upward from the current
# working directory, which would find the monitoring app's ../.env (holding
# Graph client secrets) first if this app is ever started from the repo
# root -- exactly the file this app must never read.
load_dotenv(Path(__file__).parent / ".env")

DASHBOARD_DATABASE_URL = os.getenv("DASHBOARD_DATABASE_URL", "")


def _with_psycopg3_dialect(url: str) -> str:
    # Same fix applied in the monitoring app's db/session.py: SQLAlchemy
    # resolves a bare "postgresql://" scheme to the psycopg2 dialect by
    # default, but only psycopg (v3) is installed here.
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


_engine = create_engine(_with_psycopg3_dialect(DASHBOARD_DATABASE_URL), pool_pre_ping=True) if DASHBOARD_DATABASE_URL else None
_SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False) if _engine is not None else None


def get_db() -> Iterator[Session]:
    """FastAPI dependency -- yields a request-scoped, read-only-in-intent session.

    Unlike the monitoring app's write-side session helper, this doesn't stay
    silently inert when unconfigured: a dashboard whose only job is reading
    the database has nothing useful to do without DASHBOARD_DATABASE_URL, so
    it fails fast and loudly instead.
    """
    if _SessionLocal is None:
        raise RuntimeError("DASHBOARD_DATABASE_URL is not configured.")

    db = _SessionLocal()
    try:
        yield db
    finally:
        db.close()
