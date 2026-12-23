from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from config import DATABASE_URL

is_enabled = bool(DATABASE_URL)


def _with_psycopg3_dialect(url: str) -> str:
    # SQLAlchemy resolves a bare "postgresql://" scheme to the psycopg2
    # dialect by default. This project installs psycopg (v3) only, so a
    # plain postgresql:// URL is normalized to postgresql+psycopg:// here.
    # URLs that already specify a dialect (e.g. postgresql+psycopg://,
    # postgresql+psycopg2://) are left untouched.
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


# No connection is ever attempted when DATABASE_URL is blank -- these stay
# None, and get_session() below refuses to be called in that state.
_engine = create_engine(
    _with_psycopg3_dialect(DATABASE_URL),
    pool_pre_ping=True,
    connect_args={"connect_timeout": 10, "options": "-c statement_timeout=15000"},
) if is_enabled else None
_SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False) if is_enabled else None


def get_session() -> Session:
    if not is_enabled or _SessionLocal is None:
        raise RuntimeError("Database layer is not enabled (DATABASE_URL is blank).")
    return _SessionLocal()
