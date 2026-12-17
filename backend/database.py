"""SQLAlchemy database connection with PostgreSQL primary and SQLite fallback."""

import logging
from typing import Generator, Tuple

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import declarative_base, sessionmaker, Session

from backend.config import get_settings

logger = logging.getLogger(__name__)
Base = declarative_base()


def _normalize_db_url(url: str) -> str:
    """Normalize managed cloud PostgreSQL URLs (postgres:// -> postgresql+psycopg2://)."""
    if url.startswith("postgres://"):
        return "postgresql+psycopg2://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg2://" + url[len("postgresql://") :]
    return url


def _create_engine_for_url(url: str) -> Engine:
    normalized = _normalize_db_url(url)
    connect_args = {"check_same_thread": False} if normalized.startswith("sqlite") else {}
    return create_engine(
        normalized,
        connect_args=connect_args,
        pool_pre_ping=True,
        future=True,
    )


def build_engine_with_fallback() -> Tuple[Engine, str]:
    """Connect to configured DATABASE_URL (PostgreSQL) or fall back cleanly to SQLite."""
    settings = get_settings()
    primary_url = settings.DATABASE_URL
    engine = _create_engine_for_url(primary_url)

    if primary_url.startswith("sqlite"):
        return engine, "sqlite"

    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return engine, "postgresql"
    except Exception as exc:
        if not settings.AUTO_FALLBACK_TO_SQLITE:
            raise RuntimeError(f"PostgreSQL connection failed and fallback disabled: {exc}") from exc
        logger.warning(
            "PostgreSQL unavailable (%s). Falling back to local SQLite at %s",
            exc,
            settings.SQLITE_FALLBACK_URL,
        )
        fallback_engine = _create_engine_for_url(settings.SQLITE_FALLBACK_URL)
        return fallback_engine, "sqlite_fallback"


engine, ACTIVE_DB_BACKEND = build_engine_with_fallback()
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency providing a transactional SQLAlchemy session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_tables() -> None:
    """Create all ORM tables if they do not exist."""
    import backend.models.orm  # noqa: F401
    Base.metadata.create_all(bind=engine)
