from __future__ import annotations

from collections.abc import Generator
from typing import Any

from sqlalchemy import Engine, create_engine, event, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import get_settings
from app.models.models import Account


def build_engine(database_url: str | None = None) -> Engine:
    settings = get_settings()
    url = database_url or settings.database_url
    kwargs: dict[str, Any] = {"future": True}

    if url.startswith("sqlite"):
        connect_args = {"check_same_thread": False, "timeout": 30}
        if ":memory:" in url:
            kwargs["poolclass"] = StaticPool
        kwargs["connect_args"] = connect_args
    else:
        kwargs["pool_size"] = 20
        kwargs["max_overflow"] = 40
        kwargs["pool_pre_ping"] = True

    eng = create_engine(url, **kwargs)

    if url.startswith("sqlite"):
        @event.listens_for(eng, "connect")
        def _set_sqlite_pragmas(dbapi_connection: Any, _connection_record: Any) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=30000")
            try:
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA synchronous=NORMAL")
            except Exception:
                # In-memory SQLite does not support WAL.
                pass
            cursor.close()

    return eng


engine: Engine = build_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False, future=True)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def is_postgres_session(db: Session) -> bool:
    bind = db.get_bind()
    return bind.dialect.name == "postgresql"


def lock_accounts_in_order(db: Session, account_ids: list[int]) -> dict[int, Account]:
    """Acquire account rows in ascending ID order to prevent deadlocks.

    Uses SELECT ... FOR UPDATE on PostgreSQL; relies on SQLite write-transaction
    serialization when running in local fallback mode.
    """
    sorted_ids = sorted(set(account_ids))
    stmt = select(Account).where(Account.id.in_(sorted_ids)).order_by(Account.id.asc())
    if is_postgres_session(db):
        stmt = stmt.with_for_update()
    rows = db.execute(stmt).scalars().all()
    return {row.id: row for row in rows}
