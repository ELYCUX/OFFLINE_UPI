from __future__ import annotations

import os
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.crypto.engine import HybridCryptoEngine
from app.crypto.keys import KeyVault
from app.db.base import Base
from app.db.seed import seed_database
from app.db.session import get_db
from app.main import create_app


@pytest.fixture()
def tmp_vault(tmp_path: Path) -> KeyVault:
    return KeyVault(keystore_path=tmp_path / "test_keystore.json")


@pytest.fixture()
def crypto_engine(tmp_vault: KeyVault) -> HybridCryptoEngine:
    return HybridCryptoEngine(tmp_vault)


@pytest.fixture()
def db_factory(tmp_path: Path, tmp_vault: KeyVault) -> Generator[sessionmaker, None, None]:
    env_pg = os.getenv("TEST_DATABASE_URL", "")
    if env_pg.startswith(("postgresql", "postgres")):
        url = env_pg
        engine = create_engine(url, pool_size=25, max_overflow=80, future=True)
    else:
        db_file = tmp_path / "test_offlinepay.db"
        url = f"sqlite:///{db_file}"
        engine = create_engine(url, connect_args={"check_same_thread": False, "timeout": 30}, future=True)

        @event.listens_for(engine, "connect")
        def _pragmas(conn, _rec):
            cur = conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA busy_timeout=30000")
            cur.execute("PRAGMA journal_mode=WAL")
            cur.close()

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False, future=True)

    with factory() as session:
        seed_database(session, key_vault=tmp_vault)

    try:
        yield factory
    finally:
        engine.dispose()


@pytest.fixture()
def db(db_factory: sessionmaker) -> Generator[Session, None, None]:
    session = db_factory()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def client(db_factory: sessionmaker, tmp_vault: KeyVault) -> Generator[TestClient, None, None]:
    # Point app services to our isolated vault & test DB via dependency override.
    import app.crypto.engine as ce_mod
    import app.crypto.keys as ck_mod
    import app.db.session as sess_mod
    import app.services.experiments as exp_mod

    old_session_local = sess_mod.SessionLocal
    old_exp_session_local = exp_mod.SessionLocal
    sess_mod.SessionLocal = db_factory
    exp_mod.SessionLocal = db_factory
    ck_mod.get_key_vault.cache_clear()
    ce_mod.get_crypto_engine.cache_clear()

    # Re-seed using the global app vault so endpoint calls verify signatures cleanly.
    with db_factory() as s:
        seed_database(s, key_vault=ck_mod.get_key_vault(), reset_devices=True)

    app = create_app()

    def _override_db():
        s = db_factory()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = _override_db
    with TestClient(app) as tc:
        yield tc

    sess_mod.SessionLocal = old_session_local
    exp_mod.SessionLocal = old_exp_session_local
