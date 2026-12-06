"""Pytest fixtures providing isolated test database and FastAPI TestClient."""

import os
from pathlib import Path
import tempfile

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.db.session import Base, get_db
from app.main import create_app
from app.services.seed import seed_initial_state


@pytest.fixture()
def test_db_session(tmp_path: Path):
    db_file = tmp_path / "mirage_test.db"
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _fk(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    with TestingSessionLocal() as db:
        seed_initial_state(db, run_demo_baseline=False)
        yield db

    engine.dispose()


@pytest.fixture()
def client(tmp_path: Path):
    db_file = tmp_path / "mirage_api_test.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_file}"
    os.environ["PUBLIC_DEMO_MODE"] = "true"
    os.environ["LLM_API_KEY"] = ""
    os.environ["LLM_PROVIDER"] = ""

    from app.core.config import get_settings
    get_settings.cache_clear()

    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _fk(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    with TestingSessionLocal() as db:
        seed_initial_state(db, run_demo_baseline=False)

    app = create_app(run_startup_seed=False)

    def _override_get_db():
        with TestingSessionLocal() as db:
            yield db

    app.dependency_overrides[get_db] = _override_get_db

    with TestClient(app) as tc:
        yield tc

    app.dependency_overrides.clear()
    engine.dispose()
