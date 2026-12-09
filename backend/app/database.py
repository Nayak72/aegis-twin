"""SQLite engine and session helpers (synchronous SQLAlchemy)."""
from __future__ import annotations

import logging
import shutil
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker


log = logging.getLogger("aegistwin.db")


class Base(DeclarativeBase):
    pass


_engine = None
_SessionLocal = None


def init_engine(url: str):
    global _engine, _SessionLocal
    _engine = create_engine(url, connect_args={"check_same_thread": False, "timeout": 30})

    @event.listens_for(_engine, "connect")
    def _pragmas(dbapi_conn, _):  # pragma: no cover - trivial
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    _SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False)
    from . import models  # noqa: F401  (register tables)

    migrate(_engine, url)
    Base.metadata.create_all(_engine)
    return _engine


def _sqlite_path(url: str) -> Path | None:
    if not url.startswith("sqlite:///") or ":memory:" in url:
        return None
    return Path(url[len("sqlite:///"):])


def migrate(engine, url: str) -> dict:
    """Additive schema migration. Backs up the SQLite file BEFORE any ALTER; never drops or deletes data."""
    insp = inspect(engine)
    existing = set(insp.get_table_names())
    missing: list[tuple[str, str, str]] = []
    for table in Base.metadata.sorted_tables:
        if table.name not in existing:
            continue  # created by create_all
        have = {c["name"] for c in insp.get_columns(table.name)}
        for col in table.columns:
            if col.name not in have:
                missing.append((table.name, col.name, col.type.compile(engine.dialect)))
    out = {"backup": None, "added_columns": [f"{t}.{c}" for t, c, _ in missing]}
    if not missing:
        return out
    path = _sqlite_path(url)
    if path is not None and path.exists():
        backup = path.with_name(f"{path.name}.bak-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}")
        engine.dispose()
        shutil.copy2(path, backup)
        out["backup"] = str(backup)
        log.warning("database schema migration: backup written to %s", backup)
    with engine.begin() as conn:
        for table, col, typ in missing:
            conn.execute(text(f'ALTER TABLE "{table}" ADD COLUMN "{col}" {typ}'))
    out["migrated"] = True
    global LAST_MIGRATION
    LAST_MIGRATION = out
    return out


LAST_MIGRATION: dict | None = None


def get_engine():
    return _engine


@contextmanager
def session_scope():
    if _SessionLocal is None:
        raise RuntimeError("database not initialised")
    session = _SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
