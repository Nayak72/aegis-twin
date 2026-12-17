"""SQLite engine, WAL-safe backups, additive/provenance migrations, and session helpers."""
from __future__ import annotations

import json
import logging
import re
import sqlite3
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
LAST_MIGRATION: dict | None = None
_ARN_ACCOUNT_RE = re.compile(r"arn:aws:[^:]*:[^:]*:(\d{12}):")
_GCP_PROJECT_RE = re.compile(r"projects/([a-z][a-z0-9-]{4,28}[a-z0-9])/")


def _sqlite_path(url: str) -> Path | None:
    if not url.startswith("sqlite:///") or ":memory:" in url:
        return None
    return Path(url[len("sqlite:///"):])


def backup_sqlite_file(src_path: Path, backup_path: Path) -> Path:
    """Create a WAL-consistent SQLite backup using sqlite3.Connection.backup()."""
    backup_path.parent.mkdir(parents=True, exist_ok=True)
    src = sqlite3.connect(str(src_path))
    try:
        try:
            src.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.DatabaseError:
            pass
        dst = sqlite3.connect(str(backup_path))
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()
    return backup_path


def _column_default_sql(col) -> str:
    if col.server_default is not None and getattr(col.server_default, "arg", None) is not None:
        arg = col.server_default.arg
        val = str(arg)
        if hasattr(arg, "text"):
            return f" DEFAULT {arg.text}"
        if val in ("0", "1"):
            return f" DEFAULT {val}"
        escaped = val.replace("'", "''")
        return f" DEFAULT '{escaped}'"
    if col.nullable:
        return ""
    type_name = type(col.type).__name__.lower()
    if "bool" in type_name or "int" in type_name or "float" in type_name:
        return " DEFAULT 0"
    if "datetime" in type_name:
        return " DEFAULT '1970-01-01T00:00:00+00:00'"
    return " DEFAULT ''"


def _table_has_single_col_unique(conn, table: str, col_name: str) -> bool:
    idx_rows = conn.execute(text(f'PRAGMA index_list("{table}")')).fetchall()
    for row in idx_rows:
        # row = (seq, name, unique, origin, partial)
        if not row[2]:
            continue
        cols = [c[2] for c in conn.execute(text(f'PRAGMA index_info("{row[1]}")')).fetchall()]
        if cols == [col_name]:
            return True
    return False


def _rebuild_table_preserving_rows(conn, engine, table_obj) -> None:
    """Rebuild an existing SQLite table in-place when unique constraints changed (e.g., global -> env-scoped)."""
    name = table_obj.name
    tmp_name = f"_legacy_tmp_{name}"
    existing_cols = [r[1] for r in conn.execute(text(f'PRAGMA table_info("{name}")')).fetchall()]
    conn.execute(text("PRAGMA foreign_keys=OFF"))
    try:
        conn.execute(text(f'ALTER TABLE "{name}" RENAME TO "{tmp_name}"'))
        # SQLite keeps explicit indexes (CREATE INDEX, origin "c") attached to the renamed table under their
        # ORIGINAL names, so recreating the table's indexes would collide ("index ... already exists") on any
        # populated legacy database. Drop them from the temporary copy first (its rows are copied, then dropped).
        for idx in conn.execute(text(f'PRAGMA index_list("{tmp_name}")')).fetchall():
            if len(idx) > 3 and idx[3] == "c":
                conn.execute(text(f'DROP INDEX IF EXISTS "{idx[1]}"'))
        table_obj.create(conn)
        common = [c.name for c in table_obj.columns if c.name in existing_cols]
        col_list = ", ".join(f'"{c}"' for c in common)
        conn.execute(text(f'INSERT INTO "{name}" ({col_list}) SELECT {col_list} FROM "{tmp_name}"'))
        conn.execute(text(f'DROP TABLE "{tmp_name}"'))
    finally:
        conn.execute(text("PRAGMA foreign_keys=ON"))


def init_engine(
    url: str,
    *,
    environment_id: str | None = None,
    mode: str | None = None,
    region: str | None = None,
    legacy_database_path: Path | None = None,
):
    global _engine, _SessionLocal
    if _engine is not None:
        try:
            _engine.dispose()
        except Exception:
            pass
    _engine = create_engine(url, connect_args={"check_same_thread": False, "timeout": 30})

    @event.listens_for(_engine, "connect")
    def _pragmas(dbapi_conn, _):  # pragma: no cover - trivial
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    _SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False)
    from . import models  # noqa: F401  (register tables)

    migrate(
        _engine,
        url,
        environment_id=environment_id,
        mode=mode,
        region=region,
        legacy_database_path=legacy_database_path,
    )
    Base.metadata.create_all(_engine)
    return _engine


def _infer_aws_provenance(blobs: list[str], default_region: str | None) -> str | None:
    account: str | None = None
    region: str | None = None
    for blob in blobs:
        if not blob:
            continue
        m = _ARN_ACCOUNT_RE.search(blob)
        if m and not account:
            account = m.group(1)
        try:
            parsed = json.loads(blob)
        except (TypeError, ValueError):
            parsed = None
        if isinstance(parsed, dict):
            account = account or parsed.get("account_id") or parsed.get("recipientAccountId")
            region = region or parsed.get("region") or parsed.get("awsRegion")
    if account and re.fullmatch(r"\d{12}", str(account)):
        eff_region = str(region or default_region or "").strip()
        if eff_region:
            return f"aws:{account}:{eff_region}"
    return None


def _migrate_legacy_provenance(engine, *, default_region: str | None = None) -> dict:
    """Classify un-scoped historical rows into fixture:local, proven aws:<acct>:<region>, or quarantine:unknown."""
    quarantined = 0
    assigned = 0
    with engine.begin() as conn:
        insp = inspect(conn)
        if "schema_migrations" in set(insp.get_table_names()):
            done = conn.execute(text("SELECT 1 FROM schema_migrations WHERE version = 'v2_env_provenance'")).fetchone()
            if done:
                return {"assigned": 0, "quarantined": 0}
        tables = set(insp.get_table_names())
        run_env: dict[str, str] = {}
        inc_env: dict[int, str] = {}
        if "incidents" in tables:
            for row in conn.execute(text("SELECT id, run_id, mode, evidence_json, analysis_json, environment_id FROM incidents")).fetchall():
                iid, rid, rmode, ev_j, an_j, cur_env = row
                if cur_env and cur_env not in ("fixture:local", ""):
                    env = cur_env
                elif (rmode or "").lower() == "fixture":
                    env = "fixture:local"
                else:
                    env = _infer_aws_provenance([ev_j or "", an_j or ""], default_region) or "quarantine:unknown"
                if env != cur_env:
                    conn.execute(text("UPDATE incidents SET environment_id = :e WHERE id = :id"), {"e": env, "id": iid})
                    if env == "quarantine:unknown":
                        quarantined += 1
                    else:
                        assigned += 1
                inc_env[iid] = env
                if rid and rid not in run_env:
                    run_env[rid] = env
        if "scenario_runs" in tables:
            for row in conn.execute(
                text("SELECT id, run_id, mode, incident_id, details_json, active, environment_id FROM scenario_runs")
            ).fetchall():
                sid_pk, rid, rmode, inc_id, det_j, active_flag, cur_env = row
                if cur_env and cur_env not in ("fixture:local", ""):
                    env = cur_env
                elif (rmode or "").lower() == "fixture":
                    env = "fixture:local"
                else:
                    env = inc_env.get(inc_id) or _infer_aws_provenance([det_j or ""], default_region) or "quarantine:unknown"
                if env == "quarantine:unknown":
                    conn.execute(
                        text("UPDATE scenario_runs SET environment_id = :e, active = 0, archived = 1 WHERE id = :id"),
                        {"e": env, "id": sid_pk},
                    )
                    if env != cur_env:
                        quarantined += 1
                elif env != cur_env:
                    conn.execute(text("UPDATE scenario_runs SET environment_id = :e WHERE id = :id"), {"e": env, "id": sid_pk})
                    assigned += 1
                run_env[rid] = env
        if "events" in tables:
            for row in conn.execute(text("SELECT id, run_id, data_source, normalized_data_json, environment_id FROM events")).fetchall():
                eid_pk, rid, dsrc, ndata, cur_env = row
                if cur_env and cur_env not in ("fixture:local", ""):
                    continue
                if rid and rid in run_env:
                    env = run_env[rid]
                elif (dsrc or "").lower() == "fixture":
                    env = "fixture:local"
                else:
                    env = _infer_aws_provenance([ndata or ""], default_region) or "quarantine:unknown"
                if env != cur_env:
                    conn.execute(text("UPDATE events SET environment_id = :e WHERE id = :id"), {"e": env, "id": eid_pk})
                    if env == "quarantine:unknown":
                        quarantined += 1
                    else:
                        assigned += 1
        for tbl in ("simulations", "actions", "verifications", "operations", "scenario_snapshots", "evidence_observations"):
            if tbl not in tables:
                continue
            for row in conn.execute(text(f"SELECT id, run_id, environment_id FROM {tbl}")).fetchall():
                pk, rid, cur_env = row
                if rid and rid in run_env and run_env[rid] != cur_env:
                    conn.execute(text(f"UPDATE {tbl} SET environment_id = :e WHERE id = :id"), {"e": run_env[rid], "id": pk})
        if "scenario_workflows" in tables:
            for row in conn.execute(text("SELECT id, run_id, mode, details_json, environment_id FROM scenario_workflows")).fetchall():
                wid, rid, wmode, det_j, cur_env = row
                if cur_env and cur_env not in ("fixture:local", ""):
                    continue
                if rid and rid in run_env:
                    env = run_env[rid]
                elif (wmode or "").lower() == "fixture":
                    env = "fixture:local"
                else:
                    env = _infer_aws_provenance([det_j or ""], default_region) or "quarantine:unknown"
                if env != cur_env:
                    conn.execute(text("UPDATE scenario_workflows SET environment_id = :e WHERE id = :id"), {"e": env, "id": wid})
        if "schema_migrations" in tables:
            conn.execute(
                text(
                    "INSERT OR IGNORE INTO schema_migrations (version, applied_at, notes) VALUES "
                    "('v2_env_provenance', :ts, :notes)"
                ),
                {"ts": datetime.now(timezone.utc).isoformat(), "notes": f"assigned={assigned}, quarantined={quarantined}"},
            )
    return {"assigned": assigned, "quarantined": quarantined}


def _import_legacy_db_once(
    target_engine,
    legacy_path: Path,
    *,
    target_mode: str | None,
    target_env_id: str | None,
    default_region: str | None,
) -> dict:
    """Safely inspect a legacy shared aegistwin.db and copy mode-compatible historical rows once without destroying it."""
    if not legacy_path.exists():
        return {"imported": 0}
    mig_key = f"legacy_import:{legacy_path.name}"
    with target_engine.begin() as conn:
        tables = set(inspect(conn).get_table_names())
        if "schema_migrations" in tables:
            done = conn.execute(text("SELECT 1 FROM schema_migrations WHERE version = :v"), {"v": mig_key}).fetchone()
            if done:
                return {"imported": 0}
    target_is_fresh = True
    with target_engine.connect() as conn:
        if "scenario_runs" in set(inspect(conn).get_table_names()):
            cnt = conn.execute(text("SELECT COUNT(1) FROM scenario_runs")).scalar() or 0
            if cnt > 0:
                target_is_fresh = False
    if not target_is_fresh:
        with target_engine.begin() as conn:
            conn.execute(
                text("INSERT OR IGNORE INTO schema_migrations (version, applied_at, notes) VALUES (:v, :ts, :n)"),
                {"v": mig_key, "ts": datetime.now(timezone.utc).isoformat(), "n": "skipped:target_nonempty"},
            )
        return {"imported": 0}
    # WAL-consistent copy before reading legacy DB
    bak = legacy_path.with_name(f"{legacy_path.name}.pre-split-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.bak")
    backup_sqlite_file(legacy_path, bak)
    src_engine = create_engine(f"sqlite:///{bak.as_posix()}", connect_args={"check_same_thread": False})
    imported = 0
    try:
        src_tables = set(inspect(src_engine).get_table_names())
        tgt_tables = set(inspect(target_engine).get_table_names())
        copy_order = [
            "events",
            "incidents",
            "simulations",
            "actions",
            "verifications",
            "operations",
            "scenario_runs",
            "scenario_snapshots",
            "scenario_workflows",
            "scenario_rehearsals",
            "evidence_observations",
        ]
        with src_engine.connect() as sconn, target_engine.begin() as tconn:
            for tbl in copy_order:
                if tbl not in src_tables or tbl not in tgt_tables:
                    continue
                t_cols = {c["name"] for c in inspect(target_engine).get_columns(tbl)}
                s_cols = [c["name"] for c in inspect(src_engine).get_columns(tbl) if c["name"] in t_cols]
                if not s_cols:
                    continue
                col_sql = ", ".join(f'"{c}"' for c in s_cols)
                rows = sconn.execute(text(f'SELECT {col_sql} FROM "{tbl}"')).fetchall()
                if not rows:
                    continue
                val_sql = ", ".join(f":c{i}" for i in range(len(s_cols)))
                for r in rows:
                    params = {f"c{i}": r[i] for i in range(len(s_cols))}
                    tconn.execute(text(f'INSERT OR IGNORE INTO "{tbl}" ({col_sql}) VALUES ({val_sql})'), params)
                    imported += 1
            tconn.execute(
                text("INSERT OR IGNORE INTO schema_migrations (version, applied_at, notes) VALUES (:v, :ts, :n)"),
                {"v": mig_key, "ts": datetime.now(timezone.utc).isoformat(), "n": f"imported_rows={imported},backup={bak.name}"},
            )
    finally:
        src_engine.dispose()
    if imported:
        _migrate_legacy_provenance(target_engine, default_region=default_region)
    return {"imported": imported, "backup": str(bak)}


def migrate(
    engine,
    url: str,
    *,
    environment_id: str | None = None,
    mode: str | None = None,
    region: str | None = None,
    legacy_database_path: Path | None = None,
) -> dict:
    """WAL-safe additive schema + unique index + provenance migration. Never deletes historical data."""
    insp = inspect(engine)
    existing = set(insp.get_table_names())
    missing: list[tuple[str, str, str, str]] = []
    for table in Base.metadata.sorted_tables:
        if table.name not in existing:
            continue  # created by create_all
        have = {c["name"] for c in insp.get_columns(table.name)}
        for col in table.columns:
            if col.name not in have:
                missing.append((table.name, col.name, col.type.compile(engine.dialect), _column_default_sql(col)))

    # Check if older DB still has global single-col UNIQUE constraints that should become env-scoped
    rebuild_tables: list = []
    with engine.connect() as conn:
        for tname, col_name in (
            ("events", "event_id"),
            ("scenario_workflows", "idempotency_key"),
            ("evidence_observations", "idempotency_key"),
        ):
            if tname in existing and _table_has_single_col_unique(conn, tname, col_name):
                rebuild_tables.append(Base.metadata.tables[tname])

    out: dict = {
        "backup": None,
        "added_columns": [f"{t}.{c}" for t, c, _, _ in missing],
        "rebuilt_tables": [t.name for t in rebuild_tables],
    }
    path = _sqlite_path(url)
    needs_ddl = bool(missing or rebuild_tables)
    if needs_ddl and path is not None and path.exists():
        backup = path.with_name(f"{path.name}.bak-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}")
        engine.dispose()
        backup_sqlite_file(path, backup)
        out["backup"] = str(backup)
        log.warning("database schema migration: WAL-safe backup written to %s", backup)

    if needs_ddl:
        with engine.begin() as conn:
            for table, col, typ, default_sql in missing:
                conn.execute(text(f'ALTER TABLE "{table}" ADD COLUMN "{col}" {typ}{default_sql}'))
            for table_obj in rebuild_tables:
                _rebuild_table_preserving_rows(conn, engine, table_obj)
        out["migrated"] = True

    Base.metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT OR IGNORE INTO schema_migrations (version, applied_at, notes) VALUES "
                "('v3_gcp_schema_isolation', :ts, :notes)"
            ),
            {"ts": datetime.now(timezone.utc).isoformat(), "notes": f"added={len(missing)},rebuilt={len(rebuild_tables)}"},
        )
    if legacy_database_path is not None:
        out["legacy_import"] = _import_legacy_db_once(
            engine,
            legacy_database_path,
            target_mode=mode,
            target_env_id=environment_id,
            default_region=region,
        )
    if existing:
        out["provenance"] = _migrate_legacy_provenance(engine, default_region=region)
        if mode in ("gcp", "firebase") and environment_id:
            with engine.begin() as conn:
                tables = set(inspect(conn).get_table_names())
                # Preserve historical AWS/GCP provenance so legacy events never satisfy Live Firebase gates.
                if "events" in tables:
                    conn.execute(
                        text(
                            "UPDATE events SET provider = 'aws' "
                            "WHERE (environment_id LIKE 'aws:%' OR data_source IN ('sqs','cloudtrail','s3','eventbridge'))"
                        )
                    )
                    if mode == "firebase":
                        conn.execute(
                            text(
                                "UPDATE events SET provider = 'gcp' "
                                "WHERE (environment_id LIKE 'gcp:%' OR data_source IN ('pubsub','cloud_logging'))"
                            )
                        )
                    conn.execute(
                        text(
                            "INSERT OR IGNORE INTO schema_migrations (version, applied_at, notes) "
                            "VALUES ('v4_firebase_spark_isolation', :ts, :notes)"
                        ),
                        {"ts": datetime.now(timezone.utc).isoformat(), "notes": f"env={environment_id}"},
                    )

    global LAST_MIGRATION
    LAST_MIGRATION = out
    return out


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
