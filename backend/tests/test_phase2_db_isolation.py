"""Phase 2 regression tests: canonical modes, DB isolation, unique constraints, WAL backup, and legacy quarantine."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError

from app.config import ConfigError, Settings, load_settings
from app.database import backup_sqlite_file, init_engine, session_scope
from app.models import EventRow, IncidentRow, ScenarioRunRow, ScenarioWorkflowRow


def test_canonical_modes_and_isolated_default_databases(monkeypatch, tmp_path):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("AEGIS_MODE", "fixture")
    s_fix = load_settings(tmp_path / "missing.env")
    assert s_fix.mode == "fixture"
    assert s_fix.mode_label == "Fixture"
    assert s_fix.environment_id == "fixture:local"
    assert s_fix.database_url.endswith("/aegistwin_fixture.db")

    # Reject unknown mode (rehearsal / dry_run / aws_live)
    with pytest.raises(ConfigError):
        Settings(mode="aws_rehearsal").validate()
    with pytest.raises(ConfigError):
        Settings(mode="aws_live").validate()

    # AWS mode with legacy default DATABASE_URL resolves to aegistwin_aws.db
    monkeypatch.setenv("AEGIS_MODE", "aws")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///./aegistwin.db")
    monkeypatch.setenv("AEGIS_ALLOWED_ACCOUNT_ID", "111122223333")
    monkeypatch.setenv("AWS_REGION", "ap-southeast-2")
    monkeypatch.setenv("OPERATOR_USER_NAME", "op-user")
    monkeypatch.setenv("SQS_QUEUE_URL", "https://sqs.ap-southeast-2.amazonaws.com/111122223333/q")
    for var in (
        "REPORTS_USER_NAME",
        "DOCUMENT_USER_NAME",
        "ANALYTICS_ROLE_NAME",
        "LAMBDA_ROLE_NAME",
        "SENSITIVE_BUCKET_NAME",
        "REPORT_BUCKET_NAME",
        "CLOUDTRAIL_BUCKET_NAME",
        "DYNAMODB_TABLE_NAME",
        "LAMBDA_FUNCTION_NAME",
    ):
        monkeypatch.setenv(var, f"val-{var.lower()}")
    s_aws = load_settings(tmp_path / "missing.env")
    assert s_aws.mode == "aws"
    assert s_aws.mode_label == "Live AWS"
    assert s_aws.environment_id == "aws:111122223333:ap-southeast-2"
    assert s_aws.database_url.endswith("/aegistwin_aws.db")


def test_db_constraints_enforce_single_active_run_and_env_scoped_idempotency(tmp_path):
    db_path = tmp_path / "constraints.db"
    init_engine(f"sqlite:///{db_path.as_posix()}", environment_id="fixture:local", mode="fixture")

    with session_scope() as db:
        db.add(ScenarioRunRow(
            environment_id="fixture:local", run_id="run-1", scenario_id="excessive_s3_access",
            status="active", active=True, archived=False, mode="fixture",
        ))
        # Different environment can have its own active run cleanly
        db.add(ScenarioRunRow(
            environment_id="aws:111122223333:ap-southeast-2", run_id="run-2", scenario_id="excessive_s3_access",
            status="active", active=True, archived=False, mode="aws",
        ))

    # Second active run in SAME environment must fail at DB constraint level
    with pytest.raises(IntegrityError):
        with session_scope() as db:
            db.add(ScenarioRunRow(
                environment_id="fixture:local", run_id="run-3", scenario_id="risky_role_assumption",
                status="active", active=True, archived=False, mode="fixture",
            ))

    # Same idempotency_key allowed across different environments, rejected within same environment; 34+ char stage accepted
    with session_scope() as db:
        db.add(ScenarioWorkflowRow(
            id="wf-1", environment_id="fixture:local", idempotency_key="same-key-001",
            scenario_id="excessive_s3_access", mode="fixture", status="WAITING_FOR_AUTHORIZATION",
            stage="WAITING_FOR_CONTAINMENT_AUTHORIZATION",
        ))
        db.add(ScenarioWorkflowRow(
            id="wf-2", environment_id="aws:111122223333:ap-southeast-2", idempotency_key="same-key-001",
            scenario_id="excessive_s3_access", mode="aws", status="WAITING_FOR_AUTHORIZATION",
            stage="WAITING_FOR_ACTIVATION_AUTHORIZATION",
        ))
    with pytest.raises(IntegrityError):
        with session_scope() as db:
            db.add(ScenarioWorkflowRow(
                id="wf-3", environment_id="fixture:local", idempotency_key="same-key-001",
                scenario_id="risky_role_assumption", mode="fixture", status="PENDING",
                stage="VALIDATING_ENVIRONMENT",
            ))


def test_populated_legacy_db_wal_migration_and_unknown_provenance_quarantine(tmp_path):
    legacy = tmp_path / "legacy_aegistwin.db"
    conn = sqlite3.connect(str(legacy))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript("""
        CREATE TABLE events (
            id INTEGER PRIMARY KEY,
            scenario_id VARCHAR(64),
            run_id VARCHAR(32),
            event_id VARCHAR(128) UNIQUE,
            event_time DATETIME NOT NULL,
            received_at DATETIME NOT NULL,
            event_source VARCHAR(64) NOT NULL,
            event_name VARCHAR(64) NOT NULL,
            actor_identity VARCHAR(256),
            target_resource VARCHAR(256),
            source_ip VARCHAR(64),
            outcome VARCHAR(32) NOT NULL,
            normalized_data_json TEXT NOT NULL,
            data_source VARCHAR(16) NOT NULL,
            created_at DATETIME NOT NULL
        );
        CREATE TABLE incidents (
            id INTEGER PRIMARY KEY,
            title VARCHAR(200) NOT NULL,
            scenario_id VARCHAR(64),
            run_id VARCHAR(32),
            affected_identity VARCHAR(128) NOT NULL,
            severity VARCHAR(16) NOT NULL,
            severity_score INTEGER NOT NULL,
            status VARCHAR(32) NOT NULL,
            evidence_json TEXT NOT NULL,
            mitre_json TEXT NOT NULL,
            analysis_json TEXT NOT NULL,
            mode VARCHAR(16) NOT NULL,
            detected_at DATETIME NOT NULL,
            updated_at DATETIME NOT NULL
        );
        CREATE TABLE scenario_runs (
            id INTEGER PRIMARY KEY,
            run_id VARCHAR(32) UNIQUE NOT NULL,
            scenario_id VARCHAR(64) NOT NULL,
            status VARCHAR(32) NOT NULL,
            active BOOLEAN NOT NULL,
            archived BOOLEAN NOT NULL,
            mode VARCHAR(16) NOT NULL,
            incident_id INTEGER,
            simulation_id VARCHAR(32),
            baseline_revision VARCHAR(64),
            details_json TEXT NOT NULL,
            created_at DATETIME NOT NULL,
            updated_at DATETIME NOT NULL
        );
        CREATE TABLE scenario_workflows (
            id VARCHAR(32) PRIMARY KEY,
            idempotency_key VARCHAR(128) UNIQUE NOT NULL,
            scenario_id VARCHAR(64) NOT NULL,
            mode VARCHAR(16) NOT NULL,
            status VARCHAR(24) NOT NULL,
            stage VARCHAR(32) NOT NULL,
            run_id VARCHAR(32),
            details_json TEXT NOT NULL,
            created_at DATETIME NOT NULL,
            updated_at DATETIME NOT NULL
        );
    """)
    now = datetime.now(timezone.utc).isoformat()
    # 1. Fixture run
    conn.execute(
        "INSERT INTO incidents VALUES (1, 'Fix inc', 'excessive_s3_access', 'run-fix', 'lab-reports-user', 'HIGH', 80, 'archived', '{}', '{}', '{}', 'fixture', ?, ?)",
        (now, now),
    )
    conn.execute(
        "INSERT INTO scenario_runs VALUES (1, 'run-fix', 'excessive_s3_access', 'archived', 0, 1, 'fixture', 1, NULL, NULL, '{}', ?, ?)",
        (now, now),
    )
    # 2. Known AWS run with clear ARN provenance
    conn.execute(
        "INSERT INTO incidents VALUES (2, 'AWS known', 'excessive_s3_access', 'run-aws-known', 'lab-reports-user', 'HIGH', 80, 'archived', ?, '{}', '{}', 'aws', ?, ?)",
        (json.dumps({"arn": "arn:aws:iam::999988887777:user/lab", "awsRegion": "us-east-1"}), now, now),
    )
    conn.execute(
        "INSERT INTO scenario_runs VALUES (2, 'run-aws-known', 'excessive_s3_access', 'archived', 0, 1, 'aws', 2, NULL, NULL, '{}', ?, ?)",
        (now, now),
    )
    # 3. Active AWS run WITHOUT provenance -> must be quarantined & deactivated, never mapped into live lab account!
    conn.execute(
        "INSERT INTO incidents VALUES (3, 'AWS unknown', 'risky_role_assumption', 'run-aws-unk', 'lab-document-user', 'HIGH', 80, 'open', '{}', '{}', '{}', 'aws', ?, ?)",
        (now, now),
    )
    conn.execute(
        "INSERT INTO scenario_runs VALUES (3, 'run-aws-unk', 'risky_role_assumption', 'active', 1, 0, 'aws', 3, NULL, NULL, '{}', ?, ?)",
        (now, now),
    )
    conn.commit()
    conn.close()

    # Check WAL-safe backup directly
    direct_bak = tmp_path / "direct_bak.db"
    backup_sqlite_file(legacy, direct_bak)
    assert direct_bak.exists() and direct_bak.stat().st_size > 0

    # Migrate in-place on legacy DB for configured AWS account 533011766672/ap-southeast-2
    from app import database as db_mod
    init_engine(f"sqlite:///{legacy.as_posix()}", environment_id="aws:533011766672:ap-southeast-2", mode="aws", region="ap-southeast-2")
    assert db_mod.LAST_MIGRATION["backup"] is not None

    with session_scope() as db:
        runs = {r.run_id: r for r in db.query(ScenarioRunRow).all()}
        assert runs["run-fix"].environment_id == "fixture:local"
        assert runs["run-aws-known"].environment_id == "aws:999988887777:us-east-1"
        assert runs["run-aws-unk"].environment_id == "quarantine:unknown"
        assert runs["run-aws-unk"].active is False
        assert runs["run-aws-unk"].archived is True
        # Historical rows remain intact (none deleted!)
        assert len(runs) == 3


def test_rebuilt_legacy_table_with_explicit_indexes_migrates_without_index_collision(tmp_path):
    """Regression: a populated pre-isolation DB whose tables carry explicit CREATE INDEX indexes (e.g. ix_events_event_time)
    crashed startup with 'index ... already exists' while a table was rebuilt. Rows must survive the rebuild."""
    db_path = tmp_path / "legacy_indexed.db"
    url = f"sqlite:///{db_path.as_posix()}"
    init_engine(url, environment_id="fixture:local", mode="fixture", region="ap-southeast-2")
    con = sqlite3.connect(db_path)
    # Recreate the old shape: global (not env-scoped) unique event_id, explicit index, no environment_id column.
    cols = [r[1] for r in con.execute('PRAGMA table_info("events")').fetchall() if r[1] != "environment_id"]
    con.execute("PRAGMA foreign_keys=OFF")
    con.execute('ALTER TABLE events RENAME TO events_new')
    for (idx,) in con.execute("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='events_new' AND sql IS NOT NULL").fetchall():
        con.execute(f'DROP INDEX "{idx}"')
    con.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, event_id VARCHAR(128) UNIQUE, event_time DATETIME, event_source VARCHAR(64), "
                "event_name VARCHAR(128), actor_identity VARCHAR(128), data_source VARCHAR(16), outcome VARCHAR(16), normalized_data_json TEXT, "
                "raw_json TEXT, received_at DATETIME)")
    con.execute("CREATE INDEX ix_events_event_time ON events (event_time)")
    con.execute("DROP TABLE events_new")
    for i in range(3):
        con.execute("INSERT INTO events (event_id, event_time, event_source, event_name, actor_identity, data_source, outcome, "
                    "normalized_data_json, raw_json, received_at) VALUES (?, '2026-01-01T00:00:00', 's3.amazonaws.com', 'GetObject', "
                    "'lab-reports-user', 'fixture', 'success', '{}', '{}', '2026-01-01T00:00:00')", (f"legacy-ev-{i}",))
    con.execute("DELETE FROM schema_migrations")
    con.commit()
    con.close()

    init_engine(url, environment_id="fixture:local", mode="fixture", region="ap-southeast-2")  # must not raise
    con = sqlite3.connect(db_path)
    rows = con.execute("SELECT event_id, environment_id FROM events ORDER BY event_id").fetchall()
    assert [r[0] for r in rows] == ["legacy-ev-0", "legacy-ev-1", "legacy-ev-2"]
    assert {r[1] for r in rows} == {"fixture:local"}
    assert list(tmp_path.glob("legacy_indexed.db.bak-*")), "WAL-safe backup must be written before migrating"
