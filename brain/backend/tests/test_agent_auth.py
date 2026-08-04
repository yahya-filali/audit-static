import os
import hashlib
import pathlib
import subprocess
import sys
import time
import tempfile
import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, SQLModel, create_engine, select

# Ensure required secrets are configured for tests.
os.environ.setdefault("AGENT_SHARED_SECRET", "test-agent-secret")
os.environ.setdefault("JWT_SECRET_KEY", "test-jwt-secret-key")

backend_dir = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(backend_dir))

import main
import database
import models.db as models

client = TestClient(main.app)


@pytest.fixture(autouse=True)
def temp_database(tmp_path):
    original_engine = database.engine
    original_sqlite_url = database.sqlite_url
    original_sqlite_file_name = database.sqlite_file_name

    db_file = tmp_path / "audit_database.db"  # noqa: S105,S106
    if hasattr(database, "engine"):
        database.engine.dispose()

    database.sqlite_file_name = db_file.name
    database.sqlite_url = f"sqlite:///{db_file}"
    database.engine = create_engine(
        database.sqlite_url,
        echo=False,
        connect_args={"check_same_thread": False, "timeout": 30},
        pool_pre_ping=True,
    )
    database.create_db_and_tables()
    try:
        yield
    finally:
        database.engine.dispose()
        database.sqlite_url = original_sqlite_url
        database.sqlite_file_name = original_sqlite_file_name
        database.engine = original_engine


def _agent_token(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def test_agent_cannot_fetch_credentials_for_other_agent_task():
    agent_one_token = "agent-one-token"  # noqa: S105,S106
    agent_two_token = "agent-two-token"  # noqa: S105,S106

    with Session(database.engine) as session:
        agent_one = models.Agent(
        agent_id="agent-1",
        hostname="agent-one",
        ip_address="127.0.0.1",
        os="linux",
        os_release="test",
        machine="x86_64",
        agent_token_verifier=_agent_token(agent_one_token),
    )
    agent_two = models.Agent(
        agent_id="agent-2",
        hostname="agent-two",
        ip_address="127.0.0.2",
        os="linux",
        os_release="test",
        machine="x86_64",
        agent_token_verifier=_agent_token(agent_two_token),
    )
    credential = models.Credential(
        name="test-credential",
        type="ssh",
        username="user",
        password="pass",
    )
    session.add(agent_one)
    session.add(agent_two)
    session.add(credential)
    session.commit()
    session.refresh(agent_one)
    session.refresh(agent_two)
    session.refresh(credential)

    task = models.AgentTask(
        agent_id=agent_one.agent_id,
        task_type="scan",
        payload={"credentials": [credential.id]},
        status="pending",
    )
    session.add(task)
    session.commit()
    session.refresh(task)

    headers = {
        "X-Agent-Id": agent_two.agent_id,
        "X-Agent-Token": agent_two_token,
        "X-Agent-Timestamp": str(int(time.time())),
    }
    response = client.post(
        "/api/v1/agent/credentials",
        json={"ids": [credential.id], "task_id": task.id},
        headers=headers,
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "Agent not authorized for this task"


def test_concurrent_database_startup_serializes_migration(tmp_path):
    db_file = tmp_path / "audit_database.db"
    sqlite_url = f"sqlite:///{db_file}"

    engine = create_engine(
        sqlite_url,
        echo=False,
        connect_args={"check_same_thread": False, "timeout": 30},
        pool_pre_ping=True,
    )
    from models.db import Agent

    # Create the database and a legacy agent row before starting concurrent processes.
    SQLModel.metadata.create_all(engine)
    with Session(engine) as session:
        session.add(Agent(
            agent_id="legacy-agent",
            hostname="legacy",
            ip_address="127.0.0.1",
            os="linux",
            os_release="legacy",
            machine="x86_64",
            status="active",
        ))
        session.commit()

    # Start two concurrent backend startup processes that trigger create_db_and_tables().
    processes = []
    database_path = backend_dir / "database.py"
    database_path_str = database_path.as_posix()
    backend_dir_str = backend_dir.as_posix()
    for _ in range(2):
        processes.append(subprocess.Popen(
            [sys.executable, "-c", (
                "import importlib.util, sys; "
                f"sys.path.insert(0, r'{backend_dir_str}'); "
                f"spec = importlib.util.spec_from_file_location('database', r'{database_path_str}'); "
                "database = importlib.util.module_from_spec(spec); spec.loader.exec_module(database); "
                "database.sqlite_url = 'sqlite:///audit_database.db'; "
                "database.engine.dispose(); "
                "database.engine = database.create_engine(database.sqlite_url, echo=False, connect_args={'check_same_thread': False, 'timeout': 30}, pool_pre_ping=True); "
                "database.create_db_and_tables()"
            )],
            cwd=str(tmp_path),
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ))

    for proc in processes:
        stdout, stderr = proc.communicate(timeout=30)
        assert proc.returncode == 0, f"Process failed: {stderr.decode()}"

    # Validate the legacy agent has a verifier assigned.
    with Session(engine) as session:
        agent = session.exec(select(Agent).where(Agent.agent_id == "legacy-agent")).first()
        assert agent is not None
        assert agent.agent_token_verifier is not None
