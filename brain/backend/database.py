from sqlmodel import SQLModel, create_engine, Session
from contextlib import contextmanager
from sqlalchemy import text
from sqlalchemy.exc import OperationalError
import hashlib
import secrets
import time
import os
import logging

sqlite_file_name = "audit_database.db"
sqlite_url = f"sqlite:///{sqlite_file_name}"

# Allow overriding the database URL via environment. Defaults to local SQLite file.
DATABASE_URL = os.getenv("DATABASE_URL", sqlite_url)

logger = logging.getLogger(__name__)

# Enhanced engine with connection args for better performance
engine = create_engine(
    DATABASE_URL,
    echo=False,  # Set to True for debugging SQL queries
    connect_args={
        "check_same_thread": False,
        "timeout": 30  # Increased timeout for long-running operations
    },
    pool_pre_ping=True  # Verify connections before using
)


def _ensure_agent_token_verifier_column():
    """Add the agent_token_verifier column to existing Agent tables if missing.

    IMPORTANT: When this migration backfills `agent_token_verifier` for existing
    Agent rows it generates new, undisclosed verifier tokens. This is an
    intentionally fail-closed change: existing agents previously using a shared
    or implicit authentication will no longer be able to authenticate and must
    be re-registered (or have their verifiers distributed) after the migration.
    Operators should be prepared to re-provision agents fleet-wide following
    this migration.
    """
    retries = 3
    while True:
        try:
            with engine.connect() as conn:
                conn.execute(text("BEGIN IMMEDIATE"))
                result = conn.execute(text("PRAGMA table_info('agent')"))
                columns = [row[1] for row in result.fetchall()]

                if "agent_token_verifier" not in columns:
                    conn.execute(text("ALTER TABLE agent ADD COLUMN agent_token_verifier TEXT"))
                    logger.info("Migration applied: added agent_token_verifier column. NOTE: verifier backfill generates undisclosed tokens and will block existing agents; re-register agents or distribute new verifiers to restore connectivity.")
                    columns.append("agent_token_verifier")

                if "agent_token_verifier" in columns:
                    rows = conn.execute(text("SELECT id, agent_token_verifier FROM agent")).fetchall()
                    for row in rows:
                        if row[1] is None:
                            token = secrets.token_urlsafe(32)
                            verifier = hashlib.sha256(token.encode("utf-8")).hexdigest()
                            conn.execute(
                                text("UPDATE agent SET agent_token_verifier = :verifier WHERE id = :id"),
                                {"verifier": verifier, "id": row[0]}
                            )
                conn.execute(text("COMMIT"))
            break
        except OperationalError as exc:
            message = str(exc).lower()
            if "database is locked" in message and retries > 0:
                retries -= 1
                time.sleep(0.1)
                continue
            raise


def create_db_and_tables():
    """Create all tables in the database and apply schema migrations."""
    from models.db import (
        ScanResult, PortResult, ScanJob, Agent, Integration,
        User, Credential, AgentTask, AuditSchedule
    )
    SQLModel.metadata.create_all(engine)
    _ensure_agent_token_verifier_column()
    logger.info("Database tables created successfully")


def get_session():
    """Dependency for FastAPI routes to get a database session"""
    with Session(engine) as session:
        yield session

@contextmanager
def get_db_session():
    """Context manager for manual session handling"""
    session = Session(engine)
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()

