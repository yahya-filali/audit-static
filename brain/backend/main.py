import os
from pathlib import Path
from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware


def load_local_env() -> None:
    """Load environment variables from a backend-local .env file.

    Prefer using the `python-dotenv` library which correctly handles export
    prefixes, inline comments, and quoted values containing special characters.
    If `python-dotenv` is not available, fall back to the previous simple
    parser (with a warning).
    """
    env_file = Path(__file__).with_name(".env")
    if not env_file.is_file():
        return

    try:
        from dotenv import load_dotenv
        # load_dotenv accepts a path-like object
        load_dotenv(dotenv_path=env_file)
    except Exception as e:
        logging.getLogger(__name__).warning("python-dotenv not available or failed to load; falling back to legacy parser: %s", e)
        # Fallback: preserve previous simple parser behavior
        for raw_line in env_file.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            if not key:
                continue
            os.environ.setdefault(key, value.strip().strip('"').strip("'"))


load_local_env()

import logging
from contextlib import asynccontextmanager

from core.scheduler import orchestrator
from database import create_db_and_tables


@asynccontextmanager
async def lifespan(app):
    """Lifespan context manager for app startup/shutdown.

    Runs synchronous DB creation before starting the orchestrator, then
    starts the orchestrator and yields control to the server. After the
    server shuts down, stops the orchestrator.
    """
    # Ensure DB tables exist before starting background services
    create_db_and_tables()
    await orchestrator.start()
    yield
    await orchestrator.stop()


app = FastAPI(
    title="Smart Audit Tool API",
    version="2.0.0",
    description="Comprehensive IT audit and network scanning platform",
    lifespan=lifespan,
)

logging.getLogger("uvicorn.access").setLevel(logging.INFO)
# Keep access logs enabled and routed through the application's logging
# sink so structured request records are available to existing middleware/sinks.

# CORS setup - Configure an allowlist from the `CORS_ALLOWED_ORIGINS` environment
# variable (comma-separated). This enables a configurable CORS allowlist per deployment.
allowed_origins = [origin.strip() for origin in os.getenv("CORS_ALLOWED_ORIGINS", "http://localhost:5173").split(",") if origin.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

from api import scan, integrations, reports, auth, agent, vault, remediation, system, scheduler
from api.auth import require_roles

# Include routers
app.include_router(auth.router, prefix="/api/v1", tags=["Authentication"])
app.include_router(agent.router, prefix="/api/v1", tags=["Agents"])
app.include_router(scan.router, prefix="/api/v1", tags=["Scanning"], dependencies=[Depends(require_roles("viewer", "auditor", "admin"))])
app.include_router(integrations.router, prefix="/api/v1", tags=["Integrations"], dependencies=[Depends(require_roles("admin"))])
app.include_router(reports.router, prefix="/api/v1", tags=["Reports"], dependencies=[Depends(require_roles("viewer", "auditor", "admin"))])
app.include_router(vault.router, prefix="/api/v1", tags=["Vault"], dependencies=[Depends(require_roles("admin"))])
app.include_router(remediation.router, prefix="/api/v1", tags=["Remediation"], dependencies=[Depends(require_roles("admin"))])
app.include_router(system.router, prefix="/api/v1", tags=["System Maintenance"], dependencies=[Depends(require_roles("admin"))])
app.include_router(scheduler.router, prefix="/api/v1", tags=["Scheduling"], dependencies=[Depends(require_roles("auditor", "admin"))])

@app.get("/")
def read_root():
    return {
        "status": "online",
        "message": "Smart Audit Tool Brain is running",
        "version": "2.0.0"
    }

@app.get("/health")
def health_check():
    return {"status": "ok"}

