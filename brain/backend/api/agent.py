"""
Agent management API endpoints for registration, heartbeat, and monitoring
"""
import os
import secrets
import hashlib
import time
from fastapi import APIRouter, Depends, HTTPException, Header, status
from sqlmodel import Session, select
from pydantic import BaseModel
from datetime import datetime, timedelta
from typing import List, Optional
from core.time_utils import utc_now

from database import get_session
from models.db import Agent, AgentTask, Credential
from api.auth import require_roles

router = APIRouter()

# Validate configured agent shared secret at import time to fail fast on misconfiguration
_CONFIGURED_AGENT_SHARED_SECRET = os.getenv("AGENT_SHARED_SECRET")
if not _CONFIGURED_AGENT_SHARED_SECRET:
    raise RuntimeError("AGENT_SHARED_SECRET must be configured")
if _CONFIGURED_AGENT_SHARED_SECRET == "generate-a-long-random-agent-secret":
    raise RuntimeError("AGENT_SHARED_SECRET must not be the example placeholder; set a real secret")

# Pre-encode configured secret once (fail fast on non-ASCII configured value)
try:
    _ENCODED_CONFIGURED_AGENT_SHARED_SECRET = _CONFIGURED_AGENT_SHARED_SECRET.encode("ascii")
except UnicodeEncodeError:
    raise RuntimeError("AGENT_SHARED_SECRET must be ASCII")


def _hash_agent_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def require_agent_key(
    x_agent_key: str = Header(None),
    x_agent_id: str = Header(None),
    x_agent_token: str = Header(None),
    x_agent_timestamp: str = Header(None),
    session: Session = Depends(get_session),
):
    """Authenticate installed agents with a deployment-specific shared secret or a per-agent issued credential."""
    if x_agent_id is not None or x_agent_token is not None or x_agent_timestamp is not None:
        if x_agent_id is None or x_agent_token is None or x_agent_timestamp is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid agent identity")

        try:
            agent_id = x_agent_id.encode("ascii").decode("ascii")
        except UnicodeEncodeError:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid agent identity")

        try:
            token_bytes = x_agent_token.encode("ascii")
        except UnicodeEncodeError:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid agent identity")

        try:
            timestamp = int(x_agent_timestamp)
        except Exception:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid agent timestamp")

        if abs(time.time() - timestamp) > 300:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid agent timestamp")

        agent = session.exec(select(Agent).where(Agent.agent_id == agent_id)).first()
        if not agent or not agent.agent_token_verifier:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid agent identity")

        token_hash = hashlib.sha256(token_bytes).hexdigest()
        if not secrets.compare_digest(token_hash, agent.agent_token_verifier):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid agent identity")

        return agent_id

    # Shared-secret fallback: validate provided ASCII key against pre-encoded configured secret
    if x_agent_key is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing agent credentials")

    try:
        incoming = x_agent_key.encode("ascii")
    except UnicodeEncodeError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid agent credentials")

    if not secrets.compare_digest(incoming, _ENCODED_CONFIGURED_AGENT_SHARED_SECRET):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid agent credentials")

    return None


class AgentRegister(BaseModel):
    hostname: str
    ip_address: str
    os: str
    os_release: str
    machine: str
    processor: Optional[str] = None
    cpu_count: Optional[int] = None
    memory_total: Optional[int] = None


class AgentRegisterResponse(BaseModel):
    id: int
    agent_id: str
    hostname: str
    ip_address: str
    os: str
    machine: str
    status: str
    last_heartbeat: datetime
    registered_at: datetime
    system_info: Optional[dict] = None
    agent_token: str


class AgentHeartbeat(BaseModel):
    agent_id: str
    system_info: Optional[dict] = None


class AgentTaskResult(BaseModel):
    task_id: int
    status: str  # completed, failed
    results: dict


class AgentCredentialFetchRequest(BaseModel):
    ids: List[int]
    task_id: int


class AgentCredentialResponse(BaseModel):
    id: int
    name: str
    type: str
    username: str
    password: Optional[str] = None
    private_key: Optional[str] = None
    port: Optional[int] = None
    target_scope: Optional[str] = None


@router.post("/agent/credentials", response_model=List[AgentCredentialResponse])
def fetch_agent_credentials(request: AgentCredentialFetchRequest, agent_id: str = Depends(require_agent_key), session: Session = Depends(get_session)):
    """Return decrypted credential details to an authenticated agent for an assigned task."""
    from core.vault_crypto import credential_for_use

    if not agent_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing authenticated agent identity")

    task = session.get(AgentTask, request.task_id)
    if not task:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Task not found")
    if task.agent_id != agent_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Agent not authorized for this task")

    task_credential_ids = task.payload.get("credentials", [])
    if not isinstance(task_credential_ids, list) or not all(isinstance(c, int) for c in task_credential_ids):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Task credentials are not configured properly")
    if not set(request.ids).issubset(set(task_credential_ids)):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Credential request not permitted for this task")

    creds = session.exec(select(Credential).where(Credential.id.in_(request.ids))).all()
    return [credential_for_use(c) for c in creds]


class AgentResponse(BaseModel):
    id: int
    agent_id: str
    hostname: str
    ip_address: str
    os: str
    machine: str
    status: str
    last_heartbeat: datetime
    registered_at: datetime
    system_info: Optional[dict] = None


def require_agent_shared_key(x_agent_key: str = Header(None)):
    if x_agent_key is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing agent credentials")
    try:
        incoming = x_agent_key.encode("ascii")
    except UnicodeEncodeError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid agent credentials")
    if not secrets.compare_digest(incoming, _ENCODED_CONFIGURED_AGENT_SHARED_SECRET):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid agent credentials")
    return None


@router.post("/agent/register", response_model=AgentRegisterResponse)
def register_agent(agent_data: AgentRegister, _: None = Depends(require_agent_shared_key), session: Session = Depends(get_session)):
    """
    Register a new agent or update existing agent if already registered
    """
    # Check if agent already exists (by hostname and IP)
    existing_agent = session.exec(
        select(Agent).where(
            Agent.hostname == agent_data.hostname,
            Agent.ip_address == agent_data.ip_address
        )
    ).first()
    
    system_info = {
        "processor": agent_data.processor,
        "cpu_count": agent_data.cpu_count,
        "memory_total": agent_data.memory_total
    }

    agent_token = secrets.token_urlsafe(32)
    agent_verifier = _hash_agent_secret(agent_token)

    if existing_agent:
        # Update existing agent
        existing_agent.os = agent_data.os
        existing_agent.os_release = agent_data.os_release
        existing_agent.machine = agent_data.machine
        existing_agent.last_heartbeat = utc_now()
        existing_agent.status = "active"
        existing_agent.system_info = system_info
        existing_agent.agent_token_verifier = agent_verifier

        session.add(existing_agent)
        session.commit()
        session.refresh(existing_agent)

        agent = existing_agent
    else:
        # Create new agent
        agent = Agent(
            hostname=agent_data.hostname,
            ip_address=agent_data.ip_address,
            os=agent_data.os,
            os_release=agent_data.os_release,
            machine=agent_data.machine,
            system_info=system_info,
            status="active",
            agent_token_verifier=agent_verifier,
        )

        session.add(agent)
        session.commit()
        session.refresh(agent)

    return AgentRegisterResponse(
        id=agent.id,
        agent_id=agent.agent_id,
        hostname=agent.hostname,
        ip_address=agent.ip_address,
        os=agent.os,
        machine=agent.machine,
        status=agent.status,
        last_heartbeat=agent.last_heartbeat,
        registered_at=agent.registered_at,
        system_info=agent.system_info,
        agent_token=agent_token,
    )


@router.post("/agent/heartbeat")
def agent_heartbeat(heartbeat_data: AgentHeartbeat, authenticated_agent_id: str = Depends(require_agent_key), session: Session = Depends(get_session)):
    """
    Update agent heartbeat to indicate it's still alive
    """
    if authenticated_agent_id is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Agent authentication required")
    if authenticated_agent_id != heartbeat_data.agent_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Agent identity mismatch")

    agent = session.exec(
        select(Agent).where(Agent.agent_id == heartbeat_data.agent_id)
    ).first()
    
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    
    # Update heartbeat
    agent.last_heartbeat = utc_now()
    agent.status = "active"
    
    # Update system info if provided
    if heartbeat_data.system_info:
        agent.system_info = heartbeat_data.system_info
    
    session.add(agent)
    
    # Check for pending tasks for this agent
    tasks = session.exec(
        select(AgentTask).where(
            AgentTask.agent_id == heartbeat_data.agent_id,
            AgentTask.status == "pending"
        )
    ).all()
    
    # Format tasks for the agent
    task_list = []
    for t in tasks:
        task_list.append({
            "id": t.id,
            "type": t.task_type,
            "payload": t.payload
        })
        # Mark as running immediately so it's not picked up twice
        t.status = "running"
        session.add(t)
    
    session.commit()
    
    return {
        "status": "ok", 
        "message": "Heartbeat received",
        "tasks": task_list
    }


@router.post("/agent/task/result")
def report_task_result(result: AgentTaskResult, authenticated_agent_id: str = Depends(require_agent_key), session: Session = Depends(get_session)):
    """
    Called by the agent to report the outcome of a task
    """
    if authenticated_agent_id is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Agent authentication required")

    task = session.get(AgentTask, result.task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    if task.agent_id != authenticated_agent_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Agent not authorized for this task")
    
    task.status = result.status
    task.results = result.results
    task.completed_at = utc_now()
    
    session.add(task)
    session.commit()
    
    return {"status": "ok"}


@router.get("/agents", response_model=List[AgentResponse])
def list_agents(_: Agent = Depends(require_roles("viewer", "auditor", "admin")), session: Session = Depends(get_session)):
    """
    List all registered agents
    """
    # Mark agents as offline if last heartbeat was more than 5 minutes ago
    offline_threshold = utc_now() - timedelta(minutes=5)
    
    agents = session.exec(select(Agent)).all()
    
    for agent in agents:
        if agent.last_heartbeat < offline_threshold and agent.status == "active":
            agent.status = "offline"
            session.add(agent)
    
    session.commit()
    
    return agents


@router.get("/agents/{agent_id}", response_model=AgentResponse)
def get_agent(agent_id: str, _: Agent = Depends(require_roles("viewer", "auditor", "admin")), session: Session = Depends(get_session)):
    """
    Get specific agent details
    """
    agent = session.exec(
        select(Agent).where(Agent.agent_id == agent_id)
    ).first()
    
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    
    # Check if agent is offline
    offline_threshold = utc_now() - timedelta(minutes=5)
    if agent.last_heartbeat < offline_threshold:
        agent.status = "offline"
        session.add(agent)
        session.commit()
    
    return agent


@router.delete("/agents/{agent_id}")
def deregister_agent(agent_id: str, _: Agent = Depends(require_roles("admin")), session: Session = Depends(get_session)):
    """
    Remove an agent from the registry
    """
    agent = session.exec(
        select(Agent).where(Agent.agent_id == agent_id)
    ).first()
    
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    
    session.delete(agent)
    session.commit()
    
    return {"status": "ok", "message": f"Agent {agent_id} deregistered"}
