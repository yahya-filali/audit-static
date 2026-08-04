from fastapi import APIRouter, Depends, HTTPException, status
import logging
from sqlmodel import Session, select
from typing import List, Optional, Literal
from pydantic import BaseModel, Field
from database import get_session
from models.db import Credential, AgentTask, User
from api.auth import require_roles
from core.time_utils import utc_now
from core.vault_crypto import encrypt_secret

router = APIRouter()
logger = logging.getLogger(__name__)


class CredentialInput(BaseModel):
    name: str
    # Allowed credential types: 'ssh', 'windows', 'database', 'snmp'
    type: Literal["ssh", "windows", "database", "snmp"]
    username: str
    password: Optional[str] = Field(default=None, max_length=4096)
    private_key: Optional[str] = Field(default=None, max_length=16384)
    port: Optional[int] = Field(default=22, ge=1, le=65535)
    target_scope: Optional[str] = None


class CredentialResponse(BaseModel):
    id: int
    name: str
    type: Literal["ssh", "windows", "database", "snmp"]
    username: str
    port: Optional[int]
    target_scope: Optional[str]
    created_at: datetime
    updated_at: datetime


class CredentialUpdate(BaseModel):
    name: Optional[str] = None
    type: Optional[Literal["ssh", "windows", "database", "snmp"]] = None
    username: Optional[str] = None
    password: Optional[str] = None
    private_key: Optional[str] = None
    port: Optional[int] = None
    target_scope: Optional[str] = None

@router.post("/vault/credentials", response_model=CredentialResponse)
def create_credential(cred: CredentialInput, session: Session = Depends(get_session), admin_user: User = Depends(require_roles("admin"))):
    """Store a new professional access credential in the vault"""
    data = cred.model_dump()
    # Remove raw secret fields to avoid duplicate kwargs and encrypt only when provided
    raw_password = data.pop("password", None)
    raw_private_key = data.pop("private_key", None)
    enc_password = encrypt_secret(raw_password) if raw_password else None
    enc_private_key = encrypt_secret(raw_private_key) if raw_private_key else None
    db_cred = Credential(**data, password=enc_password, private_key=enc_private_key)
    session.add(db_cred)
    session.commit()
    session.refresh(db_cred)
    # Audit event (do not log secrets)
    try:
        logger.info("vault.credential.create", extra={"actor": getattr(admin_user, "username", None), "credential_id": db_cred.id, "action": "create"})
    except Exception:
        pass
    return db_cred

@router.get("/vault/credentials", response_model=List[CredentialResponse])
def list_credentials(session: Session = Depends(get_session)):
    """List all stored access credentials"""
    return session.exec(select(Credential)).all()

@router.get("/vault/credentials/{cred_id}", response_model=CredentialResponse)
def get_credential(cred_id: int, session: Session = Depends(get_session)):
    """Retrieve details for a specific credential"""
    cred = session.get(Credential, cred_id)
    if not cred:
        raise HTTPException(status_code=404, detail="Credential not found")
    return cred

@router.patch("/vault/credentials/{cred_id}", response_model=CredentialResponse)
def update_credential(cred_id: int, cred_data: CredentialUpdate, session: Session = Depends(get_session), admin_user: User = Depends(require_roles("admin"))):
    """Update an existing professional access credential"""
    db_cred = session.get(Credential, cred_id)
    if not db_cred:
        raise HTTPException(status_code=404, detail="Credential not found")
    # Update only supplied fields
    updates = cred_data.model_dump(exclude_unset=True)
    for key, value in updates.items():
        if key in {"password", "private_key"}:
            # Only update secret fields when a non-empty value is explicitly provided
            if value is not None and value != "":
                enc = encrypt_secret(value)
                setattr(db_cred, key, enc)
            else:
                # Skip empty or null secret to preserve existing encrypted value
                continue
        else:
            setattr(db_cred, key, value)
    
    db_cred.updated_at = utc_now()
    session.add(db_cred)
    session.commit()
    session.refresh(db_cred)
    # Audit event (do not log secret values)
    try:
        changed_keys = [k for k in updates.keys() if k not in {"password", "private_key"}]
        logger.info("vault.credential.update", extra={"actor": getattr(admin_user, "username", None), "credential_id": db_cred.id, "action": "update", "fields": changed_keys})
    except Exception:
        pass
    return db_cred


@router.delete("/vault/credentials/{cred_id}")
def delete_credential(cred_id: int, session: Session = Depends(get_session), admin_user: User = Depends(require_roles("admin"))):
    """Delete a credential from the vault"""
    cred = session.get(Credential, cred_id)
    if not cred:
        raise HTTPException(status_code=404, detail="Credential not found")
    # Prevent deletion if there are queued AgentTask payloads referencing this credential
    dependent_tasks = []
    try:
        tasks = session.exec(select(AgentTask).where(AgentTask.status.in_(("pending", "running")))).all()
        for t in tasks:
            try:
                payload = t.payload or {}
                creds = payload.get("credentials") if isinstance(payload, dict) else None
                if isinstance(creds, list) and cred_id in creds:
                    dependent_tasks.append(t.id)
            except Exception:
                continue
    except Exception:
        dependent_tasks = []

    if dependent_tasks:
        raise HTTPException(status_code=400, detail=f"Credential is referenced by queued tasks and cannot be deleted: task_ids={dependent_tasks}")

    session.delete(cred)
    session.commit()
    # Audit event for deletion
    try:
        logger.info("vault.credential.delete", extra={"actor": getattr(admin_user, "username", None), "credential_id": cred_id, "action": "delete"})
    except Exception:
        pass
    return {"message": "Credential successfully purged from vault"}
