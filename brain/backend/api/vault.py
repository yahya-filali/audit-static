from fastapi import APIRouter, Depends, HTTPException, status
from sqlmodel import Session, select
from typing import List, Optional
from pydantic import BaseModel, Field
from database import get_session
from models.db import Credential
from datetime import datetime
from core.vault_crypto import encrypt_secret

router = APIRouter()


class CredentialInput(BaseModel):
    name: str
    type: str
    username: str
    password: Optional[str] = Field(default=None, max_length=4096)
    private_key: Optional[str] = Field(default=None, max_length=16384)
    port: Optional[int] = Field(default=22, ge=1, le=65535)
    target_scope: Optional[str] = None


class CredentialResponse(BaseModel):
    id: int
    name: str
    type: str
    username: str
    port: Optional[int]
    target_scope: Optional[str]
    created_at: datetime
    updated_at: datetime


class CredentialUpdate(BaseModel):
    name: Optional[str] = None
    type: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    private_key: Optional[str] = None
    port: Optional[int] = None
    target_scope: Optional[str] = None

@router.post("/vault/credentials", response_model=CredentialResponse)
def create_credential(cred: CredentialInput, session: Session = Depends(get_session)):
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
def update_credential(cred_id: int, cred_data: CredentialUpdate, session: Session = Depends(get_session)):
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
    
    db_cred.updated_at = datetime.utcnow()
    session.add(db_cred)
    session.commit()
    session.refresh(db_cred)
    return db_cred


@router.delete("/vault/credentials/{cred_id}")
def delete_credential(cred_id: int, session: Session = Depends(get_session)):
    """Delete a credential from the vault"""
    cred = session.get(Credential, cred_id)
    if not cred:
        raise HTTPException(status_code=404, detail="Credential not found")
    session.delete(cred)
    session.commit()
    return {"message": "Credential successfully purged from vault"}
