from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel
from sqlmodel import Session, select
from core.vsphere import VSphereConnector
from database import get_session
from models.db import Integration
from datetime import datetime
from core.vault_crypto import decrypt_secret, encrypt_secret

router = APIRouter()


def public_integration(item: Integration) -> dict:
    """Never serialize stored integration credentials to API clients."""
    return {
        "id": item.id, "type": item.type, "name": item.name, "host": item.host,
        "port": item.port, "status": item.status, "last_sync": item.last_sync,
        "error_message": item.error_message, "infra_data": item.infra_data,
        "created_at": item.created_at, "updated_at": item.updated_at,
    }

class VSphereAuth(BaseModel):
    host: str
    username: str
    password: str


class IntegrationCreate(BaseModel):
    type: str
    name: str
    host: str
    port: int = 443
    username: str
    password: str

@router.post("/integrations/vsphere/connect")
def connect_vsphere(auth: VSphereAuth, session: Session = Depends(get_session)):
    connector = VSphereConnector(auth.host, auth.username, auth.password)
    try:
        if connector.connect():
            # Perform deep infrastructure inspection
            infra_data = connector.get_infrastructure_overview()
            
            # Update integration record if exists, otherwise temporary return
            existing = session.exec(select(Integration).where(Integration.host == auth.host)).first()
            if existing:
                existing.infra_data = infra_data
                existing.last_sync = datetime.utcnow()
                existing.status = "connected"
                session.add(existing)
                session.commit()
            
            connector.disconnect()
            return {
                "status": "connected", 
                "clusters_found": len(infra_data.get("clusters", [])),
                "vms_found": len(infra_data.get("vms", [])), 
                "infra_data": infra_data
            }
        else:
            raise HTTPException(status_code=400, detail="Connection failed")
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/integrations/{integration_id}/ping")
def ping_integration(integration_id: int, session: Session = Depends(get_session)):
    """
    Lightweight live connectivity check — attempts a connection and immediately
    disconnects. Updates the integration status in the DB and returns the result.
    Does NOT perform a full data sync.
    """
    item = session.get(Integration, integration_id)
    if not item:
        raise HTTPException(status_code=404, detail="Integration not found")

    try:
        if item.type == "vsphere":
            connector = VSphereConnector(item.host, item.username, decrypt_secret(item.password))
            is_alive = connector.connect()
            if is_alive:
                connector.disconnect()
                item.status = "connected"
            else:
                item.status = "failed"
        else:
            item.status = "failed"

        session.add(item)
        session.commit()
        return {"status": item.status}

    except Exception as e:
        item.status = "failed"
        session.add(item)
        session.commit()
        return {"status": "failed", "detail": str(e)}

@router.post("/integrations/{integration_id}/sync")
def sync_integration(integration_id: int, session: Session = Depends(get_session)):
    """Trigger a manual deep sync and inspection of the integration"""
    item = session.get(Integration, integration_id)
    if not item:
        raise HTTPException(status_code=404, detail="Integration not found")
    
    if item.type == "vsphere":
        connector = VSphereConnector(item.host, item.username, decrypt_secret(item.password), item.port)
        if connector.connect():
            infra_data = connector.get_infrastructure_overview()
            item.infra_data = infra_data
            item.last_sync = datetime.utcnow()
            item.status = "connected"
            session.add(item)
            session.commit()
            connector.disconnect()
            return {"status": "success", "message": "vSphere infrastructure synchronized"}
        else:
            item.status = "failed"
            item.error_message = "Authentication failure during background sync"
            session.add(item)
            session.commit()
            raise HTTPException(status_code=400, detail="Sync failed: Connection error")
    
    return {"status": "error", "message": "Integration type not syncable"}

@router.get("/integrations")
def list_integrations(session: Session = Depends(get_session)):
    return [public_integration(item) for item in session.exec(select(Integration)).all()]

@router.post("/integrations")
def add_integration(integration: IntegrationCreate, session: Session = Depends(get_session)):
    # Construct an Integration record from a strict create schema to avoid
    # exposing or allowing client-controlled fields like id, status, or infra_data.
    encrypted_pw = encrypt_secret(integration.password)
    new_item = Integration(
        type=integration.type,
        name=integration.name,
        host=integration.host,
        port=integration.port,
        username=integration.username,
        password=encrypted_pw,
    )
    session.add(new_item)
    session.commit()
    session.refresh(new_item)
    return public_integration(new_item)

@router.delete("/integrations/{integration_id}")
def delete_integration(integration_id: int, session: Session = Depends(get_session)):
    item = session.get(Integration, integration_id)
    if not item:
        raise HTTPException(status_code=404, detail="Integration not found")
    session.delete(item)
    session.commit()
    return {"message": "Integration deleted"}
