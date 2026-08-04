from fastapi import APIRouter, Depends, HTTPException
from sqlmodel import Session, SQLModel, select
from database import get_session, engine
from models.db import ScanJob, ScanResult, PortResult, Agent, AgentTask, Integration, User, Credential
import logging

router = APIRouter()

@router.delete("/system/maintenance/full-reset")
def full_database_reset(session: Session = Depends(get_session)):
    """
    DANGER: Drops all tables and recreates them. 
    Wipes EVERY piece of data including users and credentials.
    """
    try:
        # 1. Drop all tables
        SQLModel.metadata.drop_all(engine)
        # 2. Recreate all tables
        SQLModel.metadata.create_all(engine)
        
        return {"status": "ok", "message": "Global factory reset completed. All data has been purged."}
    except Exception as e:
        logging.error(f"Full reset failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@router.delete("/system/maintenance/clean-history")
def clean_audit_history(session: Session = Depends(get_session)):
    """
    Clears all scan history, agent telemetry, and task results.
    Preserves: Users, Credentials, and Integration configurations.
    """
    try:
        # Delete in order to satisfy FK constraints if any (SQLite is lenient but good practice)
        
        # 1. Clear Scan Tasks & Results
        session.exec(SQLModel.metadata.tables['portresult'].delete())
        session.exec(SQLModel.metadata.tables['scanresult'].delete())
        session.exec(SQLModel.metadata.tables['scanjob'].delete())
        
        # 2. Clear Agent Data (keep the registry but clear status/telemetry if desired)
        # For a "clean", we usually want to wipe the agent registry too so they have to re-register
        session.exec(SQLModel.metadata.tables['agenttask'].delete())
        session.exec(SQLModel.metadata.tables['agent'].delete())
        
        session.commit()
        return {"status": "ok", "message": "Audit history and agent telemetry purged successfully. Credentials and users preserved."}
    except Exception as e:
        session.rollback()
        logging.error(f"Cleanup failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@router.delete("/system/maintenance/purge-agents")
def purge_offline_agents(session: Session = Depends(get_session)):
    """
    Removes only agents that are currently offline.
    """
    try:
        from core.time_utils import utc_now
        from datetime import timedelta
        threshold = utc_now() - timedelta(minutes=10)
        
        offline_agents = session.exec(select(Agent).where(Agent.last_heartbeat < threshold)).all()
        count = len(offline_agents)
        for agent in offline_agents:
            session.delete(agent)
            
        session.commit()
        return {"status": "ok", "message": f"Purged {count} offline agents from the registry."}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
