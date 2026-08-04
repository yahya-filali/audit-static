from fastapi import APIRouter, Depends, HTTPException
from sqlmodel import Session, select
from database import get_session
from models.db import Credential, ScanResult, ScanJob, Agent, AgentTask
from core.auditor import Auditor
from pydantic import BaseModel
from typing import Dict, Optional, List
import logging

router = APIRouter()

class RemediationRequest(BaseModel):
    ip_address: str
    command: str
    os_info: Optional[str] = None
    finding_id: Optional[str] = None

@router.post("/remediate/apply")
def apply_remediation(request: RemediationRequest, session: Session = Depends(get_session)):
    """
    Execute a remediation command on a target host.
    """
    # 1. Gather context
    os_info = request.os_info or "Linux" # Default to Linux
    
    # 2. Find eligible credentials
    from core.vault_crypto import credential_for_use
    try:
        creds = [credential_for_use(c) for c in session.exec(select(Credential)).all()]
    except RuntimeError as e:
        # Map vault/key configuration errors to actionable API response
        raise HTTPException(status_code=500, detail=f"Vault decryption error: {e}")
    if not creds:
        raise HTTPException(status_code=400, detail="No credentials configured in Vault.")

    # 3. Check for Agent involvement
    # Find the most recent job for this host to see who scanned it
    latest_result = session.exec(
        select(ScanResult)
        .where(ScanResult.ip_address == request.ip_address)
        .order_by(ScanResult.scan_time.desc())
    ).first()
    
    scanned_by = "Brain"
    if latest_result and latest_result.scan_job:
        scanned_by = latest_result.scan_job.scanned_by

    # 4. Agent Routing Logic
    if scanned_by != "Brain":
        # Find the agent in the registry
        agent = session.exec(
            select(Agent).where((Agent.hostname == scanned_by) | (Agent.agent_id == scanned_by))
        ).first()
        
        if agent:
             # Queue an Agent Task for remediation
             # Only include credential identifiers in the task payload. Agents
             # must retrieve and decrypt credentials through the authenticated
             # channel rather than accepting plaintext secrets in task payloads.
             credential_payload = [c.id for c in creds]

             task = AgentTask(
                 agent_id=agent.agent_id,
                 task_type="remediate",
                 payload={
                     "ip": request.ip_address,
                     "command": request.command,
                     "os_info": os_info,
                     "credentials": credential_payload
                 }
             )
             session.add(task)
             session.commit()
             session.refresh(task)
             
             return {
                 "status": "queued", 
                 "task_id": task.id, 
                 "message": f"Remediation task queued for Agent {agent.hostname} ({agent.ip_address})"
             }

    # 5. Direct Execution Logic (Brain to Host)
    results = []
    is_windows = "windows" in os_info.lower()
    
    for cred in creds:
        # Heuristic filtering: skip unrelated credentials
        if is_windows and cred.type not in ["windows", "ssh"]: continue
        if not is_windows and cred.type != "ssh": continue

        try:
            auditor = Auditor(request.ip_address, cred)
            if auditor.connect():
                shell = "windows" if is_windows else "linux"
                # Explicit boolean: only indicate sudo usage if Linux and a password exists
                use_sudo = bool(shell == "linux" and cred.password)

                try:
                    output = auditor._exec_shell(request.command, shell=shell, use_sudo=use_sudo)
                    return {
                        "status": "success",
                        "host": request.ip_address,
                        "command": request.command,
                        "output": output
                    }
                finally:
                    # Ensure SSH client is closed/cleaned up regardless of success or failure
                    try:
                        if getattr(auditor, "client", None):
                            auditor.client.close()
                    except:
                        pass
        except Exception as e:
            results.append(f"Cred '{cred.name}' failed: {str(e)}")
            continue

    raise HTTPException(
        status_code=400, 
        detail=f"Remediation failed. Tried {len(creds)} credentials. Last error: {results[-1] if results else 'Connection failure'}"
    )

@router.get("/remediate/task/{task_id}")
def get_remediation_status(task_id: int, session: Session = Depends(get_session)):
    """Check the status of an agent-driven remediation task"""
    task = session.get(AgentTask, task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    
    return {
        "id": task.id,
        "status": task.status,
        "completed_at": task.completed_at,
        "results": task.results
    }
