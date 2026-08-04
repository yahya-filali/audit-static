from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
import ipaddress
from pydantic import BaseModel, Field, field_validator
from sqlmodel import Session, select
from core.scanner import NetworkScanner
from datetime import datetime
from typing import List, Optional
from core.time_utils import utc_now

from database import get_session
from models.db import ScanJob, ScanResult, PortResult, Agent
from api.auth import require_roles

router = APIRouter()


class ScanRequest(BaseModel):
    network_prefix: str
    scan_mode: Optional[str] = "baseline"  # baseline, comprehensive, authenticated, expansion
    ports: Optional[List[int]] = Field(default=None, max_length=1000)

    @field_validator("network_prefix")
    @classmethod
    def validate_network_prefix(cls, value: str) -> str:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise ValueError("network_prefix must be a valid IPv4 CIDR") from exc
        if network.version != 4 or network.num_addresses > 4096:
            raise ValueError("network_prefix must be an IPv4 network with at most 4,096 addresses")
        return str(network)

    @field_validator("ports")
    @classmethod
    def validate_ports(cls, ports: Optional[List[int]]) -> Optional[List[int]]:
        if ports is not None and any(port < 1 or port > 65535 for port in ports):
            raise ValueError("ports must be between 1 and 65535")
        return ports


class ScanJobResponse(BaseModel):
    scan_id: str
    status: str
    network_prefix: str
    progress: float
    discovered_count: int
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    scan_mode: Optional[str] = "baseline"
    error_message: Optional[str] = None


class ScanResultResponse(BaseModel):
    ip_address: str
    hostname: Optional[str]
    status: str
    ports: List[int]


class ScanCancelledError(Exception):
    pass


class ScanTimeoutError(Exception):
    pass

def finalize_job(scan_id, total_found=None):
    """Mark scan job as completed and finalize timestamps"""
    from database import get_db_session
    from models.db import ScanJob
    from core.time_utils import utc_now
    with get_db_session() as session:
        job = session.exec(select(ScanJob).where(ScanJob.scan_id == scan_id)).first()
        if job:
            job.status = "completed"
            job.completed_at = utc_now()
            job.progress = 100
            if total_found is not None:
                job.discovered_count = total_found
                job.scanned_count = total_found
            session.add(job)
            session.commit()

def persist_host_result(session, job, host_data, all_credentials, is_in_scope_func, scan_mode):
    """Helper to audit and persist a single host result immediately"""
    from core.auditor import Auditor
    from models.db import ScanResult, PortResult, Agent
    from core.time_utils import utc_now
    
    ip = host_data['ip']
    deep_findings = None
    
    # Filter credentials by scope for this specific IP
    scoped_credentials = [c for c in all_credentials if is_in_scope_func(ip, c.target_scope)]
    scoped_credentials.sort(key=lambda c: 0 if c.target_scope else 1)
    
    # Authenticated Inspection: Try vault credentials OR use agent-reported data
    if scan_mode == "expansion" and (host_data.get('audit_data') or host_data.get('deep_data')):
        deep_findings = host_data.get('audit_data') or host_data.get('deep_data')
    elif scan_mode == "authenticated":
        for cred in scoped_credentials:
            if cred.type == "snmp":
                continue
            print(f"  Attempting Authenticated Inspection on {ip} with: {cred.name}")
            auditor = Auditor(ip, cred)
            audit_res = auditor.audit()
            if audit_res.get("status") == "success":
                deep_findings = audit_res["deep_data"]
                print(f"  ✓ Authenticated Inspection Successful for {ip}")
                break

    # SNMP Infrastructure Discovery (Baseline for all modes)
    if not deep_findings:
        snmp_communities = [c.password for c in scoped_credentials if c.type == "snmp"]
        if not snmp_communities: snmp_communities = ["public"]
        
        for community in snmp_communities:
            from core.snmp import SNMPAuditor
            import asyncio
            snmp_auditor = SNMPAuditor(community=community)
            try:
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                snmp_res = loop.run_until_complete(snmp_auditor.probe(ip))
                loop.close()
                if snmp_res:
                    deep_findings = {
                        "os_release": f"{snmp_res['vendor']} {snmp_res['type']}",
                        "hostname": snmp_res['hostname'],
                        "snmp_data": snmp_res
                    }
                    print(f"  ✓ SNMP Discovery Successful for {ip}: {snmp_res['vendor']}")
                    break
            except: pass

    # Resolve Hostname
    best_hostname = deep_findings.get('hostname') if deep_findings else None
    if not best_hostname or best_hostname in ["Unknown", "localhost"]:
        agent_record = session.exec(select(Agent).where(Agent.ip_address == ip)).first()
        if agent_record:
            best_hostname = agent_record.hostname

    if not best_hostname:
        best_hostname = host_data.get('hostname', 'Unknown')

    os_display = host_data.get('os_info', 'Unknown')
    if deep_findings:
        os_display = deep_findings.get('os_release', os_display)

    # Save ScanResult
    db_host = ScanResult(
        ip_address=ip,
        status="up",
        hostname=best_hostname,
        os_info=os_display,
        scan_time=utc_now(),
        scan_job_id=job.id,
        audit_data=deep_findings
    )
    session.add(db_host)
    session.commit()
    session.refresh(db_host)
    
    # Save Ports
    for port_info in host_data['ports']:
        if isinstance(port_info, dict):
            p_num = port_info['port_number']
            svc = port_info.get('service') or port_info.get('service_name', 'unknown')
            ver = port_info.get('version', '')
            full_svc = f"{svc} {ver}".strip()
        else:
            p_num = port_info
            full_svc = "unknown"
            ver = None

        db_port = PortResult(
            scan_result_id=db_host.id,
            port_number=p_num,
            service_name=full_svc,
            version=ver,
            state="open"
        )
        session.add(db_port)

def run_background_scan(scan_id: str, network_prefix: str, scan_mode: str, ports_override: Optional[List[int]]):
    """Background task to execute network scan with database persistence"""
    from database import get_db_session
    from core.auditor import Auditor
    from models.db import Credential, Agent, AgentTask, PortResult
    
    import ipaddress
    import time
    
    print(f"Job {scan_id}: Starting scan execution...")
    
    def is_in_scope(ip: str, scope: Optional[str]) -> bool:
        """Check if an IP is within a CIDR scope or matches a list of specific addresses"""
        if not scope:
            return True # Global scope
        
        # Try comma-separated list of exact IPs first
        clean_scope = scope.replace(" ", "")
        if "," in clean_scope:
            target_list = clean_scope.split(",")
            if ip in target_list:
                return True
        
        # Try as individual IP or CIDR range
        try:
            # Check if it's an exact IP match first (simplest case)
            if ip == clean_scope:
                return True
            # Otherwise use ipaddress for CIDR matching
            return ipaddress.ip_address(ip) in ipaddress.ip_network(clean_scope)
        except:
            return False

    # network_prefix is now expected to be a CIDR string (e.g. "192.168.1.0/24")
    network_cidr = network_prefix
    
    # Define progress callback
    def progress_callback(percentage: float, message: str):
        with get_db_session() as session:
            job = session.exec(select(ScanJob).where(ScanJob.scan_id == scan_id)).first()
            if job:
                # CHECK FOR CANCELLATION
                if job.status == "cancelling":
                    raise ScanCancelledError("Scan cancelled by user")
                
                job.progress = percentage
                session.add(job)
                session.commit()
                print(f"  Progress: {percentage:.1f}% - {message}")
    
    try:
        # Update job as running
        with get_db_session() as session:
            job = session.exec(select(ScanJob).where(ScanJob.scan_id == scan_id)).first()
            if not job:
                print(f"Error: Job {scan_id} not found")
                return
            
            job.status = "running"
            job.started_at = utc_now()
            session.add(job)
            session.commit()
        
        # Helper to wrap progress for discovery phase (0-20%)
        def discovery_progress(pct, msg):
            actual_pct = (pct * 0.2) # Map 0-100 to 0-20
            progress_callback(actual_pct, msg)

        # Create scanner with local discovery progress wrapper
        scanner = NetworkScanner(progress_callback=discovery_progress)
        
        # Phase 1: Discovery (Local or Expansion)
        active_ips = []
        if scan_mode == "expansion":
            # Expansion Mode: Delegate to ALL active Agents
            with get_db_session() as session:
                active_agents = session.exec(select(Agent).where(Agent.status == "active")).all()
                if not active_agents:
                    progress_callback(0, "Error: No active agents found for expansion")
                    job = session.exec(select(ScanJob).where(ScanJob.scan_id == scan_id)).first()
                    job.status = "failed"
                    job.error_message = "No active agents available"
                    session.add(job)
                    session.commit()
                    return
                
                progress_callback(5, f"Broadcasting scan to {len(active_agents)} Agents...")
                
                # Update job to reflect delegating agents
                job = session.exec(select(ScanJob).where(ScanJob.scan_id == scan_id)).first()
                if job:
                    job.scanned_by = f"Agents: {', '.join([a.hostname for a in active_agents])}"
                    session.add(job)
                    session.commit()

                # Expansion scans cannot know each agent's scoped targets yet,
                # so defer credential retrieval until the agent reports its discovered hosts.
                credential_ids = []

                # Create tasks for all agents
                task_ids = []
                for agent in active_agents:
                    task = AgentTask(
                        agent_id=agent.agent_id,
                        task_type="scan",
                        payload={
                            "network_prefix": "auto", 
                            "mode": scan_mode,
                            "ports": "1-65535" if scan_mode == "expansion" else (ports_override or [21, 22, 23, 25, 53, 80, 110, 131, 139, 443, 445, 1433, 3306, 3389, 5432, 5900, 8080, 8443]),
                            "credentials": credential_ids
                        }
                    )
                    session.add(task)
                    session.commit()
                    session.refresh(task)
                    task_ids.append(task.id)
                
                # Infinite Parallel Polling for all task completions (Scans can be very long)
                completed_agent_tasks = set()
                processed_ips = set()
                
                # Agent polling loop with a timeout to avoid hanging forever
                poll_start = time.time()
                poll_timeout = 60 * 30  # 30 minutes
                while True:
                    time.sleep(5)
                    finished_count = 0
                    
                    with get_db_session() as poll_session:
                        current_tasks = poll_session.exec(select(AgentTask).where(AgentTask.id.in_(task_ids))).all()
                        from core.vault_crypto import credential_for_use
                        all_credentials = [credential_for_use(c) for c in poll_session.exec(select(Credential)).all()]
                        job = poll_session.exec(select(ScanJob).where(ScanJob.scan_id == scan_id)).first()
                        
                        # Check for job cancellation during polling
                        if job and job.status == "cancelling":
                            raise ScanCancelledError("Scan cancelled by user during agent polling")

                        # Initialize a default agent message so progress display is always defined
                        agent_msg = "Agents working..."
                        for pt in current_tasks:
                            # 1. Incremental Persistence: Process results even if task is still "running"
                            agent_results = pt.results if pt.results else {}
                            agent_details = agent_results.get("detailed_results", [])
                            agent_msg = agent_results.get("message", agent_msg)
                            
                            for host_data in agent_details:
                                ip = host_data.get('ip')
                                if not ip or ip in processed_ips:
                                    continue
                                
                                # Persist THIS host result immediately to database
                                try:
                                    persist_host_result(poll_session, job, host_data, all_credentials, is_in_scope, scan_mode)
                                    processed_ips.add(ip)
                                except Exception as e:
                                    print(f"      [!] Error persisting partial agent result for {ip}: {e}")

                            # 2. Check for task completion
                            if pt.status in ["completed", "failed"]:
                                finished_count += 1
                                if pt.status == "completed" and pt.id not in completed_agent_tasks:
                                    completed_agent_tasks.add(pt.id)
                        
                        poll_session.commit()
                        
                        # Expansion mode progress: 20% to 100% based on agent completion
                        # Incorporate the agent's real-time message into the UI progress bar
                        display_msg = f"Agents at work: {finished_count}/{len(task_ids)} done. ({agent_msg})"
                        progress_callback(20 + (finished_count / len(task_ids)) * 80, display_msg)
                        
                        # Timeout handling: fail the overall job if agents never finish
                        if finished_count == len(task_ids):
                            break
                        if time.time() - poll_start > poll_timeout:
                            print(f"Agent polling timeout after {poll_timeout} seconds")
                            # Mark job as failed and surface an error
                            job = poll_session.exec(select(ScanJob).where(ScanJob.scan_id == scan_id)).first()
                            if job:
                                job.status = "failed"
                                job.error_message = "Agent polling timed out"
                                job.completed_at = utc_now()
                                poll_session.add(job)
                                poll_session.commit()
                            raise ScanTimeoutError("Agent polling timed out")
                
                # In expansion mode, we are done after agent polling
                finalize_job(scan_id, len(processed_ips))
                return
        else:
            # Standard Local Discovery
            active_ips = scanner.discover_active_hosts(network_cidr)
        
        if not active_ips:
            with get_db_session() as session:
                job = session.exec(select(ScanJob).where(ScanJob.scan_id == scan_id)).first()
                if job:
                    job.status = "completed"
                    job.completed_at = utc_now()
                    job.progress = 100
                    session.add(job)
            print(f"Job {scan_id}: No active hosts found")
            return
        
        if scan_mode != "expansion":
            # Determine input ports for standard modes
            if ports_override:
                input_ports = ports_override
            elif scan_mode == "baseline":
                input_ports = [21, 22, 23, 25, 53, 80, 110, 131, 139, 443, 445, 1433, 3306, 3389, 5432, 5900, 8080, 8443]
            elif scan_mode == "comprehensive":
                input_ports = None
            elif scan_mode == "authenticated":
                input_ports = None
            else:
                input_ports = [21, 22, 23, 25, 53, 80, 110, 131, 139, 443, 445, 1433, 3306, 3389, 5432, 5900, 8080, 8443]

            # Phase 2: Per-Host Port Scan and Audit (Incremental)
            # Disable internal scanner progress to keep global bar focused on Machines Done
            scanner.progress_callback = None
            
            for i, ip in enumerate(active_ips):
                # Mapping Discovery finishing at 20% to Audit range 20-100%
                audit_pct = 20 + (i / len(active_ips)) * 80
                progress_callback(audit_pct, f"Inspecting Host {i+1}/{len(active_ips)}: {ip}")
                
                # Single host port scan
                host_detailed_list = scanner.scan_ports_for_hosts([ip], input_ports)
                if not host_detailed_list:
                    continue
                
                host_data = host_detailed_list[0]
                
                with get_db_session() as session:
                    job = session.exec(select(ScanJob).where(ScanJob.scan_id == scan_id)).first()
                    from core.vault_crypto import credential_for_use
                    all_credentials = [credential_for_use(c) for c in session.exec(select(Credential)).all()]
                    
                    persist_host_result(session, job, host_data, all_credentials, is_in_scope, scan_mode)
                    session.commit()
            
            finalize_job(scan_id, len(active_ips))
            print(f"Job {scan_id}: Standard scan completed successfully")
        
    except ScanCancelledError as e:
        print(f"Job {scan_id}: Cancelled by user")
        with get_db_session() as session:
            job = session.exec(select(ScanJob).where(ScanJob.scan_id == scan_id)).first()
            if job:
                job.status = "cancelled"
                job.error_message = str(e)
                job.completed_at = utc_now()
                session.add(job)
                session.commit()

    except ScanTimeoutError as e:
        print(f"Job {scan_id}: Timeout waiting for agents")
        with get_db_session() as session:
            job = session.exec(select(ScanJob).where(ScanJob.scan_id == scan_id)).first()
            if job:
                job.status = "failed"
                job.error_message = str(e)
                job.completed_at = utc_now()
                session.add(job)
                session.commit()

    except Exception as e:
        # Keep error logging for troubleshooting
        print(f"Job {scan_id}: Critical Error: {str(e)}")
        with get_db_session() as session:
            job = session.exec(select(ScanJob).where(ScanJob.scan_id == scan_id)).first()
            if job:
                job.status = "failed"
                job.error_message = str(e)
                job.completed_at = utc_now()
                session.add(job)
                session.commit()

@router.post("/scan/{scan_id}/cancel")
def cancel_scan(scan_id: str, _: object = Depends(require_roles("auditor", "admin")), session: Session = Depends(get_session)):
    """Request cancellation of a running scan"""
    job = session.exec(select(ScanJob).where(ScanJob.scan_id == scan_id)).first()
    
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found")
        
    if job.status not in ["pending", "running"]:
        return {"message": "Scan is not active, no need to cancel"}
    
    # Mark as cancelling - background task will pick this up
    job.status = "cancelling"
    session.add(job)
    session.commit()
    
    return {"message": "Cancellation requested"}


@router.get("/network/detect")
def detect_network_prefix():
    """Detect the local network address and scanner status"""
    cidr = NetworkScanner.get_local_network()
    scanner = NetworkScanner()
    # Support backward compatibility by split or return full
    return {
        "prefix": cidr, 
        "full_cidr": cidr,
        "nmap_active": scanner.nm is not None
    }


@router.post("/scan/network", response_model=ScanJobResponse)
async def start_network_scan(
    request: ScanRequest,
    background_tasks: BackgroundTasks,
    _: object = Depends(require_roles("auditor", "admin")),
    session: Session = Depends(get_session)
):
    """Start a new network scan"""
    # Create new scan job in database
    ports_str = ','.join(map(str, request.ports)) if request.ports else "all"
    new_job = ScanJob(
        network_prefix=request.network_prefix,
        status="pending",
        scan_mode=request.scan_mode,
        ports_to_scan=ports_str
    )
    
    session.add(new_job)
    session.commit()
    session.refresh(new_job)
    
    # Add background task
    background_tasks.add_task(
        run_background_scan,
        new_job.scan_id,
        request.network_prefix,
        request.scan_mode,
        request.ports
    )
    
    return ScanJobResponse(
        scan_id=new_job.scan_id,
        status=new_job.status,
        network_prefix=new_job.network_prefix,
        progress=new_job.progress,
        discovered_count=new_job.discovered_count,
        started_at=new_job.started_at,
        completed_at=new_job.completed_at,
        scan_mode=new_job.scan_mode
    )


@router.get("/scan/{scan_id}", response_model=ScanJobResponse)
def get_scan_status(scan_id: str, session: Session = Depends(get_session)):
    """Get status of a specific scan job"""
    job = session.exec(select(ScanJob).where(ScanJob.scan_id == scan_id)).first()
    
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found")
    
    return ScanJobResponse(
        scan_id=job.scan_id,
        status=job.status,
        network_prefix=job.network_prefix,
        progress=job.progress,
        discovered_count=job.discovered_count,
        started_at=job.started_at,
        completed_at=job.completed_at,
        scan_mode=job.scan_mode,
        error_message=job.error_message
    )


@router.get("/scan/{scan_id}/results")
def get_scan_results(scan_id: str, session: Session = Depends(get_session)):
    """Get detailed results of a completed scan"""
    job = session.exec(select(ScanJob).where(ScanJob.scan_id == scan_id)).first()
    
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found")
    
    # Get all scan results for this job
    results = session.exec(
        select(ScanResult).where(ScanResult.scan_job_id == job.id)
    ).all()
    
    formatted_results = []
    for result in results:
        formatted_results.append({
            "ip_address": result.ip_address,
            "hostname": result.hostname,
            "status": result.status,
            "os_info": result.os_info,
            "scan_time": result.scan_time,
            "ports": [
                {
                    "port_number": port.port_number,
                    "state": port.state,
                    "service_name": port.service_name
                }
                for port in result.ports
            ]
        })
    
    return {
        "scan_id": job.scan_id,
        "status": job.status,
        "discovered_count": job.discovered_count,
        "results": formatted_results
    }


@router.get("/scans")
def list_scans(
    skip: int = 0,
    limit: int = 20,
    session: Session = Depends(get_session)
):
    """List all scan jobs with pagination"""
    jobs = session.exec(
        select(ScanJob).order_by(ScanJob.id.desc()).offset(skip).limit(limit)
    ).all()
    
    return {
        "scans": [
            ScanJobResponse(
                scan_id=job.scan_id,
                status=job.status,
                network_prefix=job.network_prefix,
                progress=job.progress,
                discovered_count=job.discovered_count,
                started_at=job.started_at,
                completed_at=job.completed_at,
                scan_mode=job.scan_mode,
                error_message=job.error_message
            )
            for job in jobs
        ],
        "skip": skip,
        "limit": limit
    }


@router.delete("/scan/{scan_id}")
def delete_scan(scan_id: str, _: object = Depends(require_roles("auditor", "admin")), session: Session = Depends(get_session)):
    """
    Delete a scan job and all associated results permanently
    """
    try:
        job = session.exec(select(ScanJob).where(ScanJob.scan_id == scan_id)).first()
        
        if not job:
            raise HTTPException(status_code=404, detail="Scan job not found")
        
        # Safety: Don't delete a running scan to avoid background task crashes
        if job.status == "running":
            raise HTTPException(status_code=400, detail="Cannot delete an active scan. Please wait for completion or cancel it.")
        
        # With cascade="all, delete-orphan", deleting the job deletes everything else
        session.delete(job)
        session.commit()
        return {"message": f"Scan {scan_id} and all associated data deleted successfully"}
    except HTTPException:
        raise
    except Exception as e:
        print(f"Delete error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/scans/all")
def delete_all_scans(_: object = Depends(require_roles("admin")), session: Session = Depends(get_session)):
    """
    Clear entire scan history (Emergency Reset)
    """
    try:
        # Delete all jobs (cascades to results)
        jobs = session.exec(select(ScanJob)).all()
        for job in jobs:
            session.delete(job)
            
        session.commit()
        return {"status": "ok", "message": "All history cleared"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/scans/clear")
def clear_all_scans(_: object = Depends(require_roles("auditor", "admin")), session: Session = Depends(get_session)):
    """
    Delete ALL scan jobs and associated results (except running ones)
    """
    try:
        # Get all jobs that are not running
        jobs = session.exec(select(ScanJob).where(ScanJob.status != "running")).all()
        
        deleted_count = 0
        for job in jobs:
            session.delete(job)
            deleted_count += 1
        
        session.commit()
        return {"message": f"Purged {deleted_count} scan records. Active scans were preserved."}
    except Exception as e:
        print(f"Clear all error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/hosts")
def list_all_hosts(session: Session = Depends(get_session)):
    """
    List all unique hosts discovered across all scans. 
    Returns the latest scan data for each unique IP, enriched by Agent telemetry.
    """
    from core.compliance import ComplianceEngine
    c_engine = ComplianceEngine()
    
    # Get all results ordered by time DESC
    results = session.exec(
        select(ScanResult).order_by(ScanResult.scan_time.desc())
    ).all()
    
    # Get all agents for enrichment
    agents = {a.ip_address: a for a in session.exec(select(Agent)).all()}
    
    unique_hosts = {}
    for r in results:
        if r.ip_address in unique_hosts:
            continue
            
        host_data = {
            "ip_address": r.ip_address,
            "hostname": r.hostname,
            "status": r.status,
            "os_info": r.os_info,
            "audit_data": r.audit_data,
            "last_seen": r.scan_time,
            "scanned_by": r.scan_job.scanned_by if r.scan_job else "Brain",
            "network": r.scan_job.network_prefix if r.scan_job else "Internal",
            "ports": [
                {
                    "port_number": p.port_number,
                    "state": p.state,
                    "service_name": p.service_name
                } for p in r.ports
            ]
        }
        
        # Agent Enrichment
        if not host_data["audit_data"] and r.ip_address in agents:
            agent = agents[r.ip_address]
            s_info = agent.system_info or {}
            expert_data = s_info.get("expert", {})
            security_info = s_info.get("security", {})
            
            # Extract CPU/Mem strings from the upgraded Agent schema
            raw_cpu = s_info.get("cpu_percent", "N/A")
            cpu_str = expert_data.get("cpu_model") or f"{raw_cpu}% Usage"
            
            raw_mem = s_info.get("memory", {})
            if isinstance(raw_mem, dict) and "percent" in raw_mem:
                mem_str = f"{raw_mem['percent']}% ({raw_mem.get('total', 0)//(1024**3)}GB Total)"
            else:
                mem_str = str(raw_mem) or "N/A"

            host_data["audit_data"] = {
                "os_release": f"{agent.os} {agent.os_release}",
                "kernel": agent.machine,
                "uptime": str(s_info.get("uptime", s_info.get("system", {}).get("uptime_seconds", "Unknown"))),
                "system_users": expert_data.get("users", s_info.get("system", {}).get("users", [])),
                "hardware": {
                    "cpu": cpu_str,
                    "memory": mem_str
                },
                "expert": {
                    "top_processes": expert_data.get("processes", "No process list available."),
                    "active_services": expert_data.get("active_services", ["Agent Managed"]),
                    "networking": expert_data.get("networking", ["Default Interface Only"])
                },
                "security": security_info,
                "source": "agent_heartbeat"
            }
            if host_data["os_info"] in [None, "Unknown"]:
                host_data["os_info"] = agent.os

        # Compliance Check (Safe Access)
        if host_data["audit_data"]:
            labels = []
            audit = host_data["audit_data"]
            sec = audit.get("security", {})
            
            # Antivirus
            if sec.get("antivirus") == "Disabled" or sec.get("antivirus") == "Inactive":
                labels.extend(c_engine.get_control_labels("Real-time Antivirus Protection Disabled"))
            
            # Firewall
            fw = str(sec.get("firewall", "")).lower()
            if "inactive" in fw or sec.get("firewall_profiles_active") == "0" or sec.get("firewall_profiles_active") == 0:
                labels.extend(c_engine.get_control_labels("Host Firewall Inactive"))
            
            # Encryption
            enc = str(sec.get("encryption", "")).lower()
            if "none" in enc or not enc:
                labels.extend(c_engine.get_control_labels("Storage Encryption Missing"))
            
            # Legacy OS
            os_rel = str(audit.get("os_release", "")).lower()
            if any(x in os_rel for x in ["windows 7", "windows xp", "server 2008", "server 2012"]):
                labels.extend(c_engine.get_control_labels("Legacy OS Detected"))
            
            host_data["compliance_labels"] = list(set(labels))
            
        unique_hosts[r.ip_address] = host_data
            
    return list(unique_hosts.values())
@router.delete("/hosts/purge")
def purge_all_hosts(_: object = Depends(require_roles("auditor", "admin")), session: Session = Depends(get_session)):
    """
    Clear all technical host details (ScanResults and Ports) 
    WITHOUT deleting the scan history (ScanJobs).
    """
    try:
        # Delete all PortResults first (though cascade should handle it)
        # PortResults are linked to ScanResults
        results = session.exec(select(ScanResult)).all()
        
        count = len(results)
        for r in results:
            session.delete(r)
            
        session.commit()
        return {"message": f"Successfully cleared {count} discovered assets. Scan history remains intact."}
    except Exception as e:
        print(f"Purge error: {e}")
        raise HTTPException(status_code=500, detail=str(e))
