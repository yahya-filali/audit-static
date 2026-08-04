from typing import Optional, List
from sqlmodel import Field, SQLModel, Relationship, Column, JSON
from datetime import datetime
import uuid


# Existing Models (Enhanced)
class ScanResultBase(SQLModel):
    ip_address: str = Field(index=True)
    hostname: Optional[str] = None
    os_info: Optional[str] = None
    scan_time: datetime = Field(default_factory=datetime.utcnow, index=True)
    status: str = Field(default="active", index=True)
    audit_data: Optional[dict] = Field(default=None, sa_column=Column(JSON))


class ScanResult(ScanResultBase, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    scan_job_id: Optional[int] = Field(default=None, foreign_key="scanjob.id", index=True)
    
    # Relationships
    ports: List["PortResult"] = Relationship(
        back_populates="scan_result",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"}
    )
    scan_job: Optional["ScanJob"] = Relationship(back_populates="results")


class PortResult(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    scan_result_id: Optional[int] = Field(default=None, foreign_key="scanresult.id", index=True)
    port_number: int = Field(index=True)
    service_name: Optional[str] = None
    version: Optional[str] = None
    state: str = Field(index=True)
    
    scan_result: Optional[ScanResult] = Relationship(back_populates="ports")


# New Models
class ScanJob(SQLModel, table=True):
    """Persistent storage for scan operations"""
    id: Optional[int] = Field(default=None, primary_key=True)
    scan_id: str = Field(default_factory=lambda: str(uuid.uuid4()), unique=True, index=True)
    network_prefix: str = Field(index=True)
    status: str = Field(default="pending", index=True)  # pending, running, completed, failed, cancelled
    
    # Timing
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    
    # Progress tracking
    progress: float = Field(default=0.0)  # 0.0 to 100.0
    discovered_count: int = Field(default=0)
    scanned_count: int = Field(default=0)
    
    # Error handling
    error_message: Optional[str] = None
    
    # Scan configuration
    scan_mode: str = Field(default="standard")
    scanned_by: str = Field(default="Brain", index=True) # Brain, Agent hostname, or Agent ID
    ports_to_scan: str = Field(default="22,80,443,3389")  # Comma-separated
    
    # Relationships
    results: List[ScanResult] = Relationship(
        back_populates="scan_job",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"}
    )


class Agent(SQLModel, table=True):
    """Registered agents for data collection"""
    id: Optional[int] = Field(default=None, primary_key=True)
    agent_id: str = Field(default_factory=lambda: str(uuid.uuid4()), unique=True, index=True)
    
    # Host information
    hostname: str = Field(index=True)
    ip_address: str = Field(index=True)
    os: str
    os_release: str
    machine: str
    
    # Agent metadata
    agent_version: str = Field(default="1.0.0")
    status: str = Field(default="active", index=True)  # active, inactive, offline
    agent_token_verifier: Optional[str] = None
    
    # System info (JSON stored)
    system_info: Optional[dict] = Field(default=None, sa_column=Column(JSON))
    
    # Timing
    registered_at: datetime = Field(default_factory=datetime.utcnow)
    last_heartbeat: datetime = Field(default_factory=datetime.utcnow, index=True)


class Integration(SQLModel, table=True):
    """External service integrations (vSphere, AWS, Azure, etc.)"""
    id: Optional[int] = Field(default=None, primary_key=True)
    
    # Integration details
    type: str = Field(index=True)  # vsphere, aws, azure, etc.
    name: str
    host: str
    port: int = Field(default=443)
    
    # Credentials (should be encrypted in production)
    username: str
    password: str  # TODO: Implement encryption
    
    # Status
    status: str = Field(default="configured", index=True)  # configured, connected, failed
    last_sync: Optional[datetime] = None
    error_message: Optional[str] = None
    
    # Metadata & Snapshots (Renamed from metadata to avoid reserved keyword conflict)
    infra_data: Optional[dict] = Field(default=None, sa_column=Column(JSON))
    
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)


class User(SQLModel, table=True):
    """User authentication and authorization"""
    id: Optional[int] = Field(default=None, primary_key=True)
    username: str = Field(unique=True, index=True)
    email: str = Field(unique=True, index=True)
    hashed_password: str
    
    # Role-based access control
    role: str = Field(default="viewer", index=True)  # admin, auditor, viewer
    is_active: bool = Field(default=True)
    
    # Metadata
    created_at: datetime = Field(default_factory=datetime.utcnow)
    last_login: Optional[datetime] = None


class Credential(SQLModel, table=True):
    """Storage for SSH/WMI/Database access credentials"""
    id: Optional[int] = Field(default=None, primary_key=True)
    name: str = Field(index=True)
    type: str = Field(index=True)  # ssh, windows, database, snmp
    
    username: str
    password: Optional[str] = None
    private_key: Optional[str] = None  # For SSH keys
    port: Optional[int] = Field(default=22)
    
    # Target scope (optional CIDR or IP list)
    target_scope: Optional[str] = None 
    
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)


class AgentTask(SQLModel, table=True):
    """Tasks assigned to agents (distributed scanning/auditing)"""
    id: Optional[int] = Field(default=None, primary_key=True)
    agent_id: str = Field(index=True)
    task_type: str = Field(index=True)  # scan, audit
    payload: dict = Field(default_factory=dict, sa_column=Column(JSON))
    status: str = Field(default="pending", index=True)  # pending, running, completed, failed
    results: Optional[dict] = Field(default=None, sa_column=Column(JSON))
    created_at: datetime = Field(default_factory=datetime.utcnow)
    completed_at: Optional[datetime] = None


class AuditSchedule(SQLModel, table=True):
    """Configuration for recurring audit tasks"""
    id: Optional[int] = Field(default=None, primary_key=True)
    name: str = Field(index=True)
    network_prefix: str
    scan_mode: str = Field(default="baseline")  # baseline, comprehensive, authenticated, expansion
    
    # Scheduling configuration
    # interval_type: daily, weekly, monthly
    interval_type: str = Field(index=True) 
    interval_value: int = Field(default=1)  # Every X days/weeks
    day_of_week: Optional[int] = None  # 0-6 for weekly
    hour: int = Field(default=0)  # 0-23
    minute: int = Field(default=0)  # 0-59
    
    # Reporting
    email_recipients: Optional[str] = None  # Comma-separated
    auto_export_pdf: bool = Field(default=True)
    
    # State tracking
    is_active: bool = Field(default=True, index=True)
    last_run_at: Optional[datetime] = None
    next_run_at: datetime = Field(index=True)
    
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)
