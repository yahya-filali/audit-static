from fastapi import APIRouter, Depends, HTTPException
from sqlmodel import Session, select
from database import get_session
from models.db import AuditSchedule
from pydantic import BaseModel, Field
from datetime import datetime
from typing import List, Optional, Literal
from core.time_utils import utc_now
from core.scheduler import AuditOrchestrator

router = APIRouter()

class ScheduleCreate(BaseModel):
    name: str
    network_prefix: str
    scan_mode: str = "baseline"
    interval_type: Literal["daily", "weekly", "monthly"]
    interval_value: int = 1
    hour: int = Field(0, ge=0, le=23)
    minute: int = Field(0, ge=0, le=59)
    day_of_week: Optional[int] = None
    email_recipients: Optional[str] = None
    auto_export_pdf: bool = True

class ScheduleResponse(BaseModel):
    id: int
    name: str
    network_prefix: str
    scan_mode: str
    interval_type: str
    interval_value: int
    hour: int
    minute: int
    is_active: bool
    last_run_at: Optional[datetime]
    next_run_at: datetime

@router.post("/schedules", response_model=ScheduleResponse)
def create_schedule(request: ScheduleCreate, session: Session = Depends(get_session)):
    # Calculate initial next_run_at
    temp_schedule = AuditSchedule(**request.dict(), next_run_at=utc_now())
    next_run = AuditOrchestrator.calculate_next_run(temp_schedule, utc_now())
    
    schedule = AuditSchedule(
        **request.dict(),
        next_run_at=next_run
    )
    session.add(schedule)
    session.commit()
    session.refresh(schedule)
    return schedule

@router.get("/schedules", response_model=List[ScheduleResponse])
def list_schedules(session: Session = Depends(get_session)):
    return session.exec(select(AuditSchedule)).all()

@router.delete("/schedules/{schedule_id}")
def delete_schedule(schedule_id: int, session: Session = Depends(get_session)):
    schedule = session.get(AuditSchedule, schedule_id)
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    session.delete(schedule)
    session.commit()
    return {"status": "ok", "message": "Schedule deleted"}

@router.post("/schedules/{schedule_id}/toggle")
def toggle_schedule(schedule_id: int, session: Session = Depends(get_session)):
    schedule = session.get(AuditSchedule, schedule_id)
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    
    schedule.is_active = not schedule.is_active
    schedule.updated_at = utc_now()
    session.add(schedule)
    session.commit()
    session.refresh(schedule)
    return {"status": "ok", "is_active": schedule.is_active}
