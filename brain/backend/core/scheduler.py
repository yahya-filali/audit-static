import asyncio
import logging
from datetime import timedelta
from sqlmodel import select, Session
from core.time_utils import utc_now
from database import engine, get_db_session
from models.db import AuditSchedule, ScanJob
from api.scan import run_background_scan
from typing import Optional
import uuid

# Configuration
CHECK_INTERVAL_SECONDS = 60

class AuditOrchestrator:
    """Background service to manage recurring audit schedules"""
    
    def __init__(self):
        self.is_running = False
        self._task: Optional[asyncio.Task] = None

    async def start(self):
        if self.is_running:
            return
        self.is_running = True
        self._task = asyncio.create_task(self._run_loop())
        logging.info("⏰ Audit Orchestrator started")

    async def stop(self):
        self.is_running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        logging.info("🛑 Audit Orchestrator stopped")

    async def _run_loop(self):
        while self.is_running:
            try:
                await self.check_and_trigger_schedules()
            except Exception as e:
                logging.error(f"Error in scheduler loop: {e}")
            await asyncio.sleep(CHECK_INTERVAL_SECONDS)

    async def check_and_trigger_schedules(self):
        now = utc_now()
        
        with Session(engine) as session:
            # Find active schedules where next_run_at <= now
            statement = select(AuditSchedule).where(
                AuditSchedule.is_active == True,
                AuditSchedule.next_run_at <= now
            )
            due_schedules = session.exec(statement).all()
            jobs_to_start = []
            
            for schedule in due_schedules:
                logging.info(f"🚀 Triggering scheduled audit: {schedule.name}")
                
                # 1. Create a new ScanJob
                scan_id = str(uuid.uuid4())
                job = ScanJob(
                    scan_id=scan_id,
                    network_prefix=schedule.network_prefix,
                    scan_mode=schedule.scan_mode,
                    status="pending",
                    started_at=now
                )
                session.add(job)
                jobs_to_start.append((scan_id, schedule.network_prefix, schedule.scan_mode))
                
                # 2. Update the schedule's next run time
                schedule.last_run_at = now
                schedule.next_run_at = self.calculate_next_run(schedule, now)
                schedule.updated_at = now
                session.add(schedule)
                
            session.commit()
            # Commit the job before its worker can query it.
            import threading
            for scan_id, network_prefix, scan_mode in jobs_to_start:
                thread = threading.Thread(
                    target=run_background_scan,
                    args=(scan_id, network_prefix, scan_mode, None),
                    daemon=True,
                )
                thread.start()

    @staticmethod
    def calculate_next_run(schedule: AuditSchedule, last_run: datetime) -> datetime:
        """Calculate the next execution time based on interval configuration"""
        next_run = last_run
        
        if schedule.interval_type == "daily":
            next_run = last_run + timedelta(days=schedule.interval_value)
        elif schedule.interval_type == "weekly":
            # Add weeks
            next_run = last_run + timedelta(weeks=schedule.interval_value)
            # If a specific day was set, we might need to adjust, 
            # but for simplicity, we use interval from last run or set target time
        elif schedule.interval_type == "monthly":
            # Rough month calculation
            next_run = last_run + timedelta(days=30 * schedule.interval_value)
        
        # Set the specific hour/minute
        next_run = next_run.replace(hour=schedule.hour, minute=schedule.minute, second=0, microsecond=0)
        
        # If the calculated next_run is still in the past, push it forward
        if next_run <= utc_now():
            if schedule.interval_type == "daily":
                next_run += timedelta(days=1)
            elif schedule.interval_type == "weekly":
                next_run += timedelta(weeks=1)
            elif schedule.interval_type == "monthly":
                next_run += timedelta(days=30)
                
        return next_run

# Global instance
orchestrator = AuditOrchestrator()
