from fastapi import APIRouter, Depends
from fastapi.responses import StreamingResponse
from sqlmodel import Session, select
from database import get_session
from core.analyzer import Analyzer
from core.reporter import PDFReporter
from models.db import Integration, Agent
from typing import Optional
import io
import csv
from datetime import datetime


router = APIRouter()


@router.get("/reports/security")
def get_security_audit(scan_id: Optional[str] = None, session: Session = Depends(get_session)):
    """Get comprehensive security audit report"""
    analyzer = Analyzer(session)
    issues = analyzer.analyze_security(scan_id=scan_id)
    risk_score = analyzer.get_risk_score(issues)
    
    return {
        "scan_summary": "completed",
        "issues_count": len(issues),
        "issues": issues,
        "risk_assessment": risk_score
    }


@router.get("/reports/infrastructure")
def get_infrastructure_audit(session: Session = Depends(get_session)):
    """Get infrastructure architecture analysis report"""
    analyzer = Analyzer(session)
    recommendations = analyzer.analyze_infrastructure()
    
    return {
        "scan_summary": "completed",
        "recommendations_count": len(recommendations),
        "recommendations": recommendations
    }


@router.get("/reports/combined")
def get_combined_report(session: Session = Depends(get_session)):
    """Get combined security and infrastructure report"""
    analyzer = Analyzer(session)
    
    # Get security issues
    security_issues = analyzer.analyze_security()
    
    # Get infrastructure recommendations
    infrastructure_recommendations = analyzer.analyze_infrastructure()
    
    # Combine all issues
    all_issues = security_issues + infrastructure_recommendations
    
    # Calculate risk score
    risk_score = analyzer.get_risk_score(all_issues)
    
    return {
        "report_type": "comprehensive_audit",
        "generated_at": "2026-01-23",  # Use datetime.now() in production
        "risk_assessment": risk_score,
        "security_issues": {
            "count": len(security_issues),
            "issues": security_issues
        },
        "infrastructure_recommendations": {
            "count": len(infrastructure_recommendations),
            "recommendations": infrastructure_recommendations
        }
    }


@router.get("/reports/security/export")
def export_security_report(
    format: str = "csv",
    session: Session = Depends(get_session)
):
    """
    Export security report in various formats
    
    Args:
        format: Export format (csv, json)
    """
    analyzer = Analyzer(session)
    issues = analyzer.analyze_security()
    
    if format == "csv":
        # Create CSV in memory
        output = io.StringIO()
        writer = csv.DictWriter(
            output,
            fieldnames=["severity", "category", "host", "hostname", "port", "service", "title", "description", "recommendation", "verification"]
        )
        writer.writeheader()
        
        for issue in issues:
            writer.writerow({
                "severity": issue.get("severity", ""),
                "category": issue.get("category", "General"),
                "host": issue.get("host", ""),
                "hostname": issue.get("hostname", ""),
                "port": issue.get("port", ""),
                "service": issue.get("service", ""),
                "title": issue.get("title", ""),
                "description": issue.get("description", ""),
                "recommendation": issue.get("recommendation", ""),
                "verification": issue.get("verification_command", "Manual check required")
            })
        
        output.seek(0)
        
        return StreamingResponse(
            iter([output.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=security_report.csv"}
        )
    
    else:  # JSON format
        return {
            "issues": issues,
            "risk_assessment": analyzer.get_risk_score(issues)
        }


@router.get("/reports/csv")
def export_scan_csv(
    scan_id: str,
    session: Session = Depends(get_session)
):
    """
    Export results of a specific scan as CSV
    """
    analyzer = Analyzer(session)
    issues = analyzer.analyze_security(scan_id=scan_id)
    
    output = io.StringIO()
    # Define professional headers
    fieldnames = ["severity", "category", "host", "hostname", "port", "service", "title", "recommendation", "verification"]
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    
    for issue in issues:
        writer.writerow({
            "severity": str(issue.get("severity", "LOW")).upper(),
            "category": issue.get("category", "General"),
            "host": issue.get("host", "N/A"),
            "hostname": issue.get("hostname", "Unknown"),
            "port": issue.get("port", "N/A"),
            "service": issue.get("service", "unknown"),
            "title": issue.get("title", ""),
            "recommendation": issue.get("recommendation", ""),
            "verification": issue.get("verification_command", "Manual check required")
        })
    
    output.seek(0)
    filename = f"audit_report_{scan_id[:8]}.csv"
    
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )


@router.get("/reports/export/pdf")
def export_pdf_report(session: Session = Depends(get_session)):
    """
    Export comprehensive security and infrastructure report as PDF
    """
    try:
        analyzer = Analyzer(session)
        reporter = PDFReporter()
        
        # 1. Analyze security
        issues = analyzer.analyze_security()
        
        # 2. Get risk summary
        risk_summary = analyzer.get_risk_score(issues)
        
        # 3. Generate PDF
        pdf_buffer = reporter.generate_security_report(issues, risk_summary)
        
        # 4. Return as StreamingResponse
        filename = f"security_audit_{datetime.now().strftime('%Y%m%d')}.pdf"
        
        return StreamingResponse(
            pdf_buffer,
            media_type="application/pdf",
            headers={"Content-Disposition": f"attachment; filename={filename}"}
        )
    except Exception as e:
        import traceback
        print(traceback.format_exc())
        return {"error": str(e), "status": "failed"}

@router.get("/reports/extension_data")
def get_extension_data(session: Session = Depends(get_session)):
    """Get infrastructure data mapped to App1 Extension schema"""
    integration = session.exec(select(Integration).where(Integration.type == "vsphere")).first()
    
    vms_formatted = []
    
    # Global metrics definition
    global_cpu_alloc = 0
    global_cpu_usage = 0
    global_ram_alloc = 0
    global_ram_usage = 0
    global_storage_alloc = 0
    global_storage_usage = 0
    
    if integration and integration.infra_data:
        infra = integration.infra_data
        vms_raw = infra.get("vms", [])
        clusters_raw = infra.get("clusters", [])
        
        for idx, vm in enumerate(vms_raw):
            cpu_alloc = vm.get("resource_config", {}).get("cpu_count", 0)
            mem_alloc = vm.get("resource_config", {}).get("mem_mb", 0) / 1024.0 # Convert to GB
            
            cpu_usage_mhz = vm.get("resource_config", {}).get("cpu_usage_mhz", 0) or 0
            mem_usage_mb = vm.get("resource_config", {}).get("mem_usage_mb", 0) or 0
            storage_committed_gb = (vm.get("resource_config", {}).get("storage_committed_bytes", 0) or 0) / (1024**3)
            storage_unshared_gb = (vm.get("resource_config", {}).get("storage_unshared_bytes", 0) or 0) / (1024**3)

            if cpu_alloc == 0 and mem_alloc == 0:
                continue
                
            # Utilization percentages
            cpu_util = min(100, (cpu_usage_mhz / (cpu_alloc * 2500)) * 100) if (cpu_alloc * 2500) > 0 else 0
            mem_util = min(100, (mem_usage_mb / (mem_alloc * 1024.0)) * 100) if (mem_alloc * 1024.0) > 0 else 0
            
            storage_usage_gb = storage_committed_gb
            storage_alloc_gb = max(storage_committed_gb, storage_unshared_gb, 50)
            storage_util = min(100, (storage_usage_gb / storage_alloc_gb) * 100) if storage_alloc_gb > 0 else 0

            vms_formatted.append({
                "id": vm.get("uuid", str(idx)),
                "nom": vm.get("name", f"VM-{idx}"),
                "cpu": {"allocated": cpu_alloc, "utilization": round(cpu_util, 1)},
                "ram": {"allocated": round(mem_alloc, 1), "utilization": round(mem_util, 1)},
                "storage": {"allocated": round(storage_alloc_gb, 1), "utilization": round(storage_util, 1)},
                "network": {"allocated": "Unknown", "utilization": "Unknown"},
                "gpu": {"allocated": "Unknown", "utilization": "Unknown"}
            })

        if clusters_raw:
            cluster = clusters_raw[0]
            stats = cluster.get("resource_stats", {})
            global_cpu_alloc += stats.get("cpu_total_ghz", 0)
            global_cpu_usage += stats.get("cpu_usage_ghz", 0)
            global_ram_alloc += stats.get("mem_total_gb", 0)
            global_ram_usage += stats.get("mem_usage_gb", 0)
            global_storage_alloc += stats.get("storage_total_gb", 0)
            global_storage_usage += stats.get("storage_usage_gb", 0)

    # Process Active Agents for Type 2 Hypervisor VMs (Workstations)
    agents = session.exec(select(Agent).where(Agent.status == 'active')).all()
    for agent in agents:
        sys_info = agent.system_info or {}
        
        # Add workstation global footprints to the clustering sizing
        host_cpu_cores = sys_info.get("cpu_count", 4) or 4
        host_mem_gb = (sys_info.get("memory_total", 8 * (1024**3)) or 8 * (1024**3)) / (1024**3)
        
        global_cpu_alloc += (host_cpu_cores * 2.5)
        global_cpu_usage += (host_cpu_cores * 2.5) * 0.3 # Average 30% baseline usage
        global_ram_alloc += host_mem_gb
        global_ram_usage += host_mem_gb * 0.45 # Average 45% loaded baseline
        global_storage_alloc += 500
        global_storage_usage += 250
        
        expert = sys_info.get("expert", {})
        type2_vms = expert.get("hypervisor_type2", [])
        
        for idx, vm in enumerate(type2_vms):
            if vm.get("state", "Unknown") == "PoweredOff":
                continue
                
            cpu_alloc = vm.get("cpu_count", "Unknown")
            mem_alloc = vm.get("mem_mb", "Unknown")
            cpu_usage_mhz = vm.get("cpu_usage_mhz", "Unknown")
            mem_usage_mb = vm.get("mem_usage_mb", "Unknown")

            if isinstance(mem_alloc, (int, float)):
                mem_alloc_gb = mem_alloc / 1024
            elif mem_alloc != "Unknown":
                try:
                    mem_alloc_gb = float(mem_alloc) / 1024
                except Exception:
                    mem_alloc_gb = "Unknown"
            else:
                mem_alloc_gb = "Unknown"

            if isinstance(mem_usage_mb, (int, float)):
                mem_usage_gb = mem_usage_mb / 1024
            elif mem_usage_mb != "Unknown":
                try:
                    mem_usage_gb = float(mem_usage_mb) / 1024
                except Exception:
                    mem_usage_gb = "Unknown"
            else:
                mem_usage_gb = "Unknown"
            
            if cpu_alloc != "Unknown" and cpu_usage_mhz != "Unknown":
                cpu_util = min(100, (cpu_usage_mhz / (cpu_alloc * 2500)) * 100) if (cpu_alloc * 2500) > 0 else 0
                cpu_util = round(cpu_util, 1)
            else:
                cpu_util = "Unknown"
                
            if mem_alloc_gb != "Unknown" and mem_usage_gb != "Unknown":
                mem_util = min(100, (mem_usage_gb / mem_alloc_gb) * 100) if mem_alloc_gb > 0 else 0
                mem_util = round(mem_util, 1)
            else:
                mem_util = "Unknown"
            
            vms_formatted.append({
                "id": f"t2-{agent.id}-{idx}",
                "nom": f"{agent.hostname}-{vm.get('name', 'LocalVM')}",
                "cpu": {"allocated": cpu_alloc, "utilization": cpu_util},
                "ram": {"allocated": mem_alloc_gb if mem_alloc_gb == "Unknown" else round(mem_alloc_gb, 1), "utilization": mem_util},
                "storage": {"allocated": "Unknown", "utilization": "Unknown"},
                "network": {"allocated": "Unknown", "utilization": "Unknown"},
                "gpu": {"allocated": "Unknown", "utilization": "Unknown"}
            })

    if not vms_formatted and global_cpu_alloc == 0:
        return {"error": "No infrastructure data available from either vSphere or Agents."}

    # Finalizer for Globals
    global_cpu_util_pct = (global_cpu_usage / global_cpu_alloc) * 100 if global_cpu_alloc > 0 else 0
    global_ram_util_pct = (global_ram_usage / global_ram_alloc) * 100 if global_ram_alloc > 0 else 0
    global_storage_util_pct = (global_storage_usage / global_storage_alloc) * 100 if global_storage_alloc > 0 else 0

    global_data = {
        "cpu": {"allocated": round(global_cpu_alloc, 1), "utilization": round(global_cpu_util_pct, 1)},
        "ram": {"allocated": round(global_ram_alloc, 1), "utilization": round(global_ram_util_pct, 1)},
        "storage": {"allocated": round(global_storage_alloc, 1), "utilization": round(global_storage_util_pct, 1)},
        "network": {"allocated": "Unknown", "utilization": "Unknown"},
        "gpu": {"allocated": "Unknown", "utilization": "Unknown"}
    }
    
    return {
        "vms": vms_formatted,
        "global": global_data
    }
