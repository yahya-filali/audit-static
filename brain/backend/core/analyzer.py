from sqlmodel import Session, select
from models.db import ScanResult, Agent, ScanJob, Credential
from typing import List, Dict, Optional
from datetime import timedelta
from core.time_utils import utc_now
from core.inspector import Inspector
from core.compliance import ComplianceEngine
from models.db import Integration


class Analyzer:
    def __init__(self, session: Session):
        self.session = session

    def analyze_security(self, scan_id: Optional[str] = None) -> List[Dict]:
        """
        Analyzes the discovered ports and services for security risks.
        If scan_id is provided, only analyzes hosts from that specific scan.
        """
        issues = []
        
        if scan_id:
            # Filter results by specific scan job ID
            results = self.session.exec(
                select(ScanResult)
                .join(ScanJob)
                .where(ScanJob.scan_id == scan_id)
            ).all()
        else:
            # Get latest state for each IP (Current methodology)
            all_results = self.session.exec(
                select(ScanResult).order_by(ScanResult.scan_time.desc())
            ).all()
            
            # Deduplicate by IP to get the latest result for each
            unique_hosts = {}
            for r in all_results:
                if r.ip_address not in unique_hosts:
                    unique_hosts[r.ip_address] = r
            results = list(unique_hosts.values())
        
        # Define dangerous ports with detailed information
        dangerous_ports = {
            21: {
                "name": "FTP",
                "description": "Unencrypted file transfer protocol",
                "severity": "high",
                "recommendation": "Replace with SFTP (port 22) or FTPS (port 990)"
            },
            23: {
                "name": "Telnet",
                "description": "Unencrypted remote shell access",
                "severity": "critical",
                "recommendation": "Replace with SSH (port 22) immediately"
            },
            3389: {
                "name": "RDP",
                "description": "Remote Desktop Protocol - common attack vector",
                "severity": "high",
                "recommendation": "Use VPN or restrict access to specific IPs. Enable NLA."
            },
            5900: {
                "name": "VNC",
                "description": "Virtual Network Computing - remote access",
                "severity": "high",
                "recommendation": "Use SSH tunneling or VPN. Enable authentication."
            },
            445: {
                "name": "SMB",
                "description": "Windows file sharing - vulnerable to ransomware",
                "severity": "high",
                "recommendation": "Restrict to internal network only. Keep systems patched."
            },
            1433: {
                "name": "MSSQL",
                "description": "Microsoft SQL Server - database exposure",
                "severity": "critical",
                "recommendation": "Never expose to internet. Use firewall rules and VPN."
            },
            3306: {
                "name": "MySQL",
                "description": "MySQL database - should not be public",
                "severity": "critical",
                "recommendation": "Bind to localhost or private network only."
            },
            5432: {
                "name": "PostgreSQL",
                "description": "PostgreSQL database exposure",
                "severity": "critical",
                "recommendation": "Restrict to application servers only."
            }
        }
        # Pre-fetch agents, credentials, and integrations for name resolution
        agents = {a.ip_address: a.hostname for a in self.session.exec(select(Agent)).all()}
        integrations = self.session.exec(select(Integration)).all()
        creds_list = self.session.exec(select(Credential)).all()
        
        # Build VM name map from integrations
        vm_names = {}
        for integration in integrations:
            if integration.infra_data and "vms" in integration.infra_data:
                for vm in integration.infra_data["vms"]:
                    if vm.get("ip_address"):
                        vm_names[vm["ip_address"]] = vm.get("name")
        
        for host in results:
            # High-Quality Data Retrieval
            data = host.audit_data
            if not data:
                # Attempt to find historical or agent data for this IP
                agent_match = self.session.exec(select(Agent).where(Agent.ip_address == host.ip_address)).first()
                if agent_match and agent_match.system_info:
                    data = agent_match.system_info
            
            # Resolve display name Priority:
            # 1. Verified Audit Hostname (The name exactly as reported by the OS itself)
            # 2. vCenter/Cloud VM Name (The administrator-assigned friendly name)
            # 3. Agent-Reported Hostname
            # 4. Vault/Credential Name (If manually named in the vault)
            # 5. Scan/DNS Hostname (Network-layer guess)
            # 6. IP Address
            
            display_name = None
            if data and data.get("hostname") and data["hostname"] not in ["Unknown", "localhost"]:
                display_name = data["hostname"]
            
            if not display_name:
                display_name = vm_names.get(host.ip_address)
            
            if not display_name:
                display_name = agents.get(host.ip_address)
                
            if not display_name:
                for c in creds_list:
                    if c.target_scope and host.ip_address in c.target_scope:
                        # Only use cred name if it looks like a specific device name (usually has a hyphen or short)
                        # but for now, we'll keep it as a fallback
                        display_name = c.name
                        break
            
            display_name = display_name or host.hostname or host.ip_address
            
            # Detect device role (Endpoint vs Midpoint/Infrastructure)
            role = self._detect_device_role(data, host.os_info)
            
            # 1. Port analysis
            from core.vulnerability_engine import VulnerabilityEngine
            v_engine = VulnerabilityEngine()
            
            for port in host.ports:
                # Basic dangerous port check
                if port.port_number in dangerous_ports:
                    port_info = dangerous_ports[port.port_number]
                    sev = port_info["severity"] if port.state == "open" else "medium"
                    
                    from core.advisory import StrategicAdvisory
                    advisory = StrategicAdvisory.get_port_advisory(
                        port=port.port_number,
                        name=port_info["name"],
                        severity=sev
                    )
                    
                    issues.append({
                        "severity": sev,
                        "host": host.ip_address,
                        "hostname": display_name,
                        "title": f"Dangerous Port Open: {port.port_number} ({port_info['name']})",
                        "description": f"IMPACT: {advisory.get('impact', 'Sensitive protocol exposure.')}",
                        "recommendation": f"{advisory.get('remediation')} | {advisory.get('prevention')}",
                        "structured_recommendation": advisory,
                        "port": port.port_number,
                        "service": port_info["name"],
                        "os_info": host.os_info
                    })
                
                # CVE Matching
                if port.service_name:
                    cve_matches = v_engine.match_vulnerabilities(
                        port.service_name, 
                        port.version or "", 
                        host.os_info or ""
                    )
                    for cve in cve_matches:
                        issues.append({
                            **cve,
                            "host": host.ip_address,
                            "hostname": display_name,
                            "port": port.port_number,
                            "service": port.service_name,
                            "os_info": host.os_info
                        })
            
            # 2. Deep Audit Data Analysis (Authenticated Findings)
            # If current host record has no audit data, try to find it from an active Agent or Integration
            data = host.audit_data
            
            # --- NEW: Merge Agent Heartbeat Data ---
            if not data:
                # Find agent by IP
                agent = self.session.exec(
                    select(Agent).where(Agent.ip_address == host.ip_address)
                ).first()
                if agent and agent.system_info:
                    data = agent.system_info
                    # Tag it so we know it came from an agent heartbeat
                    if "security" not in data: data["security"] = {}
                    data["security"]["source"] = f"Agent {agent.hostname}"

            # --- NEW: Merge vSphere Integration Data ---
            if not data:
                integrations = self.session.exec(select(Integration)).all()
                for integration in integrations:
                    if integration.infra_data and "vms" in integration.infra_data:
                        for vm in integration.infra_data["vms"]:
                            if vm.get("ip_address") == host.ip_address:
                                data = {
                                    "os_release": vm.get("os", "Unknown VM"),
                                    "capabilities": {"vm_tools": vm.get("tools_status")},
                                    "security": {"source": f"vCenter: {integration.name}"},
                                    "virtualization": True,
                                    "vm_name": vm.get("name")
                                }
                                break
                    if data: break

            if not data:
                # Fallback: find the most recent scan result with audit data for this host
                latest_with_audit = self.session.exec(
                    select(ScanResult)
                    .where(ScanResult.ip_address == host.ip_address)
                    .where(ScanResult.audit_data != None)
                    .order_by(ScanResult.scan_time.desc())
                ).first()
                if latest_with_audit:
                    data = latest_with_audit.audit_data

            if data:
                # A. Internal Port Analysis (Hidden from Network Scan)
                internal_ports = data.get("sockets", [])
                external_ports = [p.port_number for p in host.ports]
                
                from core.advisory import StrategicAdvisory
                for port_num in internal_ports:
                    try:
                        p_int = int(port_num)
                        # If a dangerous port is listening internally but NOT open externally
                        if p_int in dangerous_ports and p_int not in external_ports:
                            port_info = dangerous_ports[p_int]
                            advisory = StrategicAdvisory.get_port_advisory(
                                port=p_int,
                                name=port_info["name"],
                                severity="medium"
                            )
                            issues.append({
                                "severity": "medium",
                                "host": host.ip_address,
                                "hostname": display_name,
                                "title": f"Hidden Service Detected: {port_info['name']} (Port {p_int})",
                                "description": f"Internal SSH audit found {port_info['name']} listening internally. While blocked by an external firewall, it remains a high-risk vector for lateral movement.",
                                "recommendation": f"{advisory.get('remediation')} | {advisory.get('prevention')}",
                                "structured_recommendation": advisory,
                                "port": p_int,
                                "service": port_info["name"],
                                "os_info": host.os_info
                            })
                    except: continue

                # B. Resource Exhaustion & Stability
                load_avg = str(data.get("load_avg", "0 0 0") or "0 0 0").split()
                try:
                    if load_avg and float(load_avg[0]) > 2.0:
                        issues.append({
                            "severity": "medium",
                            "host": host.ip_address,
                            "hostname": display_name,
                            "title": "High System Load Detected",
                            "description": f"Current 1-min load average is {load_avg[0]}. Sustained high load may impact reliability.",
                            "recommendation": "Identify resource-intensive processes and optimize or scale compute resources.",
                            "port": "System",
                            "service": "Kernel",
                            "os_info": host.os_info
                        })
                except (ValueError, IndexError):
                    pass
                
                disk_root = data.get("hardware", {}).get("disk_root", "")
                if disk_root and "%" in disk_root:
                    try:
                        usage_pct = int(disk_root.split()[-1].replace("%", ""))
                        if usage_pct > 85:
                            issues.append({
                                "severity": "high",
                                "host": host.ip_address,
                                "hostname": display_name,
                                "title": "Critical Disk Space Pressure",
                                "description": f"Root partition is {usage_pct}% full. Disk exhaustion can prevent logging.",
                                "recommendation": "Perform immediate cleanup of temp files/logs or expand the underlying storage volume.",
                                "port": "Disk",
                                "service": "Storage",
                                "os_info": host.os_info
                            })
                    except: pass

                # C. Identity & Maintenance
                users = data.get("system_users", [])
                if len(users) > 15:
                    issues.append({
                        "severity": "medium",
                        "host": host.ip_address,
                        "hostname": display_name,
                        "title": "Excessive Local Identity Surface",
                        "description": f"Host contains {len(users)} local user accounts.",
                        "recommendation": "Conduct a baseline user audit and purge inactive or obsolete accounts.",
                        "port": "Auth",
                        "service": "OS",
                        "os_info": host.os_info
                    })

                inspector = Inspector(data, role=role)
                inspector_findings = inspector.inspect_all()
                for finding in inspector_findings:
                    issues.append({
                        "severity": finding["severity"],
                        "host": host.ip_address,
                        "hostname": display_name,
                        "title": finding["title"],
                        "description": finding["description"],
                        "recommendation": finding.get("recommendation", ""),
                        "structured_recommendation": finding.get("structured_recommendation"),
                        "port": "Config",
                        "service": finding.get("category", "Security"),
                        "os_info": host.os_info
                    })

        # E. COMPLIANCE ENRICHMENT
        c_engine = ComplianceEngine()
        for issue in issues:
            issue["compliance"] = c_engine.map_issue(issue.get("title", ""))
            issue["compliance_labels"] = c_engine.get_control_labels(issue.get("title", ""))

        # F. REMEDIATION ENRICHMENT (Attach fix commands)
        from core.remediation import RemediationEngine
        remediator = RemediationEngine()
        for issue in issues:
            # 1. Advanced Classification
            title_l = issue.get("title", "").lower()
            service_l = issue.get("service", "").lower()
            port = issue.get("port")
            
            # Categories: Network, OS, App, Cloud, IAM
            category = "Network" 
            if any(kw in title_l or kw in service_l for kw in ["kernel", "linux", "windows", "os", "system"]):
                category = "OS"
            elif any(kw in title_l or kw in service_l for kw in ["cloud", "aws", "azure", "gcp", "s3", "blob", "vcenter"]):
                category = "Cloud"
            elif any(kw in title_l or kw in service_l for kw in ["auth", "user", "identity", "iam", "active directory", "ldap"]):
                category = "IAM"
            elif any(kw in title_l or kw in service_l for kw in ["http", "html", "nginx", "apache", "iis", "web", "api", "sql", "db"]):
                category = "App"

            issue["category"] = category

            # 2. Context Detection
            ip = issue.get("host", "0.0.0.0")
            # Zone detection
            zone = "Internal"
            if ip.startswith(("10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.3")):
                zone = "Internal"
            elif ip == "127.0.0.1" or ip == "::1":
                zone = "Management"
            else:
                zone = "External"
            
            # Criticality detection (Asset importance)
            criticality = "Medium"
            if category == "Cloud" or category == "IAM":
                criticality = "High"
            elif category == "App" and any(kw in service_l for kw in ["sql", "db", "prod"]):
                criticality = "High"
            elif zone == "External":
                criticality = "High"
            
            issue["context"] = {
                "zone": zone,
                "criticality": criticality
            }

            # 3. Structured Advisory Generation
            from core.advisory import StrategicAdvisory
            if "cve" in title_l:
                enriched = StrategicAdvisory.get_default_vulnerability_advisory(
                    cve_id=issue.get("cve_id", "Unknown"),
                    product=issue.get("service", "Unknown"),
                    severity=issue.get("severity", "medium"),
                    category=category,
                    epss_score=issue.get("epss_score", 0.0),
                    in_kev=issue.get("in_kev", False),
                    zone=zone,
                    criticality=criticality,
                    references=issue.get("references"),
                    role=issue.get("role", "midpoint")
                )
            else:
                # Generic findings (ports, config)
                enriched = StrategicAdvisory.get_port_advisory(
                    port=port if isinstance(port, int) else 0,
                    name=issue.get("service", "Unknown"),
                    severity=issue.get("severity", "medium"),
                    zone=zone,
                    criticality=criticality,
                    category=category
                )
            
            # Modern UI expects a structured recommendation object
            issue["structured_recommendation"] = enriched
            
            # Legacy string recommendation for backward compatibility (CSV/PDF)
            issue["recommendation"] = f"{enriched.get('remediation')} | {enriched.get('prevention')}"

            # 4. Remediation Terminal (Commands + Verification)
            fix_data = remediator.generate_fix(issue, issue.get("os_info", ""))
            if fix_data:
                issue["fix_command"] = fix_data.get("command")
                issue["verification_command"] = fix_data.get("verification")
        
        return issues

    def analyze_infrastructure(self) -> List[Dict]:
        """
        Analyze infrastructure architecture for improvements and best practices.
        Returns list of recommendations.
        """
        recommendations = []
        
        # Get all scan results and agents
        scan_results = self.session.exec(select(ScanResult)).all()
        agents = self.session.exec(select(Agent)).all()
        
        # Analyze network segmentation
        if scan_results:
            networks = self._analyze_network_segmentation(scan_results)
            if isinstance(networks, dict) and networks.get("recommendation"):
                recommendations.append(networks)
        
        # Analyze agent health
        if agents:
            agent_health = self._analyze_agent_health(agents)
            recommendations.extend(agent_health)
        
        # Analyze redundancy
        redundancy_check = self._analyze_redundancy(scan_results)
        if redundancy_check:
            recommendations.append(redundancy_check)
        
        # Check for outdated systems (both from agents and scan results)
        os_recommendations = self._check_os_versions(agents, scan_results)
        recommendations.extend(os_recommendations)
        
        # Check for mobile device density
        mobile_count = sum(1 for r in scan_results if 'android' in (r.os_info or '').lower() or 'ios' in (r.os_info or '').lower())
        if mobile_count > 5 and len(scan_results) > 0 and (mobile_count / len(scan_results)) > 0.3:
            recommendations.append({
                "severity": "low",
                "category": "Asset Management",
                "title": "High Mobile Device Density",
                "description": f"Detected {mobile_count} mobile devices ({(mobile_count/len(scan_results))*100:.1f}% of assets).",
                "recommendation": "Ensure mobile devices are managed via MDM and isolated from core server VLANs."
            })
        
        # Hypervisor Level Inspection
        integrations = self.session.exec(select(Integration)).all()
        for integration in integrations:
            if integration.infra_data:
                v_findings = Inspector.inspect_vcenter(integration.infra_data)
                for f in v_findings:
                    recommendations.append(f)
        
        # Add compliance mapping to infrastructure findings
        c_engine = ComplianceEngine()
        for rec in recommendations:
            rec["compliance"] = c_engine.map_issue(rec.get("title", ""))
            rec["compliance_labels"] = c_engine.get_control_labels(rec.get("title", ""))
        
        return recommendations

    def _detect_device_role(self, data: Optional[Dict], os_info: Optional[str]) -> str:
        """
        Classifies a device as 'endpoint' (workstation/client) or 'midpoint' (server/infrastructure).
        """
        os_str = str(os_info or "").lower()
        if not os_str and data:
            os_str = str(data.get("os_release", "")).lower()
        
        # 1. Obvious Endpoints
        endpoint_keywords = [
            r"windows 10", r"windows 11", r"windows 8", r"windows 7", r"windows xp", r"windows home", r"windows pro",
            r"android", r"\bios\b", r"iphone", r"ipad", r"\bmacos\b", r"os x"
        ]
        infra_keywords = [
            "server", "esxi", "vcenter", "fortinet", "cisco", "mikrotik", "tplink", "watchguard",
            "aruba", "juniper", "nokia", "router", "switch", "firewall", "proxmox", "unix", "bsd"
        ]
        if any(kw in os_str for kw in infra_keywords):
            return "midpoint"
            
        # 2. Obvious Endpoints
        endpoint_keywords = [
            r"windows 10", r"windows 11", r"windows 8", r"windows 7", r"windows xp", r"windows home", r"windows pro",
            r"android", r"\bios\b", r"iphone", r"ipad", r"\bmacos\b", r"os x"
        ]
        import re
        is_endpoint = any(re.search(kw, os_str) for kw in endpoint_keywords) or ("windows" in os_str and "server" not in os_str)
        
        if is_endpoint:
            return "endpoint"
        
        # 3. Heuristics from metadata
        if data:
            if data.get("virtualization") and data.get("vm_name"):
                 # Most VMs in these environments are servers/infrastructure
                 return "midpoint"
            
        # Default to midpoint for security-conservative analysis
        return "midpoint"

    def _analyze_network_segmentation(self, results: List[ScanResult]) -> Dict:
        """Check if network is properly segmented"""
        unique_networks = set()
        for result in results:
            network = '.'.join(result.ip_address.split('.')[:3])
            unique_networks.add(network)
        
        if len(unique_networks) == 1:
            return {
                "severity": "medium",
                "category": "Network Architecture",
                "title": "Single Network Segment Detected",
                "description": f"All hosts are on the same network segment ({list(unique_networks)[0]}.0/24). This lacks network segregation.",
                "recommendation": "Implement network segmentation using VLANs: separate servers, workstations, DMZ, and management networks."
            }
        return {}

    def _analyze_agent_health(self, agents: List[Agent]) -> List[Dict]:
        """Check agent health and offline status"""
        issues = []
        offline_threshold = utc_now() - timedelta(minutes=10)
        
        offline_count = sum(1 for agent in agents if agent.last_heartbeat < offline_threshold)
        
        if offline_count > 0:
            issues.append({
                "severity": "medium",
                "category": "Agent Health",
                "title": f"{offline_count} Agent(s) Offline",
                "description": f"{offline_count} out of {len(agents)} agents have not reported in the last 10 minutes.",
                "recommendation": "Investigate offline agents. Check network connectivity and agent service status."
            })
        
        return issues

    def _analyze_redundancy(self, results: List[ScanResult]) -> Dict:
        """Check for single points of failure"""
        # Count hosts with web services (80, 443)
        web_hosts = []
        for result in results:
            port_numbers = [p.port_number for p in result.ports]
            if 80 in port_numbers or 443 in port_numbers:
                web_hosts.append(result.ip_address)
        
        if len(web_hosts) == 1:
            return {
                "severity": "medium",
                "category": "High Availability",
                "title": "Single Web Server Detected",
                "description": "Only one web server found. This creates a single point of failure.",
                "recommendation": "Implement load balancing with at least 2 web servers for redundancy and high availability."
            }
        return {}

    def _check_os_versions(self, agents: List[Agent], scan_results: List[ScanResult]) -> List[Dict]:
        """Check for outdated or EOL operating systems"""
        issues = []
        eol_systems = {
            "Windows XP": "2014-04-08",
            "Windows 7": "2020-01-14",
            "Windows 8": "2016-01-12",
            "Windows Server 2008": "2020-01-14",
            "Ubuntu 16.04": "2021-04-30",
            "Ubuntu 14.04": "2019-04-30",
            "CentOS 6": "2020-11-30",
            "Android 5": "2018",
            "Android 6": "2019"
        }
        
        # Check Agents
        for agent in agents:
            os_info = f"{agent.os} {agent.os_release}"
            for eol_os, eol_date in eol_systems.items():
                if eol_os.lower() in os_info.lower():
                    issues.append({
                        "severity": "critical",
                        "category": "Operating System",
                        "title": f"End-of-Life OS Detected: {eol_os}",
                        "description": f"Agent {agent.hostname} ({agent.ip_address}) is running {eol_os}, EOL since {eol_date}.",
                        "recommendation": f"Upgrade node immediately."
                    })
        
        # Check Scan Results (unmanaged assets)
        for res in scan_results:
            if not res.os_info: continue
            for eol_os, eol_date in eol_systems.items():
                if eol_os.lower() in res.os_info.lower():
                    issues.append({
                        "severity": "high",
                        "category": "Operating System",
                        "title": f"Legacy OS on Network: {eol_os}",
                        "description": f"Discovered host {res.ip_address} ({res.hostname}) runs {eol_os}.",
                        "recommendation": "Legacy systems should be isolated and upgraded."
                    })
        
        return issues

    def get_risk_score(self, issues: List[Dict]) -> Dict:
        """Calculate overall risk score based on issues"""
        severity_weights = {
            "critical": 10,
            "high": 5,
            "medium": 2,
            "low": 1
        }
        
        total_score = sum(severity_weights.get(issue.get("severity", "low"), 1) for issue in issues)
        critical_count = sum(1 for issue in issues if issue.get("severity") == "critical")
        high_count = sum(1 for issue in issues if issue.get("severity") == "high")
        
        # Determine risk level
        if total_score > 50 or critical_count > 3:
            risk_level = "CRITICAL"
        elif total_score > 25 or high_count > 5:
            risk_level = "HIGH"
        elif total_score > 10:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"
        
        return {
            "risk_level": risk_level,
            "risk_score": total_score,
            "total_issues": len(issues),
            "critical_issues": critical_count,
            "high_issues": high_count,
            "medium_issues": sum(1 for issue in issues if issue.get("severity") == "medium"),
            "low_issues": sum(1 for issue in issues if issue.get("severity") == "low")
        }
