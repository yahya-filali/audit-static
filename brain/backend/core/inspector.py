from typing import List, Dict, Any
from datetime import datetime

class Inspector:
    """Strategic rule engine that evaluates configuration data for risks and adherence to best practices."""
    
    def __init__(self, audit_data: Dict[str, Any], role: str = "midpoint"):
        self.data = audit_data or {}
        self.findings = []
        self.role = role

    def inspect_all(self) -> List[Dict]:
        """Run all inspection routines based on detected platform"""
        # 1. OS Lifecycle
        self._inspect_os_lifecycle()
        
        # 2. Security Baseline (Endpoint)
        self._inspect_security_baseline()
        
        # 3. Virtualization Hygiene
        self._inspect_virtualization()
        
        # 4. Network Device Management
        self._inspect_network_devices()
        
        return self.findings

    def _add_finding(self, severity: str, title: str, description: str, observed: str, impact: str, recommendation: str, category: str = "Configuration", references: List[Dict] = None):
        from core.advisory import StrategicAdvisory
        # For simple inspector findings, we create a basic structured finding
        advisory = StrategicAdvisory.get_structured_finding(
            observed=observed,
            impact=impact,
            remediation=recommendation,
            prevention="Enforce security baseline via configuration management (GPO/Ansible).",
            verification="Manual audit of system configuration.",
            references=references
        )
        self.findings.append({
            "severity": severity,
            "title": title,
            "description": description,
            "recommendation": f"{advisory.get('remediation')} | {advisory.get('prevention')}",
            "structured_recommendation": advisory,
            "category": category
        })

    def _inspect_os_lifecycle(self):
        """Check for EOL or near-EOL operating systems"""
        os_release = str(self.data.get("os_release", "") or "").lower()
        if not os_release: return

        eol_systems = {
            "windows 7": "January 2020",
            "windows 8": "January 2016",
            "windows xp": "April 2014",
            "server 2008": "January 2020",
            "ubuntu 16.04": "April 2021",
            "ubuntu 14.04": "April 2019",
            "debian 9": "June 2022",
            "centos 6": "November 2020"
        }

        for system, date in eol_systems.items():
            if system in os_release:
                self._add_finding(
                    severity="critical",
                    title=f"Legacy OS Detected: {os_release.upper()}",
                    description=f"This system is running an operating system that reached End-of-Life on {date}.",
                    observed=f"Running {os_release}. Security patches and vendor support ceased on {date}.",
                    impact="Unsupported OS versions are highly susceptible to unpatched exploits (e.g., EternalBlue). Compliance frameworks strictly forbid EOL infrastructure.",
                    recommendation="Decommission or upgrade the host immediately to a supported version.",
                    category="Lifecycle",
                    references=[
                        {"url": "https://endoflife.date/", "description": "End-of-life dates for varied software"},
                        {"url": "https://cisecurity.org/benchmark", "description": "CIS Benchmarks for OS Security"}
                    ]
                )

        # 2. Workstation vs Server/Midpoint Specifics
        if self.role == "endpoint":
            if "windows" in os_release and "pro" not in os_release and "enterprise" not in os_release:
                 self._add_finding(
                    severity="low",
                    title="Non-Enterprise OS Version",
                    description="This workstation is running a Home/Standard edition of Windows.",
                    observed="OS license does not support Enterprise security features (Guard, AppLocker).",
                    impact="Limited ability to enforce advanced security baselines via MDM/GPO.",
                    recommendation="Upgrade to Windows Pro or Enterprise for better management capabilities.",
                    category="Lifecycle"
                )

    def _inspect_security_baseline(self):
        """Evaluate Endpoint Security (AV, FW, Encryption)"""
        sec = self.data.get("security", {})
        if not sec: return

        # Antivirus (Windows specific from MPStatus)
        av = sec.get("antivirus")
        if av and "Disabled" in av:
            self._add_finding(
                severity="critical",
                title="Real-time Antivirus Protection Disabled",
                description="Endpoint protection is present but the real-time scanning engine is inactive.",
                observed="Microsoft Defender or integrated AV engine is present but reports 'Disabled' status.",
                impact="Malware and ransomware can execute and persist undetected on the endpoint.",
                recommendation="Verify group policy or local configuration to re-enable Microsoft Defender or active AV.",
                category="Endpoint",
                references=[
                    {"url": "https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/microsoft-defender-antivirus-windows", "description": "Microsoft Defender Antivirus Documentation"}
                ]
            )

        # Firewall
        fw = sec.get("firewall") or str(sec.get("firewall_profiles_active", ""))
        if fw == "Status: inactive" or fw == "0":
            self._add_finding(
                severity="high",
                title="Host Firewall Inactive",
                description="The system's local firewall (UFW/Windows Firewall) is not actively filtering traffic.",
                observed="Local firewall service is either disabled or configured in a permissive/inactive state.",
                impact="All services listening on this host are exposed to the local network without ingress filtering.",
                recommendation="Enable the host-based firewall and implement a least-privilege ingress policy.",
                category="Endpoint",
                references=[
                    {"url": "https://help.ubuntu.com/community/UFW", "description": "Uncomplicated Firewall (UFW) Documentation"},
                    {"url": "https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/", "description": "Windows Firewall Documentation"}
                ]
            )

        # Encryption
        enc = str(sec.get("encryption", "") or "").lower()
        if "none" in enc or "off" in enc:
             self._add_finding(
                severity="high",
                title="Storage Encryption Missing",
                description="The system partition does not appear to be encrypted (Bitlocker/LUKS missing).",
                observed="Volume encryption probes failed to detect an active Bitlocker or LUKS protection layer.",
                impact="Physical access or drive theft allows immediate access to sensitive system and user data.",
                recommendation="Enable full-disk encryption to protect data-at-rest.",
                category="Endpoint",
                references=[
                    {"url": "https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/", "description": "BitLocker Drive Encryption Overview"},
                    {"url": "https://gitlab.com/cryptsetup/cryptsetup", "description": "LUKS/Cryptsetup Documentation"}
                ]
            )

    def _inspect_virtualization(self):
        """Check for VM Tools and hypervisor hygiene"""
        # Endpoints (Laptops/PCs) rarely need virtualization integration checks
        if self.role == "endpoint": return

        caps = self.data.get("capabilities", {})
        vm_tools = caps.get("vm_tools", "None")
        
        if vm_tools == "None" and "virtual" in self.data.get("os_release", "").lower():
                self._add_finding(
                    severity="medium",
                    title="Guest Integration Tools Missing",
                    description="This virtual machine is running without guest integration tools (VMware Tools / QEMU-GA).",
                    observed="Missing guest communication agent (open-vm-tools or qemu-guest-agent).",
                    impact="Degraded hardware performance and lack of backup/snapshot consistency (no VSS/fsfreeze).",
                    recommendation="Install the appropriate guest integration package for optimized resource management.",
                    category="Virtualization",
                    references=[
                        {"url": "https://kb.vmware.com/s/article/1014294", "description": "Installing VMware Tools"},
                        {"url": "https://wiki.debian.org/qemu-guest-agent", "description": "QEMU Guest Agent Wiki"}
                    ]
                )

    @staticmethod
    def inspect_vcenter(infra_data: Dict) -> List[Dict]:
        """Specialized inspection for vCenter/Hypervisor wide data"""
        findings = []
        from core.advisory import StrategicAdvisory
        
        # Cluster Inspection
        for cluster in infra_data.get("clusters", []):
            if cluster.get("ha_status") == "Disabled":
                advisory = StrategicAdvisory.get_structured_finding(
                    observed="vSphere HA is explicitly configured as Disabled.",
                    impact="Critical lack of failover capacity. Host failure results in immediate service loss.",
                    remediation="Enable HA in Cluster settings and configure admission control.",
                    prevention="Standardize HA configuration across the infrastructure fabric.",
                    verification="Check vCenter cluster settings for HA state."
                )
                findings.append({
                    "severity": "high",
                    "title": f"High Availability Disabled on Cluster: {cluster['name']}",
                    "description": "vSphere HA is not enabled. A host failure will result in permanent VM downtime.",
                    "recommendation": f"{advisory.get('remediation')} | {advisory.get('prevention')}",
                    "structured_recommendation": advisory,
                    "category": "Hypervisor"
                })
            
            stats = cluster.get("resource_stats", {})
            if stats.get("overcommitment_ratio", 0) > 0.9:
                advisory = StrategicAdvisory.get_structured_finding(
                    observed=f"Memory usage hit {int(stats['overcommitment_ratio']*100)}%",
                    impact="High risk of kernel swap or OOM kills during a host failure event.",
                    remediation="Add more physical nodes to the cluster or rebalance VM workloads.",
                    prevention="Implement resource quotas and monitoring alerts for overcommitment.",
                    verification="Review cluster memory utilization in vSphere Performance charts."
                )
                findings.append({
                    "severity": "medium",
                    "title": f"High Memory Overcommitment: {cluster['name']}",
                    "description": f"Cluster memory usage is at {int(stats['overcommitment_ratio']*100)}%. This leaves little room for failover.",
                    "recommendation": f"{advisory.get('remediation')} | {advisory.get('prevention')}",
                    "structured_recommendation": advisory,
                    "category": "Hypervisor"
                })

        # VM Inspection (Snapshots)
        for vm in infra_data.get("vms", []):
            if vm.get("stale_snapshots_count", 0) > 0:
                advisory = StrategicAdvisory.get_structured_finding(
                    observed=f"Found {vm['stale_snapshots_count']} snapshots older than one week.",
                    impact="Degraded VM I/O performance and increased disk latency.",
                    remediation="Consolidate or delete snapshots immediately.",
                    prevention="Implement a automated snapshot rotation policy (max 3 days).",
                    verification="Review the snapshot manager for the affected VM."
                )
                findings.append({
                    "severity": "medium",
                    "title": f"Stale Snapshots Detected on {vm['name']}",
                    "description": f"Detected {vm['stale_snapshots_count']} snapshots older than 7 days. Stale snapshots degrade performance and complicate backup chains.",
                    "recommendation": f"{advisory.get('remediation')} | {advisory.get('prevention')}",
                    "structured_recommendation": advisory,
                    "category": "Storage"
                })

        return findings

    def _inspect_network_devices(self):
        """Evaluate network device exposure (Telnet, HTTP)"""
        # Client devices (endpoints) shouldn't listen on these anyway, 
        # but if they do, the recommendations should be different.
        
        sockets = self.data.get("sockets", [])
        ext_ports = [int(p) for p in sockets if str(p).isdigit()]
        
        if 23 in ext_ports:
            self._add_finding(
                severity="critical",
                title="Telnet Management Enabled",
                description="Telnet (Port 23) is active. This protocol transmits credentials in plain text.",
                observed="Device is listening for management traffic on unencrypted Port 23.",
                impact="Credentials can be sniffed by any observer on the path. Total administrative compromise is likely.",
                recommendation="Disable Telnet and enforce SSH (Port 22)" if self.role == "midpoint" else "Disable Telnet service/feature via Windows Features/Systemctl.",
                category="Network",
                references=[
                    {"url": "https://tools.ietf.org/html/rfc854", "description": "RFC 854: Telnet Protocol Specification"},
                    {"url": "https://www.cisa.gov/news-events/alerts/2017/06/08/insecure-remote-access-protocols-and-services", "description": "CISA: Insecure Remote Access Protocols"}
                ]
            )
        
        if 80 in ext_ports and "httpd" in str(self.data.get("expert", {}).get("active_services", "")):
            self._add_finding(
                severity="high",
                title="Unencrypted HTTP Management",
                description="The device management interface is accessible via unencrypted HTTP.",
                observed="Web UI is served over insecure Port 80.",
                impact="Session cookies and administrator credentials are sent in cleartext.",
                recommendation="Disable HTTP (Port 80) and enforce HTTPS (Port 443) for management access.",
                category="Network",
                references=[
                    {"url": "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html", "description": "OWASP: Transport Layer Protection Cheat Sheet"}
                ]
            )
