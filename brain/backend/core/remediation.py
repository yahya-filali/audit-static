import re
from typing import List, Dict, Optional

class RemediationEngine:
    """
    Dynamic remediation engine that generates actionable fix commands.
    Transitioned from static mapping to context-aware logic.
    """
    
    # Mapping service identifiers to package names/service names across OSes
    SERVICE_MAP = {
        "openssh": {"linux": "openssh-server", "pkg": "ssh", "service": "ssh"},
        "ssh": {"linux": "openssh-server", "pkg": "ssh", "service": "ssh"},
        "apache": {"linux": "apache2", "service": "apache2", "windows": "Apache2.4"},
        "httpd": {"linux": "apache2", "service": "apache2"},
        "nginx": {"linux": "nginx", "service": "nginx"},
        "mysql": {"linux": "mysql-server", "service": "mysql"},
        "postgresql": {"linux": "postgresql", "service": "postgresql"},
        "samba": {"linux": "samba", "service": "smbd"},
        "smb": {"windows": "LanmanServer", "feature": "SMB1Protocol"},
        "telnet": {"linux": "telnetd", "windows": "TelnetClient"},
        "rdp": {"windows": "TermService"}
    }

    # Quick fix commands indexed by port number.
    # All Windows commands use:
    #   - 0/1 instead of $false/$true (avoids string expansion inside powershell -Command "...")
    #   - Start-Process for firewall rules that require elevation
    PORT_QUICKFIX = {
        # --- Harden in Place ---
        445: {
            "windows": (
                # SMB settings work in a normal shell; firewall needs elevation
                "powershell -Command \""
                "Set-SmbServerConfiguration -EnableSMB1Protocol 0 -Force; "
                "Set-SmbServerConfiguration -RequireSecuritySignature 1 -Force; "
                "Write-Host 'SMBv1 disabled and SMB Signing enforced.'; "
                "Start-Process powershell -Verb RunAs -ArgumentList '-Command New-NetFirewallRule -DisplayName BlockSMBExt -Direction Inbound -Protocol TCP -LocalPort 445 -RemoteAddress LocalSubnet -Action Allow'; "
                "Write-Host 'Firewall rule queued (requires UAC approval).'\""
            ),
            "linux": "grep -qi 'min protocol' /etc/samba/smb.conf && sed -i 's/.*min protocol.*/\\tmin protocol = SMB2/' /etc/samba/smb.conf || echo '\\tmin protocol = SMB2' >> /etc/samba/smb.conf && sudo systemctl restart smbd && echo 'SMBv1 disabled.'"
        },
        3389: {
            "windows": (
                "powershell -Command \""
                "Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication -Value 1; "
                "Write-Host 'NLA (Network Level Authentication) enabled.'; "
                "Start-Process powershell -Verb RunAs -ArgumentList '-Command New-NetFirewallRule -DisplayName RestrictRDP -Direction Inbound -Protocol TCP -LocalPort 3389 -RemoteAddress LocalSubnet -Action Allow'; "
                "Write-Host 'Firewall rule queued — approve UAC prompt.'\""
            ),
            "linux": "echo 'Review /etc/xrdp/xrdp.ini and set address= to the VPN interface IP to restrict RDP access.'"
        },
        139: {
            "windows": (
                # Disable NetBIOS via registry — no $variables needed, no elevation required
                "powershell -Command \""
                "Get-ChildItem 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces' | "
                "ForEach-Object { Set-ItemProperty -Path $_.PSPath -Name NetbiosOptions -Value 2 }; "
                "Write-Host 'NetBIOS disabled on all interfaces.'\""
            ),
            "linux": "sudo systemctl disable nmb 2>/dev/null; sudo systemctl stop nmb 2>/dev/null; echo 'NetBIOS/NMB disabled.'"
        },
        1433: {
            "windows": (
                "powershell -Command \""
                "Start-Process powershell -Verb RunAs -ArgumentList '-Command New-NetFirewallRule -DisplayName BlockMSSQL -Direction Inbound -Protocol TCP -LocalPort 1433 -Action Block'; "
                "Write-Host 'MSSQL block rule queued. Approve UAC, then add a separate allow rule for your app server IP.'\""
            ),
            "linux": "sudo ufw deny 1433 && sudo ufw allow from APP_SERVER_IP to any port 1433 && echo 'MSSQL restricted. Replace APP_SERVER_IP.'"
        },
        3306: {
            "linux": "sudo sed -i 's/^bind-address.*/bind-address = 127.0.0.1/' /etc/mysql/mysql.conf.d/mysqld.cnf && sudo systemctl restart mysql && echo 'MySQL bound to localhost only.'",
            "windows": (
                "powershell -Command \""
                "Start-Process powershell -Verb RunAs -ArgumentList '-Command New-NetFirewallRule -DisplayName BlockMySQL -Direction Inbound -Protocol TCP -LocalPort 3306 -Action Block'; "
                "Write-Host 'MySQL block rule queued. Approve UAC prompt.'\""
            )
        },
        25: {
            "linux": "postconf -e 'smtpd_recipient_restrictions = permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination' && sudo systemctl restart postfix && echo 'Open relay disabled.'",
            "windows": (
                "powershell -Command \""
                "Start-Process powershell -Verb RunAs -ArgumentList '-Command New-NetFirewallRule -DisplayName BlockSMTPOut -Direction Outbound -Protocol TCP -RemotePort 25 -Action Block'; "
                "Write-Host 'Outbound SMTP block queued. Approve UAC prompt.'\""
            )
        },
        # --- Decommission ---
        23: {
            "linux": "sudo systemctl stop telnet 2>/dev/null; sudo systemctl disable telnet 2>/dev/null; sudo systemctl mask telnet 2>/dev/null; sudo ufw deny 23; echo 'Telnet stopped and port 23 blocked.'",
            "windows": (
                "powershell -Command \""
                "Disable-WindowsOptionalFeature -Online -FeatureName TelnetClient -NoRestart; "
                "Start-Process powershell -Verb RunAs -ArgumentList '-Command New-NetFirewallRule -DisplayName BlockTelnet -Direction Inbound -Protocol TCP -LocalPort 23 -Action Block'; "
                "Write-Host 'Telnet disabled. Approve UAC to apply firewall block.'\""
            )
        },
        21: {
            "linux": "sudo systemctl stop vsftpd 2>/dev/null; sudo systemctl disable vsftpd 2>/dev/null; sudo systemctl mask vsftpd 2>/dev/null; sudo ufw deny 21; echo 'FTP stopped and port 21 blocked.'",
            "windows": (
                "powershell -Command \""
                "Start-Process powershell -Verb RunAs -ArgumentList '-Command Remove-WindowsFeature Web-Ftp-Server -ErrorAction SilentlyContinue; New-NetFirewallRule -DisplayName BlockFTP -Direction Inbound -Protocol TCP -LocalPort 21 -Action Block'; "
                "Write-Host 'FTP removal and block queued. Approve UAC prompt.'\""
            )
        },
        161: {
            "linux": "sudo systemctl stop snmpd 2>/dev/null; sudo systemctl disable snmpd 2>/dev/null; sudo ufw deny 161/udp; echo 'SNMP stopped and UDP 161 blocked.'",
            "windows": (
                "powershell -Command \""
                "Stop-Service SNMP -ErrorAction SilentlyContinue; "
                "Set-Service SNMP -StartupType Disabled -ErrorAction SilentlyContinue; "
                "Start-Process powershell -Verb RunAs -ArgumentList '-Command New-NetFirewallRule -DisplayName BlockSNMP -Direction Inbound -Protocol UDP -LocalPort 161 -Action Block'; "
                "Write-Host 'SNMP stopped. Approve UAC to apply firewall block.'\""
            )
        },
        5900: {
            "linux": "sudo systemctl stop vncserver 2>/dev/null; sudo systemctl disable vncserver 2>/dev/null; sudo ufw deny 5900; echo 'VNC stopped and port 5900 blocked.'",
            "windows": (
                "powershell -Command \""
                "Start-Process powershell -Verb RunAs -ArgumentList '-Command New-NetFirewallRule -DisplayName BlockVNC -Direction Inbound -Protocol TCP -LocalPort 5900 -Action Block'; "
                "Write-Host 'VNC block queued. Approve UAC prompt.'\""
            )
        },
    }

    def generate_fix(self, finding: Dict, os_info: str = "") -> Optional[Dict[str, str]]:
        """
        Produce a dynamic, robust fix command and verification check.
        Returns a dictionary: {"command": "...", "verification": "..."}
        """
        title = finding.get("title", "").lower()
        service = finding.get("service", "").lower()
        port = finding.get("port")
        os_key = "windows" if "windows" in str(os_info or "").lower() else "linux"

        # 1. Port-specific quick fix (highest priority)
        if port and port in self.PORT_QUICKFIX:
            port_fixes = self.PORT_QUICKFIX[port]
            cmd = port_fixes.get(os_key) or port_fixes.get("linux") or port_fixes.get("windows")
            
            # Simple generic verification for ports
            verify = f"Verify Port {port} state via external scan or local 'netstat -tuln' check."
            if os_key == "linux":
                verify = f"sudo netstat -tuln | grep :{port}"
            else:
                verify = f"powershell -Command \"Get-NetTCPConnection -LocalPort {port} -ErrorAction SilentlyContinue\""
            
            return {"command": cmd, "verification": verify}

        target = self._identify_target(service, title)
        fix_commands = []
        verify_commands = []
        
        if os_key == "linux":
            # 2. Package-based vulnerabilities
            if "vulnerability" in title or "cve" in title:
                pkg = self.SERVICE_MAP.get(target, {}).get("linux", target) if target else service
                fix_commands.append(
                    f"# Context: Identified critical vulnerability in {pkg}\n"
                    f"dpkg -l {pkg} > /dev/null 2>&1 && sudo apt-get update && sudo apt-get install --only-upgrade -y {pkg} || echo 'Package {pkg} not found or upgrade unavailable via apt'"
                )
                verify_commands.append(f"apt list --installed {pkg}")
            
            # 3. Service-based decommissioning (fallback for unlisted ports)
            elif "port open" in title or "telnet" in title or "ftp" in title:
                svc = self.SERVICE_MAP.get(target, {}).get("service", target) if target else service
                fix_commands.append(
                    f"# Operation: Neutralizing insecure service {svc}\n"
                    f"sudo systemctl stop {svc} 2>/dev/null; sudo systemctl disable {svc} 2>/dev/null; sudo systemctl mask {svc} 2>/dev/null; echo 'Service {svc} has been neutralized'"
                )
                verify_commands.append(f"systemctl is-active {svc} || echo 'Successfully deactivated'")

            # 4. Security Baseline (Inspector findings)
            elif "antivirus" in title:
                fix_commands.append(
                    "# Baseline: Installing and enabling ClamAV for malware defense\n"
                    "sudo apt-get update && sudo apt-get install -y clamav clamav-daemon && sudo systemctl enable clamav-daemon && sudo systemctl start clamav-daemon"
                )
                verify_commands.append("systemctl status clamav-daemon")
            elif "firewall" in title:
                fix_commands.append(
                    "# Baseline: Establishing UFW firewall with 'Deny-All' default\n"
                    "sudo apt-get update && sudo apt-get install -y ufw && sudo ufw default deny incoming && sudo ufw default allow outgoing && sudo ufw allow ssh && sudo ufw --force enable"
                )
                verify_commands.append("sudo ufw status verbose")
            elif "encryption" in title:
                fix_commands.append(
                    "# Manual Action Required: System partition encryption requires LUKS setup during installation; recommend scheduled rotation to an encrypted base image."
                )
                verify_commands.append("lsblk -f | grep luks")

        else: # Windows
            if "vulnerability" in title or "cve" in title:
                fix_commands.append(
                    f"# Context: Patching {service or 'detected software'} via Winget\n"
                    f"powershell -Command \"if (Get-Command winget -ErrorAction SilentlyContinue) {{ winget upgrade --id {service or 'product'} }} else {{ Write-Host 'Winget not found. Please apply KB updates via Windows Update.' }}\""
                )
                verify_commands.append(f"powershell -Command \"winget list --id {service or 'product'}\"")
            
            elif "port open" in title or "smb" in title:
                mapping = self.SERVICE_MAP.get(target, {})
                feature = mapping.get("feature")
                win_svc = mapping.get("windows")
                
                if feature:
                    fix_commands.append(
                        f"# Hardening: Removing Windows Feature {feature}\n"
                        f"powershell -Command \"Disable-WindowsOptionalFeature -Online -FeatureName {feature} -NoRestart\""
                    )
                    verify_commands.append(f"powershell -Command \"Get-WindowsOptionalFeature -Online -FeatureName {feature}\"")
                elif win_svc:
                    fix_commands.append(
                        f"# Hardening: Stopping and disabling insecure service {win_svc}\n"
                        f"powershell -Command \"Stop-Service {win_svc} -Force; Set-Service {win_svc} -StartupType Disabled\""
                    )
                    verify_commands.append(f"powershell -Command \"Get-Service {win_svc}\"")
            
            elif "antivirus" in title:
                fix_commands.append(
                    "# Baseline: Ensuring Windows Defender real-time protection is ACTIVE\n"
                    "powershell -Command \"Set-MpPreference -DisableRealtimeMonitoring 0; Start-Service WinDefend\""
                )
                verify_commands.append("powershell -Command \"Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled\"")
            elif "firewall" in title:
                fix_commands.append(
                    "# Baseline: Enabling Windows Firewall on ALL profiles (Domain, Public, Private)\n"
                    "powershell -Command \"Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True\""
                )
                verify_commands.append("powershell -Command \"Get-NetFirewallProfile | Select-Object Name,Enabled\"")

        if not fix_commands:
            return None

        return {
            "command": " && ".join(fix_commands),
            "verification": " && ".join(verify_commands) if verify_commands else "Manual verification required."
        }

    def _identify_target(self, service: str, title: str) -> Optional[str]:
        """Normalize service/title to a known key in SERVICE_MAP"""
        for key in self.SERVICE_MAP.keys():
            if key in service or key in title:
                return key
        return None

    def generate_cve_fix(
        self,
        product: str,
        version: str = "",
        fix_hint: Optional[str] = None,
        references: Optional[List[Dict]] = None,
        os_info: str = "",
    ) -> Optional[str]:
        """
        Produces a targeted upgrade command for a specific CVE, using the
        fix version and product name extracted directly from the NVD response.
        Falls back to a generic package-upgrade command when no specific fix version is known.
        """
        os_key = "windows" if "windows" in str(os_info or "").lower() else "linux"
        product_clean = product.lower().split()[0]  # e.g. "openssh" from "openssh 8.2"
        pkg_info = self.SERVICE_MAP.get(product_clean, {})

        patch_url = references[0]['url'] if references else None
        
        if os_key == "linux":
            pkg = pkg_info.get("linux", product_clean)
            if fix_hint:
                return (
                    f"# Upgrade {product} to {fix_hint} or later to patch this CVE\n"
                    f"sudo apt-get update && sudo apt-get install --only-upgrade -y {pkg}"
                    + (f"\n# Vendor patch reference: {patch_url}" if patch_url else "")
                )
            else:
                return (
                    f"sudo apt-get update && sudo apt-get install --only-upgrade -y {pkg}"
                    + (f"\n# Vendor patch reference: {patch_url}" if patch_url else "")
                )
        else:  # Windows
            if fix_hint:
                return (
                    f"# Upgrade {product} to {fix_hint} or later to patch this CVE\n"
                    f"winget upgrade --id {product_clean}"
                    + (f"\n# Vendor patch reference: {patch_url}" if patch_url else "")
                )
            else:
                return (
                    f"winget upgrade --id {product_clean}"
                    + (f"\n# Vendor patch reference: {patch_url}" if patch_url else "")
                )

    def _extract_version_target(self, description: str) -> Optional[str]:
        """Regex to find 'fixed in X.Y' or 'upgrade to X.Y'"""
        patterns = [
            r"fixed in ([\d\.]+)",
            r"upgrade to ([\d\.]+)",
            r"version ([\d\.]+) or later"
        ]
        for p in patterns:
            match = re.search(p, description)
            if match:
                return match.group(1)
        return None
