import paramiko
import re
import socket
from typing import Dict, List, Optional
from models.db import Credential

class Auditor:
    """Authorized auditor that uses credentials to perform deep system inspection"""
    
    def __init__(self, ip: str, credential: Credential):
        self.ip = ip
        self.credential = credential
        self.client = None

    def connect(self) -> bool:
        """Attempt to establish SSH connection with provided credentials"""
        try:
            self.client = paramiko.SSHClient()
            self.client.load_system_host_keys()
            self.client.set_missing_host_key_policy(paramiko.RejectPolicy())
            
            # Connection timeout of 10 seconds
            self.client.connect(
                hostname=self.ip,
                username=self.credential.username,
                password=self.credential.password,
                timeout=10,
                allow_agent=False,
                look_for_keys=False
            )
            return True
        except Exception as e:
            print(f"Deep audit connection failed for {self.ip}: {e}")
            return False

    def exec_command(self, command: str, stdin_input: Optional[str] = None) -> Optional[str]:
        """Execute a raw remote command and return the combined output (stdout + stderr)"""
        try:
            stdin, stdout, stderr = self.client.exec_command(command, timeout=5)
            if stdin_input is not None:
                stdin.write(stdin_input)
                stdin.flush()
            # Combine stdout and stderr to catch hints in error messages or alternative streams
            output = stdout.read().decode('utf-8', errors='replace').strip()
            error = stderr.read().decode('utf-8', errors='replace').strip()
            return (output + "\n" + error).strip()
        except:
            return None

    def _exec_shell(self, command: str, shell: str = "linux", use_sudo: bool = False) -> Optional[str]:
        """Wrap command in appropriate shell and execute"""
        if shell == "windows":
            # Escape double quotes for PowerShell wrapper
            escaped_command = command.replace('"', '\\"')
            wrapped = f'powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "{escaped_command}"'
        elif shell == "android":
             # Escape single quotes and wrap in single quotes
             escaped = command.replace("'", "'\\''")
             wrapped = f"sh -c '{escaped}'"
        else:
            # Linux: Wrap in single quotes to prevent local shell interpolation of $vars
            # Escape single quotes to avoid breaking the wrapper
            escaped = command.replace("'", "'\\''")
            
            if use_sudo and self.credential.password:
                wrapped = f"bash -c 'sudo -S -p "" {escaped}'"
                stdin_input = self.credential.password + "\n"
            else:
                wrapped = f"bash -c '{escaped}'"
                stdin_input = None
        
        return self.exec_command(wrapped, stdin_input)

    def audit(self) -> Dict:
        """Perform a full deep audit of the system with platform detection"""
        if not self.connect():
            return {"status": "failed", "reason": "auth_failure"}

        try:
            # 1. Platform Fingerprinting
            os_type = self._detect_os()
            
            if os_type == "windows":
                return self._audit_windows()
            elif os_type == "android":
                return self._audit_android()
            elif os_type == "macos":
                return self._audit_macos()
            elif os_type == "bsd":
                return self._audit_bsd()
            elif os_type.startswith("network"):
                return self._audit_network(os_type)
            elif os_type == "linux":
                return self._audit_linux()
            else:
                return self._audit_unknown()

        except Exception as e:
            return {"status": "error", "message": str(e)}
        finally:
            if self.client:
                self.client.close()

    def _detect_os(self) -> str:
        """Detect the remote operating system type by probing for common utilities"""
        # 1. Test for Windows PowerShell
        # We try to invoke powershell directly since SSH might default to CMD
        win_test = self.exec_command("powershell.exe -Command \"$PSVersionTable.PSVersion.Major\"")
        if win_test and win_test.strip().isdigit():
            return "windows"
        
        # 2. Test for Darwin (MacOS)
        darwin_test = self.exec_command("uname -s")
        if darwin_test and "Darwin" in darwin_test:
            return "macos"

        # 3. Test for Android (getprop is standard on Android)
        # We check for a numeric version to avoid "command not found" false positives
        android_test = self.exec_command("getprop ro.build.version.release")
        if android_test:
            cleaned = android_test.strip()
            # Android versions are usually numeric (e.g., "11", "12", "10.0.1")
            if cleaned and (cleaned[0].isdigit() or "." in cleaned):
                return "android"
            
        # 4. Multi-Vendor Network Probes
        # Reordered: Specific/Unique commands FIRST to avoid generic collisions
        
        # Fortinet (Highly specific)
        forti_test = self.exec_command("get system status")
        if forti_test and any(x in forti_test for x in ["FortiGate", "FortiOS", "Forti"]):
            return "network_fortinet"

        # MikroTik (Highly specific)
        mikro_test = self.exec_command("/system resource print")
        if mikro_test and "mikrotik" in mikro_test.lower():
            return "network_mikrotik"

        # TP-Link
        tplink_test = self.exec_command("show system-info")
        if tplink_test and "TP-LINK" in tplink_test:
            return "network_tplink"
            
        # Cisco / Aruba / Juniper / Generic IOS
        ios_test = self.exec_command("show version")
        if ios_test and "Unknown" not in ios_test:
            if "Cisco" in ios_test or "IOS Software" in ios_test: return "network_cisco"
            if "ArubaOS" in ios_test or "Aruba" in ios_test: return "network_aruba"
            if "JUNOS" in ios_test: return "network_juniper"
            if "TiMOS" in ios_test or "Nokia" in ios_test: return "network_nokia"
            
            # Generic fallback: Only if we see high-confidence keywords and it's NOT an error
            if any(x in ios_test for x in ["Switch", "Router", "Uptime"]) and "Command fail" not in ios_test:
                 return "network_generic"
            
        # 5. Test for BSD
        bsd_test = self.exec_command("uname -s")
        if bsd_test and ("BSD" in bsd_test or "FreeBSD" in bsd_test):
            return "bsd"
            
        # 6. Test for Linux (ls /etc should work)
        linux_test = self.exec_command("ls /etc")
        if linux_test and "passwd" in linux_test:
            return "linux"
            
        return "unknown"

    def _audit_network(self, vendor: str = "network_generic") -> Dict:
        """Deep audit for Network Devices (CLI based)"""
        # Command map for different vendors
        cmds = {
            "cisco": {"ver": "terminal length 0; show version", "int": "show ip interface brief"},
            "aruba": {"ver": "show version", "int": "show ip interface brief"},
            "fortinet": {"ver": "get system status", "int": "get system interface"},
            "juniper": {"ver": "show version", "int": "show interfaces terse"},
            "mikrotik": {"ver": "/system resource print", "int": "/ip address print"},
            "tplink": {"ver": "show system-info", "int": "show interface"},
            "nokia": {"ver": "show version", "int": "show router interface"},
            "generic": {"ver": "show version", "int": "show ip interface brief"}
        }
        
        v_type = vendor.split('_')[1] if '_' in vendor else "generic"
        v_cmds = cmds.get(v_type, cmds["generic"])
        
        # Try to gather data
        version_raw = self.exec_command(v_cmds["ver"]) or ""
        interface_raw = self.exec_command(v_cmds["int"]) or ""
        
        # Clean helper: Strip prompts and artifacts without deleting whole lines
        def clean_cli_output(text: str) -> str:
            if not text: return ""
            # Remove --More-- pager prompts immediately
            text = text.replace("--More--", "")
            lines = text.split('\n')
            cleaned = []
            for line in lines:
                # Remove echoed commands (must be at start of line or preceded by prompt)
                if any(cmd in line for cmd in ["show ", "get system ", "terminal length"]): continue
                # Strip trailing/leading prompts from the line itself
                line = re.sub(r'^[\w\.\-]+\s?[#>]', '', line.strip())
                if line: cleaned.append(line)
            return '\n'.join(cleaned).strip()

        version_data = clean_cli_output(version_raw)
        interfaces = clean_cli_output(interface_raw)

        # OS Identification Enhancement
        os_release = f"Network Infrastructure ({v_type.capitalize()})"
        serial_num = "Unknown"

        if v_type == "fortinet":
            # Check both cleaned and raw to be safe
            search_target = version_data + "\n" + version_raw
            m = re.search(r'Version\s*:\s*([^\r\n,]+)', search_target, re.IGNORECASE)
            if m: os_release = f"FortiOS {m.group(1).strip()}"
            sn_match = re.search(r'Serial-Number\s*:\s*([\w\d]+)', search_target, re.IGNORECASE)
            if sn_match: serial_num = sn_match.group(1)
        elif v_type == "cisco":
            search_target = version_data + "\n" + version_raw
            m = re.search(r'Software\s+\(([\w-]+)\),\s+Version\s+([\d\.\(\)\w]+)', search_target, re.IGNORECASE)
            if m: os_release = f"Cisco IOS {m.group(2)} ({m.group(1)})"
            sn_match = re.search(r'Processor\s+board\s+ID\s+([\w\d]+)', search_target, re.IGNORECASE)
            if sn_match: serial_num = sn_match.group(1)

        return {
            "status": "success",
            "deep_data": {
                "os_release": os_release,
                "kernel": "Embedded Firmware",
                "uptime": "Audit output for details",
                "capabilities": {"cli_only": True, "vendor": v_type, "serial": serial_num},
                "expert": {
                    "version_output": version_data,
                    "networking": interfaces.split('\n') if interfaces else []
                },
                "hardware": {
                    "cpu": "Embedded Processor",
                    "serial_number": serial_num,
                    "memory": "Managed System Memory",
                    "disk_root": "Flash Storage"
                }
            }
        }

    def _audit_unknown(self) -> Dict:
        """Fallback audit for unrecognized systems"""
        return {
            "status": "success",
            "deep_data": {
                "os_release": "Unknown System / Restricted Shell",
                "kernel": "Undetected",
                "uptime": "N/A",
                "capabilities": {"limited": True},
                "expert": {
                    "notes": "System responded to SSH but failed fingerprinting probes."
                },
                "hardware": {
                    "cpu": "Unknown",
                    "memory": "N/A",
                    "disk_root": "N/A"
                }
            }
        }

    def _audit_linux(self) -> Dict:
        """Deep audit for Linux systems (Bash)"""
        hostname = self._exec_shell("hostname")
        os_release = self._exec_shell("cat /etc/os-release | grep PRETTY_NAME | cut -d'=' -f2 | tr -d '\"'")
        kernel = self._exec_shell("uname -r")
        uptime = self._exec_shell("uptime -p")
        load_avg = self._exec_shell("cat /proc/loadavg | awk '{print $1, $2, $3}'")
        sockets = self._exec_shell("ss -tuln | grep LISTEN | awk '{print $5}' | cut -d: -f2 | sort -un | tr '\\n' ','")
        mem_info = self._exec_shell("free -h | grep Mem | awk '{print $2, $3}'")
        disk_usage = self._exec_shell("df -h / | tail -1 | awk '{print $2, $3, $5}'")
        cpu_cores = self._exec_shell("nproc")
        cpu_model = self._exec_shell("grep 'model name' /proc/cpuinfo | head -1 | cut -d: -f2").strip()
        users = self._exec_shell("grep -E '/bin/(bash|sh|zsh|dash)$' /etc/passwd | cut -d: -f1 | tr '\\n' ','")
        # Processes, Networking, Services
        top_processes = self._exec_shell("ps -eo pid,pcpu,pmem,comm --sort=-pcpu | head -n 6 | tail -n 5")
        ip_addr = self._exec_shell("ip -4 addr show | grep inet | awk '{print $NF \": \" $2}' | tr '\\n' ','")
        services = self._exec_shell("systemctl list-units --type=service --state=running --no-pager --no-legend | head -n 10 | awk '{print $1}' | tr '\\n' ','")
        
        # Docker Details
        has_docker = bool(self._exec_shell("command -v docker", "linux"))
        docker_info = {}
        if has_docker:
            container_count = self._exec_shell("docker ps -q | wc -l")
            container_names = self._exec_shell("docker ps --format '{{.Names}}' | tr '\n' ','")
            docker_info = {
                "running_containers": int(container_count) if container_count and container_count.isdigit() else 0,
                "names": [n for n in (container_names or "").split(',') if n]
            }

        # Status Probes (Linux)
        # Check UFW with sudo escalation if possible
        fw_raw = self._exec_shell("ufw status", use_sudo=True) or ""
        if "root" in fw_raw.lower() and not "status: active" in fw_raw.lower():
            fw_status = "Permission Denied (Root Required)"
        else:
            # ufw status output: "Status: active" or "Status: inactive"
            fw_status = fw_raw.split("\n")[0] if fw_raw else "Inactive/Unknown"

        is_encrypted = bool(self._exec_shell("lsblk -f | grep crypto", use_sudo=True))
        vm_tools = self._exec_shell("systemctl is-active open-vm-tools qemu-guest-agent | grep active | head -1") or "None"
        
        # Antivirus detection (Linux)
        # Check for common processes/services
        av_check = self._exec_shell("systemctl is-active clamav-daemon falcon-sensor s1pulse sentinelone-agent | grep active | head -1")
        if av_check and "active" in av_check:
             av_status = "Active (Linux AV)"
        else:
             # Fallback: check for binary existence
             has_clam = bool(self._exec_shell("command -v clamscan"))
             av_status = "Not Detected / Missing" if not has_clam else "Installed (ClamAV)"
        
        # Pending updates (more robust parsing)
        pending_raw = self._exec_shell("apt-get upgrade -s | grep -P '^\\d+ upgraded' || yum check-update | grep -c 'updates'")
        pending_updates = pending_raw if pending_raw and pending_raw.strip().isdigit() else "0"

        return {
            "status": "success",
            "deep_data": {
                "hostname": hostname or "Unknown-Linux",
                "os_release": os_release or "Linux Generic",
                "kernel": kernel,
                "uptime": uptime,
                "load_avg": load_avg,
                "sockets": sockets.split(',') if sockets else [],
                "system_users": [u for u in users.split(',') if u],
                "capabilities": {"docker": has_docker, "encrypted": is_encrypted, "vm_tools": vm_tools},
                "security": {
                    "antivirus": av_status,
                    "firewall": fw_status,
                    "updates_pending": pending_updates,
                    "encryption": "LUKS/DM-Crypt" if is_encrypted else "None"
                },
                "docker_details": docker_info,
                "expert": {
                    "top_processes": top_processes,
                    "networking": [i for i in ip_addr.split(',') if i],
                    "active_services": [s for s in services.split(',') if s]
                },
                "hardware": {
                    "cpu": cpu_model or f"{cpu_cores} Cores",
                    "memory": mem_info,
                    "disk_root": disk_usage
                }
            }
        }

    def _audit_windows(self) -> Dict:
        """Deep audit for Windows systems (PowerShell)"""
        # Fetch data using explicit PowerShell wrapping
        hostname = self._exec_shell("$env:COMPUTERNAME", "windows")
        os_name = self._exec_shell("(Get-CimInstance Win32_OperatingSystem).Caption", "windows")
        kernel = self._exec_shell("[System.Environment]::OSVersion.Version.ToString()", "windows")
        uptime_cmd = "(New-TimeSpan -Start (Get-CimInstance Win32_OperatingSystem).LastBootUpTime).ToString().Split('.')[0]"
        uptime = self._exec_shell(uptime_cmd, "windows")
        
        # Sockets (Listening TCP)
        sockets_cmd = "((Get-NetTCPConnection -State Listen).LocalPort | Sort-Object -Unique) -join ','"
        sockets = self._exec_shell(sockets_cmd, "windows")
        
        # Memory & Disk
        mem_cmd = "$m = Get-CimInstance Win32_OperatingSystem; \"$([Math]::Round($m.TotalVisibleMemorySize/1MB, 2))GB Used: $([Math]::Round(($m.TotalVisibleMemorySize-$m.FreePhysicalMemory)/1MB, 2))GB\""
        mem = self._exec_shell(mem_cmd, "windows")
        
        disk_cmd = "$d = Get-PSDrive C; \"$([Math]::Round($d.Used/1GB, 2))GB / $([Math]::Round(($d.Used+$d.Free)/1GB, 2))GB\""
        disk = self._exec_shell(disk_cmd, "windows")
        
        cpu = self._exec_shell("(Get-CimInstance Win32_Processor).Name", "windows")
        
        # System Users (Windows)
        users = self._exec_shell("(Get-LocalUser | Select-Object -ExpandProperty Name | Where-Object { $_ }) -join ','", "windows")

        # Docker Check (Windows)
        has_docker = self._exec_shell("Get-Service docker -ErrorAction SilentlyContinue", "windows") is not None
        docker_info = {}
        if has_docker:
            # On Windows, docker stats/ps usually requires admin and daemon running
            container_count = self._exec_shell("(docker ps -q | Measure-Object).Count", "windows")
            container_names = self._exec_shell("(docker ps --format '{{.Names}}') -join ','", "windows")
            docker_info = {
                "running_containers": int(container_count) if container_count and container_count.isdigit() else 0,
                "names": [n for n in container_names.split(',') if n] if container_names else []
            }

        # Expert Discovery (Windows)
        # Simplify to avoid block/quote collision during SSH wrapping
        top_proc_cmd = "Get-Process | Sort-Object CPU -Descending | Select-Object -First 5 | Select-Object Id, @{Name='P';Expression={[Math]::Round($_.CPU,1)}}, ProcessName | Out-String"
        top_processes = self._exec_shell(top_proc_cmd, "windows")
        
        net_cmd = "(Get-CimInstance Win32_NetworkAdapterConfiguration | Where-Object {$_.IPEnabled -eq 'True'} | Select-Object -ExpandProperty IPAddress) -join ','"
        ip_addr = self._exec_shell(net_cmd, "windows")
        
        svc_cmd = "(Get-Service | Where-Object { $_.Status -eq 'Running' } | Select-Object -First 10 -ExpandProperty Name) -join ','"
        services = self._exec_shell(svc_cmd, "windows")

        # Status Probes (Windows)
        av_status = self._exec_shell("(Get-MpComputerStatus).RealTimeProtectionEnabled", "windows")
        # Modern firewall check: count any profile that is currently enabled
        fw_status = self._exec_shell("(Get-NetFirewallProfile | Where-Object {$_.Enabled -eq 'True'} | Measure-Object).Count", "windows")
        # Robust Bitlocker check using PowerShell Cmdlet
        enc_status = self._exec_shell("(Get-BitLockerVolume -MountPoint C:).ProtectionStatus", "windows")
        if not enc_status or "ObjectNotFound" in enc_status:
            # Fallback to legacy parsing if Cmdlet missing
            enc_status = self._exec_shell("manage-bde -status C: | Select-String 'Protection Status'", "windows")
        patch_list = self._exec_shell("Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5 -ExpandProperty HotFixID", "windows")
        vm_tools = self._exec_shell("Get-Service -Name VMTools, vpc-agent, vmicheartbeat -ErrorAction SilentlyContinue | Where-Object {$_.Status -eq 'Running'} | Select-Object -ExpandProperty Name", "windows")

        return {
            "status": "success",
            "deep_data": {
                "hostname": hostname or "Unknown-Windows",
                "os_release": os_name or "Windows Host",
                "kernel": kernel,
                "uptime": f"Up {uptime}" if uptime else "Unknown",
                "load_avg": "N/A (Win)",
                "sockets": sockets.split(',') if sockets else [],
                "system_users": [u for u in users.split(',') if u] if users else [],
                "capabilities": {"powershell": True, "docker": has_docker, "vm_tools": vm_tools},
                "security": {
                    "antivirus": "Active" if av_status == "True" else "Disabled/Missing",
                    "firewall_profiles_active": fw_status or "0",
                    "encryption": enc_status.strip() if enc_status else "Unknown",
                    "recent_patches": patch_list.split() if patch_list else []
                },
                "docker_details": docker_info,
                "expert": {
                    "top_processes": top_processes,
                    "networking": [i for i in ip_addr.split(',') if i] if ip_addr else [],
                    "active_services": [s for s in services.split(',') if s] if services else []
                },
                "hardware": {
                    "cpu": cpu,
                    "memory": mem,
                    "disk_root": disk
                }
            }
        }

    def _audit_android(self) -> Dict:
        """Deep audit for Android systems (Shell)"""
        os_ver = self._exec_shell("getprop ro.build.version.release", "android")
        model = self._exec_shell("getprop ro.product.model", "android")
        kernel = self._exec_shell("uname -r", "android")
        uptime = self._exec_shell("uptime", "android")
        # Android sockets (netstat)
        sockets = self._exec_shell("netstat -tuln | grep LISTEN | awk '{print $4}' | cut -d: -f2 | sort -un | tr '\\n' ','", "android")
        mem = self._exec_shell("free -h | grep Mem | awk '{print $2, $3}'", "android")

        # Expert Discovery (Android)
        top_processes = self._exec_shell("top -n 1 -b -m 5 -s cpu", "android")
        ip_addr = self._exec_shell("ip -4 addr show | grep inet | awk '{print $NF \": \" $2}' | tr '\\n' ','", "android")

        return {
            "status": "success",
            "deep_data": {
                "hostname": self._exec_shell("getprop net.hostname", "android") or "Unknown-Android",
                "os_release": f"Android {os_ver} ({model})",
                "kernel": kernel,
                "uptime": uptime,
                "load_avg": "Mobile Performance",
                "sockets": sockets.split(',') if sockets else [],
                "system_users": ["shell"],
                "capabilities": {"root_access": self._exec_shell("id -u", "android") == "0"},
                "expert": {
                    "top_processes": top_processes,
                    "networking": [i for i in ip_addr.split(',') if i],
                    "active_services": ["N/A (Android)"]
                },
                "hardware": {
                    "cpu": "ARM Mobile",
                    "memory": mem,
                    "disk_root": "Internal Storage"
                }
            }
        }

    def _audit_macos(self) -> Dict:
        """Deep audit for macOS systems (Zsh/Bash)"""
        hostname = self._exec_shell("hostname")
        os_release = self._exec_shell("sw_vers -productName; sw_vers -productVersion", "linux") # macos shell is unix-like
        kernel = self._exec_shell("uname -v")
        uptime = self._exec_shell("uptime")
        sockets = self._exec_shell("netstat -anp tcp | grep LISTEN | awk '{print $4}' | cut -d. -f5 | sort -un | tr '\\n' ','")
        mem_info = self._exec_shell("sysctl -n hw.memsize | awk '{print $1/1024/1024/1024 \" GB\"}'")
        disk_usage = self._exec_shell("df -h / | tail -1 | awk '{print $2, $3, $5}'")
        cpu_model = self._exec_shell("sysctl -n machdep.cpu.brand_string")
        users = self._exec_shell("dscl . list /Users | grep -v '^_' | tr '\\n' ','")
        
        top_processes = self._exec_shell("top -l 1 -n 5 -o cpu")
        ip_addr = self._exec_shell("ifconfig | grep 'inet ' | awk '{print $2}' | tr '\\n' ','")
        
        # Clean os_release to avoid backslashes in f-string (Py 3.11 compatibility)
        os_label = os_release.replace('\n', ' ') if os_release else 'Darwin'

        return {
            "status": "success",
            "deep_data": {
                "hostname": hostname or "Unknown-Mac",
                "os_release": f"macOS ({os_label})",
                "kernel": kernel,
                "uptime": uptime,
                "load_avg": "N/A (macOS)",
                "sockets": sockets.split(',') if sockets else [],
                "system_users": [u for u in users.split(',') if u],
                "capabilities": {"macos": True},
                "expert": {
                    "top_processes": top_processes,
                    "networking": [i for i in ip_addr.split(',') if i],
                    "active_services": ["Launchd Managed"]
                },
                "hardware": {
                    "cpu": cpu_model,
                    "memory": f"{mem_info} Total",
                    "disk_root": disk_usage
                }
            }
        }

    def _audit_bsd(self) -> Dict:
        """Deep audit for BSD systems (generic unix)"""
        os_release = self._exec_shell("uname -sr")
        kernel = self._exec_shell("uname -v")
        uptime = self._exec_shell("uptime")
        sockets = self._exec_shell("netstat -an | grep LISTEN | awk '{print $4}' | cut -d. -f2 | sort -un | tr '\\n' ','")
        
        return {
            "status": "success",
            "deep_data": {
                "os_release": os_release or "BSD Generic",
                "kernel": kernel,
                "uptime": uptime,
                "sockets": sockets.split(',') if sockets else [],
                "capabilities": {"bsd": True},
                "hardware": {
                    "cpu": "Generic x86/ARM",
                    "memory": "N/A",
                    "disk_root": "N/A"
                },
                "expert": {
                    "top_processes": "N/A",
                    "networking": [],
                    "active_services": []
                }
            }
        }
