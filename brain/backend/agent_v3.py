import requests
import platform
import socket
import time
import os
import psutil
import sys
import subprocess

# Configuration: Use Environment Variable or Command Line Arg, fallback to localhost
BRAIN_IP = os.getenv("BRAIN_IP", "localhost")
BRAIN_SCHEME = os.getenv("BRAIN_SCHEME", "https")
if len(sys.argv) > 1:
    BRAIN_IP = sys.argv[1]

BRAIN_URL = f"{BRAIN_SCHEME}://{BRAIN_IP}:8000/api/v1"
AGENT_SHARED_SECRET = os.getenv("AGENT_SHARED_SECRET")
if not AGENT_SHARED_SECRET:
    raise RuntimeError("AGENT_SHARED_SECRET must be configured for the agent")
if AGENT_SHARED_SECRET == "generate-a-long-random-agent-secret":
    raise RuntimeError("AGENT_SHARED_SECRET must be configured and must not be the example placeholder")
AGENT_HEADERS = {"X-Agent-Key": AGENT_SHARED_SECRET}
AGENT_VERIFY = os.getenv("AGENT_VERIFY", "true").lower() not in ("0", "false", "no")
AGENT_ID = None
AGENT_TOKEN = None


def _agent_headers():
    if AGENT_ID and AGENT_TOKEN:
        return {
            "X-Agent-Id": AGENT_ID,
            "X-Agent-Token": AGENT_TOKEN,
            "X-Agent-Timestamp": str(int(time.time())),
        }
    return {"X-Agent-Key": AGENT_SHARED_SECRET}


def run_local_cmd(cmd, shell_type="linux"):
    """Helper to run local commands safely and return stripped output"""
    try:
        # Use powershell for windows, shell for linux
        if platform.system().lower() == 'windows':
            # Run powershell directly for best results
            result = subprocess.run(["powershell", "-NoProfile", "-Command", cmd], 
                                     capture_output=True, text=True, timeout=15)
        else:
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=15)
        return result.stdout.strip() if result.returncode == 0 else None
    except Exception:
        return None

def get_local_network_cidr():
    """
    Detects the local IP address and subnet mask to return a CIDR network address.
    """
    import ipaddress
    import subprocess
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        
        # 1. Try psutil for the native netmask
        import psutil
        for interface, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.family == socket.AF_INET and addr.address == local_ip:
                    netmask = addr.netmask
                    if netmask and netmask != '0.0.0.0':
                        network = ipaddress.IPv4Network(f"{local_ip}/{netmask}", strict=False)
                        return str(network)
        
        # 2. OS-Specific Fallback
        if platform.system().lower() == 'linux':
            try:
                cmd = f"ip -4 addr show | grep {local_ip}"
                output = subprocess.check_output(cmd, shell=True).decode()
                import re
                match = re.search(r'inet ([\d\.]+/\d+)', output)
                if match:
                    return str(ipaddress.IPv4Network(match.group(1), strict=False))
            except:
                pass
        
        elif platform.system().lower() == 'windows':
            try:
                cmd = f'powershell -Command "Get-NetIPAddress -IPAddress {local_ip} -AddressFamily IPv4 | Select-Object -ExpandProperty PrefixLength"'
                prefix = subprocess.check_output(cmd, shell=True, text=True).strip()
                if prefix:
                    return str(ipaddress.IPv4Network(f"{local_ip}/{prefix}", strict=False))
            except:
                pass
        fallback = f"{local_ip.rsplit('.', 1)[0]}.0/24"
        print(f"      [!] Precise netmask detection failed. Falling back to: {fallback}")
        return fallback
    except Exception as e:
        print(f"      [!] Local network detection error: {e}")
        return "192.168.1.0/24"

def collect_system_info():
    """Collect deep system metadata from the host, parity with Auditor logic"""
    try:
        cpu_usage = psutil.cpu_percent(interval=0.1)
        mem = psutil.virtual_memory()
        
        # OS Detection
        os_type = platform.system().lower()
        
        # 1. Hardware & Basic Stats
        hardware = {
            "cpu_percent": cpu_usage,
            "memory": {
                "total": mem.total,
                "available": mem.available,
                "percent": mem.percent
            }
        }
        
        # 2. Deep Security Probes (Windows parity)
        security = {
            "antivirus": "Unknown",
            "firewall": "Unknown",
            "encryption": "Unknown",
            "updates_pending": "0"
        }
        expert = {
            "processes": "No process list available.",
            "users": [],
            "active_services": ["Agent Managed"]
        }

        if os_type == 'windows':
            # Security
            av_val = run_local_cmd("(Get-MpComputerStatus).RealTimeProtectionEnabled", "windows")
            security["antivirus"] = "Active" if av_val == "True" else "Disabled/Missing"
            
            fw_count = run_local_cmd("(Get-NetFirewallProfile | Where-Object {$_.Enabled -eq 'True'} | Measure-Object).Count", "windows")
            security["firewall"] = f"{fw_count} profiles active" if fw_count and fw_count != "0" else "Inactive"
            security["firewall_profiles_active"] = int(fw_count) if fw_count and fw_count.isdigit() else 0
            
            enc_status = run_local_cmd("(Get-BitLockerVolume -MountPoint C:).ProtectionStatus", "windows")
            if not enc_status or "ObjectNotFound" in enc_status:
                enc_status = run_local_cmd("manage-bde -status C: | Select-String 'Protection Status'", "windows")
            security["encryption"] = enc_status if enc_status else "Off"
            
            patch_list = run_local_cmd("Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 3 -ExpandProperty HotFixID", "windows")
            security["updates_pending"] = "0 (Latest Patches: " + patch_list.replace('\n', ' ') + ")" if patch_list else "0"

            # Expert
            proc_cmd = "Get-Process | Sort-Object CPU -Descending | Select-Object -First 5 | Select-Object Id, @{N='P';E={[Math]::Round($_.CPU,1)}}, ProcessName | Out-String"
            expert["processes"] = run_local_cmd(proc_cmd, "windows") or "Access Denied"
            
            user_cmd = "(Get-LocalUser | Select-Object -ExpandProperty Name | Where-Object { $_ }) -join ','"
            users_raw = run_local_cmd(user_cmd, "windows")
            expert["users"] = [u.strip() for u in users_raw.split(',')] if users_raw else ["admin"]

            svc_cmd = "(Get-Service | Where-Object { $_.Status -eq 'Running' } | Select-Object -First 10 -ExpandProperty Name) -join ','"
            svcs_raw = run_local_cmd(svc_cmd, "windows")
            expert["active_services"] = [s.strip() for s in svcs_raw.split(',')] if svcs_raw else ["Agent Managed"]

            expert["cpu_model"] = run_local_cmd("(Get-CimInstance Win32_Processor).Name", "windows")
            
            # Networking
            net_cmd = "(Get-CimInstance Win32_NetworkAdapterConfiguration | Where-Object {$_.IPEnabled -eq 'True'} | Select-Object -ExpandProperty IPAddress) -join ','"
            expert["networking"] = [i.strip() for i in (run_local_cmd(net_cmd, "windows") or "").split(',')] if run_local_cmd(net_cmd, "windows") else ["Default Interface Only"]

        elif os_type == 'linux':
            # Expert
            expert["cpu_model"] = run_local_cmd("grep 'model name' /proc/cpuinfo | head -1 | cut -d: -f2")
            expert["networking"] = [i.strip() for i in (run_local_cmd("ip -4 addr show | grep inet | awk '{print $NF \": \" $2}'") or "").split('\n')]
            # Security
            fw_raw = run_local_cmd("ufw status")
            security["firewall"] = "Active" if fw_raw and "active" in fw_raw.lower() else "Inactive"
            
            is_encrypted = run_local_cmd("lsblk -f | grep crypto") is not None
            security["encryption"] = "LUKS" if is_encrypted else "None"
            
            av_check = run_local_cmd("systemctl is-active clamav-daemon falcon-sensor s1pulse sentinelone-agent | grep active | head -1")
            security["antivirus"] = "Active" if av_check else "Not Detected"

            # Expert
            expert["processes"] = run_local_cmd("ps -eo pid,pcpu,pmem,comm --sort=-pcpu | head -n 6") or "N/A"
            users_raw = run_local_cmd("grep -E '/bin/(bash|sh|zsh|dash)$' /etc/passwd | cut -d: -f1")
            expert["users"] = users_raw.split('\n') if users_raw else ["root"]
            svcs_raw = run_local_cmd("systemctl list-units --type=service --state=running --no-pager --no-legend | head -n 10 | awk '{print $1}'")
            expert["active_services"] = svcs_raw.split('\n') if svcs_raw else ["linux-service"]

        # Combine
        return {
            "cpu_percent": cpu_usage,
            "memory": {
                "total": mem.total,
                "available": mem.available,
                "percent": mem.percent
            },
            "security": security,
            "expert": expert,
            "system": {
                "users": expert["users"],
                "uptime_seconds": int(time.time() - psutil.boot_time()),
                "node": platform.node()
            },
            "timestamp": time.time()
        }
    except Exception as e:
        print(f"      [!] Error collecting system info: {e}")
        return {"error": str(e)}

# --- Embedded Auditor Class (Ported from backend/core/auditor.py) ---
import re
from typing import Dict, List, Optional

class AgentAuditor:
    """Authorized auditor that uses credentials to perform deep system inspection"""
    
    def __init__(self, ip: str, credential: Dict):
        self.ip = ip
        self.credential = credential
        self.client = None

    def connect(self) -> bool:
        """Attempt to establish SSH connection with provided credentials"""
        try:
            import paramiko
            self.client = paramiko.SSHClient()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            # Connection timeout of 10 seconds
            self.client.connect(
                hostname=self.ip,
                username=self.credential['username'],
                password=self.credential['password'],
                timeout=10,
                allow_agent=False,
                look_for_keys=False
            )
            return True
        except Exception as e:
            # print(f"Deep audit connection failed for {self.ip}: {e}")
            return False

    def exec_command(self, command: str, sudo_password: str = None) -> Optional[str]:
        """Execute a raw remote command and return the combined output (stdout + stderr).

        If `sudo_password` is provided, write it to the remote stdin (used with `sudo -S`).
        """
        try:
            stdin, stdout, stderr = self.client.exec_command(command, timeout=5)
            if sudo_password:
                try:
                    stdin.write(sudo_password + "\n")
                    stdin.flush()
                except Exception:
                    pass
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
            
            if use_sudo and self.credential.get('password'):
                # Do NOT interpolate the password into the remote shell. Use sudo -S and
                # write the password into the SSH channel's stdin to satisfy the prompt.
                wrapped = f"bash -c 'sudo -S {escaped}'"
                return self.exec_command(wrapped, sudo_password=self.credential.get('password'))
            else:
                wrapped = f"bash -c '{escaped}'"
                return self.exec_command(wrapped)

    def audit(self) -> Dict:
        """Perform a full deep audit of the system with platform detection"""
        if not self.connect():
            return None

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
            return None
        finally:
            if self.client:
                self.client.close()

    def _detect_os(self) -> str:
        """Detect the remote operating system type by probing for common utilities"""
        # 1. Test for Windows PowerShell
        win_test = self.exec_command("powershell.exe -Command \"$PSVersionTable.PSVersion.Major\"")
        if win_test and win_test.strip().isdigit():
            return "windows"
        
        # 2. Test for Darwin (MacOS)
        darwin_test = self.exec_command("uname -s")
        if darwin_test and "Darwin" in darwin_test:
            return "macos"

        # 3. Test for Android (getprop is standard on Android)
        android_test = self.exec_command("getprop ro.build.version.release")
        if android_test:
            cleaned = android_test.strip()
            if cleaned and (cleaned[0].isdigit() or "." in cleaned):
                return "android"
            
        # 4. Multi-Vendor Network Probes
        forti_test = self.exec_command("get system status")
        if forti_test and any(x in forti_test for x in ["FortiGate", "FortiOS", "Forti"]):
            return "network_fortinet"

        mikro_test = self.exec_command("/system resource print")
        if mikro_test and "mikrotik" in mikro_test.lower():
            return "network_mikrotik"

        tplink_test = self.exec_command("show system-info")
        if tplink_test and "TP-LINK" in tplink_test:
            return "network_tplink"
            
        ios_test = self.exec_command("show version")
        if ios_test and "Unknown" not in ios_test:
            if "Cisco" in ios_test or "IOS Software" in ios_test: return "network_cisco"
            if "ArubaOS" in ios_test or "Aruba" in ios_test: return "network_aruba"
            if "JUNOS" in ios_test: return "network_juniper"
            if "TiMOS" in ios_test or "Nokia" in ios_test: return "network_nokia"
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
        
        version_raw = self.exec_command(v_cmds["ver"]) or ""
        interface_raw = self.exec_command(v_cmds["int"]) or ""
        
        def clean_cli_output(text: str) -> str:
            if not text: return ""
            text = text.replace("--More--", "")
            lines = text.split('\n')
            cleaned = []
            for line in lines:
                if any(cmd in line for cmd in ["show ", "get system ", "terminal length"]): continue
                line = re.sub(r'^[\w\.\-]+\s?[#>]', '', line.strip())
                if line: cleaned.append(line)
            return '\n'.join(cleaned).strip()

        version_data = clean_cli_output(version_raw)
        interfaces = clean_cli_output(interface_raw)

        os_release = f"Network Infrastructure ({v_type.capitalize()})"
        serial_num = "Unknown"

        if v_type == "fortinet":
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

    def _audit_unknown(self) -> Dict:
        return {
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

    def _audit_linux(self) -> Dict:
        """Deep audit for Linux systems (Bash)"""
        os_release = self._exec_shell("cat /etc/os-release | grep PRETTY_NAME | cut -d'=' -f2 | tr -d '\"'")
        kernel = self._exec_shell("uname -r")
        uptime = self._exec_shell("uptime -p")
        load_avg = self._exec_shell("cat /proc/loadavg | awk '{print $1, $2, $3}'")
        sockets = self._exec_shell("ss -tuln | grep LISTEN | awk '{print $5}' | cut -d: -f2 | sort -un | tr '\\n' ','")
        mem_info = self._exec_shell("free -h | grep Mem | awk '{print $2, $3}'")
        disk_usage = self._exec_shell("df -h / | tail -1 | awk '{print $2, $3, $5}'")
        cpu_cores = self._exec_shell("nproc")
        cpu_model_raw = self._exec_shell("grep 'model name' /proc/cpuinfo | head -1 | cut -d: -f2")
        cpu_model = (cpu_model_raw or "").strip()
        users = (self._exec_shell("grep -E '/bin/(bash|sh|zsh|dash)$' /etc/passwd | cut -d: -f1 | tr '\n' ','") or "")
        # Processes, Networking, Services
        top_processes = self._exec_shell("ps -eo pid,pcpu,pmem,comm --sort=-pcpu | head -n 6 | tail -n 5")
        ip_addr = (self._exec_shell("ip -4 addr show | grep inet | awk '{print $NF \": \" $2}' | tr '\\n' ','") or "")
        services = self._exec_shell("systemctl list-units --type=service --state=running --no-pager --no-legend | head -n 10 | awk '{print $1}' | tr '\\n' ','")
        
        # Docker Details
        has_docker = self._exec_shell("command -v docker", "linux") is not None
        docker_info = {}
        if has_docker:
            container_count = self._exec_shell("docker ps -q | wc -l")
            container_names = (self._exec_shell("docker ps --format '{{.Names}}' | tr '\n' ','") or "")
            docker_info = {
                "running_containers": int(container_count) if container_count and container_count.isdigit() else 0,
                "names": [n for n in container_names.split(',') if n]
            }

        # Status Probes (Linux)
        # Check UFW with sudo escalation if possible
        fw_raw = self._exec_shell("ufw status", use_sudo=True) or ""
        if "root" in fw_raw.lower() and not "status: active" in fw_raw.lower():
            fw_status = "Permission Denied (Root Required)"
        else:
            fw_status = fw_raw.split("\n")[0] if fw_raw else "Inactive/Unknown"

        is_encrypted = self._exec_shell("lsblk -f | grep crypto", use_sudo=True) is not None
        vm_tools = self._exec_shell("systemctl is-active open-vm-tools qemu-guest-agent | grep active | head -1") or "None"

        # Antivirus detection (Linux)
        av_check = self._exec_shell("systemctl is-active clamav-daemon falcon-sensor s1pulse sentinelone-agent | grep active | head -1")
        if av_check and "active" in av_check:
             av_status = "Active (Linux AV)"
        else:
             has_clam = self._exec_shell("command -v clamscan") is not None
             av_status = "Not Detected / Missing" if not has_clam else "Installed (ClamAV)"
        
        # Pending updates (more robust parsing)
        pending_raw = self._exec_shell("apt-get upgrade -s | grep -P '^\\d+ upgraded' || yum check-update | grep -c 'updates'")
        pending_updates = pending_raw if pending_raw and pending_raw.strip().isdigit() else "0"

        return {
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

    def _audit_windows(self) -> Dict:
        """Deep audit for Windows systems (PowerShell)"""
        os_name = self._exec_shell("(Get-CimInstance Win32_OperatingSystem).Caption", "windows")
        kernel = self._exec_shell("[System.Environment]::OSVersion.Version.ToString()", "windows")
        uptime_cmd = "(New-TimeSpan -Start (Get-CimInstance Win32_OperatingSystem).LastBootUpTime).ToString().Split('.')[0]"
        uptime = self._exec_shell(uptime_cmd, "windows")
        sockets_cmd = "((Get-NetTCPConnection -State Listen).LocalPort | Sort-Object -Unique) -join ','"
        sockets = self._exec_shell(sockets_cmd, "windows")
        mem_cmd = "$m = Get-CimInstance Win32_OperatingSystem; \"$([Math]::Round($m.TotalVisibleMemorySize/1MB, 2))GB Used: $([Math]::Round(($m.TotalVisibleMemorySize-$m.FreePhysicalMemory)/1MB, 2))GB\""
        mem = self._exec_shell(mem_cmd, "windows")
        disk_cmd = "$d = Get-PSDrive C; \"$([Math]::Round($d.Used/1GB, 2))GB / $([Math]::Round(($d.Used+$d.Free)/1GB, 2))GB\""
        disk = self._exec_shell(disk_cmd, "windows")
        cpu = self._exec_shell("(Get-CimInstance Win32_Processor).Name", "windows")
        users = self._exec_shell("(Get-LocalUser | Select-Object -ExpandProperty Name | Where-Object { $_ }) -join ','", "windows")
        has_docker = self._exec_shell("Get-Service docker -ErrorAction SilentlyContinue", "windows") is not None
        docker_info = {}
        if has_docker:
            container_count = self._exec_shell("(docker ps -q | Measure-Object).Count", "windows")
            container_names = self._exec_shell("(docker ps --format '{{.Names}}') -join ','", "windows")
            docker_info = {
                "running_containers": int(container_count) if container_count and container_count.isdigit() else 0,
                "names": [n for n in container_names.split(',') if n] if container_names else []
            }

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

    def _audit_android(self) -> Dict:
        """Deep audit for Android systems (Shell)"""
        os_ver = self._exec_shell("getprop ro.build.version.release", "android")
        model = self._exec_shell("getprop ro.product.model", "android")
        kernel = self._exec_shell("uname -r", "android")
        uptime = self._exec_shell("uptime", "android")
        sockets = self._exec_shell("netstat -tuln | grep LISTEN | awk '{print $4}' | cut -d: -f2 | sort -un | tr '\\n' ','", "android")
        mem = self._exec_shell("free -h | grep Mem | awk '{print $2, $3}'", "android")
        top_processes = self._exec_shell("top -n 1 -b -m 5 -s cpu", "android")
        ip_addr = self._exec_shell("ip -4 addr show | grep inet | awk '{print $NF \": \" $2}' | tr '\\n' ','", "android")

        return {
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

    def _audit_macos(self) -> Dict:
        """Deep audit for macOS systems (Zsh/Bash)"""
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
        os_label = os_release.replace('\n', ' ') if os_release else 'Darwin'

        return {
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

    def _audit_bsd(self) -> Dict:
        """Deep audit for BSD systems (generic unix)"""
        os_release = self._exec_shell("uname -sr")
        kernel = self._exec_shell("uname -v")
        uptime = self._exec_shell("uptime")
        sockets = self._exec_shell("netstat -an | grep LISTEN | awk '{print $4}' | cut -d. -f2 | sort -un | tr '\\n' ','")
        
        return {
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

def try_audit(ip, port, credentials):
    """Attempt a lightweight SSH audit from the agent context using AgentAuditor"""
    if not credentials: return None
    try:
        import paramiko
        for cred in credentials:
            if cred.get('type') != 'ssh': continue
            
            # Use the embedded AgentAuditor class
            auditor = AgentAuditor(ip, cred)
            result = auditor.audit()
            
            if result:
                # Add source tag if needed, but return the deep_data directly if structure is flat
                # But careful, auditor implementation above returns a dict that MATCHES audit_data structure roughly.
                # However, core auditor wraps it in { "status": "success", "deep_data": {...} }
                # In my port above, I changed it to return just the deep_data content directly.
                # Let's adjust try_audit to return it as is, or wrapper.
                
                # Check what agent calls expect.
                # agent main loop: if deep_data: ... detailed_results.append({..., "audit_data": deep_data})
                # So we just need the inner dict.
                return result
                
    except Exception as e:
        print(f"      [!] Audit module error: {e}")
    return None

def is_admin():
    """Check if the agent is running with administrative privileges."""
    try:
        import ctypes
        if platform.system().lower() == 'windows':
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        return os.getuid() == 0
    except:
        return False

def _fetch_agent_credentials(credential_ids, task_id=None):
    if not credential_ids:
        return []
    if not all(isinstance(item, int) for item in credential_ids):
        return credential_ids

    payload = {"ids": credential_ids}
    if task_id is not None:
        payload["task_id"] = task_id

    try:
        res = requests.post(
            f"{BRAIN_URL}/agent/credentials",
            json=payload,
            headers=_agent_headers(),
            timeout=10,
            verify=AGENT_VERIFY,
        )
        res.raise_for_status()
        return res.json()
    except Exception as e:
        print(f"      [!] Credential fetch error: {e}")
    return None


def _deliver_task_result(payload, retries=3, timeout=30):
    for attempt in range(1, retries + 1):
        try:
            res = requests.post(
                f"{BRAIN_URL}/agent/task/result",
                json=payload,
                headers=_agent_headers(),
                timeout=timeout,
                verify=AGENT_VERIFY,
            )
            res.raise_for_status()
            return True
        except requests.HTTPError as e:
            status_code = e.response.status_code if e.response is not None else None
            print(f"  [!] Task result delivery attempt {attempt} failed: HTTP {status_code}: {e}")
            if status_code in (408, 429) or (status_code is not None and 500 <= status_code < 600):
                if attempt == retries:
                    return False
                time.sleep(5)
                continue
            return False
        except requests.RequestException as e:
            print(f"  [!] Task result delivery attempt {attempt} failed: {e}")
            if attempt == retries:
                return False
            time.sleep(5)
    return False


def process_scan_task(task_id, payload):
    """Execute a local subnet scan and optional deep audit from the agent"""
    target = payload.get("network_prefix")
    if target == "auto":
        print("    [*] Auto-detecting local network for expansion...")
        target = get_local_network_cidr()
        print(f"    [*] Resolved target scope: {target}")

    credentials = payload.get("credentials", [])
    if credentials and isinstance(credentials[0], int):
        credentials = _fetch_agent_credentials(credentials, task_id=task_id)
        if credentials is None:
            _deliver_task_result({
                "task_id": task_id,
                "status": "failed",
                "results": {"error": "Failed to fetch credentials from Brain"}
            }, retries=3, timeout=10)
            return
    ports = payload.get("ports", "1-65535")
    if ports == "all" or payload.get("mode") == "expansion":
        ports = "1-65535"
    
    # Ensure nmap is in PATH
    if platform.system().lower() == 'windows':
        common_paths = [r"C:\Program Files (x86)\Nmap", r"C:\Program Files\Nmap"]
        for p in common_paths:
            if os.path.exists(os.path.join(p, "nmap.exe")):
                if p not in os.environ["PATH"]: os.environ["PATH"] += os.pathsep + p
                break

    print(f"  [!] Starting High-Fidelity Scan Task #{task_id} for {target}...")
    admin = is_admin()
    if not admin:
        print("    [!] WARNING: Running as standard USER. OS detection/SYN scans may be limited.")

    try:
        try:
            import nmap
        except ImportError:
            raise Exception("Using Audit Expansion requires 'python-nmap' installed. Run: pip install python-nmap")

        nm = nmap.PortScanner()
        
        # Phase 1: Rapid Host Discovery
        print("    [*] Phase 1: Discovering hosts...")
        nm.scan(target, arguments="-sn -T4")
        active_hosts = nm.all_hosts()
        print(f"    [+] Found {len(active_hosts)} active hosts. Starting deep audits...")

        detailed_results = []
        active_ips = active_hosts

        # Phase 2: Per-Host Deep Audit
        from concurrent.futures import ThreadPoolExecutor
        
        def audit_host(host):
            print(f"      [*] Auditing {host} ({ports})...")
            p_nm = nmap.PortScanner()
            # -sV: Version, -T4: Faster, -p: Mandatory port range
            scan_args = f"-sV -Pn -p {ports} -T4"
            if admin: scan_args += " -O"
            
            try:
                p_nm.scan(host, arguments=scan_args)
                if host not in p_nm.all_hosts(): return None
                
                h_data = p_nm[host]
                os_match = h_data.get('osmatch', [])
                os_display = os_match[0].get('name', 'Unknown') if os_match else 'Unknown'
                
                found_ports = []
                ssh_open = False
                for proto in h_data.all_protocols():
                    p_info = h_data[proto]
                    for p_num, p_data in p_info.items():
                        if p_data['state'] == 'open':
                            found_ports.append({
                                "port_number": p_num,
                                "service": p_data.get('name', 'unknown'),
                                "version": (p_data.get('product', '') + " " + p_data.get('version', '')).strip(),
                                "state": "open"
                            })
                            if p_num == 22: ssh_open = True
                
                # Authenticated Inspection
                deep_data = None
                if ssh_open and credentials:
                    deep_data = try_audit(host, 22, credentials)
                
                return {
                    "ip": host,
                    "hostname": h_data.hostname() or "Unknown",
                    "os_info": os_display,
                    "ports": found_ports,
                    "deep_data": deep_data
                }
            except Exception as e:
                print(f"      [-] Audit failed for {host}: {e}")
                return None

        # Process in parallel small batches to avoid network congestion
        with ThreadPoolExecutor(max_workers=3) as pool:
            results = list(pool.map(audit_host, active_hosts))
            detailed_results = [r for r in results if r]

        # Report results back with retry logic
        result_data = {
            "task_id": task_id,
            "status": "completed",
            "results": {
                "active_ips": active_ips,
                "detailed_results": detailed_results
            }
        }
        
        if _deliver_task_result(result_data, retries=3, timeout=30):
            print(f"  [✓] Task #{task_id} completed and reported")
        else:
            print(f"  [!] Task #{task_id} result delivery failed after retries")
        
    except Exception as e:
        print(f"  [✗] Task #{task_id} failed: {e}")
        if not _deliver_task_result({
            "task_id": task_id,
            "status": "failed",
            "results": {"error": str(e)}
        }, retries=3, timeout=10):
            print(f"  [!] Failed to deliver failed task result for Task #{task_id} after retries")

def process_remediation_task(task_id, payload):
    """Execute a remediation command received from the brain"""
    ip = payload.get("ip")
    command = payload.get("command")
    os_info = payload.get("os_info", "linux")
    credentials = payload.get("credentials", [])
    if credentials and isinstance(credentials[0], int):
        credentials = _fetch_agent_credentials(credentials, task_id=task_id)
        if credentials is None:
            result_payload = {
                "task_id": task_id,
                "status": "failed",
                "results": {"output": "Failed to fetch credentials from Brain", "ip": ip, "command": command}
            }
            if not _deliver_task_result(result_payload, retries=3, timeout=10):
                print(f"  [!] Failed to deliver remediation credential failure for Task #{task_id} after retries")
            return

    print(f"  [!] Starting Remediation Task #{task_id} for {ip}...")
    
    try:
        success = False
        output = ""
        
        for cred in credentials:
            auditor = AgentAuditor(ip, cred)
            if auditor.connect():
                shell = "windows" if "windows" in os_info.lower() else "linux"
                use_sudo = (shell == "linux" and cred.get('password'))
                
                output = auditor._exec_shell(command, shell=shell, use_sudo=use_sudo)
                if output is None:
                    print(f"        [!] Remediation execution failed for credential {cred.get('name', 'unknown')}")
                    continue
                success = True
                break
        
        status = "completed" if success else "failed"
        result_payload = {
            "task_id": task_id,
            "status": status,
            "results": {
                "output": output if success else "Failed to connect or no matching credentials",
                "ip": ip,
                "command": command
            }
        }
        
    except Exception as e:
        status = "failed"
        result_payload = {
            "task_id": task_id,
            "status": "failed",
            "results": {"error": str(e)}
        }

    # Report back
    if _deliver_task_result(result_payload, retries=3, timeout=10):
        print(f"  [✓] Remediation Task #{task_id} reported: {status}")
    else:
        print(f"  [!] Failed to deliver remediation result for Task #{task_id} after retries")

def run_agent():
    global AGENT_ID
    print("Smart Audit Agent v3 starting...")
    hostname = socket.gethostname()
    
    # Get local IP
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('8.8.8.8', 80))
        ip_address = s.getsockname()[0]
    except:
        ip_address = "127.0.0.1"
    finally:
        s.close()

    # Initial Registration
    reg_data = {
        "hostname": hostname,
        "ip_address": ip_address,
        "os": platform.system(),
        "os_release": platform.release(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "memory_total": psutil.virtual_memory().total
    }

    try:
        print(f"  Registering with Brain at {BRAIN_URL}...")
        res = requests.post(f"{BRAIN_URL}/agent/register", json=reg_data, headers=AGENT_HEADERS, timeout=10, verify=AGENT_VERIFY)
        if res.status_code != 200:
            print(f"  ✗ Registration failed: {res.status_code} {res.text}")
            return

        response = res.json()
        agent_id = response.get('agent_id')
        agent_token = response.get('agent_token')
        if not agent_id or not agent_token:
            print(f"  ✗ Registration response missing agent_id or agent_token: {response}")
            return

        global AGENT_ID, AGENT_TOKEN
        AGENT_ID = agent_id
        AGENT_TOKEN = agent_token
        print(f"  ✓ Registered successfully. Agent ID: {AGENT_ID}")
    except Exception as e:
        print(f"  ✗ Connection to Brain failed: {e}")
        return

    # Heartbeat loop
    print("  Starting telemetry stream...")
    while True:
        try:
            sys_info = collect_system_info()
            # Debug: print the collected info to see if anything is None
            # print(f"DEBUG sys_info: {json.dumps(sys_info, indent=2)}")
            
            heartbeat = {
                "agent_id": agent_id,
                "system_info": sys_info
            }
            res = requests.post(f"{BRAIN_URL}/agent/heartbeat", json=heartbeat, headers=_agent_headers(), timeout=5, verify=AGENT_VERIFY)
            if res.status_code == 200:
                data = res.json()
                tasks = data.get("tasks", [])
                for task in tasks:
                    if task["type"] == "scan":
                        process_scan_task(task["id"], task["payload"])
                    elif task["type"] == "remediate":
                        process_remediation_task(task["id"], task["payload"])
            
            print(f"  [+] Heartbeat sent - CPU: {sys_info.get('cpu_percent')}% | Mem: {sys_info.get('memory', {}).get('percent')}%")
        except Exception as e:
            print(f"  [!] Telemetry error: {e}")
        
        time.sleep(15)  # Faster polling for task responsiveness

if __name__ == "__main__":
    run_agent()
