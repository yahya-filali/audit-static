import platform
import socket
import psutil
import json
import requests
import sys
import time
import subprocess
import shutil
import os
import re
from datetime import datetime

BRAIN_URL = "http://localhost:8000/api/v1"
AGENT_VERSION = "2.1.0"
HEARTBEAT_INTERVAL = 60  # seconds

def collect_system_info():
    """Collects system information in a structure that matches the backend Auditor's 'deep_data' schema."""
    # Base system details
    hostname = socket.gethostname()
    os_name = platform.system()
    os_rel = platform.release()
    mem = psutil.virtual_memory()
    
    # Standards-aligned data structure
    data = {
        "hostname": hostname,
        "ip_address": socket.gethostbyname(hostname),
        "os": os_name,
        "os_release": os_rel,
        "machine": platform.machine(),
        "kernel": platform.version(),
        "uptime": f"Up {str(datetime.now() - datetime.fromtimestamp(psutil.boot_time())).split('.')[0]}",
        "load_avg": "0.0 0.0 0.0", # Default for non-linux
        "security": {
            "antivirus": "Not Detected",
            "firewall": "Unknown",
            "encryption": "None",
            "updates_pending": "0"
        },
        "capabilities": {
            "agent_managed": True,
            "version": AGENT_VERSION
        },
        "hardware": {
            "cpu": platform.processor() or f"{psutil.cpu_count()} Cores",
            "memory": f"{round(mem.total / (1024**3), 2)}GB Total",
            "disk_root": "Unknown"
        },
        "expert": {
            "top_processes": "",
            "active_services": [],
            "networking": []
        },
        "sockets": collect_sockets()
    }

    # Populate Hardware: Disk
    try:
        usage = psutil.disk_usage('/')
        data["hardware"]["disk_root"] = f"{round(usage.total / (1024**3), 2)}GB / {usage.percent}% used"
    except: pass

    # Collect Top Processes
    try:
        top_procs = []
        for p in sorted(psutil.process_iter(['pid', 'name', 'cpu_percent']), key=lambda x: x.info['cpu_percent'], reverse=True)[:5]:
            top_procs.append(f"{p.info['pid']} {p.info['cpu_percent']}% {p.info['name']}")
        data["expert"]["top_processes"] = "\n".join(top_procs)
    except: pass

    # Platform-specific enrichment
    if os_name == "Linux":
        collect_linux_security(data)
    elif os_name == "Windows":
        collect_windows_security(data)

    # Docker Details
    collect_docker_info(data)
    
    return data

def collect_docker_info(data):
    """Check for Docker and running containers"""
    has_docker = False
    docker_info = {"running_containers": 0, "names": []}
    try:
        # Resolve docker executable once (handle missing executable as Docker unavailable)
        docker_exe = shutil.which("docker")
        if docker_exe:
            try:
                if subprocess.call([docker_exe, "--version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0:
                    has_docker = True
                    # Try to get containers
                    try:
                        names_raw = subprocess.check_output([docker_exe, "ps", "--format", "{{.Names}}"], text=True, stderr=subprocess.DEVNULL).strip()
                        if names_raw:
                            docker_info["names"] = names_raw.split('\n')
                            docker_info["running_containers"] = len(docker_info["names"])
                    except:
                        pass
            except:
                pass
    except: pass
    
    data["capabilities"]["docker"] = has_docker
    data["docker_details"] = docker_info

def collect_linux_security(data):
    """Linux-specific security inspection matching Auditor schema"""
    # 1. Load Average
    try:
        data["load_avg"] = subprocess.check_output("cat /proc/loadavg | awk '{print $1, $2, $3}'", shell=True, text=True).strip()
    except: pass

    # 2. Firewall (UFW)
    try:
        fw_raw = subprocess.check_output(["ufw", "status"], stderr=subprocess.STDOUT).decode()
        # Ensure it matches "Status: active" or "Status: inactive"
        data["security"]["firewall"] = fw_raw.split("\n")[0]
    except:
        data["security"]["firewall"] = "Inactive/Unknown"

    # 3. Antivirus
    av_status = "Not Detected / Missing"
    try:
        # Check running services
        services_raw = subprocess.check_output(["systemctl", "list-units", "--type=service", "--state=running", "--no-pager", "--no-legend"], text=True)
        if "clamav-daemon" in services_raw: av_status = "Active (ClamAV)"
        elif "falcon-sensor" in services_raw: av_status = "Active (CrowdStrike)"
        
        data["expert"]["active_services"] = [line.split()[0] for line in services_raw.split('\n') if line][:10]
    except: pass
    data["security"]["antivirus"] = av_status

    # 4. Encryption
    try:
        subprocess.check_output("lsblk -f | grep crypto", shell=True)
        data["security"]["encryption"] = "LUKS/DM-Crypt"
        data["capabilities"]["encrypted"] = True
    except:
        data["security"]["encryption"] = "None"
        data["capabilities"]["encrypted"] = False

    # 5. OS details & Users
    try:
        with open("/etc/os-release") as f:
            rel = f.read()
            m = re.search(r'PRETTY_NAME="([^"]+)"', rel)
            if m: data["os_release"] = m.group(1)
        
        users_raw = subprocess.check_output("grep -E '/bin/(bash|sh|zsh|dash)$' /etc/passwd | cut -d: -f1", shell=True, text=True)
        data["system_users"] = [u for u in users_raw.split('\n') if u]
    except: pass

    # 6. Pending Updates
    try:
        pending = subprocess.check_output("apt-get upgrade -s | grep -P '^\\d+ upgraded' | cut -d' ' -f1", shell=True, text=True).strip()
        data["security"]["updates_pending"] = pending if pending else "0"
    except:
        data["security"]["updates_pending"] = "0"

def collect_windows_security(data):
    """Windows-specific security inspection matching Auditor schema"""
    def run_ps(cmd):
        try:
            return subprocess.check_output(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd], text=True).strip()
        except: return ""

    # 1. OS Info & Hardware
    os_name = run_ps("(Get-CimInstance Win32_OperatingSystem).Caption")
    if os_name: data["os_release"] = os_name
    
    cpu_name = run_ps("(Get-CimInstance Win32_Processor).Name")
    if cpu_name: data["hardware"]["cpu"] = cpu_name

    # 2. Firewall
    fw_count = run_ps("(Get-NetFirewallProfile | Where-Object {$_.Enabled -eq 'True'} | Measure-Object).Count")
    data["security"]["firewall_profiles_active"] = fw_count or "0"
    data["security"]["firewall"] = f"Enabled ({fw_count} profiles)" if fw_count and fw_count != "0" else "Disabled"
    
    # 3. Antivirus
    av_status = run_ps("(Get-MpComputerStatus).RealTimeProtectionEnabled")
    data["security"]["antivirus"] = "Active" if av_status == "True" else "Disabled/Missing"

    # 4. Encryption (Bitlocker)
    enc_status = run_ps("(Get-BitLockerVolume -MountPoint C:).ProtectionStatus")
    data["security"]["encryption"] = enc_status if enc_status else "Off"
    data["capabilities"]["encrypted"] = "On" in (enc_status or "")

    # 5. Expert: Services, Users, Networking
    svc_raw = run_ps("(Get-Service | Where-Object { $_.Status -eq 'Running' } | Select-Object -First 10 -ExpandProperty Name) -join ','")
    data["expert"]["active_services"] = svc_raw.split(',') if svc_raw else []
    
    users_raw = run_ps("(Get-LocalUser | Select-Object -ExpandProperty Name | Where-Object { $_ }) -join ','")
    data["system_users"] = users_raw.split(',') if users_raw else []

    net_raw = run_ps("(Get-CimInstance Win32_NetworkAdapterConfiguration | Where-Object {$_.IPEnabled -eq 'True'} | Select-Object -ExpandProperty IPAddress) -join ','")
    data["expert"]["networking"] = net_raw.split(',') if net_raw else []

    # 6. Patches
    patch_raw = run_ps("Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5 -ExpandProperty HotFixID")
    data["security"]["recent_patches"] = patch_raw.split() if patch_raw else []
    
    # VM Tools check
    vm_tools = run_ps("Get-Service -Name VMTools, vpc-agent, vmicheartbeat -ErrorAction SilentlyContinue | Where-Object {$_.Status -eq 'Running'} | Select-Object -ExpandProperty Name")
    data["capabilities"]["vm_tools"] = vm_tools if vm_tools else "None"

def collect_sockets():
    """Collect listening ports"""
    ports = set()
    for conn in psutil.net_connections(kind='inet'):
        if conn.status == 'LISTEN' and conn.laddr:
            ports.add(conn.laddr.port)
    return sorted(list(ports))

def scan_port(ip, port, timeout=0.1):
    """Check if a port is open"""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        return True
    except:
        return False
    finally:
        s.close()

import nmap

# Global Nmap Scanner instance
_NM_SCANNER = None

def get_nmap_scanner():
    global _NM_SCANNER
    if _NM_SCANNER is not None:
        return _NM_SCANNER
    
    # Windows-specific: ensure nmap is in PATH
    if platform.system().lower() == 'windows':
        common_paths = [
            r"C:\Program Files (x86)\Nmap",
            r"C:\Program Files\Nmap"
        ]
        for p in common_paths:
            if os.path.exists(os.path.join(p, "nmap.exe")):
                if p not in os.environ["PATH"]:
                    os.environ["PATH"] += os.pathsep + p
                break
    
    try:
        _NM_SCANNER = nmap.PortScanner()
        return _NM_SCANNER
    except Exception as e:
        print(f"[-] Nmap initialization failed: {e}")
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

def agent_scan_network(network_cidr, ports_to_scan=None):
    """
    Perform a high-fidelity local network scan.
    """
    nm = get_nmap_scanner()
    admin = is_admin()
    
    if not admin:
        print("[!] WARNING: Agent is NOT running as Administrator/Root.")
        print("[!] OS Fingerprinting and SYN scans will be disabled or less accurate.")

    # Enforce full scan range for expansion
    if not ports_to_scan or ports_to_scan == "all":
        ports_str = "1-65535"
        ports_to_scan_list = list(range(1, 65536))
    else:
        if isinstance(ports_to_scan, list):
            ports_str = ",".join(map(str, ports_to_scan))
            ports_to_scan_list = ports_to_scan
        else:
            ports_str = str(ports_to_scan)
            ports_to_scan_list = []

    active_ips = []
    detailed_results = []

    if network_cidr == "auto":
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            network_cidr = f"{local_ip.rsplit('.', 1)[0]}.0/24"
        except:
            network_cidr = "192.168.1.0/24"

    if nm:
        print(f"[*] Agent high-fidelity audit starting: {network_cidr}")
        try:
            # Phase 1: Rapid Host Discovery
            print("[*] Phase 1: Discovering active hosts...")
            # -sn: Ping scan, -T4: Aggressive timing for discovery
            nm.scan(hosts=network_cidr, arguments="-sn -T4")
            active_ips = [ip for ip in nm.all_hosts() if nm[ip].state() == 'up']
            print(f"[+] Found {len(active_ips)} active hosts. Starting individual audits...")

            # Phase 2: Per-Host Deep Audit
            # Using ThreadPoolExecutor to audit a few hosts in parallel for speed
            from concurrent.futures import ThreadPoolExecutor
            
            def audit_host(ip):
                print(f"  [*] Auditing {ip} (All Ports)...")
                # -sV: Version detection
                # -O: OS detection (Requires Admin)
                # --min-rate 1000: Keep it fast
                private_nm = nmap.PortScanner()
                
                # Windows specific: ensure nmap is in PATH for the new instance
                if platform.system().lower() == 'windows':
                    common_paths = [r"C:\Program Files (x86)\Nmap", r"C:\Program Files\Nmap"]
                    for p in common_paths:
                        if os.path.exists(os.path.join(p, "nmap.exe")):
                            if p not in os.environ["PATH"]: os.environ["PATH"] += os.pathsep + p
                            break

                scan_args = f"-sV -Pn -p {ports_str} -T4"
                if admin: scan_args += " -O"
                
                try:
                    private_nm.scan(ip, arguments=scan_args)
                    if ip not in private_nm.all_hosts(): return None
                    
                    h_data = private_nm[ip]
                    os_match = h_data.get('osmatch', [])
                    os_display = "Unknown"
                    if os_match:
                        target_os = os_match[0].get('name', 'Unknown')
                        os_type = ""
                        if 'osclass' in os_match[0] and os_match[0]['osclass']:
                            os_type = os_match[0]['osclass'][0].get('type', '')
                        os_display = f"{target_os} ({os_type})" if os_type else target_os

                    host_result = {
                        "ip": ip,
                        "hostname": h_data.hostname() or "Unknown",
                        "os_info": os_display,
                        "ports": [],
                        "deep_data": None
                    }

                    for proto in h_data.all_protocols():
                        p_info = h_data[proto]
                        for p_num, p_data in p_info.items():
                            if p_data['state'] == 'open':
                                host_result['ports'].append({
                                    "port_number": p_num,
                                    "service": p_data.get('name', 'unknown'),
                                    "version": (p_data.get('product', '') + " " + p_data.get('version', '')).strip()
                                })
                    
                    # Self-identification
                    if ip == socket.gethostbyname(socket.gethostname()):
                        host_result['deep_data'] = collect_system_info()
                        host_result['os_info'] = host_result['deep_data'].get('os_release', os_display)
                    
                    return host_result
                except Exception as e:
                    print(f"  [-] Audit failed for {ip}: {e}")
                    return None

            # Scan 3 hosts at a time to keep local network stable
            with ThreadPoolExecutor(max_workers=3) as pool:
                results = list(pool.map(audit_host, active_ips))
                detailed_results = [r for r in results if r]
            
            return active_ips, detailed_results

        except Exception as e:
            print(f"[-] Nmap high-fidelity scan failed: {e}. Falling back to Python.")

    # Fallback to Python scanner
    print(f"[*] Agent using Python fallback scanner: {network_cidr}")
    try:
        import ipaddress
        net = ipaddress.ip_network(network_cidr, strict=False)
        targets = list(net.hosts())[:254]
        
        from concurrent.futures import ThreadPoolExecutor
        
        def check_host(ip):
            ip_str = str(ip)
            for p in [80, 445, 22, 135, 3389]:
                if scan_port(ip_str, p, timeout=0.05): return ip_str
            return None

        with ThreadPoolExecutor(max_workers=50) as pool:
            active_ips = [r for r in list(pool.map(check_host, targets)) if r]

        for ip in active_ips:
            print(f"  [*] Fallback audit for {ip}...")
            open_ports = []
            def check_port(p, _ip=ip):
                if scan_port(_ip, p, timeout=0.3):
                    try:
                        svc = socket.getservbyport(p)
                    except:
                        svc = "unknown"
                    return {"port_number": p, "service": svc, "version": ""}
                return None
            
            # Use smaller chunks for high port counts
            with ThreadPoolExecutor(max_workers=200) as port_pool:
                p_results = list(port_pool.map(check_port, ports_to_scan_list))
                open_ports = [p for p in p_results if p]
            
            deep_data = None
            if ip == socket.gethostbyname(socket.gethostname()):
                deep_data = collect_system_info()

            detailed_results.append({
                "ip": ip,
                "hostname": "Discovered-by-Agent",
                "os_info": "Unknown",
                "ports": open_ports,
                "deep_data": deep_data
            })

    except Exception as e:
        print(f"[-] Fallback scan error: {e}")
        
    return active_ips, detailed_results

def process_tasks(tasks, agent_id):
    """Processes tasks assigned to this agent by the Brain."""
    for task in tasks:
        task_id = task["id"]
        t_type = task["type"]
        payload = task["payload"]
        
        print(f"[*] Processing task {task_id} ({t_type})...")
        
        try:
            if t_type == "scan":
                net = payload.get("network_prefix", "auto")
                ports = payload.get("ports", None)
                if payload.get("mode") == "comprehensive":
                    ports = "all"
                
                active_ips, detailed_results = agent_scan_network(net, ports)
                
                report_task_result(task_id, "completed", {
                    "active_ips": active_ips,
                    "detailed_results": detailed_results
                })
            else:
                report_task_result(task_id, "failed", {"error": f"Unknown task type: {t_type}"})
        except Exception as e:
            print(f"[-] Task {task_id} failed: {e}")
            report_task_result(task_id, "failed", {"error": str(e)})

def report_task_result(task_id, status, results):
    """Sends task results back to the backend."""
    try:
        requests.post(
            f"{BRAIN_URL}/agent/task/result",
            json={
                "task_id": task_id,
                "status": status,
                "results": results
            },
            timeout=15
        )
        print(f"[+] Task {task_id} reported as {status}")
    except Exception as e:
        print(f"[-] Failed to report task {task_id}: {e}")

def register_with_brain(max_retries=3):
    """Register agent with the Brain server"""
    data = collect_system_info()
    
    for attempt in range(max_retries):
        try:
            print(f"Attempting to register with Brain (attempt {attempt + 1}/{max_retries})...")
            response = requests.post(
                f"{BRAIN_URL}/agent/register",
                json=data,
                timeout=10
            )
            
            if response.status_code == 200:
                agent_data = response.json()
                agent_id = agent_data.get("agent_id")
                print(f"✓ Successfully registered with Brain!")
                print(f"  Agent ID: {agent_id}")
                return agent_id
            else:
                print(f"✗ Registration failed: {response.status_code} - {response.text}")
        
        except Exception as e:
            print(f"✗ Registration error: {e}")
        
        if attempt < max_retries - 1:
            time.sleep(2 ** attempt)
    
    return None

def send_heartbeat(agent_id):
    """Send heartbeat to Brain and process any pending tasks."""
    try:
        system_info = collect_system_info()
        response = requests.post(
            f"{BRAIN_URL}/agent/heartbeat",
            json={
                "agent_id": agent_id,
                "system_info": system_info
            },
            timeout=10
        )
        if response.status_code == 200:
            print(f"[{datetime.now().strftime('%H:%M:%S')}] ♥ Heartbeat sent")
            data = response.json()
            if data.get("tasks"):
                process_tasks(data["tasks"], agent_id)
            return True
    except Exception as e:
        print(f"[{datetime.now().strftime('%H:%M:%S')}] ✗ Heartbeat error: {e}")
    return False

def main():
    print("=" * 60)
    print(f"Smart Audit Agent v{AGENT_VERSION} (Task-Aware)")
    print("=" * 60)
    
    agent_id = register_with_brain()
    if not agent_id:
        print("✗ Failed to register. Check BRAIN_URL configuration.")
        return
    
    print(f"\n✓ Agent active - listening for tasks and sending telemetry")
    try:
        while True:
            send_heartbeat(agent_id)
            time.sleep(HEARTBEAT_INTERVAL)
    except KeyboardInterrupt:
        print("\n✓ Agent stopped")

if __name__ == "__main__":
    main()

