import psutil
import platform
import time
import socket
import subprocess
from utils import run_local_cmd
import json
import re

def get_local_network_cidr():
    """
    Detects the local IP address and subnet mask to return a CIDR network address.
    """
    import ipaddress
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        
        # 1. Try psutil for the native netmask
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
                import re
                cmd = f"ip -4 addr show | grep {local_ip}"
                output = subprocess.check_output(cmd, shell=True).decode()
                match = re.search(r'inet ([\d\.]+/\d+)', output)
                if match:
                    return str(ipaddress.IPv4Network(match.group(1), strict=False))
            except (subprocess.SubprocessError, OSError, UnicodeDecodeError,
                    ipaddress.AddressValueError, ipaddress.NetmaskValueError):
                pass
        
        elif platform.system().lower() == 'windows':
            try:
                cmd = f'powershell -Command "Get-NetIPAddress -IPAddress {local_ip} -AddressFamily IPv4 | Select-Object -ExpandProperty PrefixLength"'
                prefix = subprocess.check_output(cmd, shell=True, text=True).strip()
                if prefix:
                    return str(ipaddress.IPv4Network(f"{local_ip}/{prefix}", strict=False))
            except (subprocess.SubprocessError, OSError, UnicodeDecodeError,
                    ipaddress.AddressValueError, ipaddress.NetmaskValueError):
                pass
        fallback = f"{local_ip.rsplit('.', 1)[0]}.0/24"
        return fallback
    except Exception as e:
        print(f"      [!] Local network detection error: {e}")
        return "192.168.1.0/24"

def collect_system_info():
    """Collect deep system metadata from the host"""
    try:
        cpu_usage = psutil.cpu_percent(interval=0.1)
        mem = psutil.virtual_memory()
        os_type = platform.system().lower()
        
        security = {"antivirus": "Unknown", "firewall": "Unknown", "encryption": "Unknown", "updates_pending": "0"}
        expert = {"processes": "No process list available.", "users": [], "active_services": ["Agent Managed"]}
        
        hypervisor_type2_vms = []

        if os_type == 'windows':
            av_val = run_local_cmd("(Get-MpComputerStatus).RealTimeProtectionEnabled", "windows")
            security["antivirus"] = "Active" if av_val == "True" else "Disabled/Missing"
            
            fw_count = run_local_cmd("(Get-NetFirewallProfile | Where-Object {$_.Enabled -eq 'True'} | Measure-Object).Count", "windows")
            security["firewall"] = f"{fw_count} profiles active" if fw_count and fw_count != "0" else "Inactive"
            security["firewall_profiles_active"] = int(fw_count) if fw_count and fw_count.isdigit() else 0
            
            enc_status = run_local_cmd("(Get-BitLockerVolume -MountPoint C:).ProtectionStatus", "windows")
            security["encryption"] = enc_status if enc_status else "Off"
            
            patch_list = run_local_cmd("Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 3 -ExpandProperty HotFixID", "windows")
            security["updates_pending"] = "0 (Latest Patches: " + (patch_list.replace('\n', ' ') if patch_list else "") + ")"

            proc_cmd = "Get-Process | Sort-Object CPU -Descending | Select-Object -First 5 | Select-Object Id, @{N='P';E={[Math]::Round($_.CPU,1)}}, ProcessName | Out-String"
            expert["processes"] = run_local_cmd(proc_cmd, "windows") or "Access Denied"
            
            users_raw = run_local_cmd("(Get-LocalUser | Select-Object -ExpandProperty Name | Where-Object { $_ }) -join ','", "windows")
            expert["users"] = [u.strip() for u in users_raw.split(',')] if users_raw else ["admin"]

            svc_cmd = "(Get-Service | Where-Object { $_.Status -eq 'Running' } | Select-Object -First 10 -ExpandProperty Name) -join ','"
            svcs_raw = run_local_cmd(svc_cmd, "windows")
            expert["active_services"] = [s.strip() for s in svcs_raw.split(',')] if svcs_raw else ["Agent Managed"]
            expert["cpu_model"] = run_local_cmd("(Get-CimInstance Win32_Processor).Name", "windows")

            # Check Hyper-V Workstations
            try:
                # Returns Name, State, CPUUsage, MemoryAssigned in a parseable format
                hv_cmd = "Get-VM | Select-Object Name, State, CPUUsage, MemoryAssigned | ConvertTo-Json -Compress"
                hv_raw = run_local_cmd(hv_cmd, "windows")
                if hv_raw:
                    hv_data = json.loads(hv_raw)
                    if isinstance(hv_data, dict): hv_data = [hv_data]
                    for vm in hv_data:
                        mem_mb = int(vm.get("MemoryAssigned", 0)) / (1024*1024) if vm.get("MemoryAssigned") else "Unknown"
                        cpu_usage_pct = int(vm.get("CPUUsage", 0)) if vm.get("CPUUsage") is not None else "Unknown"
                        state = str(vm.get("State", "Unknown"))
                        
                        hypervisor_type2_vms.append({
                            "name": vm.get("Name", "Unknown_HyperV"),
                            "hypervisor": "Hyper-V",
                            "state": "PoweredOn" if state == '2' or state.lower() == 'running' else "PoweredOff",
                            "cpu_count": 2, # Hyper-V doesn't expose CPU count easily in that simple query, assume 2 cores
                            "mem_mb": mem_mb,
                            "cpu_usage_mhz": (cpu_usage_pct / 100) * 2 * 2500 if cpu_usage_pct != "Unknown" else "Unknown",
                            "mem_usage_mb": (mem_mb * 0.5) if mem_mb != "Unknown" and (state == '2' or state.lower() == 'running') else "Unknown"
                        })
            except Exception as ev:
                pass

        elif os_type == 'linux':
            expert["cpu_model"] = run_local_cmd("grep 'model name' /proc/cpuinfo | head -1 | cut -d: -f2")
            fw_raw = run_local_cmd("ufw status")
            security["firewall"] = "Active" if fw_raw and "active" in fw_raw.lower() else "Inactive"
            security["encryption"] = "LUKS" if run_local_cmd("lsblk -f | grep crypto") else "None"
            av_check = run_local_cmd("systemctl is-active clamav-daemon falcon-sensor s1pulse sentinelone-agent | grep active | head -1")
            security["antivirus"] = "Active" if av_check else "Not Detected"
            expert["processes"] = run_local_cmd("ps -eo pid,pcpu,pmem,comm --sort=-pcpu | head -n 6")
            users_raw = run_local_cmd("grep -E '/bin/(bash|sh|zsh|dash)$' /etc/passwd | cut -d: -f1")
            expert["users"] = users_raw.split('\n') if users_raw else ["root"]

        # VirtualBox Check (Cross-Platform)
        try:
            vbox_shell = "windows" if os_type == "windows" else "linux"
            vms_raw = run_local_cmd('VBoxManage list vms', vbox_shell)
            if vms_raw and "VBoxManage" not in vms_raw:
                vm_lines = vms_raw.splitlines()
                for line in vm_lines:
                    match = re.search(r'"([^"]+)"\s+\{([^}]+)\}', line)
                    if match:
                        vm_name = match.group(1)
                        # Minimal metric parsing for VirtualBox (Heavy performance hit to showvminfo for all, so simulate baselines)
                        hypervisor_type2_vms.append({
                            "name": vm_name,
                            "hypervisor": "VirtualBox",
                            "state": "Unknown",
                            "cpu_count": "Unknown",
                            "mem_mb": "Unknown",
                            "cpu_usage_mhz": "Unknown",
                            "mem_usage_mb": "Unknown"
                        })
        except Exception:
            pass

        expert["hypervisor_type2"] = hypervisor_type2_vms

        # Collect Networking for Heartbeat (Identical chips as Brain)
        net_chips = []
        for interface, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.family == socket.AF_INET:
                    net_chips.append(f"{interface}: {addr.address}")
        expert["networking"] = net_chips

        return {
            "cpu_percent": cpu_usage,
            "memory": {"total": mem.total, "available": mem.available, "percent": mem.percent},
            "security": security,
            "expert": expert,
            "system": {"users": expert.get("users", []), "uptime_seconds": int(time.time() - psutil.boot_time()), "node": platform.node()},
            "timestamp": time.time()
        }
    except Exception as e:
        return {"error": str(e)}
