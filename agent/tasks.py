import os
import platform
import time
import requests
import json
import threading
from config import BRAIN_URL, AGENT_HEADERS, AGENT_VERIFY
from collector import get_local_network_cidr
from auditor import AgentAuditor

def is_admin():
    try:
        import ctypes
        if platform.system().lower() == 'windows':
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        return os.getuid() == 0
    except:
        return False

def process_scan_task(task_id, payload):
    """Background thread for scanning"""
    threading.Thread(target=_execute_scan, args=(task_id, payload), daemon=True).start()

from concurrent.futures import ThreadPoolExecutor

def _report_task_progress(task_id, status, detailed_results, message=""):
    """Helper to send incremental status and results to the Brain"""
    payload = {
        "task_id": task_id,
        "status": status,
        "results": {
            "detailed_results": detailed_results,
            "message": message
        }
    }
    try:
        requests.post(f"{BRAIN_URL}/agent/task/result", json=payload, headers=AGENT_HEADERS, timeout=10, verify=AGENT_VERIFY)
    except Exception as e:
        print(f"      [!] Failed to report progress: {e}")


def _fetch_agent_credentials(credential_ids, task_id=None):
    """Fetch decrypted credentials from the Brain using the agent auth key."""
    if not credential_ids:
        return []
    if not all(isinstance(c, int) for c in credential_ids):
        return credential_ids

    payload = {"ids": credential_ids}
    if task_id is not None:
        payload["task_id"] = task_id

    try:
        res = requests.post(
            f"{BRAIN_URL}/agent/credentials",
            json=payload,
            headers=AGENT_HEADERS,
            timeout=10,
            verify=AGENT_VERIFY
        )
        if res.ok:
            return res.json()
        print(f"      [!] Failed to fetch credentials: {res.status_code} {res.text}")
    except Exception as e:
        print(f"      [!] Credential fetch error: {e}")
    return None


def _audit_single_host(host, ports, credentials):
    """Worker function for parallel auditing"""
    try:
        import nmap
        # Optimized scan arguments: 
        # -Pn: Skip discovery (since we already found it in Phase 1) - CRITICAL
        # --min-rate 1000: Ensure high throughput
        # --max-retries 1: Reduce wait on packet loss
        # -T4: Aggressive timing
        scan_args = f"-sV -Pn -p {ports} -T4 --min-rate 1000 --max-retries 1"
        if is_admin(): scan_args += " -O"
        
        p_nm = nmap.PortScanner()
        p_nm.scan(host, arguments=scan_args)
        
        if host in p_nm.all_hosts():
            h_data = p_nm[host]
            os_match = h_data.get('osmatch', [])
            os_display = os_match[0].get('name', 'Unknown') if os_match else 'Unknown'
            
            ports_list = []
            for proto in h_data.all_protocols():
                for p_num, p_data in h_data[proto].items():
                    if p_data['state'] == 'open':
                        ports_list.append({"port_number": p_num, "service": p_data.get('name', 'unknown')})
            
            audit_data = None
            # Only attempt audit if a management port is likely open (matching agent_v3 parity)
            audit_possible = any(p['port_number'] in [22, 23] for p in ports_list)
            
            if credentials and audit_possible:
                print(f"      [*] Starting Authenticated Audit on {host} (Found {len(credentials)} credentials in vault)...")
                for cred in credentials:
                    print(f"        [-] Attempting credential: {cred.get('name', 'Unknown')}")
                    # Flexible authentication: No longer restricted to Port 22
                    auditor = AgentAuditor(host, cred)
                    audit_res = auditor.audit()
                    if audit_res and audit_res.get("status") == "success":
                        print(f"        [✓] Audit SUCCESSFUL for {host} using {cred.get('name')}")
                        audit_data = audit_res.get("deep_data")
                        break
                    else:
                        print(f"        [!] Auth failed or service unreachable for {cred.get('name')}")
            else:
                if not credentials:
                    print(f"      [ ] No credentials available for {host} in vault.")
                elif not audit_possible:
                    print(f"      [ ] Credentials present in vault but no management ports (22/23) open on {host}; skipping auth audit.")
                else:
                    print(f"      [ ] Skipping authenticated audit for {host}.")

            return {
                "ip": host,
                "hostname": h_data.hostname() or "Unknown",
                "os_info": os_display,
                "ports": ports_list,
                "audit_data": audit_data
            }
    except Exception as e:
        print(f"      [!] Error auditing {host}: {e}")
    return None

def _execute_scan(task_id, payload):
    print(f"  [!] Starting Background High-Fidelity Scan Task #{task_id}...")
    target = payload.get("network_prefix")
    if target == "auto": target = get_local_network_cidr()
    credentials = payload.get("credentials", [])
    if credentials and isinstance(credentials[0], int):
        credentials = _fetch_agent_credentials(credentials, task_id=task_id)
        if credentials is None:
            _report_task_progress(task_id, "failed", [], "Failed to fetch credentials from Brain")
            return
    ports = payload.get("ports", "1-65535")
    if ports == "all" or payload.get("mode") == "expansion": ports = "1-65535"
    
    try:
        import nmap
        nm = nmap.PortScanner()
        # Fast discovery
        print(f"    [*] Phase 1: Discovering hosts on {target}...")
        nm.scan(target, arguments="-sn -T4")
        active_ips = nm.all_hosts()
        print(f"    [+] Found {len(active_ips)} active hosts. Starting Parallel Deep Audits...")
        
        # Initial report
        _report_task_progress(task_id, "running", [], f"Discovery complete: {len(active_ips)} hosts found. Launching parallel audits...")

        detailed_results = []
        # Parallel performance: Scan multiple hosts at once
        max_workers = 3 # Match agent_v3.py parallel level for stability
        from concurrent.futures import as_completed
        # Throttle config: send full detailed_results every N hosts or every T seconds
        progress_batch_size = 5
        progress_interval = 5.0
        last_full_report_time = time.time()
        last_full_report_count = 0

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Map host audits
            future_to_host = {executor.submit(_audit_single_host, host, ports, credentials): host for host in active_ips}

            for i, future in enumerate(as_completed(future_to_host)):
                result = future.result()
                if result:
                    detailed_results.append(result)

                # Report after each host finish for real-time UI updates
                msg = f"Auditing in progress: {len(detailed_results)} machines scanned. ({i+1}/{len(active_ips)} processed)"

                # Decide whether to send the full detailed_results or a lightweight update
                send_full = False
                if (len(detailed_results) - last_full_report_count) >= progress_batch_size:
                    send_full = True
                elif (time.time() - last_full_report_time) >= progress_interval:
                    send_full = True
                elif i + 1 >= len(active_ips):
                    send_full = True

                if send_full:
                    _report_task_progress(task_id, "running", detailed_results, msg)
                    last_full_report_time = time.time()
                    last_full_report_count = len(detailed_results)
                else:
                    # Lightweight update: send only the latest result (if any) to avoid re-sending large lists
                    lightweight = [result] if result else []
                    _report_task_progress(task_id, "running", lightweight, msg)

        # Final report
        _report_task_progress(task_id, "completed", detailed_results, f"Parallel Scan complete. {len(detailed_results)} hosts audited.")
        print(f"  [✓] Parallel Scan Task #{task_id} completed.")
    except Exception as e:
        print(f"  [✗] Scan Task #{task_id} failed: {e}")
        _report_task_progress(task_id, "failed", [], str(e))

def process_remediation_task(task_id, payload):
    threading.Thread(target=_execute_remediation, args=(task_id, payload), daemon=True).start()

def _execute_remediation(task_id, payload):
    print(f"  [!] Starting Background Remediation Task #{task_id}...")
    ip = payload.get("ip")
    command = payload.get("command")
    os_info = payload.get("os_info", "linux")
    credentials = payload.get("credentials", [])
    if credentials and isinstance(credentials[0], int):
        credentials = _fetch_agent_credentials(credentials, task_id=task_id)
        if credentials is None:
            _report_task_progress(task_id, "failed", {"output": "Failed to fetch credentials from Brain"}, "Remediation requires credentials")
            return

    if not credentials:
        _report_task_progress(task_id, "failed", {"output": "No credentials available"}, "Remediation requires credentials")
        return

    success = False
    output = None
    for cred in credentials:
        try:
            auditor = AgentAuditor(ip, cred)
            if not auditor.connect():
                print(f"        [!] Remediation auth failed for credential {cred.get('name', 'unknown')}")
                continue

            shell = "windows" if "windows" in os_info.lower() else "linux"
            use_sudo = shell == "linux" and bool(cred.get('password'))
            output = auditor._exec_shell(command, shell=shell, use_sudo=use_sudo)
            if output is None:
                print(f"        [!] Remediation execution failed for credential {cred.get('name', 'unknown')}")
                continue
            success = True
            break
        except Exception as e:
            print(f"        [!] Remediation command error: {e}")
            continue

    status = "completed" if success else "failed"
    message = output if success else "Failed to connect or execute remediation command"
    _report_task_progress(task_id, status, {"output": message, "ip": ip, "command": command}, "Remediation task finished")
