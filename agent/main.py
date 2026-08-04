import time
import socket
import platform
import requests
import psutil
from config import BRAIN_URL, HEARTBEAT_INTERVAL, AGENT_HEADERS, AGENT_VERIFY
from collector import collect_system_info
from tasks import process_scan_task, process_remediation_task


def register_agent(reg_data):
    """Register with the Brain and return the assigned agent ID."""
    try:
        print(f"  Registering with Brain at {BRAIN_URL}...")
        res = requests.post(f"{BRAIN_URL}/agent/register", json=reg_data, headers=AGENT_HEADERS, timeout=10, verify=AGENT_VERIFY)
        if res.status_code != 200:
            print(f"  ✗ Registration failed with status {res.status_code}: {res.text}")
            return None

        agent_id = res.json().get("agent_id")
        print(f"  ✓ Registered. Agent ID: {agent_id}")
        if not agent_id:
            print("  [!] WARNING: Registered successfully but Brain did not return an Agent ID.")
        return agent_id
    except Exception as e:
        print(f"  ✗ Registration connection failed: {e}")
        return None


def run_agent():
    print("🚀 Smart Audit Agent (Modular) starting...")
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

    reg_data = {
        "hostname": hostname,
        "ip_address": ip_address,
        "os": platform.system(),
        "os_release": platform.release(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "memory_total": psutil.virtual_memory().total
    }
    agent_id = register_agent(reg_data)
    if not agent_id:
        return

    # Heartbeat loop (Independant from tasks)
    while True:
        try:
            sys_info = collect_system_info()
            heartbeat = {"agent_id": agent_id, "system_info": sys_info}
            res = requests.post(f"{BRAIN_URL}/agent/heartbeat", json=heartbeat, headers=AGENT_HEADERS, timeout=5, verify=AGENT_VERIFY)
            
            if res.status_code != 200:
                print(f"  [!] Heartbeat rejected with status {res.status_code}: {res.text}")
                if res.status_code == 404 and "agent not found" in res.text.lower():
                    print("  [!] Brain no longer recognizes this agent; re-registering...")
                    agent_id = register_agent(reg_data)
                    if not agent_id:
                        return
                continue

            try:
                tasks = res.json().get("tasks", [])
            except (ValueError, AttributeError) as e:
                print(f"  [!] Invalid heartbeat response: {e}")
                tasks = []

            if not isinstance(tasks, list):
                print("  [!] Rejected heartbeat tasks: expected a list.")
                tasks = []

            for task in tasks:
                if not isinstance(task, dict):
                    print(f"  [!] Rejected malformed task: {task!r}")
                    continue

                task_type = task.get("type")
                task_id = task.get("id")
                payload = task.get("payload")
                if task_type not in {"scan", "remediate"} or not isinstance(task_id, int) or isinstance(task_id, bool) or not isinstance(payload, dict):
                    print(f"  [!] Rejected malformed task: id={task_id!r}, type={task_type!r}")
                    continue

                try:
                    if task_type == "scan":
                        process_scan_task(task_id, payload)
                    else:
                        process_remediation_task(task_id, payload)
                except Exception as e:
                    print(f"  [!] Failed to dispatch task {task_id}: {e}")
            
            print(f"  [+] Heartbeat sent (Background processing active)")
        except Exception as e:
            print(f"  [!] Telemetry error: {e}")
        
        time.sleep(HEARTBEAT_INTERVAL)

if __name__ == "__main__":
    run_agent()
