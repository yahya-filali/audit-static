import time
import socket
import platform
import requests
import psutil
from config import BRAIN_URL, HEARTBEAT_INTERVAL, AGENT_HEADERS, AGENT_VERIFY
from collector import collect_system_info
from tasks import process_scan_task, process_remediation_task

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

    # Registration
    try:
        reg_data = {
            "hostname": hostname,
            "ip_address": ip_address,
            "os": platform.system(),
            "os_release": platform.release(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "memory_total": psutil.virtual_memory().total
        }
        print(f"  Registering with Brain at {BRAIN_URL}...")
        res = requests.post(f"{BRAIN_URL}/agent/register", json=reg_data, headers=AGENT_HEADERS, timeout=10, verify=AGENT_VERIFY)
        
        if res.status_code == 200:
            agent_id = res.json().get('agent_id')
            print(f"  ✓ Registered. Agent ID: {agent_id}")
            if not agent_id:
                print("  [!] WARNING: Registered successfully but Brain did not return an Agent ID.")
        else:
            print(f"  ✗ Registration failed with status {res.status_code}: {res.text}")
            return
    except Exception as e:
        print(f"  ✗ Registration connection failed: {e}")
        return

    # Heartbeat loop (Independant from tasks)
    while True:
        try:
            sys_info = collect_system_info()
            heartbeat = {"agent_id": agent_id, "system_info": sys_info}
            res = requests.post(f"{BRAIN_URL}/agent/heartbeat", json=heartbeat, headers=AGENT_HEADERS, timeout=5, verify=AGENT_VERIFY)
            
            if res.status_code == 200:
                tasks = res.json().get("tasks", [])
                for task in tasks:
                    if task["type"] == "scan":
                        process_scan_task(task["id"], task["payload"])
                    elif task["type"] == "remediate":
                        process_remediation_task(task["id"], task["payload"])
            
            print(f"  [+] Heartbeat sent (Background processing active)")
        except Exception as e:
            print(f"  [!] Telemetry error: {e}")
        
        time.sleep(HEARTBEAT_INTERVAL)

if __name__ == "__main__":
    run_agent()
