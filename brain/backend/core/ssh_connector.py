import paramiko
from typing import Dict, Any

class SSHConnector:
    def __init__(self, hostname, username, password=None, key_filename=None, port=22):
        self.hostname = hostname
        self.username = username
        self.password = password
        self.key_filename = key_filename
        self.port = port
        self.client = None

    def connect(self) -> bool:
        """Establish SSH connection."""
        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            self.client.connect(
                hostname=self.hostname,
                port=self.port,
                username=self.username,
                password=self.password,
                key_filename=self.key_filename,
                timeout=10
            )
            return True
        except Exception as e:
            print(f"SSH Connection failed to {self.hostname}: {e}")
            return False

    def execute_command(self, command: str) -> Dict[str, Any]:
        """Execute a command on the remote host."""
        if not self.client:
            return {"error": "Not connected"}
        
        try:
            stdin, stdout, stderr = self.client.exec_command(command)
            return {
                "stdout": stdout.read().decode().strip(),
                "stderr": stderr.read().decode().strip(),
                "exit_status": stdout.channel.recv_exit_status()
            }
        except Exception as e:
            return {"error": str(e)}

    def collect_basic_info(self) -> Dict[str, Any]:
        """Collect basic OS info via SSH."""
        info = {}
        info['uname'] = self.execute_command("uname -a")
        info['disk_usage'] = self.execute_command("df -h")
        info['memory'] = self.execute_command("free -m")
        return info

    def disconnect(self):
        if self.client:
            self.client.close()
            self.client = None
