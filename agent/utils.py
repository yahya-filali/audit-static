import platform
import subprocess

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
