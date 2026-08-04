import os
import sys
import platform
import socket

# Configuration: Use Environment Variable or fall back to localhost
BRAIN_IP = os.getenv("BRAIN_IP", "localhost")
if len(sys.argv) > 1:
    BRAIN_IP = sys.argv[1]

BRAIN_SCHEME = os.getenv("BRAIN_SCHEME", "https")
BRAIN_URL = f"{BRAIN_SCHEME}://{BRAIN_IP}:8000/api/v1"
AGENT_SHARED_SECRET = os.getenv("AGENT_SHARED_SECRET")
if not AGENT_SHARED_SECRET:
    raise RuntimeError("AGENT_SHARED_SECRET must be configured for the agent")
if AGENT_SHARED_SECRET == "generate-a-long-random-agent-secret":
    raise RuntimeError("AGENT_SHARED_SECRET must not be the example placeholder; set a real secret")
AGENT_HEADERS = {"X-Agent-Key": AGENT_SHARED_SECRET}
# Whether HTTP clients should verify TLS certificates when contacting the Brain.
# Default is to verify (secure default). Callers should use this value when
# invoking `requests` or similar HTTP clients (pass as `verify=AGENT_VERIFY`).
AGENT_VERIFY = os.getenv("AGENT_VERIFY", "true").lower() not in ("0", "false", "no")

# Heartbeat interval
HEARTBEAT_INTERVAL = 15
TASKS_CHECK_INTERVAL = 15
