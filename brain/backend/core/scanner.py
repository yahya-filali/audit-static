import socket
import concurrent.futures
import platform
import subprocess
import ipaddress
import psutil
import nmap
import os
from typing import List, Dict, Callable, Optional


class NetworkScanner:
    def __init__(self, progress_callback: Optional[Callable] = None):
        """
        Initialize NetworkScanner with optional progress callback
        
        Args:
            progress_callback: Function to call with progress updates (percentage, message)
        """
        self.results = []
        self.progress_callback = progress_callback
        self.nm = None
        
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
                        print(f"Added Nmap to PATH: {p}")
                    break

        # Try to initialize nmap
        try:
            self.nm = nmap.PortScanner()
            print("Nmap successfully initialized.")
        except Exception as e:
            print(f"Nmap not found or initialization failed: {e}. Falling back to native scanning.")

    def _update_progress(self, percentage: float, message: str = ""):
        """Update progress if callback is provided"""
        if self.progress_callback:
            self.progress_callback(percentage, message)

    @staticmethod
    def get_local_network() -> str:
        """
        Detects the local IP address and subnet mask to return a CIDR network address.
        Attempts to find the actual netmask using psutil, with OS-specific fallbacks.
        """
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
                            print(f"[+] Detected local network: {network} on {interface}")
                            return str(network)
            
            # 2. OS-Specific Fallback (if psutil lacks netmask info)
            if platform.system().lower() == 'linux':
                try:
                    # Parse 'ip addr' for the CIDR prefix
                    cmd = f"ip -4 addr show | grep {local_ip}"
                    output = subprocess.check_output(cmd, shell=True).decode()
                    import re
                    match = re.search(r'inet ([\d\.]+/\d+)', output)
                    if match:
                        cidr = match.group(1)
                        network = ipaddress.IPv4Network(cidr, strict=False)
                        print(f"[+] Detected local network via ip-addr: {network}")
                        return str(network)
                except:
                    pass
            elif platform.system().lower() == 'windows':
                try:
                    # Windows PowerShell approach to get PrefixLength directly
                    cmd = f'powershell -Command "Get-NetIPAddress -IPAddress {local_ip} -AddressFamily IPv4 | Select-Object -ExpandProperty PrefixLength"'
                    prefix = subprocess.check_output(cmd, shell=True, text=True).strip()
                    if prefix:
                        network = ipaddress.IPv4Network(f"{local_ip}/{prefix}", strict=False)
                        print(f"[+] Detected local network via PowerShell: {network}")
                        return str(network)
                except:
                    pass

            # 3. Final Fallback (Last resort)
            fallback = f"{local_ip.rsplit('.', 1)[0]}.0/24"
            print(f"[!] Warning: Precise netmask detection failed for {local_ip}. Using fallback: {fallback}")
            return fallback
        except Exception as e:
            print(f"[!] Critical network detection error: {e}")
            return "192.168.1.0/24"

    def ping_host(self, ip: str) -> bool:
        """Pings a host to check if it's alive."""
        param = '-n' if platform.system().lower() == 'windows' else '-c'
        timeout_param = '-w' if platform.system().lower() == 'windows' else '-W'
        timeout_value = '1000' if platform.system().lower() == 'windows' else '1'
        
        command = ['ping', param, '1', timeout_param, timeout_value, str(ip)]
        
        try:
            result = subprocess.run(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=2,
                text=True
            )
            if result.returncode == 0:
                if platform.system().lower() == 'windows':
                    return 'Reply from' in result.stdout or 'Réponse de' in result.stdout or 'TTL=' in result.stdout
                return True
            return False
        except:
            return False

    def scan_port(self, ip: str, port: int, timeout: float = 0.5) -> bool:
        """Checks if a port is open on a given IP."""
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect((ip, port))
            return True
        except:
            return False
        finally:
            s.close()

    def discover_active_hosts(self, network_cidr: str, max_workers: int = 100) -> List[str]:
        """Scans a network for active hosts."""
        if self.nm:
            print(f"Using Nmap for discovery on {network_cidr}...")
            self._update_progress(10, f"Discovery starting via Nmap: {network_cidr}")
            try:
                # -sn: Ping scan (disable port scan)
                self.nm.scan(hosts=network_cidr, arguments='-sn')
                active_ips = [h for h in self.nm.all_hosts() if self.nm[h].state() == 'up']
                print(f"Nmap discovery complete: {len(active_ips)} active hosts.")
                self._update_progress(100, f"Discovered {len(active_ips)} hosts via Nmap")
                return active_ips
            except Exception as e:
                print(f"Nmap discovery failed: {e}. Falling back to native.")

        # Fallback to Python ping scan
        active_ips = []
        try:
            network = ipaddress.IPv4Network(network_cidr, strict=False)
        except:
            return []
            
        hosts = list(network.hosts())
        total_ips = len(hosts)
        completed = 0
        
        self._update_progress(0, f"Native scanning {network_cidr}")
        workers = min(max_workers, total_ips)
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            future_to_ip = {executor.submit(self.ping_host, str(ip)): str(ip) for ip in hosts}
            for future in concurrent.futures.as_completed(future_to_ip):
                if future.result():
                    active_ips.append(future_to_ip[future])
                completed += 1
                if completed % 10 == 0:
                    self._update_progress((completed / total_ips) * 100, f"Discovered {len(active_ips)} hosts")
        
        return active_ips

    def scan_ports_for_hosts(
        self, 
        ips: List[str], 
        ports: Optional[List[int]] = None,
        max_workers: int = 100
    ) -> List[Dict]:
        """Scans ports with professional details if Nmap is available."""
        if self.nm:
            if not ips:
                return []

            print(f"Using Nmap for professional port scan on {len(ips)} hosts...")
            results = []
            hostname_cache = {}
            batch_size = min(5, len(ips))
            
            # Handle "all ports" or specific list
            if ports:
                ports_str = ",".join(map(str, ports))
            else:
                # Nmap shorthand for 1-65535, optimized for speed
                ports_str = "1-65535" 
            
            args = f"-sV -Pn -p {ports_str} --min-rate 1000 -T4"
            os_retry_args = f"{args} -O --osscan-guess"
            
            for batch_index in range(0, len(ips), batch_size):
                batch = ips[batch_index:batch_index + batch_size]
                host_list = ",".join(batch)
                print(f"  Scanning batch: {host_list}")
                self._update_progress((batch_index / len(ips)) * 100, f"Audit batch in progress: {host_list}")
                
                try:
                    self.nm.scan(hosts=host_list, arguments=args)
                    for ip in batch:
                        if ip not in self.nm.all_hosts():
                            continue
                        h_data = self.nm[ip]
                        os_match = h_data.get('osmatch', [])
                        
                        if not os_match:
                            try:
                                self.nm.scan(hosts=ip, arguments=os_retry_args)
                                h_data = self.nm[ip]
                                os_match = h_data.get('osmatch', [])
                            except Exception:
                                pass
                        
                        target_os = "Unknown"
                        os_type = ""
                        
                        if os_match:
                            target_os = os_match[0].get('name', 'Unknown')
                            if 'osclass' in os_match[0] and os_match[0]['osclass']:
                                os_type = os_match[0]['osclass'][0].get('type', '')
                        
                        os_display = f"{target_os} ({os_type})" if os_type else target_os
                        hostname = h_data.hostname() or hostname_cache.get(ip) or "Unknown"
                        if hostname != "Unknown":
                            hostname_cache[ip] = hostname
                        
                        host_result = {
                            "ip": ip,
                            "status": "up",
                            "hostname": hostname,
                            "os_info": os_display,
                            "ports": []
                        }
                        
                        # Process port results
                        for proto in h_data.all_protocols():
                            p_info = h_data[proto]
                            for p_num, p_data in p_info.items():
                                if p_data['state'] == 'open':
                                    host_result['ports'].append({
                                        "port_number": p_num,
                                        "service": p_data.get('name', 'unknown'),
                                        "version": (p_data.get('product', '') + " " + p_data.get('version', '')).strip()
                                    })
                        results.append(host_result)
                except Exception as e:
                    print(f"Nmap scan failed for batch {host_list}: {e}")
            
            self._update_progress(100, "Professional scan complete")
            return results

        # Fallback to simple scan
        workers = min(max_workers, 200)
        # Treat ports==None as the scanner's all-ports selection (1-65535)
        ports_list = ports if ports is not None else range(1, 65536)
        total_scans = len(ips) * len(ports_list)
        completed = 0
        
        def scan_host_port(ip: str, port: int) -> tuple:
            is_open = self.scan_port(ip, port)
            hostname = "Unknown"
            try:
                # Try to get hostname if not already done for this IP
                hostname = socket.getfqdn(ip)
            except:
                pass
            return (ip, port, is_open, hostname)
        
        host_results = {ip: {"ip": ip, "status": "up", "hostname": "Unknown", "ports": []} for ip in ips}
        hostname_cache = {}

        # Resolve each host's name once, then reuse it for all port scans.
        for ip in ips:
            try:
                hostname_cache[ip] = socket.getfqdn(ip) or "Unknown"
            except:
                hostname_cache[ip] = "Unknown"
            host_results[ip]['hostname'] = hostname_cache[ip]
        
        task_iter = ((ip, port) for ip in ips for port in ports_list)
        in_flight = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            while True:
                while len(in_flight) < workers:
                    try:
                        ip, port = next(task_iter)
                    except StopIteration:
                        break
                    future = executor.submit(scan_host_port, ip, port)
                    in_flight[future] = (ip, port)

                if not in_flight:
                    break

                done, _ = concurrent.futures.wait(in_flight, return_when=concurrent.futures.FIRST_COMPLETED)
                for future in done:
                    ip, port = in_flight.pop(future)
                    _, _, is_open = future.result()
                    if is_open:
                        host_results[ip]['ports'].append({"port_number": port, "service": "unknown", "version": ""})
                    completed += 1
                    if completed % 20 == 0:
                        self._update_progress((completed / total_scans) * 100, f"Port scan: {completed}/{total_scans}")

        return list(host_results.values())
