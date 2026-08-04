from pyVim.connect import SmartConnect, Disconnect
from pyVmomi import vim
import ssl
import atexit
from datetime import datetime, timezone

class VSphereConnector:
    def __init__(self, host, user, password, port=443):
        self.host = host
        self.user = user
        self.password = password
        self.port = port
        self.si = None

    def connect(self):
        """Connect to vSphere Server"""
        # Use the platform trust store; install the private CA in deployments that use one.
        context = ssl.create_default_context()
        try:
            self.si = SmartConnect(host=self.host, user=self.user, pwd=self.password, port=self.port, sslContext=context)
            atexit.register(Disconnect, self.si)
            return True
        except Exception as e:
            print(f"Failed to connect to vSphere: {e}")
            return False

    def get_infrastructure_overview(self):
        """High-level summary of the entire vSphere environment"""
        if not self.si: return {}
        
        return {
            "clusters": self.get_clusters(),
            "hosts": self.get_hosts(),
            "vms": self.get_vms()
        }

    def get_clusters(self):
        """Analyze Cluster configuration (HA, DRS, Overcommitment)"""
        if not self.si: return []
        content = self.si.RetrieveContent()
        container = content.rootFolder
        view_type = [vim.ClusterComputeResource]
        container_view = content.viewManager.CreateContainerView(container, view_type, True)
        
        clusters = []
        for cluster in container_view.view:
            # HA and DRS status
            ha_enabled = cluster.configuration.dasConfig.enabled if cluster.configuration.dasConfig else False
            drs_enabled = cluster.configuration.drsConfig.enabled if cluster.configuration.drsConfig else False
            
            # Resource Summary
            summary = cluster.summary
            total_cpu = summary.totalCpu / 1000 # GHz
            total_mem = summary.totalMemory / (1024**3) # GB
            usage_cpu = summary.usageCpu / 1000
            usage_mem = summary.usageMemory / (1024**3)
            
            total_storage_gb = 0
            free_storage_gb = 0
            if hasattr(cluster, 'datastore'):
                for ds in cluster.datastore:
                    total_storage_gb += ds.summary.capacity / (1024**3)
                    free_storage_gb += ds.summary.freeSpace / (1024**3)
            usage_storage_gb = total_storage_gb - free_storage_gb
            
            clusters.append({
                "name": cluster.name,
                "ha_status": "Enabled" if ha_enabled else "Disabled",
                "drs_status": "Enabled" if drs_enabled else "Disabled",
                "resource_stats": {
                    "cpu_total_ghz": round(total_cpu, 2),
                    "mem_total_gb": round(total_mem, 2),
                    "cpu_usage_ghz": round(usage_cpu, 2),
                    "mem_usage_gb": round(usage_mem, 2),
                    "storage_total_gb": round(total_storage_gb, 2),
                    "storage_usage_gb": round(usage_storage_gb, 2),
                    "overcommitment_ratio": round((usage_mem / total_mem) if total_mem > 0 else 0, 2)
                }
            })
        return clusters

    def get_hosts(self):
        """Host level inspection (Patch Levels, Build Numbers)"""
        if not self.si: return []
        content = self.si.RetrieveContent()
        container = content.rootFolder
        view_type = [vim.HostSystem]
        container_view = content.viewManager.CreateContainerView(container, view_type, True)
        
        hosts = []
        for host in container_view.view:
            hosts.append({
                "name": host.name,
                "version": host.config.product.version,
                "build": host.config.product.build,
                "full_name": host.config.product.fullName,
                "state": host.runtime.connectionState,
                "uptime_days": round(host.summary.quickStats.uptime / 86400, 2) if host.summary.quickStats.uptime else 0
            })
        return hosts

    def get_vms(self):
        """Retrieve list of VMs with Snapshot Hygiene and Tools status"""
        if not self.si: return []
        content = self.si.RetrieveContent()
        container = content.rootFolder
        view_type = [vim.VirtualMachine]
        container_view = content.viewManager.CreateContainerView(container, view_type, True)
        
        vms_data = []
        now = datetime.now(timezone.utc)
        
        for vm in container_view.view:
            # Snapshot Analysis
            snapshots = []
            if vm.snapshot:
                def get_snaps(snap_list):
                    res = []
                    for s in snap_list:
                        age_days = (now - s.createTime).days
                        res.append({
                            "name": s.name,
                            "created": s.createTime.isoformat(),
                            "age_days": age_days,
                            "is_stale": age_days > 7
                        })
                        if s.childSnapshotList:
                            res.extend(get_snaps(s.childSnapshotList))
                    return res
                snapshots = get_snaps(vm.snapshot.rootSnapshotList)

            vms_data.append({
                "name": vm.name,
                "uuid": vm.config.uuid if vm.config else "N/A",
                "os": vm.config.guestFullName if vm.config else "Unknown",
                "state": vm.runtime.powerState if vm.runtime else "Unknown",
                "tools_status": vm.guest.toolsStatus if vm.guest else "Not Running",
                "ip_address": vm.guest.ipAddress if vm.guest and vm.guest.ipAddress else "N/A",
                "snapshots": snapshots,
                "stale_snapshots_count": sum(1 for s in snapshots if s['is_stale']),
                "resource_config": {
                    "cpu_count": vm.config.hardware.numCPU if vm.config else 0,
                    "mem_mb": vm.config.hardware.memoryMB if vm.config else 0,
                    "cpu_usage_mhz": vm.summary.quickStats.overallCpuUsage if vm.summary and vm.summary.quickStats else 0,
                    "mem_usage_mb": vm.summary.quickStats.guestMemoryUsage if vm.summary and vm.summary.quickStats else 0,
                    "storage_committed_bytes": vm.summary.storage.committed if vm.summary and vm.summary.storage else 0,
                    "storage_unshared_bytes": vm.summary.storage.unshared if vm.summary and vm.summary.storage else 0
                }
            })
        
        return vms_data

    def disconnect(self):
        if self.si:
            Disconnect(self.si)
            self.si = None
