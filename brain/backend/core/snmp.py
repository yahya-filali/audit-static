import asyncio
import warnings
from typing import Dict, Optional, List

# Suppress the pysnmp-lextudio deprecation warning
warnings.filterwarnings("ignore", category=RuntimeWarning, message=".*pysnmp-lextudio.*")

from pysnmp.hlapi.asyncio import *

class SNMPAuditor:
    def __init__(self, community: str = "public"):
        self.community = community

    async def probe(self, ip: str) -> Optional[Dict]:
        """
        Probe a device using SNMP v2c to determine if it is a network asset
        """
        try:
            # Common MIBs for discovery
            # sysDescr: .1.3.6.1.2.1.1.1.0
            # sysName: .1.3.6.1.2.1.1.5.0
            # sysObjectID: .1.3.6.1.2.1.1.2.0
            
            # Use asyncio hlapi for non-blocking probes
            snmp_engine = SnmpEngine()
            auth_data = CommunityData(self.community, mpModel=1) # SNMP v2c
            transport = await UdpTransportTarget.create((ip, 161), timeout=1, retries=0)
            context = ContextData()

            # sysDescr
            error_indication, error_status, error_index, var_binds = await get_cmd(
                snmp_engine, auth_data, transport, context,
                ObjectType(ObjectIdentity('SNMPv2-MIB', 'sysDescr', 0))
            )

            if error_indication:
                return None
            
            if error_status:
                return None

            sys_descr = str(var_binds[0][1])
            
            # sysName
            _, _, _, name_binds = await get_cmd(
                snmp_engine, auth_data, transport, context,
                ObjectType(ObjectIdentity('SNMPv2-MIB', 'sysName', 0))
            )
            sys_name = str(name_binds[0][1]) if name_binds else ""

            return {
                "type": "network_infrastructure",
                "vendor": self._guess_vendor(sys_descr),
                "hostname": sys_name or ip,
                "description": sys_descr,
                "protocol": "SNMPv2c"
            }

        except Exception as e:
            return None

    def _guess_vendor(self, description: str) -> str:
        description = description.lower()
        if "cisco" in description: return "Cisco"
        if "procurve" in description or "aruba" in description or "hpe" in description: return "HP/Aruba"
        if "juniper" in description: return "Juniper"
        if "fortinet" in description: return "Fortinet"
        if "mikrotik" in description: return "MikroTik"
        if "ubiquiti" in description or "unifi" in description: return "Ubiquiti"
        if "synology" in description: return "Synology"
        if "brother" in description or "hp laserjet" in description or "epson" in description: return "Printer"
        return "Generic Network Device"
