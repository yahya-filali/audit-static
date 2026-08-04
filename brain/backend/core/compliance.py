from typing import List, Dict, Optional

class ComplianceEngine:
    """Engine to map technical findings to regulatory control frameworks (CIS, ISO)."""
    
    # Mapping table: Finding Title/Pattern -> Compliance Controls
    CONTROL_MAPPING = {
        # 1. Unencrypted/Dangerous Management Protocols
        "Dangerous Port Open: 23 (Telnet)": {
            "cis": ["4.2", "4.8"],
            "iso": ["A.12.1.2", "A.13.1.1"]
        },
        "Telnet Management Enabled": {
            "cis": ["4.2", "4.8"],
            "iso": ["A.12.1.2", "A.13.1.1"]
        },
        "Dangerous Port Open: 21 (FTP)": {
            "cis": ["4.8"],
            "iso": ["A.13.1.1"]
        },
        "Unencrypted HTTP Management": {
            "cis": ["4.8"],
            "iso": ["A.13.1.1"]
        },

        # 2. Endpoint Protection
        "Real-time Antivirus Protection Disabled": {
            "cis": ["10.1", "10.2"],
            "iso": ["A.12.2.1"]
        },
        "Host Firewall Inactive": {
            "cis": ["4.4", "4.5"],
            "iso": ["A.13.1.1"]
        },
        "Storage Encryption Missing": {
            "cis": ["3.11"],
            "iso": ["A.18.1.5"]
        },

        # 3. Lifecycle & Patching
        "Legacy OS Detected": {
            "cis": ["2.1", "7.1"],
            "iso": ["A.12.6.1"]
        },
        "End-of-Life OS Detected": {
            "cis": ["2.1", "7.1"],
            "iso": ["A.12.6.1"]
        },
        "Legacy OS on Network": {
            "cis": ["2.1", "7.1"],
            "iso": ["A.12.6.1"]
        },

        # 4. Exposure & Access
        "Dangerous Port Open: 3389 (RDP)": {
            "cis": ["4.2"],
            "iso": ["A.13.1.1"]
        },
        "Dangerous Port Open: 445 (SMB)": {
            "cis": ["4.2"],
            "iso": ["A.13.1.1"]
        },
        "Excessive Local Identity Surface": {
            "cis": ["5.1", "6.1"],
            "iso": ["A.9.2.1"]
        },
        "Hidden Service Detected": {
            "cis": ["4.8"],
            "iso": ["A.13.1.1"]
        },
        "High System Load Detected": {
            "cis": ["12.1"],
            "iso": ["A.12.1.3"]
        },
        "Critical Disk Space Pressure": {
            "cis": ["12.1"],
            "iso": ["A.12.1.3"]
        },
        "Guest Integration Tools Missing": {
            "cis": ["4.2"],
            "iso": ["A.12.1.2"]
        },
        "High Availability Disabled": {
            "cis": ["11.1"],
            "iso": ["A.17.1.1"]
        },
        "High Memory Overcommitment": {
            "cis": ["12.1"],
            "iso": ["A.12.1.3"]
        },
        "Stale Snapshots Detected": {
            "cis": ["13.1"],
            "iso": ["A.12.3.1"]
        }
    }

    # Control Descriptions for tooltips/UI
    FRAMEWORK_DESCRIPTIONS = {
        "cis": {
            "2.1": "Inventory and Control of Software Assets",
            "3.11": "Encrypt Sensitive Data at Rest",
            "4.2": "Establish and Maintain a Secure Configuration",
            "4.4": "Maintain Secure Network Configurations",
            "4.5": "Manage Network Access Control",
            "4.8": "Maintain Secure Network Ports, Protocols, and Services",
            "5.1": "Establish and Maintain an Inventory of Accounts",
            "6.1": "Establish and Maintain an Inventory of Privileged Accounts",
            "7.1": "Establish and Maintain a Vulnerability Management Process",
            "10.1": "Deploy and Maintain Anti-Malware Software",
            "10.2": "Configure Automatic Anti-Malware Signature Updates",
            "11.1": "Establish and Maintain Data Recovery Capability",
            "12.1": "Monitor and Control Resource Use",
            "13.1": "Establish and Maintain Security Awareness and Training"
        },
        "iso": {
            "A.9.2.1": "User registration and de-registration",
            "A.12.1.2": "Change management",
            "A.12.1.3": "Capacity management",
            "A.12.2.1": "Controls against malware",
            "A.12.3.1": "Information backup",
            "A.12.6.1": "Management of technical vulnerabilities",
            "A.13.1.1": "Network controls",
            "A.17.1.1": "Planning information security continuity",
            "A.18.1.5": "Regulation of cryptographic controls"
        }
    }

    def map_issue(self, issue_title: str) -> Dict[str, List[str]]:
        """
        Maps a technical issue title to corresponding compliance control IDs.
        Uses fuzzy matching for titles that might vary slightly.
        """
        # Exact match
        if issue_title in self.CONTROL_MAPPING:
            return self.CONTROL_MAPPING[issue_title]
        
        # Substring/Pattern matching
        for pattern, controls in self.CONTROL_MAPPING.items():
            if pattern in issue_title:
                return controls
        
        # Vulnerabilities (from reports/CVEs)
        if "Vulnerability Detected" in issue_title or "CVE-" in issue_title:
            return {
                "cis": ["7.1"],
                "iso": ["A.12.6.1"]
            }
            
        return {"cis": [], "iso": []}

    def get_control_labels(self, issue_title: str) -> List[str]:
        """Returns a list of human-readable control labels for the UI."""
        mapping = self.map_issue(issue_title)
        labels = []
        
        for framework, controls in mapping.items():
            for ctrl_id in controls:
                desc = self.FRAMEWORK_DESCRIPTIONS.get(framework, {}).get(ctrl_id, "")
                label = f"{framework.upper()} {ctrl_id}"
                if desc:
                    label += f": {desc}"
                labels.append(label)
                
        return labels
