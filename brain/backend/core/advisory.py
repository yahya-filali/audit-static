from typing import Dict, Optional

class StrategicAdvisory:
    """
    Utility for generating professional-grade security advisories.
    Formats findings into an authoritative 'Observed | Impact | Recommendation' structure.
    Used for both CVE-specific vulnerabilities and broader infrastructure issues.
    """

    @staticmethod
    def get_structured_finding(
        observed: str,
        impact: str,
        remediation: str,
        prevention: str,
        verification: str,
        references: Optional[list] = None
    ) -> Dict:
        """Standardizes the structured output for the modern security dashboard."""
        return {
            "observed": observed,
            "impact": impact,
            "remediation": remediation,
            "prevention": prevention,
            "verification": verification,
            "references": references or []
        }

    @staticmethod
    def get_default_vulnerability_advisory(
        cve_id: str,
        product: str,
        severity: str,
        fix_hint: Optional[str] = None,
        references: Optional[list] = None,
        affected_versions: Optional[str] = None,
        version_detected: Optional[str] = None,
        attack_vector: Optional[str] = None,
        in_kev: bool = False,
        kev_due_date: Optional[str] = None,
        kev_ransomware: str = "Unknown",
        kev_notes: Optional[str] = None,
        epss_score: float = 0.0,
        category: str = "General",
        zone: str = "Internal",
        criticality: str = "Medium",
        role: str = "midpoint"
    ) -> Dict:
        """Generates a structured, context-aware CVE advisory."""
        
        # 1. Context-Aware Impact
        impact = f"Identified {severity.upper()} severity vulnerability in {product}."
        if zone == "External":
            impact += f" Exposure in the EXTERNAL zone makes this asset a high-probability target for automated scanners."
        elif zone == "Internal" and criticality == "High":
             impact += f" Lateral movement to this INTERNAL high-criticality asset could result in a Tier-0 infrastructure compromise."
        
        if epss_score > 0.1:
            impact += f" EPSS indicates a high likelihood of near-term exploitation ({epss_score*100:.1f}%)."

        # 2. Remediation (Immediate Actions)
        remediation = f"Update {product} to {fix_hint or 'the latest patched version'} immediately. "
        if in_kev:
            remediation += f"ACTION REQUIRED: CISA KEV mandates remediation by {kev_due_date}. "
        
        # 3. Prevention (Long-term hardening)
        if role == "endpoint":
            prevention_templates = {
                "App": "Implement browser-based security controls and Application Control (AppLocker) to prevent unsanctioned software execution.",
                "OS": "Enforce Endpoint Protection (EDR) and MDM-driven hardening baselines (e.g., Intune/Jamf).",
                "Network": "Use VPN always-on patterns and local firewall profiles to isolate the workstation from untrusted networks.",
                "Cloud": "Enforce Conditional Access policies that require a 'Healthy' device state for cloud resource access.",
                "IAM": "Decommission legacy NTLM and transition to Hardware MFA (Hello for Business / Yubikey)."
            }
        else: # Midpoint / Infrastructure
            prevention_templates = {
                "App": "Implement WAF virtual patching and migrate to a Zero-Trust Architecture to remove direct network dependency.",
                "OS": "Enforce immutable infrastructure patterns and standardize on a Hardened OS baseline (CIS Level 2).",
                "Network": "Transition to micro-segmentation and decommission legacy management protocols.",
                "Cloud": "Enforce MFA for all management actions and implement least-privilege IAM roles.",
                "IAM": "Decommission legacy NTLM/SMBv1 protocols and transition to hardware-backed identity providers."
            }
        prevention = prevention_templates.get(category, "Vulnerability Management lifecycle modernization.")

        # 4. Verification
        verification = f"Manual: Verify {product} version is {fix_hint or 'latest'} using system inventory tools."
        if "linux" in product.lower():
            verification = f"Command: dpkg -l | grep {product.split()[0]}"
        elif "windows" in product.lower():
            verification = f"Command: Get-Package -Name *{product.split()[0]}*"

        return StrategicAdvisory.get_structured_finding(
            observed=f"Vulnerability {cve_id} in {product}",
            impact=impact,
            remediation=remediation,
            prevention=prevention,
            verification=verification,
            references=references if references else [f"https://nvd.nist.gov/vuln/detail/{cve_id}"]
        )

    @staticmethod
    def get_port_advisory(
        port: int, 
        name: str, 
        severity: str,
        zone: str = "Internal",
        criticality: str = "Medium",
        category: str = "Network"
    ) -> Dict:
        """Expert-level advisory for port exposure with contextual awareness."""
        
        observed = f"Protocol {name} detected on Port {port}."
        
        # Context-Aware Impact
        impact = f"Service {name} is reachable in the {zone} zone."
        if zone == "External":
            impact += f" This public exposure is CRITICAL for unencrypted or management protocols."
        
        # Remediation
        remediation = f"Restrict Port {port} via host-based or network firewall to administration jump-hosts only."
        if port in [21, 23, 161]: # Legacy/Cleartext
            remediation = f"Decommission {name} (Port {port}) immediately in favor of encrypted alternatives (SSH/SFTP/SNMPv3)."
        
        # Prevention
        prevention = "Implement 'Deny-All' ingress policy and use Identity-Aware Proxies for administrative access."
        
        # Verification
        verification = f"Verify Port {port} is state: CLOSED or FILTERED using a scan from the {zone} boundary."

        return StrategicAdvisory.get_structured_finding(
            observed=observed,
            impact=impact,
            remediation=remediation,
            prevention=prevention,
            verification=verification,
            references=[f"https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml?search={port}"]
        )
