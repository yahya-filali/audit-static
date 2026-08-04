import requests
import time
import threading
from typing import Dict, Optional, List

class ThreatIntelProvider:
    """
    Unified provider for live threat intelligence from CISA KEV and FIRST.org EPSS.
    Implements per-hour caching for the heavy KEV catalog and real-time lookups for EPSS.
    """
    
    # CISA Known Exploited Vulnerabilities catalog
    KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    # FIRST.org Exploit Prediction Scoring System
    EPSS_URL = "https://api.first.org/data/v1/epss"
    
    _kev_cache = {}
    _kev_last_updated = 0
    _cache_lock = threading.Lock()
    
    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "Smart-Audit-Tool/1.0"})

    def _refresh_kev_if_needed(self):
        """Refresh the CISA KEV catalog if it's older than 1 hour"""
        now = time.time()
        if now - self._kev_last_updated < 3600 and self._kev_cache:
            return

        with self._cache_lock:
            # Check again inside lock
            if now - self._kev_last_updated < 3600 and self._kev_cache:
                return
            
            try:
                response = self.session.get(self.KEV_URL, timeout=10)
                if response.status_code == 200:
                    data = response.json()
                    new_cache = {}
                    for v in data.get("vulnerabilities", []):
                        cve_id = v.get("cveID")
                        if cve_id:
                            new_cache[cve_id] = {
                                "in_kev": True,
                                "due_date": v.get("dueDate"),
                                "ransomware_use": v.get("knownRansomwareUsage"),
                                "notes": v.get("notes")
                            }
                    self._kev_cache = new_cache
                    self._kev_last_updated = now
            except Exception as e:
                print(f"Failed to refresh CISA KEV: {e}")

    def get_cve_intel(self, cve_id: str) -> Dict:
        """
        Get enriched intelligence for a specific CVE from KEV and EPSS.
        Returns a dictionary with merged intelligence.
        """
        intel = {
            "in_kev": False,
            "kev_due_date": None,
            "kev_ransomware": "Unknown",
            "kev_notes": None,
            "epss_score": 0.0,
            "epss_percentile": 0.0
        }
        
        # 1. Check CISA KEV (cached)
        self._refresh_kev_if_needed()
        if cve_id in self._kev_cache:
            kev_data = self._kev_cache[cve_id]
            intel.update({
                "in_kev": True,
                "kev_due_date": kev_data["due_date"],
                "kev_ransomware": kev_data["ransomware_use"],
                "kev_notes": kev_data["notes"]
            })
            
        # 2. Check EPSS (live API)
        try:
            params = {"cve": cve_id}
            response = self.session.get(self.EPSS_URL, params=params, timeout=5)
            if response.status_code == 200:
                data = response.json().get("data", [])
                if data:
                    res = data[0]
                    intel["epss_score"] = float(res.get("epss", 0.0))
                    intel["epss_percentile"] = float(res.get("percentile", 0.0))
        except Exception as e:
            print(f"EPSS lookup failed for {cve_id}: {e}")
            
        return intel
