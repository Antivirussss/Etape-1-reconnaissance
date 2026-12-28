import socket
import urllib.parse
import requests
from typing import Dict, List, Any

try:
    import dns.resolver
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False

class PassiveRecon:
    """Module de Reconnaissance Passive (OSINT & Non-Intrusif)."""

    def __init__(self, target: str):
        # Extraire le nom de domaine propre
        parsed = urllib.parse.urlparse(target if "://" in target else f"http://{target}")
        self.target_url = target if "://" in target else f"https://{target}"
        self.domain = parsed.netloc or parsed.path
        if ":" in self.domain:
            self.domain = self.domain.split(":")[0]

    def get_dns_records(self) -> Dict[str, List[str]]:
        """Récupère les enregistrements DNS principaux."""
        results = {}
        
        # Résolution d'adresse IP basique (fallback natif)
        try:
            ip_list = socket.gethostbyname_ex(self.domain)[2]
            results["A"] = ip_list
        except Exception as e:
            results["A"] = [f"Erreur de résolution IP : {str(e)}"]

        if DNS_AVAILABLE:
            record_types = ["AAAA", "MX", "TXT", "NS", "CNAME", "SOA"]
            for r_type in record_types:
                try:
                    answers = dns.resolver.resolve(self.domain, r_type)
                    results[r_type] = [str(r.to_text()) for r in answers]
                except Exception:
                    results[r_type] = []
        else:
            results["note"] = ["Installez dnspython (`pip install dnspython`) pour la résolution avancée MX/TXT/NS."]

        return results

    def fetch_crtsh_subdomains(self) -> List[str]:
        """Énumère les sous-domaines passifs via crt.sh (Transparence des certificats SSL)."""
        url = f"https://crt.sh/?q=%.{self.domain}&output=json"
        subdomains = set()
        
        try:
            res = requests.get(url, timeout=10)
            if res.status_code == 200:
                data = res.json()
                for entry in data:
                    name_value = entry.get("name_value", "")
                    for sub in name_value.split("\n"):
                        sub = sub.strip().lower()
                        if sub and not sub.startswith("*.") and sub.endswith(self.domain):
                            subdomains.add(sub)
        except Exception as e:
            print(f"[-] Erreur de requête crt.sh : {str(e)}")

        return sorted(list(subdomains))

    def audit_security_headers(self) -> Dict[str, Any]:
        """Examine les en-têtes HTTP de sécurité et la pile technique."""
        audit = {
            "server": "Inconnu",
            "x_powered_by": "Non détecté",
            "headers_present": [],
            "headers_missing": [],
            "status_code": None
        }

        security_headers = [
            "Strict-Transport-Security",
            "Content-Security-Policy",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Referrer-Policy",
            "Permissions-Policy"
        ]

        try:
            res = requests.get(self.target_url, timeout=8, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) RedTeam-Recon/1.0"})
            audit["status_code"] = res.status_code
            headers = res.headers

            audit["server"] = headers.get("Server", "Non spécifié")
            audit["x_powered_by"] = headers.get("X-Powered-By", "Non détecté")

            for h in security_headers:
                if h in headers:
                    audit["headers_present"].append(f"{h}: {headers[h]}")
                else:
                    audit["headers_missing"].append(h)

        except Exception as e:
            audit["error"] = str(e)

        return audit

    def generate_osint_dorks(self) -> Dict[str, List[str]]:
        """Génère des requêtes Google Dorks et filtres Shodan sur mesure."""
        return {
            "google_dorks": [
                f'site:{self.domain} filetype:pdf OR filetype:doc OR filetype:xls',
                f'site:{self.domain} inurl:admin OR inurl:login OR inurl:dashboard',
                f'site:{self.domain} "index of /"',
                f'site:{self.domain} ext:xml OR ext:conf OR ext:env OR ext:log'
            ],
            "shodan_filters": [
                f'hostname:"{self.domain}"',
                f'ssl:"{self.domain}"',
                f'http.html:"{self.domain}"'
            ]
        }

    def run_all(self) -> Dict[str, Any]:
        """Exécute l'intégralité du module de reconnaissance passive."""
        from recon.email_dns_hardening import analyze_passive_posture

        subdomains = self.fetch_crtsh_subdomains()
        headers = self.audit_security_headers()
        posture = analyze_passive_posture(
            self.domain,
            headers_missing=headers.get("headers_missing", []),
            subdomains_count=len(subdomains),
        )
        return {
            "domain": self.domain,
            "target_url": self.target_url,
            "dns_records": self.get_dns_records(),
            "subdomains_crtsh": subdomains,
            "security_headers": headers,
            "email_dns_posture": posture,
            "osint_dorks": self.generate_osint_dorks()
        }
