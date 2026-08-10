import socket
import ssl
import urllib.parse
import concurrent.futures
import requests
from typing import Dict, List, Any
from config import DEFAULT_PORTS, SOCKET_TIMEOUT, HTTP_TIMEOUT, SENSITIVE_PATHS

class ActiveRecon:
    """Module de Reconnaissance Active (Scans & Sondes d'Actifs)."""

    def __init__(self, target: str, ports: List[int] = None):
        parsed = urllib.parse.urlparse(target if "://" in target else f"http://{target}")
        self.target_url = target if "://" in target else f"https://{target}"
        self.domain = parsed.netloc or parsed.path
        if ":" in self.domain:
            self.domain = self.domain.split(":")[0]
        
        self.ports = ports or DEFAULT_PORTS

    def scan_single_port(self, port: int) -> Dict[str, Any]:
        """Scanne un port TCP unique via Socket."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(SOCKET_TIMEOUT)
        try:
            res = sock.connect_ex((self.domain, port))
            if res == 0:
                # Tenter d'obtenir la bannière du service
                try:
                    sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                    banner = sock.recv(1024).decode('utf-8', errors='ignore').strip().split('\n')[0]
                except Exception:
                    banner = "Service actif (Pas de bannière)"
                return {"port": port, "state": "open", "banner": banner}
        except Exception:
            pass
        finally:
            sock.close()
        return {"port": port, "state": "closed"}

    def scan_ports(self) -> List[Dict[str, Any]]:
        """Scanne la liste des ports TCP en multi-threading."""
        open_ports = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
            future_to_port = {executor.submit(self.scan_single_port, port): port for port in self.ports}
            for future in concurrent.futures.as_completed(future_to_port):
                result = future.result()
                if result["state"] == "open":
                    open_ports.append(result)
        return sorted(open_ports, key=lambda x: x["port"])

    def probe_sensitive_paths(self) -> List[Dict[str, Any]]:
        """Sonde les répertoires et fichiers sensibles connus."""
        findings = []
        base_url = self.target_url.rstrip("/")

        headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) RedTeam-ActiveRecon/1.0"}

        def check_path(path: str):
            url = f"{base_url}/{path.lstrip('/')}"
            try:
                res = requests.get(url, timeout=HTTP_TIMEOUT, headers=headers, allow_redirects=False)
                # 200 = exposé, 403 = existe mais protégé, 301/302 = redirection
                if res.status_code in [200, 301, 302, 403]:
                    return {
                        "path": path,
                        "url": url,
                        "status_code": res.status_code,
                        "content_length": len(res.content),
                        "content_type": res.headers.get("Content-Type", "N/A")
                    }
            except Exception:
                pass
            return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            results = executor.map(check_path, SENSITIVE_PATHS)
            for r in results:
                if r:
                    findings.append(r)

        return findings

    def inspect_ssl_certificate(self) -> Dict[str, Any]:
        """Inspecte le certificat SSL/TLS du serveur."""
        cert_info = {}
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((self.domain, 443), timeout=SOCKET_TIMEOUT) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.domain) as ssock:
                    cert = ssock.getpeercert()
                    cert_info["subject"] = dict(x[0] for x in cert.get("subject", []))
                    cert_info["issuer"] = dict(x[0] for x in cert.get("issuer", []))
                    cert_info["notBefore"] = cert.get("notBefore")
                    cert_info["notAfter"] = cert.get("notAfter")
                    cert_info["subjectAltName"] = [item[1] for item in cert.get("subjectAltName", [])]
        except Exception as e:
            cert_info["error"] = f"Impossible de récupérer le certificat SSL : {str(e)}"
        
        return cert_info

    def run_all(self) -> Dict[str, Any]:
        """Exécute l'intégralité du module de reconnaissance active."""
        return {
            "domain": self.domain,
            "target_url": self.target_url,
            "open_ports": self.scan_ports(),
            "sensitive_paths_exposed": self.probe_sensitive_paths(),
            "ssl_certificate": self.inspect_ssl_certificate()
        }
