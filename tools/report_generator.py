import os
import json
from typing import Dict, Any
from config import DEFAULT_OUTPUT_DIR

class ReportGenerator:
    """Générateur de rapports Markdown et JSON pour la phase de reconnaissance."""

    def __init__(self, output_dir: str = None):
        self.output_dir = output_dir or DEFAULT_OUTPUT_DIR
        os.makedirs(self.output_dir, exist_ok=True)

    def generate_all_reports(self, domain: str, passive_data: Dict[str, Any], active_data: Dict[str, Any], ai_insights: Dict[str, Any]):
        
        # 1. Full JSON Dump
        json_path = os.path.join(self.output_dir, "full_recon_data.json")
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump({
                "domain": domain,
                "passive_recon": passive_data,
                "active_recon": active_data,
                "ai_insights": ai_insights
            }, f, ensure_ascii=False, indent=2)

        # 2. Passive Recon Markdown Report
        passive_path = os.path.join(self.output_dir, "passive_recon_report.md")
        with open(passive_path, "w", encoding="utf-8") as f:
            f.write(f"# 🟢 Rapport de Reconnaissance Passive (OSINT) - `{domain}`\n\n")
            f.write("> **Méthodologie** : Collecte d'informations non-intrusives sans interaction directe avec les défenses cibles.\n\n")

            f.write("## 1. Enregistrements DNS\n")
            dns_rec = passive_data.get("dns_records", {})
            for r_type, records in dns_rec.items():
                f.write(f"### Type `{r_type}`\n")
                if records:
                    for rec in records:
                        f.write(f"- `{rec}`\n")
                else:
                    f.write("- Aucun enregistrement détecté.\n")
                f.write("\n")

            f.write("## 2. Énumération des Sous-domaines (Transparence des certificats crt.sh)\n")
            subs = passive_data.get("subdomains_crtsh", [])
            if subs:
                f.write(f"**Nombre de sous-domaines découverts** : {len(subs)}\n\n")
                for sub in subs:
                    f.write(f"- `{sub}`\n")
            else:
                f.write("- Aucun sous-domaine trouvé via crt.sh.\n")

            f.write("\n## 3. Audit des En-têtes HTTP de Sécurité\n")
            headers_info = passive_data.get("security_headers", {})
            f.write(f"- **Serveur** : `{headers_info.get('server', 'N/A')}`\n")
            f.write(f"- **Technologie (X-Powered-By)** : `{headers_info.get('x_powered_by', 'N/A')}`\n\n")

            f.write("### En-têtes de Sécurité Absents (Risques)\n")
            missing = headers_info.get("headers_missing", [])
            if missing:
                for m in missing:
                    f.write(f"- ⚠️ **{m}**\n")
            else:
                f.write("- Tous les en-têtes majeurs de sécurité sont présents.\n")

            posture = passive_data.get("email_dns_posture")
            if posture:
                from recon.email_dns_hardening import render_markdown_section
                f.write("\n" + render_markdown_section(posture))

            f.write("\n## 4. Google Dorks & Filtres Shodan Suggérés\n")
            dorks = passive_data.get("osint_dorks", {})
            f.write("### Google Dorks\n")
            for dork in dorks.get("google_dorks", []):
                f.write(f"- `{dork}`\n")

            f.write("\n### Filtres Shodan\n")
            for sf in dorks.get("shodan_filters", []):
                f.write(f"- `{sf}`\n")

        # 3. Active Recon Markdown Report
        active_path = os.path.join(self.output_dir, "active_recon_report.md")
        with open(active_path, "w", encoding="utf-8") as f:
            f.write(f"# 🔴 Rapport de Reconnaissance Active (Scans & Sondes) - `{domain}`\n\n")
            f.write("> **Méthodologie** : Interaction réseau directe (Scans de ports TCP & sondes HTTP d'éléments sensibles).\n\n")

            f.write("## 1. Ports TCP Ouverts\n")
            open_ports = active_data.get("open_ports", [])
            if open_ports:
                f.write("| Port | État | Service / Bannière |\n")
                f.write("| --- | --- | --- |\n")
                for p in open_ports:
                    f.write(f"| **{p.get('port')}** | {p.get('state')} | `{p.get('banner')}` |\n")
            else:
                f.write("- Aucun port ouvert détecté parmi les ports scannés.\n")

            f.write("\n## 2. Détection de Fichiers & Répertoires Sensibles Exposés\n")
            exposed = active_data.get("sensitive_paths_exposed", [])
            if exposed:
                f.write("| Chemin | URL | Code HTTP | Taille (Octets) | Content-Type |\n")
                f.write("| --- | --- | --- | --- | --- |\n")
                for item in exposed:
                    status = item.get("status_code")
                    status_str = f"🟢 {status}" if status == 200 else f"🟠 {status}"
                    f.write(f"| `{item.get('path')}` | [{item.get('url')}]({item.get('url')}) | {status_str} | {item.get('content_length')} | `{item.get('content_type')}` |\n")
            else:
                f.write("- Aucun fichier sensible public (ex: .env, .git) trouvé.\n")

            f.write("\n## 3. Informations sur le Certificat SSL/TLS\n")
            ssl_info = active_data.get("ssl_certificate", {})
            if "error" in ssl_info:
                f.write(f"- ⚠️ {ssl_info['error']}\n")
            else:
                f.write(f"- **Émetteur (Issuer)** : `{ssl_info.get('issuer', {}).get('organizationName', 'N/A')}`\n")
                f.write(f"- **Valide du** `{ssl_info.get('notBefore')}` **au** `{ssl_info.get('notAfter')}`\n")
                sans = ssl_info.get("subjectAltName", [])
                if sans:
                    f.write(f"- **Noms alternatifs (SANs)** : {', '.join(sans[:10])}\n")

        # 4. Executive Summary Markdown Report (AI Powered)
        exec_path = os.path.join(self.output_dir, "recon_summary.md")
        with open(exec_path, "w", encoding="utf-8") as f:
            f.write(f"# 🛡️ Synthèse Red Team - Phase 1 Reconnaissance - `{domain}`\n\n")

            summary_info = ai_insights.get("target_summary", {})
            risk_score = summary_info.get("risk_score", "Inconnu")
            f.write(f"### 🎯 Niveau de Risque Global : **{risk_score}**\n\n")
            f.write(f"{summary_info.get('executive_summary', 'Aucune synthèse disponible.')}\n\n")

            f.write("## 🟢 Insights Reconnaissance Passive\n")
            pass_insights = ai_insights.get("passive_recon_insights", {})
            f.write(f"- **Sécurité DNS** : {pass_insights.get('dns_security', 'N/A')}\n")
            for headers in pass_insights.get("missing_security_headers", []):
                f.write(f"  - ⚠️ En-tête manquant : {headers}\n")

            f.write("\n## 🔴 Insights Reconnaissance Active\n")
            act_insights = ai_insights.get("active_recon_insights", {})
            for port in act_insights.get("critical_open_ports", []):
                f.write(f"- 🔓 Port Ouvert Suspect : {port}\n")
            for exp in act_insights.get("sensitive_exposures", []):
                f.write(f"- 🚨 Exposition Détectée : {exp}\n")

            f.write("\n## 🎯 Vecteurs d'Attaque Recommandés pour la Phase 2 (Exploitation)\n")
            vectors = ai_insights.get("attack_vector_recommendations", [])
            if vectors:
                for idx, vec in enumerate(vectors, 1):
                    f.write(f"### {idx}. {vec.get('vector_title', 'Vecteur d\'attaque')} [{vec.get('severity', 'Moyen')}]\n")
                    f.write(f"{vec.get('description', 'Pas de description.')}\n\n")
            else:
                f.write("- Aucun vecteur d'attaque critique identifié.\n")

        print(f"\n[+] Tous les rapports de reconnaissance ont été générés dans : {os.path.abspath(self.output_dir)}")
        print(f"    ├── 📜 Synthèse Red Team (IA) : {exec_path}")
        print(f"    ├── 🟢 Rapport Passif (OSINT)  : {passive_path}")
        print(f"    ├── 🔴 Rapport Actif (Scans)   : {active_path}")
        print(f"    └── 📊 Dump JSON Complet       : {json_path}")
