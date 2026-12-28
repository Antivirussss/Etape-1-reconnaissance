import os
import sys
import argparse
from config import DEFAULT_MODEL, DEFAULT_OUTPUT_DIR
from recon.passive_recon import PassiveRecon
from recon.active_recon import ActiveRecon
from agents.recon_agent import ReconAgent
from tools.report_generator import ReportGenerator

BANNER = r"""
===================================================================
     ___  ___ _____ ___ _  _ _____ _  _ _____ 
    | _ \/ _ \_   _| __| \| |_   _| || |_   _|
    |  _/ (_) || | | _|| .` | | | | __ | | |  
    |_|  \___/ |_| |___|_|\_| |_| |_||_| |_|  
              ETAPE 1 - RECONNAISSANCE (PASSIVE & ACTIVE)
                              v1.1.0
===================================================================
"""

VERSION = "1.1.0"

def main():
    parser = argparse.ArgumentParser(
        description="Etape 1 Reconnaissance: Framework Red Team Pentest assisté par IA (Passive & Active)"
    )
    parser.add_argument("--version", action="version",
                        version=f"Etape-1-reconnaissance v{VERSION}")
    parser.add_argument("--target", type=str, default="example.com", help="Domaine ou URL de la cible à analyser (ex: example.com)")
    parser.add_argument("--mode", choices=["passive", "active", "full"], default="full", help="Mode de reconnaissance (passive, active, ou full)")
    parser.add_argument("--model", type=str, default=DEFAULT_MODEL, help=f"Modèle Ollama à utiliser (défaut: {DEFAULT_MODEL})")
    parser.add_argument("--output-dir", type=str, default=DEFAULT_OUTPUT_DIR, help=f"Répertoire de sortie des rapports (défaut: {DEFAULT_OUTPUT_DIR})")

    args = parser.parse_args()

    print(BANNER)
    target = args.target
    print(f"[*] Cible sélectionnée : {target}")
    print(f"[*] Mode d'analyse      : {args.mode.upper()}")
    print(f"[*] Modèle IA           : {args.model}")

    passive_results = {}
    active_results = {}

    # 1. Reconnaissance Passive (OSINT)
    if args.mode in ["passive", "full"]:
        print("\n=== 🟢 PARTIE 1 : RECONNAISSANCE PASSIVE (OSINT) ===")
        passive_engine = PassiveRecon(target)
        print("[*] Collecte des enregistrements DNS...")
        print("[*] Énumération des sous-domaines (crt.sh)...")
        print("[*] Audit des en-têtes HTTP & Security Headers...")
        print("[*] Génération des Google Dorks & Filtres Shodan...")
        passive_results = passive_engine.run_all()
        print("[+] Reconnaissance passive terminée.")

    # 2. Reconnaissance Active (Scans & Sondes)
    if args.mode in ["active", "full"]:
        print("\n=== 🔴 PARTIE 2 : RECONNAISSANCE ACTIVE (SCANS & SONDES) ===")
        active_engine = ActiveRecon(target)
        print("[*] Scan des ports TCP majeurs...")
        print("[*] Détection et sondage des répertoires/fichiers sensibles (.env, .git, admin, etc.)...")
        print("[*] Inspection du certificat SSL/TLS...")
        active_results = active_engine.run_all()
        print("[+] Reconnaissance active terminée.")

    # 3. Synthèse IA Red Team & Génération des Rapports
    print("\n=== 🤖 SYNTHÈSE RED TEAM & RAPPORTS ASSISTÉS PAR IA ===")
    agent = ReconAgent(model=args.model)
    if agent.is_ollama_ready():
        print(f"[*] Analyse intelligente en cours via Ollama ('{args.model}')...")
        ai_insights = agent.analyze_recon_data(passive_results, active_results)
    else:
        print("[!] Avertissement : Serveur Ollama non joignable. Génération des rapports bruts sans IA.")
        ai_insights = {
            "target_summary": {
                "domain": target,
                "risk_score": "Non évalué (Ollama Hors-Ligne)",
                "executive_summary": "Pensez à démarrer Ollama (`ollama serve`) pour obtenir l'analyse stratégique."
            },
            "passive_recon_insights": {},
            "active_recon_insights": {},
            "attack_vector_recommendations": []
        }

    generator = ReportGenerator(output_dir=args.output_dir)
    generator.generate_all_reports(target, passive_results, active_results, ai_insights)

    print("\n=== 🚀 PHASE 1 RECONNAISSANCE FINALISÉE ===")

if __name__ == "__main__":
    main()
