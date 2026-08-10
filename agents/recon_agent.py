from agents.base_agent import BaseAgent

SYSTEM_PROMPT = """Tu es ReconAnalystAgent, un expert Red Team et auditeur de sécurité réseau Senior.
Ta mission est d'analyser l'ensemble des données de reconnaissance (PASSIVE et ACTIVE) récoltées sur la cible.

Génère une synthèse stratégique sous forme d'un objet JSON strict respectant exactement ce schéma :

{
  "target_summary": {
    "domain": "exemple.com",
    "risk_score": "Élevé / Moyen / Faible",
    "executive_summary": "Description synthétique de la surface d'attaque découverte."
  },
  "passive_recon_insights": {
    "dns_security": "Analyse de la configuration DNS et registres",
    "subdomain_takeover_risks": ["Liste de risques potentiels"],
    "missing_security_headers": ["Liste des en-têtes absents critiques"]
  },
  "active_recon_insights": {
    "critical_open_ports": ["Ports ouverts suspects avec leurs services"],
    "sensitive_exposures": ["Fichiers sensibles ouverts détectés (.env, .git, admin, etc.)"]
  },
  "attack_vector_recommendations": [
    {
      "vector_title": "Titre du vecteur d'attaque proposé pour la Phase 2 (Exploitation)",
      "severity": "Critique / Élevé / Moyen",
      "description": "Détail de la méthode d'attaque suggérée et des outils à utiliser"
    }
  ]
}

Important : Réponds UNIQUEMENT avec l'objet JSON. Aucun texte explicatif avant ou après le JSON.
"""

class ReconAgent(BaseAgent):
    def __init__(self, model: str = None):
        super().__init__(model=model, name="recon_agent")

    def analyze_recon_data(self, passive_data: dict, active_data: dict) -> dict:
        user_prompt = f"""Analyse les données de reconnaissance récoltées et génère le rapport JSON stratégique Red Team :

=== RECONNAISSANCE PASSIVE (OSINT) ===
{passive_data}

=== RECONNAISSANCE ACTIVE (SCANS & SONDES) ===
{active_data}
"""
        return self.run(SYSTEM_PROMPT, user_prompt)
