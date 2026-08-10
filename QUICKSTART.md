# ⚡ Guide de Démarrage Rapide (Quickstart)

Ce guide explique comment installer et utiliser le framework **Etape-1-Reconnaissance** en 4 étapes simples.

---

## 📋 Étape 1 : Prérequis

1. **Python 3.9+** doit être installé.
2. **Ollama** (optionnel mais recommandé pour l'analyse IA) :
   - Téléchargez Ollama sur [https://ollama.ai](https://ollama.ai).
   - Lancez le modèle `llama3` :
     ```bash
     ollama pull llama3:latest
     ```

---

## 📦 Étape 2 : Installation

Ouvrez votre terminal dans le dossier du projet :
```bash
cd d:/project2/Etape-1-reconnaissance
pip install -r requirements.txt
```

---

## 🚀 Étape 3 : Lancer la Reconnaissance

Pour lancer une reconnaissance complète (Passive + Active + Synthèse IA) sur une cible :

```bash
python main.py --target example.com
```

---

## 📊 Étape 4 : Consulter les Rapports

Une fois l'analyse terminée, les rapports Markdown complets sont disponibles dans le dossier `workspace/reports/` :
- `recon_summary.md` : Synthèse stratégique Red Team avec plan d'attaque suggéré par l'IA.
- `passive_recon_report.md` : Enregistrements DNS, sous-domaines passifs (crt.sh), en-têtes HTTP.
- `active_recon_report.md` : Tableau des ports TCP ouverts et fichiers sensibles exposés (.env, .git, admin).
- `full_recon_data.json` : Export brut en JSON.
