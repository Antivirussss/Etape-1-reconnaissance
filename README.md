# 🎯 Etape 1 - Reconnaissance (Framework Pentest Red Team & IA)

[![Version](https://img.shields.io/badge/version-v1.1.0-green.svg)](CHANGELOG.md)
[![Python Version](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![Ollama](https://img.shields.io/badge/LLM-Ollama%20Local-orange.svg)](https://ollama.ai/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Field: Red Team](https://img.shields.io/badge/Field-Pentesting%20Reconnaissance-red.svg)](#)

> **Etape 1 Reconnaissance** est un framework complet d'automatisation de la **Phase 1 de Pentest (Footprinting & Reconnaissance)**. Il combine un moteur à deux volets (**Reconnaissance Passive OSINT** et **Reconnaissance Active**) avec un agent d'intelligence artificielle locale (**Ollama**) pour analyser la surface d'attaque et suggérer des vecteurs d'exploitation.

---

## 🌟 Fonctionnalités Principales

### 🟢 Partie 1 : Reconnaissance Passive (OSINT & Non-Intrusif)
- 🌐 **DNS & Resolution** : Récupération des enregistrements A, AAAA, MX, TXT, NS, CNAME, SOA.
- 📜 **Transparence des Certificats (crt.sh)** : Découverte automatique des sous-domaines passifs.
- 🔒 **Security Headers Audit** : Inspection des en-têtes HTTP (CSP, HSTS, X-Frame-Options, CORS, Server).
- 🔍 **Dorks & OSINT Generator** : Génération de requêtes Google Dorks et filtres Shodan/Censys personnalisés.
- 📧 **Posture e-mail & DNS (v1.1.0)** : Contrôles passifs SPF, DKIM (sélecteurs courants), DMARC, CAA et DNSSEC, score de risque expliqué point par point, correspondance MITRE ATT&CK et lecture « ce que l'attaquant voit / ce que le défenseur corrige » dans le rapport passif. Voir [CHANGELOG.md](CHANGELOG.md) et l'[exemple de rapport fictif](examples/rapport-passif-exemple-fictif.md).

### 🔴 Partie 2 : Reconnaissance Active (Scans & Sondes)
- ⚡ **Port Scanner TCP Multi-thread** : Détection des ports ouverts et capture de bannières de services.
- 🚨 **Fuzzer de Fichiers & Répertoires Sensibles** : Sondage automatisé d'éléments exposés (`.env`, `.git/HEAD`, `wp-config.php`, `admin/`, `api/docs`, `swagger.json`).
- 🔐 **Inspecteur SSL/TLS** : Analyse des certificats, dates de validité et SANs (Subject Alternative Names).

### 🤖 Analyse Strategique Red Team par IA (Ollama)
- **ReconAnalystAgent** : L'IA synthétise les données brutes, calcule un score de risque global et rédige une matrice de vecteurs d'attaque suggérés pour la Phase 2 (Exploitation).

---

## 🏗️ Architecture du Projet

```mermaid
graph TD
    User([Red Teamer / Pentester]) --> CLI[main.py CLI]
    
    subgraph "Phase 1 - Reconnaissance Engine"
        CLI --> Passive[passive_recon.py - OSINT & crt.sh & DNS]
        CLI --> Active[active_recon.py - Port Scanner & Sensitive Fuzzer]
    end

    subgraph "Analyse & Synthèse IA"
        Passive --> Agent[ReconAgent - Ollama Local]
        Active --> Agent
    end

    Agent --> Generator[report_generator.py]
    Generator --> Reports[/workspace/reports/ - Markdown & JSON Reports/]
```

---

## 🚀 Prise en main Rapide

Pour un guide d'installation étape par étape, consultez le fichier **[QUICKSTART.md](QUICKSTART.md)**.

### 1. Installation
```bash
git clone https://github.com/Antivirussss/etape-1-reconnaissance.git
cd etape-1-reconnaissance
pip install -r requirements.txt
```

### 2. Exécution

#### Mode Complet (Passif + Actif + Synthèse IA)
```bash
python main.py --target example.com --mode full
```

#### Mode Passif uniquement (100% OSINT)
```bash
python main.py --target example.com --mode passive
```

#### Mode Actif uniquement (Scans de ports & sondes)
```bash
python main.py --target example.com --mode active
```

---

## 📁 Rapports Générés (`workspace/reports/`)

- `recon_summary.md` : **Synthèse Stratégique Red Team générée par l'IA**.
- `passive_recon_report.md` : Rapport d'analyse passive & OSINT.
- `active_recon_report.md` : Rapport de scans de ports et fichiers exposés.
- `full_recon_data.json` : Export JSON structuré de l'ensemble des données.

---

## 📜 Licence

Projet publié sous licence MIT - voir [LICENSE](LICENSE).
