# Changelog — Etape-1-reconnaissance

## v1.1.0 — 2026-12-28

Première version numérotée du projet : aucune version n'était déclarée dans
le code ou le README avant cette mise à jour. Version mineure car elle ajoute
des fonctionnalités sans casser l'existant.

### Ajouté
- Nouveau module `recon/email_dns_hardening.py` (passif uniquement, lecture
  DNS publique) :
  - contrôles **SPF** (présence, mécanisme `all`, SPF permissif détecté),
    **DMARC** (présence, politique `p=none/quarantine/reject`, `sp`, `pct`),
    **DKIM** (sélecteurs courants, clé révoquée `p=` détectée) ;
  - **CAA** (autorités de certification autorisées) et **DNSSEC**
    (présence DS + DNSKEY, sans validation cryptographique complète) ;
  - **score de risque expliqué** 0-100 : chaque point est tracé à une
    découverte avec sa justification ;
  - **correspondance MITRE ATT&CK** par découverte (T1566, T1590.002,
    T1596.003, T1190) ;
  - section de rapport « ce que l'attaquant voit / ce que le défenseur
    corrige », angle SOC défensif.
- Tests unitaires sur données fictives (`tests/test_email_dns_hardening.py`,
  13 tests, aucun réseau) et rapport d'exemple 100 % fictif
  (`examples/rapport-passif-exemple-fictif.md`).
- Constante `VERSION = "1.1.0"`, option `--version` et version dans la
  bannière de `main.py`, badge de version dans le README.
- Intégration au rapport passif : la posture e-mail/DNS est collectée dans
  `run_all()` (sans double appel crt.sh / en-têtes) et rendue dans
  `passive_recon_report.md`.

### Inchangé
- `active_recon.py` et les agents Ollama sont inchangés ; le nouveau module
  s'ajoute sans remplacer les collectes existantes.
- Aucune nouvelle dépendance : dnspython est déjà dans `requirements.txt`,
  et le parsing fonctionne sans lui (résolveur injectable).
