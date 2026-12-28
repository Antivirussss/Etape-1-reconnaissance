# Rapport passif — exemple 100 % fictif

> Domaine, enregistrements et chiffres inventés pour illustrer le nouveau module. Aucune cible réelle n'a été interrogée.

## Posture e-mail & DNS (SPF / DKIM / DMARC / CAA / DNSSEC)

**Score de risque expliqué : 44/100 (Moyen)** — chaque point ci-dessous est justifié, rien n'est arbitraire.

| Découverte | Sévérité | Points | MITRE ATT&CK |
| --- | --- | --- | --- |
| SPF en ~all (softfail) | Faible | 5 | T1566 Phishing (Initial Access) |
| DMARC en p=none (surveillance seule) | Moyenne | 10 | T1566 Phishing (Initial Access) |
| Aucune clé DKIM sur les sélecteurs courants | Moyenne | 8 | T1566 Phishing (Initial Access) |
| Aucun enregistrement CAA | Faible | 5 | T1596.003 Search Open Technical Databases: Digital Certificates (Reconnaissance) |
| DNSSEC non signé (DS/DNSKEY absents) | Faible | 5 | T1590.002 Gather Victim Network Information: DNS (Reconnaissance) |
| En-tête de sécurité absent : Content-Security-Policy | Faible | 3 | T1190 Exploit Public-Facing Application (Initial Access) |
| En-tête de sécurité absent : Permissions-Policy | Faible | 3 | T1190 Exploit Public-Facing Application (Initial Access) |
| 27 sous-domaines via crt.sh | Faible | 5 | T1596.003 Search Open Technical Databases: Digital Certificates (Reconnaissance) |

### Ce que l'attaquant voit / ce que le défenseur corrige

- **SPF en ~all (softfail)** (5 pts) : ~all signale les expéditeurs non listés sans les faire rejeter : correct en phase de transition, faible en régime permanent.
  - 👁️ Attaquant : Les e-mails usurpés sont marqués suspects mais souvent délivrés.
  - 🛡️ Défenseur : Basculer en -all une fois les flux légitimes confirmés.
- **DMARC en p=none (surveillance seule)** (10 pts) : p=none collecte des rapports mais ne bloque rien : étape normale de déploiement, insuffisante comme état final.
  - 👁️ Attaquant : Les e-mails usurpés arrivent toujours, seul le défenseur est informé.
  - 🛡️ Défenseur : Passer à p=quarantine puis p=reject après analyse des rapports rua.
- **Aucune clé DKIM sur les sélecteurs courants** (8 pts) : Aucun sélecteur DKIM courant trouvé (lecture passive). Limite : un sélecteur personnalisé peut exister sans être devinable.
  - 👁️ Attaquant : Sans signature DKIM, l'alignement DMARC repose uniquement sur SPF.
  - 🛡️ Défenseur : Activer DKIM chez chaque expéditeur et publier les clés publiques.
- **Aucun enregistrement CAA** (5 pts) : Sans CAA, n'importe quelle autorité de certification peut émettre un certificat pour le domaine si ses contrôles sont trompés.
  - 👁️ Attaquant : Surface d'émission de certificats frauduleux plus large.
  - 🛡️ Défenseur : Publier un CAA limitant l'émission aux CA réellement utilisées.
- **DNSSEC non signé (DS/DNSKEY absents)** (5 pts) : Sans DNSSEC, les réponses DNS ne sont pas authentifiées : un emposonnement de cache peut rediriger le trafic.
  - 👁️ Attaquant : Redirection possible vers une infrastructure contrôlée par l'attaquant.
  - 🛡️ Défenseur : Activer DNSSEC chez le registrar et l'hébergeur DNS, publier le DS.
- **En-tête de sécurité absent : Content-Security-Policy** (3 pts) : L'absence de Content-Security-Policy laisse une protection navigateur de moins contre les attaques web classiques (clickjacking, XSS, downgrade).
  - 👁️ Attaquant : Surface d'attaque web élargie, visible en une seule requête.
  - 🛡️ Défenseur : Ajouter l'en-tête Content-Security-Policy avec une valeur adaptée au site.
- **En-tête de sécurité absent : Permissions-Policy** (3 pts) : L'absence de Permissions-Policy laisse une protection navigateur de moins contre les attaques web classiques (clickjacking, XSS, downgrade).
  - 👁️ Attaquant : Surface d'attaque web élargie, visible en une seule requête.
  - 🛡️ Défenseur : Ajouter l'en-tête Permissions-Policy avec une valeur adaptée au site.
- **27 sous-domaines via crt.sh** (5 pts) : Une large empreinte de sous-domaines augmente le risque d'actif oublié (ancien service, environnement de test exposé).
  - 👁️ Attaquant : Liste d'actifs à cibler, dont potentiellement des services non maintenus.
  - 🛡️ Défenseur : Inventorier les sous-domaines, retirer les actifs morts, surveiller crt.sh.
