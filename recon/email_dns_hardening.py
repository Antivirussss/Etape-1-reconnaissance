"""Contrôles passifs de durcissement e-mail et DNS (angle SOC défensif).

Nouveau module proposé pour Etape-1-reconnaissance. Il ne fait que lire des
enregistrements DNS publics (TXT, CAA, DS, DNSKEY) : aucune interaction avec
les serveurs de la cible, aucun envoi d'e-mail, aucune tentative d'usurpation.

Objectif : montrer ce qu'un attaquant apprend passivement sur la posture
e-mail/DNS d'un domaine, et ce que le défenseur doit corriger, avec un score
de risque dont chaque point est justifié et une correspondance MITRE ATT&CK.

Le résolveur est injectable (fonction ``resolver(name, rtype) -> list[str]``)
pour permettre des tests unitaires sur données fictives, sans réseau.
"""

from typing import Any, Callable, Dict, List, Optional

# Version du projet Etape-1-reconnaissance après cette mise à jour passive.
# Première version numérotée du projet (aucune version n'était déclarée avant).
VERSION = "1.1.0"

try:
    import dns.resolver
    DNS_AVAILABLE = True
except ImportError:  # dnspython absent : les fonctions de parsing restent utilisables
    DNS_AVAILABLE = False

Resolver = Callable[[str, str], List[str]]

# Sélecteurs DKIM courants testés passivement (lecture TXT uniquement).
COMMON_DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "mail", "dkim", "k1"]


def _default_resolver(name: str, rtype: str) -> List[str]:
    if not DNS_AVAILABLE:
        raise RuntimeError("dnspython requis : pip install dnspython")
    try:
        answers = dns.resolver.resolve(name, rtype)
    except Exception:
        return []
    return [r.to_text().strip('"') for r in answers]


def _clean_txt(records: List[str]) -> List[str]:
    return [r.strip().strip('"').strip() for r in records if r and r.strip()]


# ---------------------------------------------------------------------------
# Parsing (fonctions pures, testables sans réseau)
# ---------------------------------------------------------------------------

def parse_spf(txt_records: List[str]) -> Dict[str, Any]:
    """Analyse l'enregistrement SPF parmi les TXT du domaine."""
    spf = [r for r in _clean_txt(txt_records) if r.lower().startswith("v=spf1")]
    if not spf:
        return {"present": False, "record": None, "all_mechanism": None}
    record = spf[0]
    mechanism = None
    for token in record.split():
        if token in ("-all", "~all", "?all", "+all"):
            mechanism = token
    return {"present": True, "record": record, "all_mechanism": mechanism,
            "multiple_records": len(spf) > 1}


def parse_dmarc(txt_records: List[str]) -> Dict[str, Any]:
    """Analyse l'enregistrement DMARC (_dmarc.<domaine>)."""
    dmarc = [r for r in _clean_txt(txt_records) if r.lower().startswith("v=dmarc1")]
    if not dmarc:
        return {"present": False, "record": None, "policy": None, "pct": None}
    record = dmarc[0]
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            tags[key.strip().lower()] = value.strip().lower()
    return {"present": True, "record": record,
            "policy": tags.get("p"), "subdomain_policy": tags.get("sp"),
            "pct": tags.get("pct"), "rua": tags.get("rua")}


def parse_dkim(txt_records: List[str]) -> Dict[str, Any]:
    """Analyse un enregistrement DKIM (clé publique) pour un sélecteur donné."""
    dkim = [r for r in _clean_txt(txt_records) if "v=dkim1" in r.lower() or "k=rsa" in r.lower()]
    if not dkim:
        return {"present": False, "record": None, "revoked": False}
    record = dkim[0]
    # p= vide = clé révoquée.
    revoked = "p=;" in record.replace(" ", "") or record.replace(" ", "").endswith("p=")
    return {"present": True, "record": record, "revoked": revoked}


def parse_caa(caa_records: List[str]) -> Dict[str, Any]:
    """Analyse les enregistrements CAA (autorités de certification autorisées)."""
    records = _clean_txt(caa_records)
    issuers = [r for r in records if "issue" in r.lower()]
    return {"present": bool(records), "records": records, "issue_tags": issuers}


def parse_dnssec(ds_records: List[str], dnskey_records: List[str]) -> Dict[str, Any]:
    """Présence DS (chez le parent) et DNSKEY (dans la zone).

    Limite honnête : ceci constate la présence des enregistrements, pas la
    validation cryptographique complète de la chaîne DNSSEC.
    """
    return {"ds_present": bool(_clean_txt(ds_records)),
            "dnskey_present": bool(_clean_txt(dnskey_records)),
            "signed": bool(_clean_txt(ds_records)) and bool(_clean_txt(dnskey_records))}


# ---------------------------------------------------------------------------
# Collecte passive (lecture DNS publique uniquement)
# ---------------------------------------------------------------------------

def collect_email_dns_posture(domain: str, resolver: Optional[Resolver] = None,
                              dkim_selectors: Optional[List[str]] = None) -> Dict[str, Any]:
    """Collecte la posture SPF/DKIM/DMARC/CAA/DNSSEC d'un domaine, en lecture DNS."""
    resolve = resolver or _default_resolver
    selectors = dkim_selectors if dkim_selectors is not None else COMMON_DKIM_SELECTORS

    spf = parse_spf(resolve(domain, "TXT"))
    dmarc = parse_dmarc(resolve(f"_dmarc.{domain}", "TXT"))

    dkim_found = {}
    for selector in selectors:
        parsed = parse_dkim(resolve(f"{selector}._domainkey.{domain}", "TXT"))
        if parsed["present"]:
            dkim_found[selector] = parsed
    dkim = {"present": bool(dkim_found), "selectors_found": sorted(dkim_found),
            "selectors_tested": list(selectors),
            "revoked_selectors": sorted(s for s, v in dkim_found.items() if v["revoked"])}

    caa = parse_caa(resolve(domain, "CAA"))
    dnssec = parse_dnssec(resolve(domain, "DS"), resolve(domain, "DNSKEY"))

    return {"domain": domain, "spf": spf, "dmarc": dmarc, "dkim": dkim,
            "caa": caa, "dnssec": dnssec}


# ---------------------------------------------------------------------------
# Découvertes, score expliqué, MITRE ATT&CK
# ---------------------------------------------------------------------------

def _finding(fid, title, severity, points, justification, mitre, attacker, defender):
    return {"id": fid, "title": title, "severity": severity, "points": points,
            "justification": justification, "mitre": mitre,
            "attacker_view": attacker, "defender_fix": defender}


MITRE_PHISHING = {"tactic": "Initial Access", "technique_id": "T1566", "technique": "Phishing"}
MITRE_RECON_DNS = {"tactic": "Reconnaissance", "technique_id": "T1590.002",
                   "technique": "Gather Victim Network Information: DNS"}
MITRE_RECON_CERTS = {"tactic": "Reconnaissance", "technique_id": "T1596.003",
                     "technique": "Search Open Technical Databases: Digital Certificates"}
MITRE_PUBLIC_APP = {"tactic": "Initial Access", "technique_id": "T1190",
                    "technique": "Exploit Public-Facing Application"}


def build_findings(posture: Dict[str, Any],
                   headers_missing: Optional[List[str]] = None,
                   subdomains_count: int = 0) -> List[Dict[str, Any]]:
    """Transforme la posture collectée en découvertes justifiées et scorées."""
    findings: List[Dict[str, Any]] = []
    spf, dmarc, dkim = posture["spf"], posture["dmarc"], posture["dkim"]
    caa, dnssec = posture["caa"], posture["dnssec"]

    if not spf["present"]:
        findings.append(_finding(
            "SPF-ABSENT", "Aucun enregistrement SPF", "Élevée", 20,
            "Sans SPF, rien n'indique quels serveurs peuvent envoyer du courrier "
            "pour ce domaine : l'usurpation d'expéditeur est plus facile.",
            MITRE_PHISHING,
            "Le domaine peut être usurpé dans des e-mails de phishing crédibles.",
            "Publier un SPF listant les expéditeurs légitimes, terminé par -all."))
    elif spf["all_mechanism"] in ("+all", "?all", None):
        findings.append(_finding(
            "SPF-PERMISSIF", f"SPF trop permissif ({spf['all_mechanism'] or 'pas de mécanisme all'})",
            "Élevée", 15,
            "Un SPF en +all/?all (ou sans mécanisme all) autorise de fait presque "
            "n'importe quel expéditeur : la protection est illusoire.",
            MITRE_PHISHING,
            "L'attaquant envoie depuis n'importe où en passant le contrôle SPF.",
            "Passer en ~all puis -all après inventaire des expéditeurs légitimes."))
    elif spf["all_mechanism"] == "~all":
        findings.append(_finding(
            "SPF-SOFTFAIL", "SPF en ~all (softfail)", "Faible", 5,
            "~all signale les expéditeurs non listés sans les faire rejeter : "
            "correct en phase de transition, faible en régime permanent.",
            MITRE_PHISHING,
            "Les e-mails usurpés sont marqués suspects mais souvent délivrés.",
            "Basculer en -all une fois les flux légitimes confirmés."))

    if not dmarc["present"]:
        findings.append(_finding(
            "DMARC-ABSENT", "Aucune politique DMARC", "Élevée", 20,
            "Sans DMARC, les récepteurs ne savent pas quoi faire des e-mails qui "
            "échouent SPF/DKIM, et le propriétaire ne reçoit aucun rapport.",
            MITRE_PHISHING,
            "Usurpation du domaine sans rejet ni visibilité pour le défenseur.",
            "Publier _dmarc en p=none avec rua=, puis monter vers quarantine/reject."))
    elif dmarc["policy"] == "none":
        findings.append(_finding(
            "DMARC-NONE", "DMARC en p=none (surveillance seule)", "Moyenne", 10,
            "p=none collecte des rapports mais ne bloque rien : étape normale de "
            "déploiement, insuffisante comme état final.",
            MITRE_PHISHING,
            "Les e-mails usurpés arrivent toujours, seul le défenseur est informé.",
            "Passer à p=quarantine puis p=reject après analyse des rapports rua."))
    elif dmarc["policy"] == "quarantine":
        findings.append(_finding(
            "DMARC-QUARANTINE", "DMARC en p=quarantine", "Faible", 4,
            "Les e-mails non authentifiés partent en indésirables : bonne protection, "
            "p=reject reste l'objectif.",
            MITRE_PHISHING,
            "L'usurpation est largement neutralisée mais pas rejetée à la source.",
            "Viser p=reject, y compris sp=reject pour les sous-domaines."))

    if not dkim["present"]:
        findings.append(_finding(
            "DKIM-NON-DETECTE", "Aucune clé DKIM sur les sélecteurs courants", "Moyenne", 8,
            "Aucun sélecteur DKIM courant trouvé (lecture passive). Limite : un "
            "sélecteur personnalisé peut exister sans être devinable.",
            MITRE_PHISHING,
            "Sans signature DKIM, l'alignement DMARC repose uniquement sur SPF.",
            "Activer DKIM chez chaque expéditeur et publier les clés publiques."))
    if dkim.get("revoked_selectors"):
        findings.append(_finding(
            "DKIM-REVOQUE", f"Clé DKIM révoquée : {', '.join(dkim['revoked_selectors'])}",
            "Faible", 3,
            "Une clé p= vide signale une révocation : normal après rotation, à "
            "nettoyer si l'expéditeur correspondant est encore actif.",
            MITRE_RECON_DNS,
            "Indice d'une ancienne infrastructure d'envoi, utile en reconnaissance.",
            "Vérifier qu'aucun flux actif ne signe encore avec ce sélecteur."))

    if not caa["present"]:
        findings.append(_finding(
            "CAA-ABSENT", "Aucun enregistrement CAA", "Faible", 5,
            "Sans CAA, n'importe quelle autorité de certification peut émettre un "
            "certificat pour le domaine si ses contrôles sont trompés.",
            MITRE_RECON_CERTS,
            "Surface d'émission de certificats frauduleux plus large.",
            "Publier un CAA limitant l'émission aux CA réellement utilisées."))

    if not dnssec["signed"]:
        findings.append(_finding(
            "DNSSEC-ABSENT", "DNSSEC non signé (DS/DNSKEY absents)", "Faible", 5,
            "Sans DNSSEC, les réponses DNS ne sont pas authentifiées : un "
            "emposonnement de cache peut rediriger le trafic.",
            MITRE_RECON_DNS,
            "Redirection possible vers une infrastructure contrôlée par l'attaquant.",
            "Activer DNSSEC chez le registrar et l'hébergeur DNS, publier le DS."))

    for header in headers_missing or []:
        findings.append(_finding(
            f"HEADER-{header.upper()}", f"En-tête de sécurité absent : {header}",
            "Faible", 3,
            f"L'absence de {header} laisse une protection navigateur de moins "
            "contre les attaques web classiques (clickjacking, XSS, downgrade).",
            MITRE_PUBLIC_APP,
            "Surface d'attaque web élargie, visible en une seule requête.",
            f"Ajouter l'en-tête {header} avec une valeur adaptée au site."))

    if subdomains_count >= 20:
        findings.append(_finding(
            "SOUS-DOMAINES-NOMBREUX", f"{subdomains_count} sous-domaines via crt.sh",
            "Faible", 5,
            "Une large empreinte de sous-domaines augmente le risque d'actif oublié "
            "(ancien service, environnement de test exposé).",
            MITRE_RECON_CERTS,
            "Liste d'actifs à cibler, dont potentiellement des services non maintenus.",
            "Inventorier les sous-domaines, retirer les actifs morts, surveiller crt.sh."))

    return findings


def explained_risk_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Score 0-100 = somme des points, chaque point tracé à une découverte."""
    total = min(100, sum(f["points"] for f in findings))
    if total >= 50:
        level = "Élevé"
    elif total >= 25:
        level = "Moyen"
    elif total >= 10:
        level = "Faible"
    else:
        level = "Minimal"
    return {"score": total, "level": level,
            "breakdown": [{"id": f["id"], "points": f["points"],
                           "justification": f["justification"]} for f in findings]}


def analyze_passive_posture(domain: str, resolver: Optional[Resolver] = None,
                            headers_missing: Optional[List[str]] = None,
                            subdomains_count: int = 0) -> Dict[str, Any]:
    """Chaîne complète : collecte passive -> découvertes -> score expliqué."""
    posture = collect_email_dns_posture(domain, resolver=resolver)
    findings = build_findings(posture, headers_missing=headers_missing,
                              subdomains_count=subdomains_count)
    return {"domain": domain, "posture": posture, "findings": findings,
            "risk": explained_risk_score(findings)}


# ---------------------------------------------------------------------------
# Rendu rapport
# ---------------------------------------------------------------------------

def render_markdown_section(analysis: Dict[str, Any]) -> str:
    """Section Markdown « attaquant / défenseur » à insérer dans le rapport passif."""
    risk = analysis["risk"]
    lines = [
        "## Posture e-mail & DNS (SPF / DKIM / DMARC / CAA / DNSSEC)",
        "",
        f"**Score de risque expliqué : {risk['score']}/100 ({risk['level']})** — "
        "chaque point ci-dessous est justifié, rien n'est arbitraire.",
        "",
        "| Découverte | Sévérité | Points | MITRE ATT&CK |",
        "| --- | --- | --- | --- |",
    ]
    for f in analysis["findings"]:
        m = f["mitre"]
        lines.append(f"| {f['title']} | {f['severity']} | {f['points']} | "
                     f"{m['technique_id']} {m['technique']} ({m['tactic']}) |")
    if not analysis["findings"]:
        lines.append("| Aucune faiblesse passive détectée | - | 0 | - |")
    lines += ["", "### Ce que l'attaquant voit / ce que le défenseur corrige", ""]
    for f in analysis["findings"]:
        lines.append(f"- **{f['title']}** ({f['points']} pts) : {f['justification']}")
        lines.append(f"  - 👁️ Attaquant : {f['attacker_view']}")
        lines.append(f"  - 🛡️ Défenseur : {f['defender_fix']}")
    lines.append("")
    return "\n".join(lines)
