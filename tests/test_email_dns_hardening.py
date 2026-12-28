"""Tests unitaires du module passif amélioré — données fictives, aucun réseau.

Lancement : python -m unittest discover -s tests -v
(depuis le dossier etape1-ameliore/)
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from recon.email_dns_hardening import (  # noqa: E402
    analyze_passive_posture,
    build_findings,
    collect_email_dns_posture,
    explained_risk_score,
    parse_caa,
    parse_dkim,
    parse_dmarc,
    parse_dnssec,
    parse_spf,
    render_markdown_section,
)


def fake_resolver_factory(zone):
    """Résolveur fictif : dict {(nom, type): [enregistrements]}."""
    def resolve(name, rtype):
        return list(zone.get((name, rtype), []))
    return resolve


ZONE_FAIBLE = {
    # Domaine fictif sans aucune protection e-mail/DNS.
    ("faible.example", "TXT"): ['"google-site-verification=abc123"'],
}

ZONE_FORTE = {
    ("fort.example", "TXT"): ['"v=spf1 include:_spf.fournisseur.example -all"'],
    ("_dmarc.fort.example", "TXT"): ['"v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@fort.example"'],
    ("google._domainkey.fort.example", "TXT"): ['"v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQ"'],
    ("fort.example", "CAA"): ['0 issue "letsencrypt.org"'],
    ("fort.example", "DS"): ["12345 13 2 ABCDEF0123456789"],
    ("fort.example", "DNSKEY"): ["256 3 13 AwEAAa=="],
}

ZONE_MOYENNE = {
    ("moyen.example", "TXT"): ['"v=spf1 mx ~all"'],
    ("_dmarc.moyen.example", "TXT"): ['"v=DMARC1; p=none; rua=mailto:dmarc@moyen.example"'],
}


class TestParsing(unittest.TestCase):
    def test_spf_absent(self):
        self.assertFalse(parse_spf(['"autre=valeur"'])["present"])

    def test_spf_strict(self):
        result = parse_spf(['"v=spf1 include:x.example -all"'])
        self.assertTrue(result["present"])
        self.assertEqual(result["all_mechanism"], "-all")

    def test_spf_permissif(self):
        self.assertEqual(parse_spf(["v=spf1 +all"])["all_mechanism"], "+all")

    def test_dmarc_politique(self):
        result = parse_dmarc(['"v=DMARC1; p=quarantine; pct=50"'])
        self.assertEqual(result["policy"], "quarantine")
        self.assertEqual(result["pct"], "50")

    def test_dmarc_absent(self):
        self.assertFalse(parse_dmarc([])["present"])

    def test_dkim_revoque(self):
        self.assertTrue(parse_dkim(['"v=DKIM1; k=rsa; p="'])["revoked"])

    def test_caa(self):
        self.assertTrue(parse_caa(['0 issue "ca.example"'])["present"])
        self.assertFalse(parse_caa([])["present"])

    def test_dnssec(self):
        self.assertTrue(parse_dnssec(["1 13 2 AA"], ["256 3 13 BB"])["signed"])
        self.assertFalse(parse_dnssec([], ["256 3 13 BB"])["signed"])


class TestCollecteEtScore(unittest.TestCase):
    def test_domaine_faible_score_eleve(self):
        analysis = analyze_passive_posture(
            "faible.example", resolver=fake_resolver_factory(ZONE_FAIBLE),
            headers_missing=["Content-Security-Policy"], subdomains_count=42)
        ids = [f["id"] for f in analysis["findings"]]
        for expected in ("SPF-ABSENT", "DMARC-ABSENT", "DKIM-NON-DETECTE",
                         "CAA-ABSENT", "DNSSEC-ABSENT", "SOUS-DOMAINES-NOMBREUX"):
            self.assertIn(expected, ids)
        # 20+20+8+5+5+3(header)+5(sous-domaines) = 66
        self.assertEqual(analysis["risk"]["score"], 66)
        self.assertEqual(analysis["risk"]["level"], "Élevé")

    def test_domaine_fort_score_minimal(self):
        analysis = analyze_passive_posture(
            "fort.example", resolver=fake_resolver_factory(ZONE_FORTE))
        self.assertEqual(analysis["findings"], [])
        self.assertEqual(analysis["risk"]["score"], 0)

    def test_domaine_moyen(self):
        posture = collect_email_dns_posture(
            "moyen.example", resolver=fake_resolver_factory(ZONE_MOYENNE))
        findings = build_findings(posture)
        ids = [f["id"] for f in findings]
        self.assertIn("SPF-SOFTFAIL", ids)
        self.assertIn("DMARC-NONE", ids)
        score = explained_risk_score(findings)
        # 5 (softfail) + 10 (dmarc none) + 8 (dkim) + 5 (caa) + 5 (dnssec) = 33
        self.assertEqual(score["score"], 33)
        self.assertEqual(len(score["breakdown"]), len(findings))

    def test_chaque_decouverte_a_mitre_et_corrections(self):
        analysis = analyze_passive_posture(
            "faible.example", resolver=fake_resolver_factory(ZONE_FAIBLE))
        for finding in analysis["findings"]:
            self.assertTrue(finding["mitre"]["technique_id"].startswith("T"))
            self.assertTrue(finding["attacker_view"])
            self.assertTrue(finding["defender_fix"])
            self.assertTrue(finding["justification"])

    def test_rendu_markdown(self):
        analysis = analyze_passive_posture(
            "moyen.example", resolver=fake_resolver_factory(ZONE_MOYENNE))
        md = render_markdown_section(analysis)
        self.assertIn("Ce que l'attaquant voit", md)
        self.assertIn("T1566", md)
        self.assertIn("33/100", md)


if __name__ == "__main__":
    unittest.main()
