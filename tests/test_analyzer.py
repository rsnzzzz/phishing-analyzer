import json
import unittest
from email.message import EmailMessage
from pathlib import Path

from phishing_analyzer import analyze, parse_bytes, parse_file
from phishing_analyzer.checks import lookalike_brand
from phishing_analyzer.report import to_json, to_markdown

SAMPLES = Path(__file__).parent.parent / "samples"


def rules(report):
    return {f.rule for f in report.findings}


class TestParser(unittest.TestCase):
    def setUp(self):
        self.e = parse_file(SAMPLES / "phishing_banco.eml")

    def test_headers(self):
        self.assertEqual(self.e.from_addr, "alertas@bancolombla-seguridad.com")
        self.assertEqual(self.e.reply_to, "soporte.cuentas@gmail-verifica.xyz")
        self.assertEqual(self.e.auth, {"spf": "fail", "dkim": "none", "dmarc": "fail"})

    def test_links_keep_visible_text(self):
        link = next(l for l in self.e.links if "185.220.101.45" in l.url)
        self.assertEqual(link.text, "https://www.bancolombia.com/personas")

    def test_attachment_hash(self):
        att = self.e.attachments[0]
        self.assertEqual(att.filename, "Extracto_Diciembre.pdf.exe")
        self.assertEqual(len(att.sha256), 64)


class TestLookalike(unittest.TestCase):
    def test_typosquatting(self):
        self.assertEqual(lookalike_brand("bancolombla-seguridad.com"), "bancolombia")
        self.assertEqual(lookalike_brand("paypa1.com"), "paypal")
        self.assertEqual(lookalike_brand("nequi-pagos.xyz"), "nequi")

    def test_official_domains_are_not_flagged(self):
        for d in ("bancolombia.com", "www.bancolombia.com", "dian.gov.co", "paypal.com"):
            self.assertIsNone(lookalike_brand(d), d)

    def test_unrelated_domain(self):
        self.assertIsNone(lookalike_brand("tiendaejemplo.com"))


class TestVerdicts(unittest.TestCase):
    def test_phishing_is_critical(self):
        r = analyze(parse_file(SAMPLES / "phishing_banco.eml"))
        self.assertEqual(r.verdict, "CRÍTICO")
        for rule in ("auth_spf", "auth_dmarc", "lookalike_sender", "display_name_spoof", "ip_url",
                     "link_text_mismatch", "dangerous_attachment", "double_extension",
                     "reply_to_mismatch", "shortener", "urgency_language"):
            self.assertIn(rule, rules(r))

    def test_legit_is_low(self):
        r = analyze(parse_file(SAMPLES / "legitimo_newsletter.eml"))
        self.assertEqual(r.verdict, "BAJO")
        self.assertEqual(r.score, 0)

    def test_no_duplicate_findings(self):
        r = analyze(parse_file(SAMPLES / "phishing_banco.eml"))
        keys = [(f.rule, f.detail) for f in r.findings]
        self.assertEqual(len(keys), len(set(keys)))

    def test_punycode_link(self):
        m = EmailMessage()
        m["From"] = "a@ejemplo.com"
        m["Subject"] = "hola"
        m.set_content("Entra a https://xn--pypal-4ve.com/login")
        self.assertIn("punycode", rules(analyze(parse_bytes(bytes(m)))))


class TestOutput(unittest.TestCase):
    def setUp(self):
        self.r = analyze(parse_file(SAMPLES / "phishing_banco.eml"))

    def test_markdown_is_defanged(self):
        md = to_markdown(self.r)
        self.assertIn("CRÍTICO", md)
        self.assertNotIn("http://185.220.101.45", md)

    def test_json_valid(self):
        data = json.loads(to_json(self.r))
        self.assertEqual(data["verdict"], "CRÍTICO")
        self.assertTrue(data["actions"])

    def test_iocs_never_include_official_domain(self):
        if not self.r.iocs:
            self.skipTest("ioc-hunter no instalado")
        flat = " ".join(v for vals in self.r.iocs.values() for v in vals)
        self.assertNotIn("www.bancolombia.com", flat)
        self.assertIn("185.220.101.45", self.r.iocs.get("ipv4", []))


if __name__ == "__main__":
    unittest.main()
