"""Reglas de detección de phishing. Cada regla devuelve hallazgos con severidad y puntos."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlparse

from .parser import ParsedEmail, domain_of

# Marcas frecuentemente suplantadas (Colombia / LATAM / globales)
BRANDS = {
    "bancolombia": "bancolombia.com", "davivienda": "davivienda.com", "nequi": "nequi.com.co",
    "bbva": "bbva.com.co", "dian": "dian.gov.co", "daviplata": "daviplata.com",
    "mercadolibre": "mercadolibre.com.co", "paypal": "paypal.com", "microsoft": "microsoft.com",
    "office365": "office.com", "outlook": "outlook.com", "google": "google.com",
    "apple": "apple.com", "amazon": "amazon.com", "netflix": "netflix.com",
    "dhl": "dhl.com", "servientrega": "servientrega.com",
}

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rb.gy", "shorturl.at"}

DANGEROUS_EXT = {
    ".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".bat", ".cmd", ".ps1",
    ".lnk", ".iso", ".img", ".msi", ".jar", ".html", ".htm", ".svg", ".docm", ".xlsm", ".pptm",
}
ARCHIVE_EXT = {".zip", ".rar", ".7z", ".gz"}

URGENCY = [
    "urgente", "inmediato", "inmediatamente", "suspendid", "bloquead", "verifica tu", "verifique su",
    "actualiza tus datos", "actualice sus datos", "último aviso", "ultimo aviso", "24 horas", "48 horas",
    "evitar el cierre", "confirma tu identidad", "contraseña", "clave", "embargo", "sanción", "multa",
    "urgent", "immediately", "suspended", "verify your", "account locked", "password", "final notice",
]

SEVERITY_POINTS = {"info": 0, "baja": 5, "media": 15, "alta": 25}


@dataclass
class Finding:
    rule: str
    severity: str  # info | baja | media | alta
    detail: str

    @property
    def points(self) -> int:
        return SEVERITY_POINTS[self.severity]


# --- utilidades -----------------------------------------------------------------

_HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})


def _normalize(label: str) -> str:
    return label.lower().translate(_HOMOGLYPHS).replace("rn", "m").replace("vv", "w")


def _levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _registered(domain: str) -> str:
    """Aproximación del dominio registrado (últimas 2 o 3 etiquetas para ccTLD tipo .com.co)."""
    parts = domain.lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in {"com", "gov", "edu", "org", "net", "co"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def lookalike_brand(domain: str) -> str | None:
    """Devuelve la marca imitada si el dominio se parece a una marca sin serlo."""
    if not domain:
        return None
    reg = _registered(domain)
    if reg in BRANDS.values():
        return None
    first = reg.split(".")[0]
    norm = _normalize(first)
    tokens = [t for t in re.split(r"[-_]", norm) if t]
    for brand, official in BRANDS.items():
        if brand in tokens or norm.startswith(brand) or norm.endswith(brand):
            return brand  # marca incrustada en un dominio ajeno: bancolombia-seguridad.xyz
        if len(brand) >= 5 and any(_levenshtein(t, brand) <= 2 for t in tokens + [norm]):
            return brand  # typosquatting: bancolombla-seguridad, paypa1
    return None


def _host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


# --- reglas -----------------------------------------------------------------------

def check_authentication(e: ParsedEmail) -> list[Finding]:
    out = []
    for mech in ("spf", "dkim", "dmarc"):
        res = e.auth.get(mech)
        if res in ("fail", "softfail", "permerror"):
            out.append(Finding(f"auth_{mech}", "alta" if mech != "spf" or res == "fail" else "media",
                               f"{mech.upper()} = {res}: el servidor no pudo validar al remitente"))
        elif res in ("none", "neutral", "temperror"):
            out.append(Finding(f"auth_{mech}", "baja", f"{mech.upper()} = {res}: sin validación"))
        elif res is None:
            out.append(Finding(f"auth_{mech}", "info", f"Sin resultado {mech.upper()} en las cabeceras"))
    return out


def check_sender(e: ParsedEmail) -> list[Finding]:
    out = []
    fd = e.from_domain
    if e.reply_to and domain_of(e.reply_to) and _registered(domain_of(e.reply_to)) != _registered(fd):
        out.append(Finding("reply_to_mismatch", "media",
                           f"Reply-To ({e.reply_to}) apunta a un dominio distinto del remitente ({fd})"))
    rp = domain_of(e.return_path)
    if rp and fd and _registered(rp) != _registered(fd):
        out.append(Finding("return_path_mismatch", "baja",
                           f"Return-Path ({rp}) distinto del dominio del remitente ({fd})"))
    brand = lookalike_brand(fd)
    if brand:
        out.append(Finding("lookalike_sender", "alta",
                           f"Dominio remitente '{fd}' imita a {brand} (oficial: {BRANDS[brand]})"))
    name = _normalize(e.from_name)
    for b, official in BRANDS.items():
        if b in name.replace(" ", "") and _registered(fd) != official:
            out.append(Finding("display_name_spoof", "alta",
                               f"Nombre visible '{e.from_name}' usa la marca {b} pero el correo viene de {fd}"))
            break
    return out


def check_links(e: ParsedEmail) -> list[Finding]:
    out = []
    for link in e.links:
        host = _host(link.url)
        if not host:
            continue
        if _is_ip(host):
            out.append(Finding("ip_url", "alta", f"Enlace a una IP directa: {link.url}"))
        if host in SHORTENERS:
            out.append(Finding("shortener", "media", f"Enlace acortado que oculta el destino: {link.url}"))
        if host.startswith("xn--") or ".xn--" in host:
            out.append(Finding("punycode", "alta", f"Dominio punycode (posible homógrafo): {host}"))
        brand = lookalike_brand(host)
        if brand:
            out.append(Finding("lookalike_link", "alta", f"Enlace a '{host}' que imita a {brand}"))
        shown = _host(link.text) or (link.text.lower() if re.fullmatch(r"[\w.-]+\.[a-z]{2,}", link.text.lower()) else "")
        if shown and _registered(shown) != _registered(host):
            out.append(Finding("link_text_mismatch", "alta",
                               f"El texto muestra '{link.text}' pero el enlace lleva a '{host}'"))
    return out


def check_attachments(e: ParsedEmail) -> list[Finding]:
    out = []
    for a in e.attachments:
        name = a.filename.lower()
        exts = re.findall(r"\.[a-z0-9]{2,4}", name)
        last = exts[-1] if exts else ""
        if last in DANGEROUS_EXT:
            out.append(Finding("dangerous_attachment", "alta", f"Adjunto de tipo peligroso: {a.filename}"))
        elif last in ARCHIVE_EXT:
            out.append(Finding("archive_attachment", "media", f"Adjunto comprimido (puede ocultar malware): {a.filename}"))
        if len(exts) >= 2 and exts[-2] in {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt"}:
            out.append(Finding("double_extension", "alta", f"Doble extensión engañosa: {a.filename}"))
    return out


def check_content(e: ParsedEmail) -> list[Finding]:
    text = f"{e.subject}\n{e.text}".lower()
    found = {w for w in URGENCY if w in text}
    # descarta términos contenidos en otro más largo ("urgent" dentro de "urgente")
    hits = sorted(w for w in found if not any(o != w and w in o for o in found))
    if len(hits) >= 3:
        return [Finding("urgency_language", "media", f"Lenguaje de urgencia o presión: {', '.join(hits[:6])}")]
    if hits:
        return [Finding("urgency_language", "baja", f"Lenguaje de urgencia: {', '.join(hits)}")]
    return []


ALL_CHECKS = (check_authentication, check_sender, check_links, check_attachments, check_content)


def run_checks(e: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for check in ALL_CHECKS:
        for f in check(e):
            if (f.rule, f.detail) not in seen:  # un mismo enlace puede venir en texto y HTML
                seen.add((f.rule, f.detail))
                findings.append(f)
    return findings
