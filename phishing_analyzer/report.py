"""Puntuación de riesgo e informes (consola/Markdown y JSON)."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field

from .checks import BRANDS, Finding, _registered, run_checks
from .parser import ParsedEmail

try:  # integración opcional con IOC Hunter (https://github.com/rsnzzzz/ioc-hunter)
    from ioc_hunter import defang
    from ioc_hunter import extract as extract_iocs
except ImportError:  # pragma: no cover
    extract_iocs = None
    defang = None

_RECEIVED_FROM = re.compile(r"from\s+(\S+)\s+\([^)]*?\[([0-9a-fA-F.:]+)\]")


def _is_official(value: str) -> bool:
    """True si el IOC pertenece al dominio oficial de una marca (nunca se debe bloquear)."""
    host = value.split("@")[-1]
    host = re.sub(r"^[a-z]+://", "", host).split("/")[0].lower()
    return _registered(host) in BRANDS.values()


VERDICTS = [(70, "CRÍTICO"), (45, "ALTO"), (20, "MEDIO"), (0, "BAJO")]

ACTIONS = {
    "CRÍTICO": [
        "Escalar a nivel 2 / respuesta a incidentes.",
        "Bloquear dominio remitente, URLs e IPs en el gateway de correo y el proxy.",
        "Buscar y purgar el mismo correo en todos los buzones.",
        "Si alguien hizo clic o abrió el adjunto: aislar el equipo y forzar cambio de contraseña.",
    ],
    "ALTO": [
        "Bloquear remitente y URLs maliciosas.",
        "Buscar el correo en otros buzones y notificar a los destinatarios.",
        "Verificar si hubo clics en los registros del proxy.",
    ],
    "MEDIO": ["Revisión manual por un analista antes de liberar el correo.", "Contrastar los IOCs en VirusTotal/AbuseIPDB."],
    "BAJO": ["Sin indicios fuertes de phishing. Cerrar como falso positivo si el usuario lo confirma."],
}


@dataclass
class Report:
    email: ParsedEmail
    findings: list[Finding]
    score: int
    verdict: str
    iocs: dict[str, list[str]] = field(default_factory=dict)

    @property
    def actions(self) -> list[str]:
        return ACTIONS[self.verdict]


def analyze(email: ParsedEmail) -> Report:
    findings = run_checks(email)
    score = min(100, sum(f.points for f in findings))
    verdict = next(v for threshold, v in VERDICTS if score >= threshold)
    iocs: dict[str, list[str]] = {}
    if extract_iocs is not None:
        # Solo destinos reales de enlaces (href, no el texto visible), remitentes, origen del
        # correo en Received ("from ... [IP]") y hashes de adjuntos.
        origins = [" ".join(m) for r in email.received for m in _RECEIVED_FROM.findall(r)]
        blob = "\n".join([*(l.url for l in email.links), email.from_addr, email.reply_to,
                          email.return_path, *origins, *(a.sha256 for a in email.attachments)])
        iocs = {k: [v for v in vals if not _is_official(v)] for k, vals in extract_iocs(blob).to_dict().items()}
        iocs = {k: v for k, v in iocs.items() if v}
    return Report(email, findings, score, verdict, iocs)


def _safe(value: str) -> str:
    if defang:
        return defang(value)
    return re.sub(r"^http", "hxxp", value).replace("@", "[@]").replace(".", "[.]")


_FILE_EXT = {"exe", "pdf", "zip", "rar", "doc", "docx", "xls", "xlsx", "js", "vbs", "html", "htm",
             "php", "bin", "txt", "jpg", "png", "iso", "lnk", "scr", "docm", "xlsm"}
_OBSERVABLE = re.compile(
    r"https?://[^\s'\"`)]+"                      # URLs
    r"|[\w.+-]+@[\w-]+(?:\.[\w-]+)+"             # correos
    r"|\b(?:\d{1,3}\.){3}\d{1,3}\b"              # IPv4
    r"|\b[\w-]+(?:\.[\w-]+)*\.([a-z]{2,})\b",    # dominios
    re.I,
)


def _defang_text(text: str) -> str:
    """Desactiva URLs, correos, IPs y dominios dentro de un texto libre (no toca nombres de archivo)."""
    def repl(m: re.Match) -> str:
        tld = m.group(1)
        if tld and tld.lower() in _FILE_EXT:
            return m.group(0)
        return _safe(m.group(0))
    return _OBSERVABLE.sub(repl, text)


def to_markdown(r: Report) -> str:
    e = r.email
    auth = " · ".join(f"{k.upper()}: {v}" for k, v in sorted(e.auth.items())) or "sin datos"
    lines = [
        f"# Análisis de phishing — veredicto: **{r.verdict}** ({r.score}/100)",
        "",
        "| Campo | Valor |", "|---|---|",
        f"| Asunto | {e.subject} |",
        f"| De | {e.from_name} `{_safe(e.from_addr)}` |",
        f"| Reply-To | `{_safe(e.reply_to)}` |" if e.reply_to else "| Reply-To | — |",
        f"| Autenticación | {auth} |",
        f"| Enlaces / adjuntos | {len(e.links)} / {len(e.attachments)} |",
        "",
        "## Hallazgos",
    ]
    order = {"alta": 0, "media": 1, "baja": 2, "info": 3}
    shown = [f for f in sorted(r.findings, key=lambda f: order[f.severity]) if f.severity != "info"]
    lines += [f"- **[{f.severity.upper()}]** {_defang_text(f.detail)}" for f in shown] or ["- Ninguno relevante."]
    if e.attachments:
        lines += ["", "## Adjuntos", "| Archivo | Tipo | SHA-256 |", "|---|---|---|"]
        lines += [f"| {a.filename} | {a.content_type} | `{a.sha256}` |" for a in e.attachments]
    if r.iocs:
        lines += ["", "## IOCs (extraídos con IOC Hunter)"]
        for kind, values in r.iocs.items():
            lines.append(f"- **{kind}:** " + ", ".join(f"`{_safe(v) if kind in ('url', 'domain', 'ipv4', 'email') else v}`" for v in values))
    lines += ["", "## Acciones recomendadas (SOC)"] + [f"{i}. {a}" for i, a in enumerate(r.actions, 1)]
    return "\n".join(lines) + "\n"


def to_json(r: Report) -> str:
    return json.dumps({
        "verdict": r.verdict, "score": r.score,
        "email": {k: v for k, v in asdict(r.email).items() if k not in ("text", "received")},
        "findings": [asdict(f) | {"points": f.points} for f in r.findings],
        "iocs": r.iocs, "actions": r.actions,
    }, indent=2, ensure_ascii=False)
