"""Lectura de correos .eml: cabeceras, autenticación, cuerpo, enlaces y adjuntos."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from pathlib import Path


@dataclass
class Link:
    url: str
    text: str = ""


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str


@dataclass
class ParsedEmail:
    subject: str = ""
    from_name: str = ""
    from_addr: str = ""
    reply_to: str = ""
    return_path: str = ""
    to: list[str] = field(default_factory=list)
    date: str = ""
    message_id: str = ""
    received: list[str] = field(default_factory=list)
    auth: dict[str, str] = field(default_factory=dict)  # spf / dkim / dmarc -> resultado
    text: str = ""
    links: list[Link] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)

    @property
    def from_domain(self) -> str:
        return domain_of(self.from_addr)


def domain_of(address: str) -> str:
    _, addr = parseaddr(address or "")
    return addr.rsplit("@", 1)[-1].lower().strip(">") if "@" in addr else ""


class _LinkExtractor(HTMLParser):
    """Extrae <a href> con su texto visible y el texto plano del HTML."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[Link] = []
        self.text_parts: list[str] = []
        self._href: str | None = None
        self._buf: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._buf = []
        elif tag in ("br", "p", "div", "tr", "li"):
            self.text_parts.append("\n")

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append(Link(self._href.strip(), "".join(self._buf).strip()))
            self._href = None

    def handle_data(self, data):
        self.text_parts.append(data)
        if self._href is not None:
            self._buf.append(data)


_AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.I)
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)


def _parse_auth(msg: EmailMessage) -> dict[str, str]:
    auth: dict[str, str] = {}
    for header in msg.get_all("Authentication-Results", []) + msg.get_all("ARC-Authentication-Results", []):
        for mech, result in _AUTH_RE.findall(str(header)):
            auth.setdefault(mech.lower(), result.lower())
    spf = msg.get("Received-SPF")
    if spf and "spf" not in auth:
        auth["spf"] = str(spf).split()[0].lower()
    return auth


def parse_bytes(raw: bytes) -> ParsedEmail:
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(raw)  # type: ignore[assignment]
    name, addr = parseaddr(str(msg.get("From", "")))
    pe = ParsedEmail(
        subject=str(msg.get("Subject", "")),
        from_name=name,
        from_addr=addr.lower(),
        reply_to=parseaddr(str(msg.get("Reply-To", "")))[1].lower(),
        return_path=parseaddr(str(msg.get("Return-Path", "")))[1].lower(),
        to=[a for _, a in getaddresses([str(v) for v in msg.get_all("To", [])])],
        date=str(msg.get("Date", "")),
        message_id=str(msg.get("Message-ID", "")),
        received=[str(r) for r in msg.get_all("Received", [])],
        auth=_parse_auth(msg),
    )

    texts: list[str] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        if filename or disposition == "attachment":
            payload = part.get_payload(decode=True) or b""
            pe.attachments.append(Attachment(
                filename=filename or "(sin nombre)",
                content_type=part.get_content_type(),
                size=len(payload),
                sha256=hashlib.sha256(payload).hexdigest(),
            ))
            continue
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except (LookupError, KeyError):
            content = (part.get_payload(decode=True) or b"").decode("utf-8", "ignore")
        if ctype == "text/html":
            ex = _LinkExtractor()
            ex.feed(content)
            pe.links.extend(ex.links)
            texts.append("".join(ex.text_parts))
        elif ctype == "text/plain":
            texts.append(content)
            pe.links.extend(Link(u.rstrip(".,);")) for u in _URL_RE.findall(content))

    pe.text = "\n".join(texts)
    # elimina enlaces duplicados conservando el orden
    seen: set[tuple[str, str]] = set()
    pe.links = [l for l in pe.links if not ((l.url, l.text) in seen or seen.add((l.url, l.text)))]
    return pe


def parse_file(path: str | Path) -> ParsedEmail:
    return parse_bytes(Path(path).read_bytes())
