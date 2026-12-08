"""Interfaz de línea de comandos.

Ejemplos:
    python -m phishing_analyzer samples/phishing_banco.eml
    python -m phishing_analyzer samples/*.eml -f json -o reporte.json
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .parser import parse_file
from .report import analyze, to_json, to_markdown


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="phishing-analyzer",
        description="Analiza correos .eml sospechosos: autenticación SPF/DKIM/DMARC, suplantación, "
                    "enlaces, adjuntos e IOCs, con puntuación de riesgo y acciones para el SOC.",
    )
    p.add_argument("files", nargs="+", help="Uno o más archivos .eml")
    p.add_argument("-f", "--format", choices=["md", "json"], default="md", help="Formato de salida (default: md)")
    p.add_argument("-o", "--output", help="Guardar el informe en un archivo")
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    args = p.parse_args(argv)

    outputs = []
    worst = 0
    for f in args.files:
        if not Path(f).is_file():
            print(f"[!] No existe el archivo: {f}", file=sys.stderr)
            return 1
        report = analyze(parse_file(f))
        worst = max(worst, report.score)
        outputs.append(to_json(report) if args.format == "json" else to_markdown(report))

    text = ("\n" if args.format == "json" else "\n---\n\n").join(outputs)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"[+] Informe guardado en {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
