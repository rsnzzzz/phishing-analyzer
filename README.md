# 🎣 Phishing Analyzer

![CI](https://github.com/rsnzzzz/phishing-analyzer/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

Herramienta de **triaje de correos sospechosos** para analistas **SOC Nivel 1**. Recibe un correo `.eml` reportado por un usuario y en segundos entrega un veredicto con puntuación de riesgo, los hallazgos que lo justifican, los IOCs listos para bloquear y las acciones recomendadas.

Usa [**IOC Hunter**](https://github.com/rsnzzzz/ioc-hunter) (mi extractor de IOCs) para obtener los indicadores.

## 🔍 Qué analiza

| Área | Detecciones |
|---|---|
| **Autenticación** | Resultados SPF, DKIM y DMARC de las cabeceras `Authentication-Results` |
| **Remitente** | Dominios *look-alike* / typosquatting (`bancolombla-seguridad.com`), suplantación en el nombre visible, `Reply-To` y `Return-Path` desalineados |
| **Enlaces** | Texto visible que no coincide con el destino real, URLs a IPs, acortadores, dominios punycode (homógrafos) |
| **Adjuntos** | Extensiones peligrosas (`.exe`, `.js`, `.iso`, `.html`, macros), doble extensión (`factura.pdf.exe`), comprimidos, hash SHA-256 |
| **Contenido** | Lenguaje de urgencia y presión (español e inglés) |

Incluye una lista de marcas frecuentemente suplantadas en Colombia y LATAM (Bancolombia, Davivienda, Nequi, DIAN, Daviplata…) y globales.

## 🧮 Puntuación

Cada hallazgo suma puntos según su severidad (alta 25 · media 15 · baja 5). El total (máx. 100) define el veredicto:

| Puntos | Veredicto | Acción |
|---|---|---|
| 70–100 | **CRÍTICO** | Escalar a respuesta a incidentes, bloquear y purgar |
| 45–69 | **ALTO** | Bloquear remitente/URLs y buscar en otros buzones |
| 20–44 | **MEDIO** | Revisión manual del analista |
| 0–19 | **BAJO** | Probable falso positivo |

## 🚀 Uso

```bash
git clone https://github.com/rsnzzzz/phishing-analyzer.git
cd phishing-analyzer
pip install "git+https://github.com/rsnzzzz/ioc-hunter"   # dependencia para extraer IOCs

# Informe en Markdown (listo para pegar en el ticket)
python -m phishing_analyzer samples/phishing_banco.eml

# Varios correos a la vez, en JSON (para SIEM/SOAR)
python -m phishing_analyzer samples/*.eml -f json -o reporte.json
```

Ejemplo de salida (correo ficticio de [`samples/`](samples/), informe completo en [`docs/reporte_ejemplo.md`](docs/reporte_ejemplo.md)):

```
# Análisis de phishing — veredicto: CRÍTICO (100/100)

- [ALTA] SPF = fail: el servidor no pudo validar al remitente
- [ALTA] Dominio remitente 'bancolombla-seguridad[.]com' imita a bancolombia (oficial: bancolombia[.]com)
- [ALTA] El texto muestra 'hxxps://www[.]bancolombia[.]com/personas' pero el enlace lleva a '185[.]220[.]101[.]45'
- [ALTA] Doble extensión engañosa: Extracto_Diciembre.pdf.exe
- [MEDIA] Reply-To apunta a un dominio distinto del remitente
...
## IOCs (extraídos con IOC Hunter)
- ipv4: 185[.]220[.]101[.]45
- sha256: 77eadb4048e186dfb75d8e3572b290a473d31125c97f3ef5dc1cc18bc6ecee5e
```

Los indicadores salen **defanged** y los dominios oficiales de las marcas nunca se incluyen como IOC, para no bloquear por error el sitio legítimo.

## 🧪 Tests

```bash
python -m unittest -v
```

13 pruebas (parser, detección de look-alikes, veredictos, salida) ejecutadas con **GitHub Actions** en Python 3.10 – 3.13.

## 🗂️ Estructura

```
phishing_analyzer/
├── parser.py    # lectura del .eml: cabeceras, autenticación, enlaces (href + texto), adjuntos
├── checks.py    # reglas de detección y look-alikes
├── report.py    # puntuación, IOCs (IOC Hunter), informe Markdown/JSON y acciones SOC
└── cli.py       # línea de comandos
samples/         # correos de ejemplo ficticios (phishing y legítimo)
tests/           # pruebas unitarias
```

## 🛣️ Próximas mejoras

- Consulta de reputación de URLs/IPs en VirusTotal y AbuseIPDB.
- Análisis de la cadena `Received` (saltos y retrasos entre servidores).
- Lectura de correos `.msg` de Outlook.

## 👤 Autor

**Miguel Reyes Sánchez** — Analista de Ciberinteligencia (CTI / OSINT / SOC)
[LinkedIn](https://www.linkedin.com/in/miguel-reyes-sanchez) · [GitHub](https://github.com/rsnzzzz)

> Los correos de `samples/` son ficticios y se crearon solo para pruebas. El adjunto de ejemplo no contiene código ejecutable.

Licencia MIT.
