# Análisis de phishing — veredicto: **CRÍTICO** (100/100)

| Campo | Valor |
|---|---|
| Asunto | URGENTE: Su cuenta ha sido bloqueada - verifique su identidad en 24 horas |
| De | Bancolombia Seguridad `alertas[@]bancolombla-seguridad[.]com` |
| Reply-To | `soporte[.]cuentas[@]gmail-verifica[.]xyz` |
| Autenticación | DKIM: none · DMARC: fail · SPF: fail |
| Enlaces / adjuntos | 3 / 1 |

## Hallazgos
- **[ALTA]** SPF = fail: el servidor no pudo validar al remitente
- **[ALTA]** DMARC = fail: el servidor no pudo validar al remitente
- **[ALTA]** Dominio remitente 'bancolombla-seguridad[.]com' imita a bancolombia (oficial: bancolombia[.]com)
- **[ALTA]** Nombre visible 'Bancolombia Seguridad' usa la marca bancolombia pero el correo viene de bancolombla-seguridad[.]com
- **[ALTA]** Enlace a una IP directa: hxxp://185[.]220[.]101[.]45/bancolombia/login.php
- **[ALTA]** El texto muestra 'hxxps://www[.]bancolombia[.]com/personas' pero el enlace lleva a '185[.]220[.]101[.]45'
- **[ALTA]** Adjunto de tipo peligroso: Extracto_Diciembre.pdf.exe
- **[ALTA]** Doble extensión engañosa: Extracto_Diciembre.pdf.exe
- **[MEDIA]** Reply-To (soporte[.]cuentas[@]gmail-verifica[.]xyz) apunta a un dominio distinto del remitente (bancolombla-seguridad[.]com)
- **[MEDIA]** Enlace acortado que oculta el destino: hxxps://bit[.]ly/3xYzBanco
- **[MEDIA]** Lenguaje de urgencia o presión: 24 horas, bloquead, clave, evitar el cierre, suspendid, urgente
- **[BAJA]** DKIM = none: sin validación
- **[BAJA]** Return-Path (mail-srv88[.]top) distinto del dominio del remitente (bancolombla-seguridad[.]com)

## Adjuntos
| Archivo | Tipo | SHA-256 |
|---|---|---|
| Extracto_Diciembre.pdf.exe | application/octet-stream | `77eadb4048e186dfb75d8e3572b290a473d31125c97f3ef5dc1cc18bc6ecee5e` |

## IOCs (extraídos con IOC Hunter)
- **url:** `hxxps://bit[.]ly/3xYzBanco`, `hxxp://185[.]220[.]101[.]45/bancolombia/login.php`
- **email:** `alertas[@]bancolombla-seguridad[.]com`, `soporte[.]cuentas[@]gmail-verifica[.]xyz`, `bounce[@]mail-srv88[.]top`
- **ipv4:** `185[.]220[.]101[.]45`
- **domain:** `mail-srv88[.]top`
- **sha256:** `77eadb4048e186dfb75d8e3572b290a473d31125c97f3ef5dc1cc18bc6ecee5e`

## Acciones recomendadas (SOC)
1. Escalar a nivel 2 / respuesta a incidentes.
2. Bloquear dominio remitente, URLs e IPs en el gateway de correo y el proxy.
3. Buscar y purgar el mismo correo en todos los buzones.
4. Si alguien hizo clic o abrió el adjunto: aislar el equipo y forzar cambio de contraseña.
