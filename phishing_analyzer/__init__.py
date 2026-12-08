"""Phishing Analyzer: triaje de correos sospechosos para analistas SOC."""

from .parser import ParsedEmail, parse_bytes, parse_file
from .report import Report, analyze

__all__ = ["parse_file", "parse_bytes", "analyze", "ParsedEmail", "Report"]
__version__ = "1.0.0"
