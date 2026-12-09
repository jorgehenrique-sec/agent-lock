"""CLI do agent-lock."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .models import SEVERITIES, SEVERITY_PT
from .report import render_html, render_markdown
from .scanner import scan_paths

_COLORS = {"critical": "31", "high": "33", "medium": "93", "low": "34", "info": "37"}


def _paint(text: str, severity: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"\033[{_COLORS[severity]}m{text}\033[0m"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agent-lock",
        description="Auditor estático de segurança para servidores MCP e agentes de IA: "
                    "tool poisoning, segredos em texto claro, supply chain sem versão fixa, "
                    "permissões amplas demais e flags perigosas. Somente leitura, offline, "
                    "nunca executa o servidor auditado.")
    p.add_argument("paths", nargs="*", default=["."],
                   help="arquivos de configuração ou diretórios para varrer (padrão: .)")
    p.add_argument("--authorized", action="store_true",
                   help="confirma que as configurações são suas ou que você tem "
                        "autorização expressa do proprietário para auditá-las")
    p.add_argument("-o", "--output", help="grava o relatório Markdown neste arquivo")
    p.add_argument("--html", help="grava o relatório HTML neste arquivo")
    p.add_argument("--json", help="grava o resultado em JSON neste arquivo")
    p.add_argument("--fail-on", choices=SEVERITIES, default="high",
                   help="severidade mínima que faz sair com código 1 (padrão: high)")
    p.add_argument("--no-color", action="store_true", help="desativa cores no terminal")
    p.add_argument("--version", action="version", version=f"agent-lock {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.authorized:
        print("agent-lock: recusado. Use --authorized para confirmar que as "
              "configurações são suas ou que você tem autorização expressa "
              "do proprietário.", file=sys.stderr)
        return 2

    result = scan_paths(args.paths)
    color = not args.no_color and "NO_COLOR" not in os.environ and sys.stdout.isatty()

    print(f"🛡️  agent-lock — nota {result.grade} ({result.score}/100) · "
          f"{len(result.files_scanned)} arquivo(s), {result.servers_found} servidor(es), "
          f"{result.tools_found} ferramenta(s)")
    for err in result.parse_errors:
        print(f"  ⚠️  {err}")
    if not result.findings:
        print("  ✅ Nenhum problema encontrado nas regras atuais.")
    for f in result.sorted_findings():
        tag = _paint(f"[{SEVERITY_PT[f.severity].upper()}]", f.severity, color)
        print(f"  {tag} {f.rule_id} {f.title}")
        print(f"      onde: {f.location}")
        print(f"      evidência: {f.evidence}")

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(render_markdown(result))
        print(f"Relatório Markdown: {args.output}")
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(render_html(result))
        print(f"Relatório HTML: {args.html}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(result.to_dict(), fh, ensure_ascii=False, indent=2)
        print(f"JSON: {args.json}")

    threshold = SEVERITIES.index(args.fail_on)
    worst = min((SEVERITIES.index(f.severity) for f in result.findings), default=99)
    return 1 if worst <= threshold else 0


if __name__ == "__main__":
    raise SystemExit(main())
