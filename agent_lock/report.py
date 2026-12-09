"""Relatórios do agent-lock: Markdown e HTML autossuficiente."""
from __future__ import annotations

import html

from .models import SEVERITIES, SEVERITY_PT, ScanResult

_SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}
_SEV_COLOR = {"critical": "#c0392b", "high": "#e67e22", "medium": "#b7950b",
              "low": "#2471a3", "info": "#616a6b"}


def _summary_line(r: ScanResult) -> str:
    parts = [f"{_SEV_EMOJI[s]} {SEVERITY_PT[s]}: {r.count(s)}"
             for s in SEVERITIES if r.count(s)]
    return " · ".join(parts) if parts else "nenhum achado 🎉"


def render_markdown(r: ScanResult) -> str:
    lines = [
        "# agent-lock — relatório de auditoria MCP/agentes",
        "",
        f"**Nota: {r.grade} ({r.score}/100)** · {_summary_line(r)}",
        "",
        f"- Arquivos analisados: {len(r.files_scanned)}",
        f"- Servidores MCP encontrados: {r.servers_found}",
        f"- Ferramentas (tools) encontradas: {r.tools_found}",
    ]
    if r.parse_errors:
        lines += ["", "## Arquivos não interpretados", ""]
        lines += [f"- {e}" for e in r.parse_errors]
    if not r.findings:
        lines += ["", "Nenhum problema encontrado nas regras atuais. "
                      "Isso não é garantia absoluta: revise também a origem "
                      "de cada servidor e mantenha versões fixas."]
        return "\n".join(lines) + "\n"
    lines += ["", "## Achados (do mais grave ao menos grave)", ""]
    for f in r.sorted_findings():
        lines += [
            f"### {_SEV_EMOJI[f.severity]} [{f.rule_id}] {f.title} — severidade {SEVERITY_PT[f.severity]}",
            "",
            f"- **Onde:** {f.location}",
            f"- **Evidência:** {f.evidence}",
            f"- **Correção:** {f.recommendation}",
            "",
        ]
    lines += ["---",
              "_Gerado pelo agent-lock: análise estática, somente leitura, "
              "sem executar servidores e sem rede. Segredos nunca são copiados para o relatório._"]
    return "\n".join(lines) + "\n"


def render_html(r: ScanResult) -> str:
    cards = []
    for f in r.sorted_findings():
        color = _SEV_COLOR[f.severity]
        cards.append(f"""
    <article class="card" style="border-left:6px solid {color}">
      <h3><span class="badge" style="background:{color}">{SEVERITY_PT[f.severity]}</span>
      [{html.escape(f.rule_id)}] {html.escape(f.title)}</h3>
      <p><strong>Onde:</strong> {html.escape(f.location)}</p>
      <p><strong>Evidência:</strong> {html.escape(f.evidence)}</p>
      <p><strong>Correção:</strong> {html.escape(f.recommendation)}</p>
    </article>""")
    errors = ""
    if r.parse_errors:
        items = "".join(f"<li>{html.escape(e)}</li>" for e in r.parse_errors)
        errors = f"<h2>Arquivos não interpretados</h2><ul>{items}</ul>"
    body = "\n".join(cards) if cards else "<p>Nenhum problema encontrado nas regras atuais. 🎉</p>"
    return f"""<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>agent-lock — relatório de auditoria MCP/agentes</title>
<style>
 body{{font-family:system-ui,Segoe UI,Roboto,sans-serif;max-width:860px;margin:2rem auto;
 padding:0 1rem;background:#0f1419;color:#e6edf3;line-height:1.55}}
 .grade{{font-size:3rem;font-weight:800}}
 .card{{background:#161e27;border-radius:10px;padding:1rem 1.2rem;margin:1rem 0}}
 .badge{{color:#fff;border-radius:6px;padding:.1rem .5rem;font-size:.8rem;vertical-align:middle}}
 h3{{margin:.2rem 0 .6rem}} p{{margin:.3rem 0}} footer{{color:#8b98a5;font-size:.9rem;margin-top:2rem}}
</style></head><body>
<h1>🛡️ agent-lock — auditoria MCP/agentes</h1>
<p><span class="grade">{r.grade}</span> <strong>{r.score}/100</strong> · {html.escape(_summary_line(r))}</p>
<p>Arquivos: {len(r.files_scanned)} · Servidores MCP: {r.servers_found} · Ferramentas: {r.tools_found}</p>
{errors}
<h2>Achados</h2>
{body}
<footer>Análise estática, somente leitura, sem executar servidores e sem rede.
Segredos nunca são copiados para o relatório.</footer>
</body></html>
"""
