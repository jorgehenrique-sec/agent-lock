"""Modelos de dados do agent-lock."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_PT = {
    "critical": "Crítica",
    "high": "Alta",
    "medium": "Média",
    "low": "Baixa",
    "info": "Informativa",
}
SEVERITY_WEIGHT = {"critical": 25, "high": 15, "medium": 7, "low": 3, "info": 1}


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    location: str          # arquivo + servidor/ferramenta
    evidence: str          # sempre redigida: nunca contém segredo
    recommendation: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    files_scanned: list[str] = field(default_factory=list)
    servers_found: int = 0
    tools_found: int = 0
    findings: list[Finding] = field(default_factory=list)
    parse_errors: list[str] = field(default_factory=list)

    @property
    def score(self) -> int:
        # Teto por regra: o mesmo problema repetido em 20 servidores não
        # zera a nota sozinho — no máximo 2x o peso de uma ocorrência.
        per_rule: dict[str, int] = {}
        for f in self.findings:
            w = SEVERITY_WEIGHT[f.severity]
            per_rule[f.rule_id] = min(per_rule.get(f.rule_id, 0) + w, 2 * w)
        return max(0, 100 - sum(per_rule.values()))

    @property
    def grade(self) -> str:
        s = self.score
        if s >= 90:
            return "A"
        if s >= 75:
            return "B"
        if s >= 60:
            return "C"
        if s >= 40:
            return "D"
        return "F"

    def count(self, severity: str) -> int:
        return sum(1 for f in self.findings if f.severity == severity)

    def sorted_findings(self) -> list[Finding]:
        order = {s: i for i, s in enumerate(SEVERITIES)}
        return sorted(self.findings, key=lambda f: (order[f.severity], f.rule_id, f.location))

    def to_dict(self) -> dict:
        return {
            "tool": "agent-lock",
            "files_scanned": self.files_scanned,
            "servers_found": self.servers_found,
            "tools_found": self.tools_found,
            "score": self.score,
            "grade": self.grade,
            "summary": {s: self.count(s) for s in SEVERITIES},
            "parse_errors": self.parse_errors,
            "findings": [f.to_dict() for f in self.sorted_findings()],
        }
