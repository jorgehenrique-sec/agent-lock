"""Descoberta e leitura das configurações MCP / definições de ferramentas.

Somente leitura e offline: abre arquivos JSON/JSONC locais, nunca executa
servidor, nunca acessa rede.
"""
from __future__ import annotations

import json
import os

from .models import ScanResult
from .rules import check_duplicate_tools, check_server, check_tool

KNOWN_CONFIG_NAMES = {
    "mcp.json", ".mcp.json", "mcp_config.json", "claude_desktop_config.json",
    "mcp-servers.json", "cline_mcp_settings.json",
}
SKIP_DIRS = {"node_modules", ".git", "__pycache__", ".venv", "venv", "dist", "build"}
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_FILES = 200


def strip_jsonc(text: str) -> str:
    """Remove comentários // e /* */ e vírgulas finais, respeitando strings."""
    out, i, n = [], 0, len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
        else:
            out.append(ch)
            i += 1
    cleaned = "".join(out)
    # vírgulas finais antes de } ou ]
    result, i, n, in_str = [], 0, len(cleaned), False
    while i < n:
        ch = cleaned[i]
        if in_str:
            result.append(ch)
            if ch == "\\" and i + 1 < n:
                result.append(cleaned[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            result.append(ch)
            i += 1
        elif ch == ",":
            j = i + 1
            while j < n and cleaned[j] in " \t\r\n":
                j += 1
            if j < n and cleaned[j] in "}]":
                i += 1  # descarta a vírgula final
            else:
                result.append(ch)
                i += 1
        else:
            result.append(ch)
            i += 1
    return "".join(result)


def parse_config(text: str):
    return json.loads(strip_jsonc(text))


def discover(paths: list[str]) -> list[str]:
    """Arquivos explícitos entram sempre; diretórios são varridos atrás de
    nomes conhecidos de configuração MCP (com limites anti-abuso)."""
    found: list[str] = []
    for path in paths:
        if os.path.isfile(path):
            found.append(path)
        elif os.path.isdir(path):
            for root, dirs, files in os.walk(path):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for fname in sorted(files):
                    if fname.lower() in KNOWN_CONFIG_NAMES or fname.lower().endswith(".mcp.json"):
                        found.append(os.path.join(root, fname))
                        if len(found) >= MAX_FILES:
                            return found
    # sem duplicados, ordem estável
    seen, unique = set(), []
    for f in found:
        real = os.path.realpath(f)
        if real not in seen:
            seen.add(real)
            unique.append(f)
    return unique[:MAX_FILES]


def _extract_servers(data) -> dict:
    if not isinstance(data, dict):
        return {}
    for key in ("mcpServers", "servers", "mcp_servers"):
        if isinstance(data.get(key), dict):
            return data[key]
    mcp = data.get("mcp")
    if isinstance(mcp, dict):
        return _extract_servers(mcp)
    return {}


def _normalize_tool(item) -> dict | None:
    if not isinstance(item, dict):
        return None
    if item.get("type") == "function" and isinstance(item.get("function"), dict):
        return item["function"]
    if "name" in item:
        return item
    return None


def _extract_tools(data) -> list[dict]:
    tools: list[dict] = []
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict) and isinstance(data.get("tools"), list):
        items = data["tools"]
    elif isinstance(data, dict):
        single = _normalize_tool(data)
        items = [single] if single else []
    else:
        items = []
    for item in items:
        tool = _normalize_tool(item)
        if tool:
            tools.append(tool)
    return tools


def scan_paths(paths: list[str]) -> ScanResult:
    result = ScanResult()
    files = discover(paths)
    tool_names: list[tuple[str, str]] = []
    for path in files:
        label = os.path.basename(path)
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                result.parse_errors.append(f"{label}: arquivo maior que 5 MB, ignorado")
                continue
            with open(path, encoding="utf-8", errors="replace") as fh:
                data = parse_config(fh.read())
        except (OSError, ValueError) as exc:
            result.parse_errors.append(f"{label}: não foi possível ler/interpretar ({exc.__class__.__name__})")
            continue
        result.files_scanned.append(path)

        servers = _extract_servers(data)
        for sname, cfg in servers.items():
            result.servers_found += 1
            result.findings.extend(check_server(str(sname), cfg if isinstance(cfg, dict) else {}, label))
            if isinstance(cfg, dict) and isinstance(cfg.get("tools"), list):
                for item in cfg["tools"]:
                    tool = _normalize_tool(item)
                    if tool:
                        result.tools_found += 1
                        tool_names.append((str(tool.get("name", "?")), label))
                        result.findings.extend(check_tool(tool, label, server=str(sname)))

        for tool in _extract_tools(data):
            result.tools_found += 1
            tool_names.append((str(tool.get("name", "?")), label))
            result.findings.extend(check_tool(tool, label))

    result.findings.extend(check_duplicate_tools(tool_names))
    return result
