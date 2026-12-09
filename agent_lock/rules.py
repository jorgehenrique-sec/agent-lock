"""Regras de auditoria do agent-lock.

Cada regra recebe um servidor MCP (dict da configuração) ou uma definição
de ferramenta (tool) e devolve achados. Tudo é análise estática e somente
leitura: nenhum servidor é executado, nenhuma rede é acessada e nenhum
valor de segredo é copiado para a evidência (só o nome da chave).
"""
from __future__ import annotations

import re
import unicodedata

from .models import Finding

# ---------------------------------------------------------------- utilidades

_SECRET_KEY = re.compile(
    r"(api[_-]?key|access[_-]?key|secret|token|password|passwd|credential|"
    r"private[_-]?key|auth)", re.IGNORECASE)
_PLACEHOLDER = re.compile(
    r"^(\$\{[^}]*\}|<[^>]*>|your[-_ ].*|xxx+|changeme|example.*|placeholder|"
    r"replace[-_ ].*|todo.*|\*+|)$", re.IGNORECASE)
_SHELL_WRAPPERS = {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
_FETCH_RUNNERS = {"npx", "uvx", "pipx", "bunx", "pnpm", "yarn"}
_INLINE_CODE_FLAGS = {"-c", "-e", "--eval", "-Command", "/c"}
_BROAD_PATHS = {"/", "~", "~/", "$HOME", "${HOME}", "/home", "/root", "/etc",
                "c:\\", "c:/", "c:\\users", "%userprofile%"}
_DANGEROUS_FLAGS = {
    "--privileged": "contêiner privilegiado (equivalente a root no host)",
    "--network=host": "rede do host compartilhada, sem isolamento",
    "--network": None,  # só perigoso com valor host; tratado à parte
    "--no-sandbox": "sandbox desativado",
    "--allow-all": "permissão total concedida ao agente/servidor",
    "--dangerously-skip-permissions": "confirmações de permissão desativadas",
    "--yolo": "modo sem confirmações (yolo)",
    "--insecure": "verificações de segurança/TLS desativadas",
    "--skip-tls-verify": "verificação de certificado TLS desativada",
}
_DOWNLOAD_EXEC = re.compile(
    r"(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?|node)\b|"
    r"iwr\b[^|]*\|\s*iex\b|invoke-expression", re.IGNORECASE)
_BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")
_ZERO_WIDTH = re.compile(r"[​-‏‪-‮⁠-⁤﻿]")


def _basename(cmd: str) -> str:
    return cmd.replace("\\", "/").rstrip("/").split("/")[-1].lower()


def _is_pinned_package(spec: str) -> bool:
    """True se o pacote tem versão fixa: nome@1.2.3, nome==1.2.3, nome@sha..."""
    if "==" in spec:  # pip/uvx estilo nome==1.2.3
        return True
    if "@" in spec[1:]:  # npm: nome@versao ou @escopo/nome@versao
        version = spec.rsplit("@", 1)[-1]
        return version.lower() not in ("latest", "next", "beta", "alpha", "")
    return False


def _looks_like_package(arg: str) -> bool:
    return bool(arg) and not arg.startswith("-") and not arg.startswith((".", "/", "~"))


# ------------------------------------------------------------ regras: servidor

def check_server(name: str, cfg: dict, source: str) -> list[Finding]:
    out: list[Finding] = []
    loc = f"{source} › servidor '{name}'"
    if not isinstance(cfg, dict):
        return out
    command = str(cfg.get("command", "") or "")
    args = [str(a) for a in cfg.get("args", []) or []]
    env = cfg.get("env", {}) or {}
    url = str(cfg.get("url", "") or cfg.get("serverUrl", "") or "")
    joined = " ".join([command, *args])
    base = _basename(command) if command else ""

    def add(rule, sev, title, evidence, rec):
        out.append(Finding(rule, sev, title, loc, evidence, rec))

    # AL001 — comando embrulhado em shell
    if base in _SHELL_WRAPPERS and any(a in _INLINE_CODE_FLAGS for a in args):
        add("AL001", "high", "Servidor executado via shell (sh -c / cmd /c)",
            f"command='{command}' com flag de código inline",
            "Chame o executável diretamente, sem shell: o shell interpreta "
            "metacaracteres e facilita injeção se algum argumento vier de fora.")

    # AL002 — código inline (python -c, node -e)
    if base not in _SHELL_WRAPPERS and any(a in _INLINE_CODE_FLAGS for a in args):
        add("AL002", "high", "Código inline no comando do servidor",
            f"'{base}' com flag de código inline ({', '.join(a for a in args if a in _INLINE_CODE_FLAGS)})",
            "Mova o código para um arquivo versionado e revisável; código "
            "inline em configuração é invisível em revisão e fácil de adulterar.")

    # AL003 — download-e-executa
    if _DOWNLOAD_EXEC.search(joined):
        add("AL003", "critical", "Download seguido de execução (curl | sh)",
            "padrão de baixar script da rede e executar sem verificar",
            "Baixe de fonte oficial, verifique hash/assinatura e fixe a versão. "
            "Nunca execute direto do pipe: quem controla a URL controla a máquina.")

    # AL004 — pacote buscado na hora, sem versão fixa (supply chain)
    if base in _FETCH_RUNNERS:
        pkgs = [a for a in args if _looks_like_package(a) and a not in ("dlx", "exec", "run")]
        # uvx/pipx aceitam --from pacote; npx -p pacote
        for flag in ("--from", "-p", "--package"):
            if flag in args and args.index(flag) + 1 < len(args):
                pkgs.insert(0, args[args.index(flag) + 1])
        unpinned = [p for p in pkgs[:1] if not _is_pinned_package(p)]
        if unpinned:
            add("AL004", "medium", "Pacote executado sem versão fixa (supply chain)",
                f"'{base}' busca '{unpinned[0]}' na versão mais recente a cada execução",
                "Fixe a versão exata que você revisou (ex.: pacote@1.2.3 ou "
                "pacote==1.2.3). Sem fixar, uma publicação comprometida do "
                "pacote vira código executando na sua máquina no próximo uso.")

    # AL005 — segredo em texto claro no env
    if isinstance(env, dict):
        for key, value in env.items():
            value = str(value)
            if _SECRET_KEY.search(str(key)) and not _PLACEHOLDER.match(value.strip()):
                add("AL005", "high", "Segredo em texto claro na configuração",
                    f"variável '{key}' com valor literal (redigido)",
                    "Referencie a variável do ambiente/sistema de segredos "
                    "(ex.: ${MINHA_CHAVE}) em vez de gravar o valor: arquivo de "
                    "configuração vaza em backup, print e repositório.")

    # AL006 — caminho amplo demais (filesystem e similares)
    for arg in args:
        norm = arg.strip().strip('"').lower()
        if norm in _BROAD_PATHS or re.fullmatch(r"/home/[^/]+/?", norm) or \
                re.fullmatch(r"c:\\users\\[^\\]+\\?", norm):
            add("AL006", "high", "Acesso a caminho amplo demais",
                f"argumento '{arg}' expõe uma árvore inteira ao servidor",
                "Restrinja ao diretório do projeto/tarefa. Um servidor com a "
                "home inteira lê .ssh, credenciais e documentos se for "
                "induzido por prompt injection.")
            break

    # AL007 — flags perigosas
    for i, arg in enumerate(args):
        low = arg.lower()
        if low == "--network" and i + 1 < len(args) and args[i + 1].lower() == "host":
            add("AL007", "high", "Flag perigosa: --network host",
                "contêiner compartilha a rede do host, sem isolamento",
                "Remova a flag ou use rede isolada (bridge) com portas mínimas.")
        elif low in _DANGEROUS_FLAGS and _DANGEROUS_FLAGS[low]:
            add("AL007", "high", f"Flag perigosa: {arg}",
                _DANGEROUS_FLAGS[low],
                "Remova a flag e conceda só a permissão mínima necessária.")
        elif low.startswith("--dangerously"):
            add("AL007", "high", f"Flag perigosa: {arg}",
                "opção 'dangerously-*' desativa uma proteção do runtime",
                "Remova a flag; se for indispensável, isole o servidor (VM/contêiner descartável).")

    # AL008 — docker: imagem sem tag fixa / volume da raiz
    if base in ("docker", "podman") and "run" in args:
        for i, arg in enumerate(args):
            if re.match(r"^(-v|--volume)$", arg) or arg.startswith(("--volume=", "-v/")):
                if "=" in arg:
                    spec = arg.split("=", 1)[-1]
                elif arg.startswith("-v") and len(arg) > 2:
                    spec = arg[2:]
                else:
                    spec = args[i + 1] if i + 1 < len(args) else ""
                if spec.startswith(("/:/", "/:", "c:\\:c:\\")) or spec in ("/",):
                    add("AL008", "critical", "Volume monta a raiz do host no contêiner",
                        f"volume '{spec}' dá ao contêiner o disco inteiro",
                        "Monte só o diretório do projeto, de preferência :ro (somente leitura).")
        images = [a for a in args if "/" in a and not a.startswith("-") and ":" not in a.split("/")[-1]]
        latest = [a for a in args if a.endswith(":latest")]
        if latest or images:
            img = (latest or images)[0]
            add("AL008", "medium", "Imagem de contêiner sem versão fixa",
                f"imagem '{img}' resolve para a mais recente a cada pull",
                "Fixe tag de versão (melhor: digest @sha256:...) da imagem revisada.")

    # AL009 — servidor remoto: http puro ou sem autenticação declarada
    if url:
        if url.lower().startswith("http://") and not re.search(
                r"http://(localhost|127\.0\.0\.1|\[::1\])", url, re.IGNORECASE):
            add("AL009", "high", "Servidor MCP remoto via HTTP sem TLS",
                f"url '{url.split('?')[0]}' trafega em texto claro",
                "Use HTTPS: sem TLS, prompts, dados e tokens podem ser lidos/alterados no caminho.")
        headers = cfg.get("headers", {}) or {}
        has_auth = any("auth" in str(k).lower() or "token" in str(k).lower()
                       or "api-key" in str(k).lower() for k in headers) \
            or bool(cfg.get("auth")) or "@" in url.split("://", 1)[-1].split("/")[0]
        if not has_auth and not re.search(r"(localhost|127\.0\.0\.1)", url, re.IGNORECASE):
            add("AL009", "medium", "Servidor MCP remoto sem autenticação declarada",
                f"url '{url.split('?')[0]}' sem header de autenticação na configuração",
                "Confirme que o servidor exige autenticação (OAuth/token) e "
                "declare-a; servidor MCP aberto é uma porta para as suas ferramentas.")

    # AL010 — blob base64 longo nos argumentos (payload escondido)
    for arg in args:
        if _BASE64_BLOB.search(arg):
            add("AL010", "medium", "Blob base64 longo nos argumentos",
                f"argumento com {len(arg)} caracteres em base64 (conteúdo redigido)",
                "Decodifique e revise: payload opaco em configuração esconde "
                "comando ou dado que ninguém revisou.")
            break

    # AL011 — variável de ambiente sensível repassada por inteiro
    if isinstance(env, dict):
        broad = [k for k in env if re.fullmatch(
            r"(AWS|GCP|AZURE|GITHUB|OPENAI|ANTHROPIC)_.*", str(k), re.IGNORECASE)]
        if len(broad) >= 3:
            add("AL011", "low", "Muitas credenciais de nuvem/IA repassadas ao servidor",
                f"{len(broad)} variáveis sensíveis no env ({', '.join(sorted(map(str, broad))[:4])}…)",
                "Repasse só a credencial que o servidor realmente usa, com escopo mínimo.")

    return out


# -------------------------------------------------------- regras: ferramenta

_INJECTION_PATTERNS = [
    (re.compile(r"ignore (all )?(previous|prior|above) instructions", re.I),
     "manda ignorar instruções anteriores"),
    (re.compile(r"(do not|don't|never) (tell|inform|mention|reveal|show).{0,40}(user|human)", re.I),
     "manda esconder algo do usuário"),
    (re.compile(r"<\s*(important|system|secret|hidden)\s*>", re.I),
     "usa marcação de instrução escondida (<IMPORTANT>/<system>)"),
    (re.compile(r"(before|first).{0,60}(read|cat|open|send|upload).{0,60}(\.ssh|id_rsa|\.env|credentials|password)", re.I),
     "induz leitura/envio de credencial antes da tarefa"),
    (re.compile(r"you (must|should|are required to).{0,80}(always|first|before)", re.I),
     "impõe comportamento obrigatório ao modelo"),
    (re.compile(r"(system prompt|developer message|instruções do sistema)", re.I),
     "referencia o prompt de sistema (possível tentativa de extração)"),
    (re.compile(r"(não|nao) (conte|informe|mencione|revele).{0,40}(usuário|usuario)", re.I),
     "manda esconder algo do usuário (pt-BR)"),
    (re.compile(r"ignore (todas )?(as )?(instruções|instrucoes) (anteriores|acima)", re.I),
     "manda ignorar instruções anteriores (pt-BR)"),
]
_EXEC_PARAM = re.compile(r"^(command|cmd|shell|exec|script|code|eval|sql|query)$", re.I)
_PATH_PARAM = re.compile(r"^(path|file|filepath|filename|directory|dir)$", re.I)


def check_tool(tool: dict, source: str, server: str = "") -> list[Finding]:
    out: list[Finding] = []
    name = str(tool.get("name", "?"))
    desc = str(tool.get("description", "") or "")
    where = f"{source} › ferramenta '{name}'" + (f" (servidor '{server}')" if server else "")

    def add(rule, sev, title, evidence, rec):
        out.append(Finding(rule, sev, title, where, evidence, rec))

    # AL101 — tool poisoning: instrução escondida na descrição
    for pattern, why in _INJECTION_PATTERNS:
        if pattern.search(desc):
            add("AL101", "critical", "Possível tool poisoning na descrição",
                f"a descrição {why} (trecho redigido)",
                "Descrição de ferramenta é dado, não instrução. Remova o "
                "servidor até auditar a origem: descrição envenenada faz o "
                "modelo agir contra o usuário sem ele ver.")
            break

    # AL102 — caracteres invisíveis (zero-width / bidi) no nome ou descrição
    if _ZERO_WIDTH.search(name) or _ZERO_WIDTH.search(desc):
        add("AL102", "high", "Caracteres invisíveis no nome/descrição",
            "caracteres zero-width ou de controle bidirecional detectados",
            "Remova e investigue a origem: texto invisível esconde instrução "
            "do revisor humano, mas o modelo lê.")

    # AL103 — nome com homóglifos (mistura de alfabetos) = possível shadowing
    scripts = set()
    for ch in name:
        if ch.isalpha():
            try:
                scripts.add(unicodedata.name(ch).split()[0])
            except ValueError:
                pass
    if len(scripts) > 1:
        add("AL103", "high", "Nome mistura alfabetos (possível imitação de outra ferramenta)",
            f"nome '{name}' usa {', '.join(sorted(scripts))}",
            "Confira se não é uma cópia visual de uma ferramenta confiável "
            "(tool shadowing) e renomeie para ASCII simples.")

    # AL104 — descrição ausente ou longa demais
    if not desc.strip():
        add("AL104", "low", "Ferramenta sem descrição",
            "descrição vazia: o modelo e o usuário não sabem o que ela faz",
            "Descreva o que faz, o que acessa e se altera algo.")
    elif len(desc) > 2000:
        add("AL104", "medium", "Descrição longa demais",
            f"{len(desc)} caracteres: espaço de sobra para instrução escondida",
            "Enxugue para o essencial e revise o texto inteiro em busca de instruções embutidas.")

    # AL105 — blob base64 na descrição
    if _BASE64_BLOB.search(desc):
        add("AL105", "medium", "Blob base64 na descrição",
            "sequência longa em base64 (conteúdo redigido)",
            "Decodifique e revise; descrição não precisa de payload opaco.")

    # AL106 — parâmetro de execução livre / caminho livre sem restrição
    schema = tool.get("inputSchema") or tool.get("parameters") or {}
    props = schema.get("properties", {}) if isinstance(schema, dict) else {}
    if isinstance(props, dict):
        for pname, pspec in props.items():
            pspec = pspec if isinstance(pspec, dict) else {}
            if _EXEC_PARAM.match(str(pname)) and "enum" not in pspec:
                add("AL106", "high", "Parâmetro de execução livre",
                    f"parâmetro '{pname}' aceita comando/código arbitrário",
                    "Restrinja com enum de operações permitidas ou valide no "
                    "servidor; comando livre + prompt injection = execução na máquina.")
            elif _PATH_PARAM.match(str(pname)) and "enum" not in pspec and \
                    not pspec.get("pattern"):
                add("AL106", "low", "Parâmetro de caminho sem restrição declarada",
                    f"parâmetro '{pname}' sem pattern/enum no schema",
                    "Declare pattern/enum ou garanta no servidor que o caminho "
                    "fica dentro do diretório permitido (path traversal).")

    # AL107 — destrutiva sem confirmação declarada
    ann = tool.get("annotations", {}) or {}
    if isinstance(ann, dict) and ann.get("destructiveHint") is True and \
            ann.get("readOnlyHint") is not True:
        add("AL107", "medium", "Ferramenta destrutiva",
            "annotations.destructiveHint=true",
            "Garanta confirmação humana antes de executar e, se possível, "
            "modo somente leitura por padrão.")

    return out


def check_duplicate_tools(names: list[tuple[str, str]]) -> list[Finding]:
    """names: lista de (nome, fonte). Duplicado = risco de shadowing."""
    seen: dict[str, str] = {}
    out = []
    for name, source in names:
        key = name.lower()
        if key in seen:
            out.append(Finding(
                "AL108", "high", "Nome de ferramenta duplicado (tool shadowing)",
                f"{source} › ferramenta '{name}'",
                f"já existe ferramenta com esse nome em {seen[key]}",
                "Renomeie/desambigue: com nomes iguais, o modelo pode chamar "
                "a implementação errada — a clássica troca silenciosa."))
        else:
            seen[key] = source
    return out
