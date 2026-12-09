# agent-lock — auditor de segurança para MCP e agentes de IA 🛡️

Você conectou servidores MCP e ferramentas ao seu agente de IA. Mas **o que
exatamente você autorizou?** Um servidor com a sua home inteira, uma chave de
API em texto claro, um pacote que se atualiza sozinho a cada execução e uma
descrição de ferramenta envenenada são os quatro jeitos mais comuns de um
agente virar porta de entrada — e todos ficam escondidos num JSON que ninguém
revisa.

O **agent-lock** lê suas configurações MCP e definições de ferramentas e
devolve uma **nota A–F com achados priorizados e correção em português**.
Análise 100% estática e offline: **não executa servidor nenhum, não acessa a
rede e nunca copia segredo para o relatório** (só o nome da variável).

## O que ele detecta

| Regra | Problema |
|---|---|
| AL101 | **Tool poisoning** — instrução escondida na descrição da ferramenta (“ignore as instruções anteriores”, “não conte ao usuário”, `<IMPORTANT>…`, induzir leitura de `~/.ssh`) em inglês e português |
| AL102/103/108 | Caracteres invisíveis (zero-width/bidi), nome com homóglifos e **tool shadowing** (nome duplicado) |
| AL005 | Segredo em texto claro no `env` (referência `${VAR}` e placeholder não disparam) |
| AL004/008 | **Supply chain**: `npx`/`uvx`/`pipx` e imagem Docker sem versão fixa (`@latest` incluso) |
| AL006 | Caminho amplo demais (`/`, `~`, home inteira) exposto ao servidor |
| AL001/002/003 | Shell wrapper (`sh -c`), código inline (`python -c`) e **curl \| sh** |
| AL007/008 | Flags perigosas (`--privileged`, `--network host`, `--no-sandbox`, `--yolo`…) e volume montando a raiz do host |
| AL009 | Servidor MCP remoto via HTTP sem TLS ou sem autenticação declarada |
| AL106/107 | Parâmetro de execução livre (`command` sem enum), caminho sem restrição, ferramenta destrutiva |
| AL010/105/104/011 | Blob base64 opaco, descrição ausente/gigante, credenciais demais repassadas |

Formatos lidos: `mcpServers` (Claude Desktop/Cursor), `servers` (VS Code),
`mcp.servers`, lista de tools no formato MCP (`inputSchema`) e OpenAI
(`type: function`). JSONC com comentários e vírgula final é aceito — é o
formato real das configurações do Cursor/VS Code.

## Instalação

Requer Python 3.9+. Sem dependências externas (só biblioteca padrão).

```bash
git clone https://github.com/jorgehenrique-sec/agent-lock.git
cd agent-lock
python3 -m agent_lock --help
# opcional: pip install .  → comando `agent-lock` no PATH
```

## Tutorial de uso

> ⚠️ Toda execução exige `--authorized`: sua confirmação de que as
> configurações são suas ou de que você tem autorização expressa do
> proprietário. Sem a flag, a ferramenta se recusa a rodar.

### 1. Auditar um arquivo de configuração

```bash
python3 -m agent_lock ~/.config/Claude/claude_desktop_config.json --authorized
# ou o .mcp.json do projeto, o mcp.json do Cursor etc.
```

### 2. Varrer um diretório (descobre as configurações conhecidas)

```bash
python3 -m agent_lock ~/meu-projeto --authorized
```

Ele procura `mcp.json`, `.mcp.json`, `claude_desktop_config.json` e afins,
ignorando `node_modules`/`.git`, com limites de tamanho e quantidade.

### 3. Gerar relatórios para guardar/compartilhar

```bash
python3 -m agent_lock .mcp.json --authorized \
  -o relatorio.md --html relatorio.html --json resultado.json
```

### 4. Travar no CI (falhar o pipeline se houver achado grave)

```bash
python3 -m agent_lock . --authorized --fail-on high
# código de saída: 0 = ok · 1 = achado na severidade escolhida ou acima · 2 = uso incorreto
```

### Experimente com os exemplos (fictícios)

```bash
python3 -m agent_lock examples/mcp-inseguro.exemplo.json examples/tools-envenenadas.exemplo.json --authorized
python3 -m agent_lock examples/mcp-seguro.exemplo.json --authorized   # nota A, zero achados
```

## A nota

Começa em 100 e desconta por severidade (crítica −25, alta −15, média −7,
baixa −3), com teto por regra para o mesmo problema repetido não zerar a nota
sozinho. A ≥ 90 · B ≥ 75 · C ≥ 60 · D ≥ 40 · F abaixo disso.

## Limites honestos

- É análise **estática da configuração e das descrições**: não executa o
  servidor, então não vê o comportamento real dele nem ferramentas que só
  aparecem em runtime. Para auditar tools de um servidor vivo, exporte a
  lista (`tools/list`) para um JSON e aponte o agent-lock para ele.
- Detecção de tool poisoning é por padrões conhecidos (EN/PT): reduz muito o
  risco, mas não substitui ler a descrição de ferramenta de origem duvidosa.
- Nota A não é certificado: é “nada encontrado nas regras atuais”.

## Testes

```bash
python3 -m unittest discover -s tests -v
```

22 testes cobrindo cada regra, falsos positivos (segredo referenciado,
pacote fixado, caminho de projeto, descrição normal), JSONC, formatos,
redação de segredo nos três relatórios e códigos de saída.

## Autor

Jorge Henrique Moreira e Silva — pentester/AppSec (Brasília, DF).
Uso responsável: veja [SECURITY.md](SECURITY.md). Licença MIT.
