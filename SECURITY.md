# Segurança e uso responsável — agent-lock

O agent-lock é uma ferramenta **defensiva e somente leitura**:

- Lê apenas os arquivos de configuração/ferramentas que você apontar.
- **Não executa** nenhum servidor MCP auditado, **não acessa a rede** e não
  tenta login, exploração ou extração de dados.
- **Nunca copia valores de segredo** para terminal ou relatório: a evidência
  cita só o nome da variável, com o valor redigido.
- Limites anti-abuso embutidos: no máximo 200 arquivos por varredura, 5 MB
  por arquivo, e diretórios como `node_modules`/`.git` são ignorados.
- Toda execução exige `--authorized`, confirmando que as configurações são
  suas ou que você tem autorização expressa do proprietário.

Use para auditar as suas próprias configurações e, como consultor, as de
clientes que autorizaram por escrito. Os exemplos em `examples/` são
fictícios e didáticos — não replique aquelas configurações.

## Reportar vulnerabilidade

Encontrou um problema no agent-lock (ex.: vazamento de segredo no relatório,
falso negativo grave)? Abra uma issue no repositório descrevendo o caso sem
incluir segredos reais, ou contate o autor pelo LinkedIn/GitHub.
