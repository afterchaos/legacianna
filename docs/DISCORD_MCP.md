# Discord MCP da Legacianna

O MCP roda em um processo stdio independente do bot. Usa o SDK oficial MCP Python
(`mcp` 1.x, fixado abaixo da versão 2 para manter a API FastMCP) e a API REST oficial
Discord v10 via `aiohttp`. Não importa `main.py`, não conecta ao Gateway, não carrega
cogs e não depende do banco PostgreSQL. O bot pode continuar em execução.

## Iniciar e configurar

Na raiz do projeto, com Python 3.10 ou superior:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-mcp.txt
$env:DISCORD_MCP_GUILD_ID = '1312940643793895465'
$env:DISCORD_MCP_ENABLE_WRITES = 'false'
.\.venv\Scripts\python.exe -m discord_mcp
```

O processo aguarda mensagens MCP na entrada padrão; não é um terminal interativo.
Para uso normal, deixe o Codex iniciar e encerrar o processo automaticamente.

As credenciais vêm do `.env` existente: `DISCORD_BOT_TOKEN`, com `DISCORD_TOKEN`
como alternativa. Variáveis do processo têm precedência. Não copie tokens para
arquivos de configuração do Codex.

`.codex/config.toml` registra `legacianna_discord` neste projeto, restrito ao servidor
**1312940643793895465**, com escritas desativadas. Reinicie a sessão do Codex para
carregar as ferramentas. A configuração local exige que o projeto seja confiável
no Codex. Se mover a pasta, atualize `command` e `cwd` nessa configuração.

```powershell
codex mcp get legacianna_discord --json
```

O ID autorizado é obrigatório; as ferramentas não recebem outro ID de servidor.
Listar membros exige o intent privilegiado **Server Members**, já usado pelo bot.
Escritas exigem Gerenciar cargos/Gerenciar canais conforme a operação, permissões
no canal e hierarquia adequada. O MCP não muda permissões do próprio bot.

## Ferramentas

| Ferramenta | Uso |
| --- | --- |
| `read_server_info` | Informações gerais, configurações e recursos |
| `read_roles` | Cargos, posições, permissões e integrações |
| `read_channels` | Canais, categorias, posições e sobrescritas |
| `read_member` / `read_members` | Membro individual ou páginas de até 1.000; use `next_after` como próximo `after` |
| `read_assets` | `kind="emojis"` ou `kind="stickers"` |
| `read_permissions` | Permissões efetivas de um membro em um canal |
| `read_structure_issues` | Permissões sensíveis, conflitos e problemas estruturais |
| `read_export_structure` | Inventário estrutural em JSON |
| `read_operations` | Histórico local de operações |
| `read_plan` | Plano e estado de aprovação |
| `write_backup` | Backup JSON local; não altera Discord |
| `write_simulate_change` | Validação e prévia; não altera Discord |
| `write_apply_plan` | Execução única de plano aprovado explicitamente |

Exemplos de pedidos: “Liste as categorias e seus canais”, “Analise as permissões
do membro ID no canal ID”, “Exporte a estrutura em JSON” ou “Simule renomear o
cargo ID e apresente a prévia antes de executar”.

O inventário contém configurações do servidor, todos os cargos e canais/categorias
retornados pela API, sobrescritas e metadados de emojis/figurinhas. Não inclui
mensagens, arquivos de mídia, threads, diretório completo de membros, webhooks,
segredos de integrações ou configurações internas dos cogs. Consulte membros por
paginação. Backups não restauram mensagens nem IDs excluídos; não há restauração
automática. Permissões consideram dono, administrador, cargos, sobrescritas e
timeout; acesso a threads e restrições de aplicações não são calculados.

## Simular e autorizar

IDs e bitfields são strings decimais. Cada plano contém uma operação e exige
`reason`. Exemplo de argumentos para `write_simulate_change`:

```json
{
  "change": {
    "operation": "edit_role",
    "target_id": "ID_DO_CARGO",
    "fields": {"name": "Novo nome"},
    "reason": "Padronização autorizada pelo administrador"
  }
}
```

| Operação | Parâmetros |
| --- | --- |
| `create_role` / `edit_role` | `fields`: `name`, `permissions`, `color`, `hoist`, `mentionable`; edição exige `target_id` |
| `delete_role` | `target_id`, sem `fields` |
| `reorder_roles` | `positions`: lista de objetos `id` e `position` |
| `create_channel` / `edit_channel` | `fields`: `name`, `parent_id`, `topic`, `nsfw`, `rate_limit_per_user`, `bitrate`, `user_limit`, `rtc_region`; edição exige `target_id` |
| `delete_channel` | `target_id`, sem `fields` |
| `reorder_channels` | `positions`: lista de objetos `id` e `position` |
| `set_overwrite` / `delete_overwrite` | `target_id` do canal; `fields`: `id` do cargo/membro, `type` (0 cargo, 1 membro), `allow` e `deny` (padrão `"0"`) |

Na criação de canal, `type` aceita 0 (texto), 2 (voz), 4 (categoria), 5 (anúncios),
13 (palco), 15 (fórum) ou 16 (mídia). O servidor precisa suportar o tipo.
`parent_id: null` retira o canal da categoria. A API valida limites dependentes dos
recursos do servidor, como bitrate. Opções não expostas usam os padrões do Discord.

A simulação retorna `plan_id`, mudança, estado anterior e prévia. O Discord pode
normalizar posições. Excluir cargo remove atribuições e sobrescritas; excluir
categoria deixa seus canais sem categoria; excluir canal apaga suas mensagens.
Não há rollback automático. Revise também esses efeitos antes de autorizar.

1. O administrador habilita `DISCORD_MCP_ENABLE_WRITES = 'true'` no
   `.codex/config.toml` e reinicia a conexão MCP. A instalação atual mantém `false`.
2. O Codex simula e apresenta o plano e os riscos ao administrador.
3. Após revisar, **o próprio administrador** aprova aquele plano no terminal:

```powershell
$env:DISCORD_MCP_GUILD_ID = '1312940643793895465'
.\.venv\Scripts\python.exe -m discord_mcp approve ID_DO_PLANO --confirm 'APPROVE ID_DO_PLANO'
```

4. O administrador autoriza explicitamente a execução no chat. O Codex chama
   `write_apply_plan` com `plan_id` e `confirmation: "APPLY ID_DO_PLANO"`.

O agente não deve executar a aprovação, habilitar escritas ou editar o armazenamento
de aprovações. Essa aprovação não é exposta pelo MCP; ela não protege contra alguém
que já tenha acesso de escrita aos arquivos locais.

Planos expiram em 15 minutos, executam uma vez e são rejeitados quando a estrutura
ou os cargos do bot mudam desde a simulação. Há backup antes da execução. Falhas de
rede podem deixar o resultado desconhecido; o plano fica bloqueado para repetição.
Consulte o Discord antes de criar outro plano. As verificações REST não constituem
uma transação com outros administradores; o Discord valida permissões na escrita.

## Registros, limites e validação

Backups JSON e `operations.sqlite3` ficam em
`backups/discord_mcp/1312940643793895465/`, já ignorado pelo Git. O journal registra
início, conclusão e falhas das operações processadas, aprovações e planos de mutação.
Não registra token nem respostas completas de membros. Parâmetros rejeitados pelo
SDK são recusados antes da execução da ferramenta. Proteja os arquivos locais,
pois backups incluem configurações privadas do servidor.

Requisições são serializadas por processo e respeitam `X-RateLimit-Reset-After` e
`retry_after` em 429, com tentativas limitadas. O token compartilha limites globais
com o bot; o MCP espera os prazos indicados pela API. Escritas não são repetidas
após falhas 5xx ou falhas de transporte.

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_discord_mcp.py -v
.\.venv\Scripts\python.exe scripts/check_discord_mcp.py --guild-id 1312940643793895465
```

O primeiro comando usa mocks. O segundo testa inicialização stdio, descoberta das
ferramentas e consultas reais com escritas forçadamente desativadas. Não imprime
dados pessoais dos membros.

Referências: [SDK oficial MCP](https://github.com/modelcontextprotocol/python-sdk),
[API Discord](https://discord.com/developers/docs/intro),
[limites da API](https://discord.com/developers/docs/topics/rate-limits) e
[MCP no Codex](https://developers.openai.com/codex/mcp).
