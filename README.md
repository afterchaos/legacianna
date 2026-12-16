# Legacianna — Cidade Legacy

Bot do Discord com proteção contra alterações de cargos em massa, IA, boas-vindas,
ajuste de apelidos e registros do Roblox.

## Executar

Na pasta do projeto, usando o ambiente virtual existente:

```powershell
.\.venv\Scripts\python.exe main.py
```

Para instalar as dependências:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

O ponto de entrada é `main.py`. As configurações ficam em `config.py`, e as
credenciais ficam no `.env`. Mantenha somente uma instância com o mesmo token.

O sistema de níveis e XP é configurado por `/xp configurar`. Para ativação,
arte do `/rank`, recompensas e testes, veja [docs/levels.md](docs/levels.md).

Para banimentos e timeouts com provas, permissões separadas e canal privado de
registros, use `/moderacao configurar` e veja [docs/moderation.md](docs/moderation.md).

## Discord MCP

Para integrar o Codex ao Discord, consulte [o guia do MCP](docs/DISCORD_MCP.md).
O processo independente usa REST e inicia com escritas desativadas.

## Comandos de segurança

| Comando | Uso |
| --- | --- |
| `/seguranca painel` | Entrada principal: escolha uma área e sua ação em dois menus |
| `/seguranca status` | Resumo; `detalhado:True` mostra informações técnicas |
| `/seguranca historico` | Consulta rápida de ocorrências |
| `/seguranca emergencia` | Contenção e revisão da emergência compartilhada |
| `/seguranca recuperacao` | Recuperação com origem explícita: backup real ou reset pelo template |
| `/seguranca filtro` | Importação de filtros por arquivo |
| `+sincronizar` | Atualizar comandos neste servidor; exclusivo de proprietários do Security |

Atualização: aplique [007_protection_modes.sql](migrations/007_protection_modes.sql) e [008_log_channels.sql](migrations/008_log_channels.sql), reinicie e use `+sincronizar`. Em `/seguranca painel` → **Canais de logs**, escolha destinos privados para mensagens, punições, cargos, AntiRaid, quarentena, recuperação e sistema. Consulte o [guia da central de segurança](docs/SEGURANCA.md) para os detalhes.

Abra `/seguranca painel`. As áreas são Proteção, Configurações, Recuperação, Emergência, Membros e cargos e Histórico. Modos e configurações ficam dentro dos menus; `/antinuke`, `/seguranca modo`, `/seguranca configurar`, `/seguranca quarentena` e `/seguranca teste` não são mais entradas públicas. O canal geral de registros pode ser configurado sem criar quarentena. Backups automáticos são configurados em Recuperação e continuam funcionando quando a detecção administrativa é desligada.
O padrão é 5 cargos alterados em 15 segundos por responsável, somando dar e tirar.
Ao atingir o limite, o bot tenta remover do responsável os cargos com Administrador
ou Gerenciar cargos e desfazer concessões recentes. Apenas cargos protegidos seguros
removidos sem autorização são devolvidos. Dono do servidor e IDs de
`SECURITY_OWNER_IDS` são isentos. A hierarquia do bot precisa permitir a contenção.
Em cargos cadastrados como protegidos, uma única alteração sem permissão já aciona
a retirada dos cargos de poder, sem esperar pelo limite em massa.

- [Como usar a proteção](docs/PROTECAO.md)
- [Manutenção, banco e testes](docs/MANUTENCAO.md)
- [Moderação de mensagens — Módulo 02](docs/AUTOMOD.md)
- [Moderação de mídias — Módulo 03](docs/MEDIA.md)
- [Moderação de usuários e perfis — Módulo 04](docs/PROFILES.md)

## Pastas

| Pasta | Conteúdo |
| --- | --- |
| `cogs/` | Funcionalidades e comandos do bot |
| `security/` | Fiscalização, proteção de cargos e registros de segurança |
| `security/administration/` | Detecção de abuso administrativo e suas autorizações |
| `automod/` | Análise de conteúdo, spam e infrações individuais |
| `antiraid/` | Detecção de ataques, urgência, lockdown e quarentena |
| `protection/common/` | Contenção, journal, emergência, timeout, limpeza e coordenação compartilhados |
| `protection/recovery/` | Snapshots reais, restauração diferencial e reconstrução por template |
| `cogs/ui/security/` | Assistente, seletores, formulários e painel unificado |
| `ai/` | Integração da IA e conhecimento |
| `utils/` | Funções compartilhadas |
| `assets/` | Imagens e fontes |
| `data/` | Personalidade e conhecimento salvos |
| `migrations/` | Atualizações manuais do banco |
| `scripts/` | Ferramentas de manutenção |
| `tests/` | Testes locais |
| `docs/` | Guias e inventário do banco |
| `backups/` | Cópias locais; ignoradas pelo Git |

O painel atual fica em `cogs/ui/security/`, com comandos em `cogs/seguranca.py`. O executor compartilhado fica em `protection/common/actions.py`; cada módulo preserva seus registros e regras de autorização. O cadastro individual fica em `cogs/protected_roles_panel.py`,
e sua fiscalização em `security/protected_roles.py`. Cargos protegidos e permissões
individuais já salvos aparecem no painel; revise esses registros ao atualizar.
O mesmo limite também é usado, em contagens separadas, para timeouts em membros
distintos e exclusões de canais. Nessas ações, o bot tenta retirar cargos sensíveis
e reverter os timeouts confirmados, respeitando mudanças posteriores de outros
moderadores. Canais e mensagens excluídos não são recuperados automaticamente.
O código dos antigos painéis de governo, acessos e aprovações foi removido.
Os registros e migrations históricos foram preservados. Botões de aprovação em
mensagens antigas apenas informam que o fluxo foi desativado.
O comando `+resetarnomes` continua disponível; `+adicionarcargo` e `+removercargo`
foram removidos.

## AntiRaid — Módulo 05

Proteção desativada por padrão, com modo de observação, detecção determinística, quarentena e lockdown reversível. Consulte [docs/ANTIRAID.md](docs/ANTIRAID.md) para regras e limites, e [docs/SEGURANCA.md](docs/SEGURANCA.md) para operar a central. As migrations 005, 006 e 007 são manuais.

A reconstrução automática usa a cópia fixa do template `qUBprXShaCNH` e exige [migrations/006_antiraid_recovery.sql](migrations/006_antiraid_recovery.sql). Novas configurações exigem autorização explícita, separada do modo de proteção. Ela substitui canais e cargos comuns após uma raid estrutural contida; mensagens são apagadas definitivamente. Consulte `/seguranca recuperacao` para prévia, autorização, estado, retomada e cancelamento. Cargos de bot/integração e canais especiais são preservados.

## AntiNuke — Módulo 06

As funções do antigo AntiNuke foram incorporadas à central. A proteção administrativa fica em **Proteção**, autorizações em **Membros e cargos**, e snapshots/restauração em **Recuperação**. Não há grupo público `/antinuke`. O detector administrativo assume ataques estruturais quando ativo; entradas e ataques coordenados mantêm suas regras, e o Role Guard mantém as autorizações individuais.

No painel, escolha Proteção → Alterar modo e selecione uma área ou todas. A emergência tem uma única área de controles; backup e template são apresentados como operações diferentes. Serviços e imports históricos são preservados para compatibilidade com o banco existente.

Aplique manualmente [009_antinuke.sql](migrations/009_antinuke.sql) caso ainda não esteja aplicada. Configure os registros e modos no painel. Crie um backup saudável em Recuperação antes de restaurar. Instruções atuais estão em [docs/SEGURANCA.md](docs/SEGURANCA.md); detalhes internos e compatibilidade em [docs/ANTINUKE.md](docs/ANTINUKE.md). Esta reorganização não exige migration adicional nem executa deploy.
