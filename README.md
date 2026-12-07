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

## Comandos de segurança

| Comando | Uso |
| --- | --- |
| `/seguranca configurar` | Escolher canais e cargo de quarentena pelos seletores |
| `/seguranca painel` | Mensagens, AntiRaid, cargos, filtros e limites |
| `/seguranca modo` | Desligado, observar ou proteger, por área ou globalmente |
| `/seguranca status` | Modos, pendências, filas e incidente |
| `/seguranca recuperacao` | Recuperação com origem explícita: backup real ou reset pelo template |
| `+sincronizar` | Atualizar comandos neste servidor; exclusivo de proprietários do Security |

Atualização: aplique [007_protection_modes.sql](migrations/007_protection_modes.sql) e [008_log_channels.sql](migrations/008_log_channels.sql), reinicie e use `+sincronizar`. Em `/seguranca painel` → **Canais de logs**, escolha destinos privados para mensagens, punições, cargos, AntiRaid, quarentena, recuperação e sistema. Consulte o [guia da central de segurança](docs/SEGURANCA.md) para os detalhes.

Para configurar: escolha canais e cargo no assistente, confira os limites e selecione o modo.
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

## Pastas

| Pasta | Conteúdo |
| --- | --- |
| `cogs/` | Funcionalidades e comandos do bot |
| `security/` | Fiscalização, proteção de cargos e registros de segurança |
| `automod/` | Análise de conteúdo, spam e infrações individuais |
| `antiraid/` | Detecção de ataques, urgência, lockdown e quarentena |
| `protection/common/` | Contenção, timeout, limpeza e coordenação compartilhados |
| `protection/recovery/` | Planejamento, execução, journal e persistência da reconstrução |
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

Ataques administrativos, contenção de poderes perigosos e backups reais da estrutura ficam em `/antinuke`. Acesse também **AntiNuke e backups reais** em `/seguranca painel`. Quando ativo em proteção, o AntiNuke assume a detecção estrutural e suspende o reset automático pelo template; o AntiRaid mantém entradas e spam coordenado, e o Role Guard mantém as autorizações individuais.

O modo global `/seguranca modo area:todos` inclui AntiNuke disponível. Seus atalhos compartilham a mesma configuração da central. A emergência tem uma única área de controles; backup e template são escolhidos por `origem` em `/seguranca recuperacao`, evitando misturar restauração de cópia real com reset destrutivo.

Aplique manualmente [009_antinuke.sql](migrations/009_antinuke.sql), configure os registros e crie um backup saudável. Ative com `/antinuke enable observar:False` e confirme. O módulo começa desligado; restaurações diferenciais exigem prévia e confirmação em `/seguranca recuperacao origem:backup`. Instruções, comandos, limites, permissões e arquivos estão em [docs/ANTINUKE.md](docs/ANTINUKE.md). Nenhum deploy ou mudança no servidor oficial é realizado por esta implementação.
