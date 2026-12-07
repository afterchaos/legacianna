# AntiNuke — Módulo 06

Proteção administrativa determinística, desligada por padrão. Não usa IA nem adiciona dependências. A versão desta integração é `2026-12-07-security-v8`.

## Responsabilidades e integração

| Área | Responsável |
|---|---|
| Conteúdo, links e flood individual | AutoMod, com as regras de links existentes preservadas |
| Entradas, rajadas de bots e spam coordenado | AntiRaid |
| Destruição administrativa, permissões, bots adicionados e webhooks | AntiNuke, quando ativo em proteção |
| Concessão/revogação individual de cargos protegidos | Role Guard do Security, inclusive durante manutenção |
| Limites administrativos antigos | Fallback quando AntiNuke está desligado ou em observação |
| Backup e restauração diferencial da estrutura real | `/seguranca recuperacao acao:backups` e `/seguranca recuperacao origem:backup` |
| Reset destrutivo pelo template fixo antigo | `/seguranca recuperacao`; execução automática suspensa enquanto AntiNuke protege |

O cadastro de confiança continua sendo `trusted_users`. As permissões individuais continuam em `role_permissions`. A contenção reutiliza `AttackerContainment`, coordenação por membro, locks PostgreSQL, snapshots de poderes e o journal existente. O AntiNuke retira somente poderes perigosos; não usa a quarentena que substitui todos os cargos comuns. O Role Guard continua responsável por reverter concessões individuais indevidas.

Recuperação não exige cadastrar antecipadamente verificação, logs ou quarentena. O reset manual pelo template fica em `/seguranca recuperacao acao:iniciar confirmar:True`, após a prévia, e cria os recursos operacionais automaticamente, mesmo com AntiRaid desligado. A restauração diferencial por `/seguranca recuperacao origem:backup` também não exige ativar a proteção para executar. Configurar esses recursos continua necessário para os recursos de quarentena/proteção que os utilizam.

Não é necessário ativar os dois detectores estruturais. AntiNuke em proteção assume essa responsabilidade; os limites de fallback são ocultados no painel e não podem ser alterados como se estivessem ativos. O AutoMod e o AntiRaid ainda precisam ser ativados para suas próprias áreas. `/seguranca modo area:todos` inclui o AntiNuke quando disponível e grava os modos em uma única transação. Para apenas AntiNuke, use `area:antinuke`. `/antinuke enable` é um atalho para a mesma configuração, com as mesmas validações e confirmação.

A área **Emergência compartilhada** do painel reúne convites, canais, menções e slowmode. Os dois módulos utilizam esses mesmos valores. A solicitação do AntiNuke não exige canal de verificação nem cargo de quarentena; sem canais selecionados, deve haver pausa de convites habilitada. Quarentena continua com requisitos próprios.

A central de recuperação é `/seguranca recuperacao`: escolha `origem:backup` para uma cópia real ou `origem:template` para reset. Sem origem, o comando explica as duas opções e não inicia nada. Recuperação, backups e emergência não têm comandos públicos no grupo `/antinuke`; seus serviços internos são chamados apenas pela central. Enquanto AntiNuke protege, não é possível autorizar o reset automático por template; o reset manual confirmado continua disponível.

## Instalação e SQL no Supabase

1. Use o banco existente do projeto, com seu esquema original e as migrations anteriores aplicadas.
2. Execute manualmente o conteúdo de [009_antinuke.sql](../migrations/009_antinuke.sql) no SQL Editor com a conta de migração.
3. Reinicie o bot na implantação feita por você e sincronize os comandos pelo procedimento habitual do projeto.
4. Em `/seguranca configurar`, confira canal geral privado, verificação, cargo de quarentena e canais de lockdown.
5. Em `/seguranca painel` → **Canais de logs**, configure **AntiNuke e ataques administrativos** para incidentes e **Backups, restauração e reset** para recuperação. Configuração/confiança vão para **Configuração, falhas e filas**. Sem destino específico, usa o canal geral privado do Security.
6. Ative o Security com `/seguranca modo modo:proteger area:cargos`. A proteção individual de cargos deve acompanhar o AntiNuke ativo.
7. Crie a primeira cópia em um servidor saudável com `/seguranca recuperacao acao:criar_backup`. Aguarde 30 segundos sem mudanças administrativas.
8. Abra `/antinuke config`, confira os limites e comece com `/antinuke enable observar:True`. Confirme o botão.
9. Após revisar os registros, use `/antinuke enable observar:False` e confirme para proteger.

A migration adiciona `antinuke_settings`, `antinuke_events`, `antinuke_incidents`, `antinuke_backups` e `protection_lockdown_claims`; amplia `trusted_users` com ações autorizadas e manutenção temporária; amplia os trabalhos existentes `antiraid_rebuilds` com `kind` e `snapshot_id`. As tabelas de recuperação, passos, logs e identidades existentes são reaproveitadas. A alteração permite `incident_id` nulo para trabalhos manuais de backup. Não apaga dados existentes. As tabelas novas têm RLS e não concedem acesso a `anon`/`authenticated`.

O código e os testes não aplicam migrations, não conectam ao servidor oficial para testar e não fazem deploy.

## Permissões, intents e hierarquia

- Detecção: **Ver registro de auditoria**, intents **Guilds**, **Members** e **Moderation**. Members deve estar habilitado também no Developer Portal.
- Retirada de poderes: **Gerenciar cargos**. Mova o cargo da Legacianna acima dos cargos e dos membros que ela deverá conter.
- Medidas opcionais: **Expulsar membros**, **Banir membros** e **Gerenciar webhooks**, conforme as opções ativas. Banimento automático começa desligado.
- Registros: **Ver canal**, **Enviar mensagens** e **Inserir links** no canal privado selecionado.
- Lockdown: as permissões e os canais configurados no AntiRaid; convites precisam de **Gerenciar servidor**, alterações de canais precisam de **Gerenciar canais**.
- Restauração: o executor exige **Administrador**, hierarquia suficiente, vagas de cargos/canais e Comunidade confirmada pela API para anúncios/fóruns/mídia. Detecção e contenção não exigem Administrador quando as permissões específicas bastam.

O proprietário real é identificado por `guild.owner_id`. Não é punido automaticamente. O próprio bot é ignorado pela detecção, o que também identifica as operações legítimas dos outros módulos. Os IDs de proprietários configurados no Security autorizam comandos; não tornam uma conta imune à fiscalização administrativa do AntiNuke.

## Comandos do AntiNuke e operações na central

| Comando | Uso |
|---|---|
| `/antinuke config` | Opções, autorizações, manutenção, frequência e retenção de backups |
| `/antinuke enable observar:True/False` | Habilitar observação ou proteção, com confirmação |
| `/antinuke disable` | Desativar novas contenções, sem liberar lockdown pendente |
| `/antinuke status` | Modo, fila, backups, manutenção e módulos que mantêm lockdown |
| `/antinuke limits` | Limites separados por ação; alterações confirmadas |
| `/seguranca recuperacao acao:backups` | Listar IDs; `acao:criar_backup` cria cópia manual |
| `/seguranca recuperacao origem:backup acao:preview backup:ID` | Prévia com confirmação; opções de limpeza e permissões perigosas desligadas por padrão |
| `/seguranca recuperacao origem:backup acao:status/retry/cancel` | Estado, retomada ou cancelamento dos próximos passos |
| `/seguranca emergencia acao:conter` | Solicitar lockdown compartilhado |
| `/seguranca emergencia origem:antinuke acao:encerrar` | Confirmar revisão e liberar somente a solicitação do AntiNuke |
| `/antinuke history` | Dez incidentes mais recentes |
| `/antinuke test` | Simulação isolada, sem alterações ou registros persistentes |

Leitura e testes aceitam os proprietários e confiança nível 2. Configuração, confiança, backup manual, restauração e lockdown são restritos aos proprietários do Security. O acesso pelo Discord continua sendo validado no servidor a cada comando e botão.

## Detecção e autorização

Limites padrão por autor: excluir canais/cargos 3/10 s; criar canais/cargos 5/10 s; banir/expulsar 5/15 s; criar/excluir webhooks 3/10 s; permissões/hierarquia 3/10 s; excluir emojis/figurinhas 5/15 s. Bot adicionado sem autorização e alteração de regra AutoMod nativa: 1 ocorrência. Nome/ícone/segurança: 2/10 s. Também detecta seis ações de ao menos dois tipos em 15 segundos. Todos esses limites são editáveis.

Uma alteração de permissões em cargo protegido sem autorização individual, ou uma concessão perigosa de cargo protegido sem essa autorização, exige uma ocorrência. Alterações de nome/posição continuam tendo seus limites próprios. O bot usa o autor e o alvo do próprio evento de auditoria; não procura um responsável arbitrário no registro mais recente. Auditoria sem autor só gera registro e alerta.

Em **Config → Autorizações e manutenção**, selecione a pessoa. O botão de confiança cadastra/promove a pessoa no mesmo `trusted_users`, com confirmação explícita de nível 2 e do acesso correspondente ao AntiRaid. Autorize separadamente as ações desejadas. Usuários autorizados continuam monitorados, com multiplicador padrão 4; operações maiores devem usar manutenção.

Manutenção dura 30 minutos, afeta somente a pessoa e as ações selecionadas, expira pelo horário salvo no PostgreSQL e pode ser revogada no painel. Não desliga mensagens, outros autores ou a validação individual de cargos protegidos. Criar uma autorização de categoria não substitui a autorização individual do cargo protegido.

A reconciliação consulta até 100 entradas de auditoria a cada 30 segundos por servidor habilitado, além do Gateway. Eventos antigos acima de 120 segundos não provocam punição retroativa. IDs de auditoria são deduplicados no banco. Lacunas e saturação bloqueiam novos backups saudáveis até revisão. Eventos sem incidente são limpos após sete dias; evidências vinculadas a incidentes permanecem.

## Contenção e lockdown

O resultado é conferido com membros e cargos obtidos novamente pela API. Cargos comuns sem poderes são preservados. Cargos de integração só são neutralizados quando o executor compartilhado confirma que são dedicados ao bot atacante. Falhas, posição superior ao bot, Administrador residual e medidas incompletas produzem alerta de contenção parcial. Timeout não é usado como substituto para retirar Administrador de bots.

Excluir webhook exige ID associado a criação não autorizada e confirmação do criador pelo objeto obtido da API. Expulsar bot exige um evento de adição comprovado, alvo bot e hierarquia suficiente. O banimento opcional não apaga o histórico de mensagens. Intenções são persistidas antes dessas operações; resultados incertos exigem revisão e não são repetidos às cegas.

O lockdown usa o journal anterior, com registro adicional de propriedade por módulo. AntiRaid não pode liberar uma solicitação AntiNuke pendente. `/seguranca emergencia origem:antinuke acao:encerrar` preserva lockdown manual ou já solicitado pelo AntiRaid. Nessa situação, após liberar o AntiNuke, use `/seguranca emergencia acao:encerrar` para revisar o AntiRaid. A desativação de um módulo não apaga suas pendências silenciosamente. Solicitações persistem e medidas compartilhadas são reconciliadas após reinício.

## Backup e restauração

Snapshots automáticos a cada seis horas, editáveis entre 15 minutos e sete dias; retenção padrão de dez, editável de um a cinquenta. Cópias usadas por trabalhos de recuperação são preservadas enquanto esses trabalhos as referenciam. O snapshot é imutável e tem SHA-256. Não substitui a última cópia com uma captura parcial. Exige estrutura estável antes/depois da captura, 30 segundos sem auditoria administrativa externa, ausência de incidente não revisado, recuperação pendente ou lockdown.

São salvos cargos comuns e metadados dos gerenciados, permissões, posições, vínculos de até 25 mil membros, categorias, texto, voz, anúncios, palco, fóruns, mídia e sobrescritas. Salva nome, descrição, ícone limitado a 2 MB, configurações de notificação/verificação/filtro, convites e canais especiais suportados. Tópicos e metadados passam por remoção de padrões de tokens e URLs de webhook; objetos de webhook e credenciais de conexão não entram no backup.

Fluxo após um incidente:

1. Confira `/antinuke history` e os registros; confirme que o atacante perdeu os poderes ou foi removido.
2. Revise e libere as solicitações de lockdown. A restauração não libera proteção de outro módulo nem sobrescreve canais ainda bloqueados.
3. Liste `/seguranca recuperacao acao:backups` e escolha uma cópia anterior ao ataque.
4. Abra `/seguranca recuperacao origem:backup acao:preview backup:ID`. A limpeza opcional só inclui recursos criados pelo autor de um incidente comprovado e ausentes na cópia escolhida.
5. Revise e confirme em até cinco minutos. Mudanças desde a prévia invalidam a confirmação.
6. Acompanhe `acao:status`. Falhas pausam o trabalho; `retry` retoma com confirmação e `cancel` interrompe os próximos passos.
7. Revise cargos de poder, autorizações e o botão público de verificação, que pode precisar ser republicado se o canal foi recriado.

A ordem é cargos → categorias → canais → permissões → posições → vínculos seguros. São reaproveitados recursos existentes; extras legítimos permanecem. A prévia informa itens faltantes/alterados e IDs candidatos à limpeza. Novas concessões de poderes perigosos exigem a opção explícita e confirmação. Sem essa opção, poderes existentes que já coincidem com o backup são preservados; poderes removidos não são concedidos novamente. @everyone nunca recebe poderes perigosos pelo restore. Atacantes e quarentenados não recebem vínculos restaurados; vínculos de poder e cargos protegidos exigem revisão manual.

Os mapas de IDs atualizam canais de logs, filtros por canais/cargos, verificação, quarentena, canais de lockdown e cópias de autorizações dos cargos protegidos, em transação. A fila usa o mesmo mecanismo de leases e passos persistidos do template. Uma criação com resultado incerto só é reconhecida com auditoria do próprio bot, motivo exato e recurso correspondente; não é repetida por nome semelhante.

## Limites e testes

Não recupera mensagens, anexos, conversas em threads, IDs originais, webhooks antigos, membros expulsos, arquivos de emojis/figurinhas ou cargos gerenciados por integrações. Emojis/figurinhas e regras AutoMod são monitorados; seus ativos/regras não são recriados pelo backup estrutural. Tipos de canais fora dos suportados são preservados e não reconstruídos. Ícones/tags de emoji customizado dependem de o emoji ainda existir. MFA do servidor não é reconfigurado automaticamente.

A API entrega eventos e auditoria com latência e limita requisições. Administrador não ultrapassa a hierarquia de cargos. A contenção não pode garantir impedir a primeira exclusão, desfazer operações já executadas ou agir contra o dono do servidor. Backups não certificam a legitimidade de mudanças anteriores ao início do monitoramento: a primeira cópia deve ser criada numa estrutura revisada pelo administrador.

Testes usam mocks, sem tokens ou operações no Discord: limites de cada ação, ações mistas, confiança/manutenção, auditoria ausente/duplicada/antiga, hierarquia, falha no banco, lockdown entre módulos, snapshots incompletos, limpeza validada, tipos de canais, novos IDs e reinício após criação incerta. Execute `python -m unittest discover -s tests -q` com o ambiente virtual do projeto.

Validação local desta entrega: **604 testes aprovados**, incluindo **64 testes de AntiNuke**, **11 de recuperação independente da configuração de quarentena** e **28 de modos/fluxos compartilhados e registro dos comandos públicos**, além de compilação dos módulos e `git diff --check`. A migration foi revisada como código; não foi aplicada nem testada contra um PostgreSQL real nesta execução.

## Arquivos desta implementação

- Novos: `antinuke/{__init__,rules,repository,service,snapshots,restore}.py`, `cogs/antinuke.py`, `cogs/ui/security/antinuke.py`, `protection/common/lockdown.py`, `migrations/009_antinuke.sql`, testes `test_antinuke*.py` e este guia.
- Integração: `main.py`, `protection/__init__.py`, `protection/configuration.py`, `protection/common/{runtime,log_channels}.py`, `protection/recovery/{engine,repository,execution}.py`, `antiraid/{rules,service}.py`, `security/{guard,mass_actions,mass_protection}.py`, `cogs/{antiraid,seguranca}.py`, `cogs/ui/security/panels.py`, `tests/test_protection.py` e README.

Referências da API: [auditoria e ações](https://docs.discord.com/developers/resources/audit-log), [eventos Gateway](https://docs.discord.com/developers/events/gateway-events) e [AutoMod nativo](https://docs.discord.com/developers/resources/auto-moderation).
