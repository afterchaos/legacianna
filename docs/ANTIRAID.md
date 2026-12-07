# Legacy Security — Módulo 05 / AntiRaid

Interface atual: [Central de segurança](SEGURANCA.md). Aplique também a migration 007 e sincronize `/seguranca`. JSON fica na opção avançada; a configuração comum usa seletores e formulários.

O módulo é determinístico, assíncrono e **desativado por padrão**. A configuração inicial usa observação: registra incidentes sem aplicar contenção automática. Não há banimentos automáticos nem chamadas de IA para detectar raids. Os módulos 03 e 04 continuam adiados.

## Instalação e ativação

1. Faça backup do banco e aplique manualmente [migrations/005_antiraid.sql](../migrations/005_antiraid.sql) no SQL Editor do Supabase, usando uma conta de migration. O SQL adiciona cinco tabelas, índices e RLS; não altera as tabelas dos módulos anteriores. Não é executado pelo bot.
2. Use o mesmo `DATABASE_URL` e pool existentes. Não são necessárias novas dependências. A conta PostgreSQL do bot precisa acessar as novas tabelas e a sequência `antiraid_incidents_id_seq`, além de consultar `trusted_users`. RLS deve permitir o acesso do backend conforme a configuração existente; não exponha essas tabelas às chaves públicas do Supabase.
3. No Discord, crie um cargo dedicado de quarentena, sem permissões globais, abaixo do cargo do bot. Não use cargos gerenciados ou protegidos que tenham outra finalidade.
4. Crie um canal de texto de verificação e um canal privado de registros, distintos. O bot precisa acessar ambos. Os canais de registros e verificação são excluídos do lockdown de mensagens.
5. Na próxima inicialização autorizada, `main.py` carrega `cogs.antiraid`. Sem a migration, apenas este módulo fica indisponível e tenta verificar o schema novamente a cada 30 segundos. A sincronização dos comandos continua no fluxo existente do projeto.
6. Como proprietário, use `/seguranca configurar` para escolher canais e cargo pelos seletores. Abra `/seguranca painel` para ajustar limites e opções.
7. Execute `/seguranca teste area:antiraid` e escolha `/seguranca modo modo:observar area:antiraid` para acompanhar indicadores sem conter.
8. Para contenção, use `/seguranca modo modo:proteger area:antiraid`. **Publicar botão de verificação**, no painel, publica ou atualiza o botão sem mudar o modo. Reconstrução exige autorização separada.

Não houve deploy, aplicação de migrations nem testes no servidor oficial nesta implementação.

## Comandos

| Comando | Função |
| --- | --- |
| `/seguranca painel` | Menu de seções, botão de edição e modais JSON com validação |
| `/seguranca modo modo:proteger area:antiraid` | Valida configuração/permissões e ativa o modo escolhido |
| `/seguranca modo modo:desligado area:antiraid` | Restaura lockdown antes de desativar; mantém quarentenas pendentes |
| `/seguranca status` | Nível, incidente, ativação, observação e trava manual |
| `/seguranca emergencia acao:conter` | Contenção manual em CRÍTICO, sem recuperação automática |
| `/seguranca emergencia acao:encerrar` | Restauração segura e encerramento manual do incidente |
| `/seguranca quarentena acao:restringir member` | Quarentena manual, com revisão obrigatória |
| `/seguranca quarentena acao:liberar member` | Liberação manual e restauração do acesso registrado |
| `/seguranca historico origem:antiraid` | Dez incidentes mais recentes, com pico e estado |
| `/seguranca teste area:antiraid` | Simulação isolada de entradas e coordenação, sem alterar banco ou Discord |
| `/seguranca recuperacao` | Prévia, estado, retomada ou cancelamento da reconstrução pelo template |

Ser Administrador não concede acesso aos comandos. As autorizações usam os proprietários configurados no Módulo 01 e `trusted_users` nível 2 ou superior, consultados novamente em comandos, botões administrativos e envio de modais. O botão público só pode liberar o próprio usuário, após conferir as condições.

## Detecção e falsos positivos

| Nível | Regra inicial |
| --- | --- |
| NORMAL | Ausência de sinais relevantes |
| ALERTA | 5 entradas em 10 s, bot não autorizado ou indicador coletivo |
| RAID | Coordenação de pelo menos 4 usuários em 15 s, ou 10 entradas em 15 s com bot não autorizado |
| CRÍTICO | Coordenação forte: múltiplos indicadores e 20 entradas em 15 s, ou pelo menos 10 participantes coordenados |

Contas com menos de 7 dias são contadas como recentes. Uma onda de contas recentes, mesmo com muitas entradas, **não confirma RAID** sem comportamento adicional. Idade isolada não provoca alerta nem quarentena. Campanhas legítimas de divulgação podem gerar ALERTA e, se `verify_alert=true`, verificação temporária dos novos membros; não provocam punição permanente.

São correlacionados hashes de mensagens normalizadas de pelo menos 16 caracteres, domínios publicados simultaneamente, spam individual de vários usuários e menções excessivas. Saudações curtas e spam de um único usuário não confirmam coordenação. A contagem exige usuários distintos. O rastreador de spam, a normalização e a extração de links são reutilizados do AutoMod. As evidências não incluem conteúdo bruto das mensagens nem usam o classificador de IA.

Abuso individual de menções é tratado antes da confirmação de raid: por padrão, 3 mensagens com `@everyone`/`@here` em 10 segundos ou uma mensagem com 6 menções identificam o responsável, geram ALERTA e permitem exclusão/quarentena quando o módulo está ativo, fora de observação e com `restrict_mentions=true`. Uma única divulgação legítima não dispara essa regra. O flag `mention_everyone` fornecido pelo Discord diferencia menção global de texto literal sem notificação. Quatro usuários distintos com uma menção global cada já fornecem evidência coletiva. Bots de terceiros e webhooks também são inspecionados; webhooks não são tratados como membros para quarentena.

A limpeza imediata reutiliza a fila limitada do AutoMod e não aguarda os locks de banco/quarentena. O AutoMod também detecta a repetição de menções globais com seu próprio `broadcast_count`, inclusive sem um incidente AntiRaid. Apagar a mensagem não desfaz notificações já entregues pelo Discord.

Mensagens iguais, campanhas com o mesmo domínio e mensagens prontas legítimas ainda podem produzir falsos positivos. Ajuste os limites em observação antes de habilitar contenção. Os indicadores são heurísticas comportamentais; o botão de verificação não é CAPTCHA nem prova de humanidade.

## Campos do painel

Os modais aceitam alterações parciais em JSON, somente para os campos da seção. Os nomes técnicos abaixo são os mesmos usados nos modais; mensagens do bot são em português.

| Seção / campo | Padrão | Limite |
| --- | --- | --- |
| Detecção: `alert_count`, `alert_window` | 5 / 10 s | 2–500 / 2–120 s |
| `raid_count`, `raid_window` | 10 / 15 s | 3–500 / 2–120 s |
| `critical_count`, `critical_window` | 20 / 15 s | 4–1000 / 2–120 s |
| `young_days`, `young_count` | 7 dias / 5 contas | 1–365 / 2–500 |
| `coordinated_users`, `coordinated_window` | 4 usuários / 15 s | 3–100 / 2–120 s |
| `critical_users` | 10 usuários | 4–500, pelo menos `coordinated_users` |
| `broadcast_count`, `broadcast_window` | 3 mensagens / 10 s | 2–20 / 2–120 s |
| `mention_count` | 6 menções por mensagem | 1–100 |
| Contenção: `remove_attacker_roles`, `timeout_attackers` | `true` / `true` | Retirar poderes / aplicar timeout a atacantes identificados |
| `timeout_minutes` | 30 minutos | 1–40320 minutos |
| Detecção: `channel_delete_count`, `channel_create_count`, `destructive_window` | 2 / 5 / 5 s | 2–50 / 3–100 / 1–30 s |
| `burst_count`, `burst_window` | 12 mensagens / 3 s | 6–100 / 1–30 s |
| Reconstrução: `recovery_enabled`, `recovery_require_structure` | `false` / `true` | Exige autorização explícita e ataque estrutural auditado |
| `recovery_quiet_seconds` | 10 segundos | 5–600 s sem novas ações destrutivas/atividade do atacante |
| `stability_seconds` | 300 s | 60–86400 s por etapa de recuperação |
| `authorized_bots` | `[]` | Até 100 IDs de bots autorizados |
| Verificação: `quarantine_role_id`, `verification_channel_id` | `null` | IDs deste servidor |
| `minimum_stay` | 120 s | 10–86400 s |
| `verification_days` | 7 dias | 1–365 dias |
| `verify_alert`, `quarantine_new` | `true` / `true` | Verificar novos membros em ALERTA / RAID |
| Contenção: `log_channel_id`, `lockdown_channels` | `null` / `[]` | Canal privado / até 100 canais individuais |
| `observe` | `true` | Somente detecção e registros automáticos |
| `pause_invites`, `restrict_messages` | `true` / `true` | Pausa de convites / bloqueio de mensagens e criação de threads |
| `block_links`, `strict_spam`, `restrict_mentions` | Todos `true` | Medidas temporárias independentes |
| `slowmode`, `slowmode_seconds` | `true` / 15 s | 1–21600 s; nunca reduz um slowmode maior |

Os limites de entradas devem ser crescentes. Não é possível alterar a configuração com incidente aberto: use `/seguranca emergencia acao:encerrar` primeiro. Trocar cargo ou canal de verificação também exige resolver as quarentenas pendentes. `enabled` é controlado pelos comandos, não pelos modais.

Ativar contenção com bloqueio de mensagens ou slowmode exige ao menos um canal de lockdown válido deste servidor. Os painéis e o status exibem o nome e ID do servidor: configurar o bot em um servidor de teste não configura o Cidade Legacy. As interações são confirmadas antes de consultar a autorização PostgreSQL; uma confirmação expirada ou já consumida por outro processo interrompe a operação. Modais usam a configuração carregada ao abrir o painel, sem aguardar uma consulta de banco antes de responder ao clique.

Exemplo para a seção de contenção, substituindo IDs pelos canais reais:

```json
{"log_channel_id": 123456789012345678, "lockdown_channels": [234567890123456789], "observe": true}
```

## Quarentena e verificação

O cargo não é a barreira de acesso: o AntiRaid grava sobrescritas **por membro** nos canais individuais de texto, fórum, voz e palco. Elas prevalecem sobre permissões concedidas por outros cargos. Categorias não são alteradas, para evitar propagação não registrada a canais sincronizados. Threads herdam as restrições do canal pai. Novos canais também recebem a restrição dos membros que continuam em quarentena.

Os canais comuns ficam invisíveis; envio de mensagens, criação de threads, reações, conexão e fala são negados. O canal de verificação fica visível, com histórico e uso de comandos, mas sem envio de mensagens. Cargos legítimos não são removidos. Uma conexão de voz existente é encerrada quando a API e as permissões permitem.

O botão exige o maior prazo entre início da quarentena e entrada atual no servidor, idade mínima de conta, ausência de revisão manual e nível abaixo de RAID. Contas recentes são encaminhadas à equipe, não consideradas culpadas por idade. Participantes com evidências coordenadas, bots e quarentenas manuais exigem aprovação manual. Há exclusão de interações simultâneas e intervalo de 10 s por usuário, com cache limitado.

Ao sair e voltar, o registro pendente continua válido e a quarentena é reaplicada a partir dos valores persistidos, inclusive com detecção desativada. Administrador e hierarquia incompatível são registrados como `uncontainable`, com alerta; não recebem imunidade silenciosa. Se uma etapa falhar, a quarentena fica parcial e o botão não libera automaticamente. Após corrigir permissões, use `/seguranca quarentena acao:liberar` para tentar a restauração novamente; a equipe pode reaplicar quarentena em seguida.

### Contenção imediata do atacante

Quando há evidência comportamental de participação na raid ou abuso de menções, os participantes identificados passam por contenção **antes** do lockdown dos canais. Uma entrada legítima, a idade da conta ou a simples necessidade de verificação não disparam essa punição.

Com `remove_attacker_roles=true`, o bot retira do atacante os cargos removíveis que concedem Administrador, gerenciamento de cargos/canais/servidor/webhooks, moderação ou menções globais. Cargos sem esses poderes são preservados. Não há imunidade por Administrador ou cadastro de proprietário do Security; o dono real do servidor, o próprio bot e hierarquia igual/superior são limites que impedem a ação.

Um cargo gerenciado não pode ser removido de um bot pela API. Se for o cargo dedicado da própria aplicação atacante, identificado por `role.tags.bot_id`, a contenção tenta remover as permissões perigosas desse cargo, preservando as demais. Cargos gerenciados de outras integrações e cargos compartilhados não têm suas permissões globais regravadas. Falhas são registradas e notificadas.

Com `timeout_attackers=true`, membros humanos recebem timeout de 30 minutos, configurável. Primeiro são retirados os cargos de poder; enquanto Administrador continuar ativo, o timeout é bloqueado e a equipe é avisada. Bots não recebem tentativa de timeout: a contenção usa retirada de poderes e quarentena. Um timeout existente mais longo é preservado.

Cada retirada de cargo, edição do cargo dedicado de bot e timeout tem intenção persistida antes da API, usando `antiraid_snapshots` em um escopo separado por incidente/atacante. Os resultados também são gravados em `security_logs`, ação `antiraid_attacker_containment`, e entram no resumo das medidas do incidente. Ações duplicadas não renovam o timeout a cada mensagem. Falhas pendentes podem ser tentadas novamente, com intervalo mínimo de 30 segundos, somente diante de nova evidência do ataque.

**O fim da raid, `/seguranca emergencia acao:encerrar` e a liberação da quarentena não devolvem poderes de atacantes.** A equipe deve revisar e devolver cargos/permissões manualmente, se adequado. `/seguranca quarentena acao:liberar` pode remover apenas o timeout aplicado pelo AntiRaid que ainda coincida com o valor registrado, preservando alterações posteriores de outros moderadores e eventual timeout anterior ainda válido. Esses registros usam as tabelas existentes; não é necessária nova migration além de `005_antiraid.sql`.

Quarentenas pendentes sobrevivem ao encerramento do incidente e à desativação da detecção. Comandos manuais explicitamente solicitados continuam disponíveis em observação e com proteção desativada.

## Lockdown, recuperação e persistência

Em RAID ou CRÍTICO, as medidas habilitadas são aplicadas aos canais configurados. O bloqueio inclui `@everyone` e sobrescritas existentes de cargos/membros que concedam envio ou criação de threads. Não configure categorias; liste os canais individuais. Não são criados convites nem concedidas permissões globais.

O AutoMod recebe uma cópia temporária dos limites: flood de no máximo 4 mensagens, repetição e links de no máximo 2 e menções de no máximo 3. Seus valores persistidos não são alterados. O bloqueio temporário de links ignora exceções de domínio durante o incidente. O AutoMod continua responsável por excluir/punir conforme seu próprio modo. Se estiver desativado ou apenas observando, o AntiRaid aplica seus filtros locais com exclusão de mensagens, sem banimentos ou timeouts adicionais. As restrições temporárias terminam abaixo de RAID.

Cada modificação de convites, slowmode, sobrescrita ou cargo é precedida por um snapshot PostgreSQL já confirmado. Estados `pending`, `applied` e `failed` permitem reconciliar uma queda entre a chamada Discord e sua confirmação. O advisory lock transacional usa uma conexão separada das gravações do journal, que são confirmadas antes da API. Assim, cancelar a operação não desfaz o snapshot de uma ação externa. Locks locais e advisory locks por servidor evitam ações concorrentes entre workers e processos usando esta implementação.

### Exclusão de canais e spam rápido de bots

A versão `2026-12-07-urgent-v1` também observa `on_audit_log_entry_create`. Duas exclusões ou cinco criações de canais pelo mesmo responsável em cinco segundos disparam a fila urgente, com autoria da auditoria oficial. Eventos antigos, duplicados ou sem autoria não provocam punição presumida. O evento exige Ver registro de auditoria e intent de moderação.

Outra fila urgente identifica rajadas do mesmo autor, incluindo bots e mensagens com embeds: o padrão é 12 mensagens em 3 segundos, combinadas com repetição ou múltiplos canais e links, embeds ou menções globais. O padrão de três mensagens com menção global também aciona essa fila. Os textos, URLs e campos de embeds entram nos filtros locais de links e coordenação; não são encaminhados à IA por esse mecanismo.

As filas de auditoria, spam urgente e relatório têm capacidade de 128 trabalhos cada e agrupam eventos por atacante. A retirada dos poderes não espera a fila comum de 1500 mensagens nem o lock das alterações de canais/quarentena. A exclusão das mensagens continua compartilhando a fila limitada de limpeza do AutoMod. O lock SQL por atacante usa uma conexão separada, com no máximo uma contenção de ator por vez neste processo; até duas outras conexões podem guardar operações de canais e as restantes atendem os registros no pool existente.

O Módulo 01 também foi corrigido para neutralizar o cargo gerenciado **dedicado ao próprio bot** em exclusões de canais em massa. Antes, esse caminho só removia cargos comuns e retornava contenção parcial para cargos gerenciados. O valor original das permissões e a intenção são confirmados em `security_logs` antes da edição, sem restaurar automaticamente os poderes depois. O limiar e as autorizações do Módulo 01 continuam sendo os seus próprios.

Essas medidas são reativas: não garantem impedir todas as exclusões quando o atacante já tem Administrador e dispara requisições paralelas. Eventos do Gateway, auditoria, PostgreSQL e chamadas REST têm latência e rate limits. Remover Administrador e Gerenciar canais de aplicações que não precisam deles é a barreira preventiva. Canais e mensagens que já foram excluídos não podem ser recuperados por esse código. Webhooks maliciosos podem exigir revogação manual; o módulo não atribui um webhook a um membro por suposição.

Após reiniciar, confirme a linha `antiraid_runtime version=2026-12-07-security-v4 schema_ready=True` e as linhas `antiraid_guild` com o ID correto, `enabled=True` e `observe=False`. `/seguranca status` também mostra a versão carregada e a disponibilidade do banco de recuperação. Salvar arquivos não atualiza um processo já em execução. Não execute um teste de destruição para validar essa versão no servidor oficial.

## Reconstrução automática pelo template

O template solicitado é [qUBprXShaCNH](https://discord.new/qUBprXShaCNH), com origem no Cidade Legacy. A cópia obtida está em `data/antiraid_template.json`: **70 cargos incluindo @everyone e 71 canais**, entre categorias, texto, voz e fóruns. A aplicação usa essa cópia fixa e confere seu SHA-256; nunca sincroniza automaticamente o template com o servidor atacado e não depende de uma alteração futura do link público.

Antes de usar:

1. Aplique manualmente `migrations/006_antiraid_recovery.sql`. Ela adiciona somente `antiraid_rebuilds` e `antiraid_rebuild_steps`, com RLS, sem apagar dados existentes. O pool PostgreSQL atual é reutilizado.
2. O bot precisa de Administrador, Members intent e Ver registro de auditoria. Posicione o cargo mais alto da Legacianna acima de todos os cargos comuns que devem ser substituídos. O servidor deve ter Comunidade ativada para os fóruns do template.
3. Reinicie a aplicação e sincronize os comandos pelo fluxo existente. `/seguranca recuperacao` inclui as escolhas **Prévia sem alterar o servidor**, **Estado da recuperação**, **Retomar após corrigir uma falha** e **Cancelar próximas etapas**. A prévia é somente leitura e pode ser usada antes da migration 006; as outras operações precisam dela.
4. Mantenha o AntiRaid ativo e fora de observação. Em **Reconstrução pelo template**, `recovery_enabled=true` habilita a rotina. Por padrão, `recovery_require_structure=true` exige exclusões/criações de canais em massa atribuídas pela auditoria: spam isolado não apaga um servidor saudável. O proprietário pode optar por `false` para reconstruir também após outras raids confirmadas.

A prévia real feita nesta implementação está em `docs/antiraid_recovery_preview.json`. Ela **bloqueou o reset do Cidade Legacy**, pois ainda existem cargos comuns acima ou na mesma posição do bot. Nenhum canal, cargo ou configuração remota foi alterado. Corrija a hierarquia antes de habilitar a reconstrução em produção.

Depois da contenção, a recuperação espera pelo menos 10 segundos sem novas ações estruturais ou mensagens do atacante. Ela consulta novamente os cargos dos participantes identificados e não inicia o reset enquanto ainda tiverem poderes perigosos. Em observação, com o módulo desativado, antes de concluir o schema ou sem incidentes confirmados, não há exclusões.

O fluxo executado é:

1. Validar a cópia do template, hierarquia, permissões, Comunidade, capacidade de cargos/canais e limites do backup de membros.
2. Confirmar no PostgreSQL um backup do inventário atual, permissões, configurações dos módulos 01/02 e vínculos de membros. O limite é 25000 membros; acima disso, a rotina para antes de excluir qualquer recurso.
3. Excluir os canais substituíveis e os cargos comuns do inventário congelado. Preservar `@everyone`, todos os cargos da própria Legacianna, cargos gerenciados por integrações e o cargo seguro de quarentena. Canais especiais desconhecidos do discord.py também são preservados — o Cidade Legacy possui um `server-hub` de tipo 20. Não são feitas tentativas às cegas de excluir recursos sem suporte.
4. Criar os cargos comuns já com as permissões do template, sem atribuir membros, e ordenar a hierarquia. Trabalhos antigos retomados também recebem as permissões que faltarem. Criar categorias primeiro, depois texto/voz/fóruns com suas categorias, sobrescritas, tópicos, limites de voz, slowmode e tags de fórum. Confirmar a ordenação dos canais em uma atualização em lote.
5. Manter os membros suspeitos isolados nos novos canais. Recriar o cargo de quarentena e os canais de registros/verificação caso necessário; isso pode acrescentar canais operacionais aos 71 do template. Publicar novamente a verificação persistente e registrar as novas sobrescritas para permitir liberação posterior.
6. Restaurar apenas vínculos de cargos não sensíveis, com nome e permissões compatíveis entre o inventário salvo e o template. Não atribuir cargos administrativos automaticamente, nem devolver papéis aos atacantes/membros em quarentena. Atualizar os IDs conhecidos das configurações AntiRaid/AutoMod e adicionar equivalentes de proteções/autorizações do Módulo 01, preservando registros históricos.
7. Registrar os IDs novos, encerrar o incidente quando possível e avisar a equipe no novo canal de segurança.

Os canais de regras e atualizações de Comunidade não podem ser excluídos enquanto forem os canais obrigatórios do servidor. A rotina cria canais temporários, transfere essas funções antes das exclusões e depois as aponta para os equivalentes reconstruídos quando houver correspondência. Temporários não necessários são removidos; quando o template não permite identificar um equivalente, eles permanecem como canais operacionais. São necessárias duas vagas de canal para essa transição. Comunidade não é desativada durante a recuperação.

**Apagar canais elimina as mensagens, posts e histórico deles.** O backup é de estrutura/configuração; não desfaz essa perda. Todos os recursos recriados recebem IDs novos. Bots externos, Bloxlink, referências fixas em `config.py`, convites e outras integrações podem precisar de reconfiguração manual. Cargos gerenciados continuam sob suas respectivas aplicações; a API não permite recriá-los como cargos gerenciados comuns. Ícones/cosméticos ausentes do template não são recuperados.

Cada etapa tem uma intenção gravada antes da chamada Discord. Um cancelamento interrompe as próximas etapas e não desfaz exclusões já concluídas. Em reinício, exclusões e atribuições idempotentes podem ser retomadas; uma criação sem confirmação só é reconciliada com autoria, motivo e alvo exatos da auditoria. Se o resultado continuar incerto, a execução fica pausada em vez de criar duplicatas. Uma mudança estrutural externa durante o reset também pausa a rotina. Retomada, cancelamento e configuração da reconstrução exigem os proprietários do Security; status/prévia usam as autorizações administrativas existentes.

A versão `2026-12-07-security-v4` executa até três ações independentes por vez nas exclusões, criações e restauração de vínculos. Filhos são excluídos antes das categorias; todas as categorias são criadas antes dos canais dependentes. Consultas de inventário são compartilhadas por etapa, respostas de criação são reutilizadas e cargos novos dispensam uma edição extra de permissões. Cada ação mantém sua intenção e confirmação individuais no PostgreSQL. Em falhas, as ações já em andamento terminam antes da pausa e da liberação da lease; cancelamento não desfaz essas ações. A biblioteca continua respeitando os limites por rota e globais do Discord, portanto não há prazo garantido nem reconstrução instantânea. A central de modos exige aplicar a migration 007; o journal de reconstrução permanece no schema 006.

Não há deploy nem execução de reset no servidor oficial durante os testes desta entrega. A restauração completa do template foi testada somente com dublês de API e banco.

Após 5 minutos sem novos indicadores, o nível cai uma etapa. Cada etapa requer um novo período estável. As configurações são restauradas ao sair de RAID; o relatório final é enviado ao chegar a NORMAL. Lockdown manual só termina com `/seguranca emergencia acao:encerrar` ou `/seguranca modo modo:desligado area:antiraid`. Falhas de restauração mantêm o estado recuperável e são tentadas novamente após o intervalo de estabilidade; um desbloqueio manual também pode repetir a restauração.

A restauração compara **cada campo controlado** com o valor aplicado. Campos alterados pela administração são preservados e registrados como conflito. Campos alheios ao AntiRaid não são regravados. Sobrescritas criadas pelo módulo são removidas somente quando ficam vazias. Em conflito na quarentena, a equipe deve corrigir o acesso antes de repetir `/seguranca quarentena acao:liberar`.

Reiniciar o bot mantém o nível, a trava manual, o incidente, as quarentenas e os snapshots. O período de estabilidade recomeça na recuperação do estado, evitando interpretar buffers vazios como fim da raid. Medidas ainda não planejadas podem ser completadas; chamadas com resultado incerto não são repetidas indiscriminadamente. Quarentenas interrompidas ficam pendentes de revisão.

As tabelas são: `antiraid_settings`, `antiraid_state`, `antiraid_incidents`, `antiraid_quarantine` e `antiraid_snapshots`. Incidentes guardam início, fim, pico, observação e relatório JSON com evidências, medidas/resultados e total de quarentenas. Snapshots são o histórico técnico das configurações originais. Na nova quarentena de uma mesma pessoa, snapshots terminais anteriores são substituídos; relatórios de incidentes permanecem.

## Permissões, intents e limites da API

- Intents já habilitados em `main.py`: Guilds, Server Members e Message Content; habilite os dois privilegiados também no Developer Portal. O Módulo 01 mantém seu uso de Moderation e auditoria.
- Bot: Gerenciar cargos, Gerenciar canais, Gerenciar mensagens; Moderar membros para timeout; Gerenciar servidor para pausar convites; Mover membros para desconectar voz. Nos canais de registros/verificação: Ver canal, Enviar mensagens, Inserir links e Ler histórico. O cargo do bot deve ficar acima do cargo de quarentena e dos membros que precisa conter. As permissões dos módulos 01 e 02 continuam necessárias.
- A conta proprietária e membros com Administrador não podem ser isolados com sobrescritas. Outros membros acima do bot também podem não ser alterados. Falhas são registradas e notificadas para revisão, sem remover seus cargos legítimos.
- A pausa usa `Guild.edit(invites_disabled=True)`, da API oficial, e restaura o flag anterior. Ela não expulsa membros já presentes, não revoga convites e não controla integrações externas. A API pode recusar a ação por permissões ou disponibilidade; a falha não é tratada como sucesso.
- Slowmode não impede todos os usuários privilegiados de escrever. Sobrescritas de canais e hierarquia também têm limites do Discord. Exclusão de mensagens após o recebimento não impede que sejam vistas brevemente.
- Discord não oferece uma transação entre PostgreSQL e alterações de permissões, nem comparação e gravação atômicas para sobrescritas. Snapshots e comparação reduzem conflitos, mas não eliminam uma edição administrativa ocorrida exatamente entre a última leitura e a chamada de escrita. Uma alteração para exatamente o mesmo valor do AntiRaid também não pode ser distinguida automaticamente.
- Os locks transacionais são compatíveis com conexão direta e modos session/transaction do Supavisor. No máximo duas operações de canais e uma contenção de atacante mantêm conexões de lock neste processo; as gravações reutilizam as demais conexões do pool existente de cinco conexões. É recomendado executar uma única instância do bot por token; os locks não substituem coordenação de Gateway entre múltiplas instâncias.
- A biblioteca `discord.py` respeita os rate limits oficiais. Duas tarefas processam uma fila de 1500 eventos; excesso é descartado com aviso. As séries guardam até 1000 entradas e 2000 mensagens por servidor, com até 128 servidores monitorados. Rastreadores de spam e caches também têm limites. O cache de configuração vale 60 s; a atividade suspeita persistida é atualizada no máximo a cada 10 s por servidor.
- Aplicar sobrescritas por membro custa chamadas proporcionais ao número de canais. Em servidores grandes ou ataques muito intensos, a contenção pode ser gradual; monitore avisos de saturação e permissões parciais. Os limites de RAM/CPU não foram medidos em uma instância Discloud real.

Referências oficiais: [discord.py — Guild.edit](https://discordpy.readthedocs.io/en/stable/api.html#discord.Guild.edit), [sobrescritas](https://discordpy.readthedocs.io/en/stable/api.html#discord.abc.GuildChannel.set_permissions) e [permissões Discord](https://discord.com/developers/docs/topics/permissions).

## Verificação local

Execute no workspace:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests
```

Resultado local após a reconstrução: **414 testes passaram**, incluindo 28 cenários de recuperação, os testes de contenção, 14 cenários urgentes e regressões do Módulo 01. A simulação de 1500 mensagens usa um relógio controlado e APIs falsas; não constitui benchmark de latência do Discord ou garantia de bloqueio em dois segundos. Compilação dos arquivos Python também concluída sem erros.

`tests/test_antiraid.py` cobre entradas normais e em massa, ondas de contas recentes, bots autorizados/não autorizados, coordenação por texto/links/spam/menções, CRÍTICO, deduplicação, expiração e limites de memória; ativação automática por eventos; observação; snapshots antes de ações; falha de banco; permissões insuficientes; quarentena, reentrada e liberação; idade/tempo/revisão; restauração gradual; lockdown manual; reinício com snapshot pendente; conflitos administrativos; autorização por confiança; comandos e integração AutoMod.

Os testes usam dublês de Discord/PostgreSQL. Eles não validam credenciais, RLS, SQL em um Supabase real, permissões reais ou comportamento de Gateway no servidor oficial. Antes de habilitar contenção em produção, aplique o SQL e valide em um servidor de homologação, começando por observação.
