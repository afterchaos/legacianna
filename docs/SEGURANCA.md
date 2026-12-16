# Central de segurança

Abra `/seguranca painel`. A tela tem dois menus: escolha a área e depois a ação. As funções aparecem por contexto; não é necessário memorizar comandos de cada módulo.

## Áreas

| Área | O que contém |
| --- | --- |
| Proteção | Modos de mensagens, entradas e proteção administrativa; limites administrativos |
| Configurações | Canal geral, destinos por categoria, filtros, limites, ajustes técnicos e simulações |
| Recuperação | Backups, restauração de uma cópia real, reset pelo template, frequência/retenção e acompanhamento |
| Emergência | Conter ataque, revisar liberação, escolher canais e regras compartilhadas |
| Membros e cargos | Cargos protegidos, permissões por pessoa e manutenção |
| Histórico | Ocorrências e estado detalhado |

A tela principal não mostra uma grade de botões. Formulários específicos só abrem depois de escolher uma ação.

## Configuração inicial

1. Em **Configurações → Canal geral de registros**, escolha um canal privado acessível ao bot.
2. Se quiser separar os registros, use **Destinos dos registros por categoria**. Destinos vazios usam alternativas relacionadas ou o canal geral, desde que ele não esteja reservado a outra categoria. Se nenhum destino privado estiver disponível, consulte `/seguranca historico` e corrija o canal no painel.

Um evento isolado mantém seu título, descrição e resultado. Sequências relacionadas atualizam o mesmo aviso, sem resumos de apenas um evento. A contenção administrativa reúne as medidas verificadas em um único relatório; o executor mantém a auditoria no banco sem publicar outro relatório. No AutoMod, filtro e punição compartilham um aviso quando ambos têm o mesmo destino; canais distintos recebem os detalhes de sua própria categoria.
3. Em **Proteção → Alterar modo das proteções**, escolha uma proteção e um modo. Revise a confirmação antes de salvar.
4. Em **Recuperação**, crie a primeira cópia de uma estrutura saudável. Ative backups automáticos se desejar.

A quarentena e a verificação de acesso foram removidas. A proteção usa exclusão de mensagens, timeout, retirada de poderes e emergência. A recuperação cria apenas o canal de registros quando necessário. No reinício, restrições antigas são restauradas com base no journal, sem remover timeouts independentes nem devolver poderes perigosos. Conflitos ficam para revisão nos logs de sistema.

A proteção administrativa e a validação de cargos são alteradas juntas pelo seletor do painel. Os registros individuais e autorizações existentes são preservados. Os nomes antigos de tabelas e IDs internos não precisam ser configurados pelo usuário.

Resultados de retirada de poderes/timeout usam **Punições e retirada de poderes**; relatórios do incidente usam **Proteção administrativa**. Sem destino administrativo próprio, o roteamento tenta **Cargos**, **Punições** e **Sistema** antes do canal geral. Punições sem destino próprio tentam Cargos, Proteção administrativa e Sistema. Canais inválidos são ignorados nessa ordem; uma falha temporária do banco preserva os destinos conhecidos no cache. O canal de filtros não é usado como alternativa específica para eventos administrativos. Uma associação explicitamente salva para compartilhar canais continua sendo respeitada.

## Modos

- **Desligada:** suspende novas medidas da proteção selecionada.
- **Somente observar:** detecta e registra sem aplicar suas punições automáticas.
- **Proteger:** aplica medidas configuradas, respeitando permissões e hierarquia.

A escolha **Todas** altera as proteções disponíveis em uma única transação. Mudar o modo não inicia recuperação nem libera solicitações de emergência pendentes. Autorizações e manutenção ficam em Membros e cargos, em um único cadastro compartilhado.

Backups automáticos têm configuração própria em Recuperação. Desligar a detecção administrativa não desliga uma política de backup já ativa. Novos servidores começam sem backups automáticos até a ativação explícita; instalações antigas que já os executavam mantêm sua política ao trocar o modo.

## Recuperação

**Backup real:** recupera a estrutura salva, recriando o que falta e corrigindo os itens do plano. Recursos extras legítimos são preservados. Escolha a cópia pelo menu para abrir a prévia. A execução só começa após a confirmação.

**Reset pelo template:** substitui canais e cargos comuns usando o template fixo `qUBprXShaCNH`, com perda de mensagens dos canais substituídos. O painel mostra a prévia e depois uma confirmação explícita de reset completo. Não exige ativar a proteção nem cadastrar canais previamente. Exige migration 009, Administrador, hierarquia suficiente, estabilidade, vagas e Comunidade quando necessária.

O reset automático é uma opção avançada separada, desautorizada por padrão. Não é necessário para backup nem reset manual. Fica suspenso quando a proteção administrativa assume a estrutura.

Use **Acompanhar ou retomar recuperação** para ver progresso, retomar um trabalho pausado ou cancelar as próximas etapas. Resultados de criações incertas são reconciliados pela auditoria; o bot não repete criações às cegas. Mensagens e IDs antigos não são recuperáveis. Vínculos de poder exigem revisão manual.

## Emergência

Há uma área e uma configuração compartilhada para convites, canais, menções e slowmode. O controle administrativo pode usar apenas pausa de convites; usa a mesma configuração de emergência. A contenção administrativa retira cargos perigosos, preservando cargos comuns sem poderes.

Contenção individual e lockdown são decisões diferentes. Uma concessão indevida de cargo protegido, um bot adicionado ou uma alteração isolada de permissões/regra pode conter o responsável e gerar registro, mas não bloqueia o servidor inteiro. Repetir alterações no mesmo alvo também não comprova ataque em massa.

O lockdown administrativo automático exige alvos distintos em uma janela curta: pelo menos 3 exclusões de canais/cargos em 10 s, 5 banimentos/expulsões em 15 s, 8 criações de canais/cargos em 10 s, ou 5 alvos em ações perigosas de webhooks/permissões/concessões em 10 s. Limites pessoais configurados mais altos e o multiplicador de autorização continuam sendo respeitados. Ações combinadas exigem ao menos 6 ações distintas no padrão atual, de pelo menos dois tipos, incluindo duas destrutivas. Atividade autorizada de manutenção não entra nessa prova. Spam de mensagens continua sujeito às regras proporcionais da proteção de mensagens/entradas.

O antigo indicador genérico `antinuke_attack` não autoriza mais emergência. Ao reiniciar, pedidos antigos comprovadamente individuais são revisados e suas medidas de lockdown restauradas, sem devolver poderes removidos. Pedidos manuais, outras causas e históricos sem prova suficiente são preservados para revisão; não há liberação indiscriminada.

Cada causa mantém sua solicitação pendente. Uma revisão não libera uma proteção que ainda mantém a emergência. Se houver duas solicitações, o menu indica a ordem de revisão. Isso preserva a segurança sem criar comandos diferentes de lockdown para cada detector.

## Comandos públicos

| Comando | Finalidade |
| --- | --- |
| `/seguranca painel` | Entrada principal e configurações por menus |
| `/seguranca status` | Resumo; `detalhado:True` mostra diagnóstico técnico |
| `/seguranca historico` | Consulta rápida, com filtros |
| `/seguranca emergencia` | Acesso rápido à emergência compartilhada |
| `/seguranca recuperacao` | Acesso rápido à recuperação, com origem explícita |
| `/seguranca filtro` | Importar listas por arquivo |

Os antigos grupos `/antinuke`, `/antiraid`, `/automod` e `/painel` não são publicados. Configuração, modos e simulações ficam no painel. Os callbacks antigos continuam internos para compatibilidade, sem aparecer como comandos adicionais.

## Atualização e permissões

Esta reorganização usa o esquema já existente até a migration 009; não exige SQL adicional. Após atualizar os arquivos, reinicie e execute `+sincronizar` para remover os comandos antigos do Discord.

O dono do servidor e os proprietários configurados em `SECURITY_OWNER_IDS` são ignorados pela moderação automática: suas mensagens e ações identificadas não geram detecções, incidentes, logs, punições ou lockdown. Ações sem autoria comprovada continuam seguindo o tratamento de auditoria indisponível. Comandos manuais continuam disponíveis e suas alterações de configuração são registradas.

O painel de configuração é restrito aos proprietários do Security. Consultas e outras operações continuam validando seus níveis de confiança. A detecção usa os intents e permissões existentes. Conceda Gerenciar cargos e hierarquia acima dos alvos para contenção. A restauração exige Administrador. Registros precisam ser privados, com leitura, envio e embeds para o bot.

Não é realizado deploy, sincronização ou teste destrutivo automaticamente. Os testes locais usam dublês de Discord e PostgreSQL.

## Bypass completo para pessoas e bots

Aplique `migrations/014_security_bypass.sql`, reinicie a Legacianna e execute
`+sincronizar` no servidor para publicar o novo comando:

```text
/seguranca bypass acao:adicionar usuario:@Bot motivo:Distribuição autorizada de cargos
/seguranca bypass acao:consultar usuario:@Bot
/seguranca bypass acao:listar
/seguranca bypass acao:remover usuario:@Bot motivo:Autorização encerrada
```

Somente o dono do servidor ou os IDs configurados em `SECURITY_OWNER_IDS` podem
consultar e gerenciar bypasses. Adições e remoções exigem confirmação privada,
com validade de 90 segundos. O seletor aceita pessoas e bots; adicionar exige que
o usuário esteja no servidor. A remoção usa o usuário, mesmo que ele já tenha saído.
A lista é paginada por `pagina` e contém os cadastros explícitos; proprietários
continuam isentos pela política existente.

O bypass é salvo no PostgreSQL, separado por servidor, e carregado antes dos
módulos de proteção. Abrange mensagens, mídia, perfis, apelidos automáticos,
AntiRaid, AntiNuke, alterações de cargos protegidos e punições manuais da moderação.
Não concede permissões do Discord, acesso administrativo ou autoridade para
cadastrar outras pessoas. Um bot com bypass pode distribuir cargos sem gerar
contenção automática pelas ações identificadas como dele.

Adicionar e remover gera registro em `security_logs`, com autor, alvo e motivo,
visível em `/seguranca historico origem:cargos`. Mudanças passam a valer no processo
atual após confirmação e persistem após reiniciar. Punições anteriores não são
desfeitas, e um lockdown geral ainda pode restringir os canais usados pelo membro.
Ações cuja autoria não pôde ser comprovada mantêm o tratamento existente.

Sem a migration 014, somente o cadastro de bypass fica indisponível; as proteções
existentes continuam funcionando. Não adicione bots em `SECURITY_OWNER_IDS` para
substituir este cadastro: essa lista também concede autoridade administrativa.
