# Central de segurança

Abra `/seguranca painel`. A tela tem dois menus: escolha a área e depois a ação. As funções aparecem por contexto; não é necessário memorizar comandos de cada módulo.

## Áreas

| Área | O que contém |
| --- | --- |
| Proteção | Modos de mensagens, entradas e proteção administrativa; limites administrativos |
| Configurações | Canal geral, destinos por categoria, filtros, limites, ajustes técnicos e simulações |
| Recuperação | Backups, restauração de uma cópia real, reset pelo template, frequência/retenção e acompanhamento |
| Emergência | Conter ataque, revisar liberação, escolher canais e regras compartilhadas |
| Membros e cargos | Cargos protegidos, permissões por pessoa, manutenção, quarentena e verificação |
| Histórico | Ocorrências e estado detalhado |

A tela principal não mostra uma grade de botões. Formulários específicos só abrem depois de escolher uma ação.

## Configuração inicial

1. Em **Configurações → Canal geral de registros**, escolha um canal privado acessível ao bot. Esse passo não exige verificação nem cargo de quarentena.
2. Se quiser separar os registros, use **Destinos dos registros por categoria**. Destinos vazios usam o canal geral.
3. Em **Proteção → Alterar modo das proteções**, escolha uma proteção e um modo. Revise a confirmação antes de salvar.
4. Em **Recuperação**, crie a primeira cópia de uma estrutura saudável. Ative backups automáticos se desejar.
5. Configure quarentena/verificação apenas se for usar esses recursos. A recuperação cria os recursos operacionais necessários ao reset sem exigir configuração prévia.

A proteção administrativa e a validação de cargos são alteradas juntas pelo seletor do painel. Os registros individuais e autorizações existentes são preservados. Os nomes antigos de tabelas e IDs internos não precisam ser configurados pelo usuário.

## Modos

- **Desligada:** suspende novas medidas da proteção selecionada.
- **Somente observar:** detecta e registra sem aplicar suas punições automáticas.
- **Proteger:** aplica medidas configuradas, respeitando permissões e hierarquia.

A escolha **Todas** altera as proteções disponíveis em uma única transação. Mudar o modo não inicia recuperação nem libera quarentenas ou solicitações de emergência pendentes. Autorizações e manutenção ficam em Membros e cargos, em um único cadastro compartilhado.

Backups automáticos têm configuração própria em Recuperação. Desligar a detecção administrativa não desliga uma política de backup já ativa. Novos servidores começam sem backups automáticos até a ativação explícita; instalações antigas que já os executavam mantêm sua política ao trocar o modo.

## Recuperação

**Backup real:** recupera a estrutura salva, recriando o que falta e corrigindo os itens do plano. Recursos extras legítimos são preservados. Escolha a cópia pelo menu para abrir a prévia. A execução só começa após a confirmação.

**Reset pelo template:** substitui canais e cargos comuns usando o template fixo `qUBprXShaCNH`, com perda de mensagens dos canais substituídos. O painel mostra a prévia e depois uma confirmação explícita de reset completo. Não exige ativar a proteção nem cadastrar canais/quarentena previamente. Exige migration 009, Administrador, hierarquia suficiente, estabilidade, vagas e Comunidade quando necessária.

O reset automático é uma opção avançada separada, desautorizada por padrão. Não é necessário para backup nem reset manual. Fica suspenso quando a proteção administrativa assume a estrutura.

Use **Acompanhar ou retomar recuperação** para ver progresso, retomar um trabalho pausado ou cancelar as próximas etapas. Resultados de criações incertas são reconciliados pela auditoria; o bot não repete criações às cegas. Mensagens e IDs antigos não são recuperáveis. Vínculos de poder exigem revisão manual.

## Emergência

Há uma área e uma configuração compartilhada para convites, canais, menções e slowmode. O controle administrativo pode usar apenas pausa de convites; não precisa validar quarentena/verificação para isso. A contenção administrativa retira cargos perigosos, preservando cargos comuns sem poderes.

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

Os antigos grupos `/antinuke`, `/antiraid`, `/automod` e `/painel` não são publicados. Configuração, modos, quarentena e simulações ficam no painel. Os callbacks antigos continuam internos para compatibilidade, sem aparecer como comandos adicionais.

## Atualização e permissões

Esta reorganização usa o esquema já existente até a migration 009; não exige SQL adicional. Após atualizar os arquivos, reinicie e execute `+sincronizar` para remover os comandos antigos do Discord.

O painel de configuração é restrito aos proprietários do Security. Consultas e outras operações continuam validando seus níveis de confiança. A detecção usa os intents e permissões existentes. Conceda Gerenciar cargos e hierarquia acima dos alvos para contenção. A restauração exige Administrador. Registros precisam ser privados, com leitura, envio e embeds para o bot.

Não é realizado deploy, sincronização ou teste destrutivo automaticamente. Os testes locais usam dublês de Discord e PostgreSQL.