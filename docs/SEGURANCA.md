# Central de segurança

A versão `2026-12-07-security-v4` reúne a configuração em `/seguranca`. Os motores continuam especializados: AutoMod cuida das mensagens de pessoas; AntiRaid contém ataques e destruição; a proteção administrativa cuida de cargos protegidos, autorizações e timeouts abusivos.

## Atualizar

1. Aplique manualmente [007_protection_modes.sql](../migrations/007_protection_modes.sql), depois das migrations anteriores. Ela acrescenta `security_settings.observe`, com padrão `false`, preservando o comportamento administrativo salvo. Não remove tabelas, configurações ou histórico.
2. Reinicie pelo `main.py`. O runtime de limpeza é carregado antes dos módulos e encerrado depois deles.
3. Como proprietário do Security, use `+sincronizar` em cada servidor. A sincronização substitui os comandos locais antigos pelo grupo `/seguranca`; serviços e imports de compatibilidade continuam disponíveis no código. Registros globais antigos, caso tenham sido publicados por outro fluxo, exigem sincronização global pelo responsável pelo deploy.
4. Abra `/seguranca status`, depois `/seguranca configurar` para revisar canais e cargo. A atualização do código não executa setup, reset nem mudança de modo no Discord.

## Configurar e operar

O assistente usa seletores para um canal privado de registros, um canal de verificação distinto, um cargo de quarentena sem permissões e canais de lockdown. O canal de registros escolhido é compartilhado pelos três módulos. As seleções só são salvas ao clicar **Validar e salvar**. Configurar os recursos não muda o modo nem autoriza reconstrução.

`/seguranca painel` abre as áreas Mensagens, AntiRaid, Cargos protegidos, Quarentena e Reconstrução. Os botões permitem ajustar limites numéricos, alternar opções, editar listas e escolher exceções de links. JSON permanece em **Avançado**, sem ser necessário para o fluxo comum. Listas extensas de palavras podem ser importadas com `/seguranca filtro arquivo` no formato já existente.

**Publicar botão de verificação** publica ou atualiza a mensagem persistente no canal configurado, sem ativar módulos. O ID é salvo para evitar publicações repetidas; a reconstrução também salva o novo ID. Falhas entre publicação e persistência ainda podem exigir revisão manual da mensagem.

| Comando | Uso |
| --- | --- |
| `/seguranca configurar` | Assistente de canais, quarentena e lockdown |
| `/seguranca painel` | Configuração por áreas, limites, opções e filtros |
| `/seguranca status` | Modos, pendências, filas e estado da reconstrução |
| `/seguranca modo` | Desligado, observar ou proteger, por área ou em todos os módulos |
| `/seguranca historico` | Histórico conjunto ou por origem; mensagens de um membro mantêm a reversão de infrações |
| `/seguranca emergencia` | Aplicar ou encerrar lockdown |
| `/seguranca quarentena` | Restringir ou liberar um membro após revisão |
| `/seguranca recuperacao` | Prévia, estado, progresso, retomada, cancelamento e autorização do reset |
| `/seguranca filtro` | Listas/exceções ou importação de palavras de arquivo |
| `/seguranca teste` | Simulação isolada de texto ou detecção de raid |

O painel mostra **Desligado**, **Somente observando**, **Protegendo**, **Configuração incompleta** ou **Indisponível**. O modo global é validado antes de gravar e salvo em uma única transação PostgreSQL. Ao sair da contenção, alterações de lockdown são restauradas primeiro; falhas impedem a gravação do novo modo. Quarentenas existentes não são liberadas por uma troca de modo. Ações já enviadas ao Discord podem terminar; ações de AutoMod ainda na fila consultam o modo atual e descartam limpeza adiada ao entrar em observação/desligado.

## Reconstrução é uma autorização separada

Novas configurações usam `recovery_enabled=false`. Valores explicitamente salvos continuam sendo respeitados. Configurações antigas que dependiam do padrão implícito `true` precisam de autorização explícita nesta versão.

1. Faça `/seguranca recuperacao acao:preview` e confira a hierarquia e a estrutura.
2. Para autorizar, use `/seguranca recuperacao acao:autorizar confirmar:True`.
3. Para retirar a autorização, use `acao:desautorizar` quando não houver execução pendente. Em reconstruções pendentes, cancele as próximas etapas antes de mudar a configuração.

Autorizar não inicia um reset manual. A execução automática continua exigindo AntiRaid ativo, fora de observação, incidente elegível, contenção confirmada, estabilidade e validação prévia. Por padrão, spam isolado não permite apagar a estrutura. O reset elimina mensagens, posts e histórico dos canais substituídos e cria IDs novos. O template fixo continua sendo `qUBprXShaCNH`.

## Responsabilidades e coordenação

| Situação | Responsável |
| --- | --- |
| Conteúdo, palavras e links de pessoas | AutoMod |
| Flood individual de pessoas | AutoMod; indicadores podem alimentar AntiRaid |
| Bots/webhooks, spam coordenado e rajadas | AntiRaid |
| Criação/exclusão massiva de canais | AntiRaid em contenção ativa; proteção administrativa como fallback quando indisponível, desativado ou em observação |
| Cargos protegidos e abuso de concessões/remoções | Proteção administrativa |
| Timeouts aplicados em massa | Proteção administrativa, com reversão condicionada à auditoria |
| Retirada de poderes e aplicação de timeout | Executor comum, com intenção persistida pelo módulo solicitante |
| Exclusão de mensagens | Fila comum, deduplicada por canal/mensagem |

AutoMod continua ignorando bots e webhooks. AntiRaid só delega uma mensagem ao AutoMod quando ele está ativo, fora de observação e atende aquela origem; mensagens de bots/webhooks mantêm a fiscalização própria. Desativar AutoMod não desliga os workers comuns de limpeza.

A contenção por membro usa a mesma trava local e a mesma chave advisory PostgreSQL nos três módulos. Até dois atacantes independentes podem ocupar a contenção ao mesmo tempo, compatível com o pool atual de cinco conexões e as reservas de locks/journal. Após a trava, cada módulo lê o estado atual e mantém seu próprio journal. Chamadas de API já em andamento não são desfeitas, e limites do Discord continuam valendo.

Registros de ações do mesmo membro, dentro de uma janela de 60 segundos, compartilham `correlation_id`; o histórico conjunto mostra esse grupo sem apagar os registros individuais. As filas urgentes continuam separadas da análise contextual e da entrega de relatórios.

**Bots esperados na entrada** só altera o indicador de bot inesperado em ondas de entrada. Não concede isenção contra spam, exclusão de canais ou outros ataques. Seletores e descrições deixam essa diferença explícita.

## Permissões de administração

- Configuração, modos, listas, painel e autorização de reset: dono do servidor ou `SECURITY_OWNER_IDS` válidos.
- Consulta de status: administração ou confiança nível 2 do Security.
- Emergência, quarentena, histórico de raid e operações de recuperação: regras existentes de confiança do AntiRaid; autorizar/retomar/cancelar reconstrução continua reservado a proprietários do Security.
- AutoMod e proteção administrativa preservam a isenção dos proprietários configurados. AntiRaid continua podendo conter uma conta configurada comprometida por evidência comportamental; dono real do servidor e próprio bot permanecem fora da contenção. A hierarquia sempre é respeitada.

## Código

```text
protection/
  common/          execução de poderes/timeout, coordenação, limpeza, respostas e permissões
  recovery/        template, inventário, planejamento, journal, execução, engine e repositório
  configuration.py validação e gravação atômica da central
cogs/
  seguranca.py     comandos públicos
  protection_runtime.py ciclo de vida dos serviços comuns
  ui/security/    painéis, assistente, formulários e seletores
automod/           regras, análise de conteúdo e infrações
antiraid/          detecção, urgência, lockdown e quarentena
security/          proteção administrativa e autorizações
```

`automod.cleanup`, `antiraid.recovery` e `antiraid.recovery_repository` são imports de compatibilidade. Não existem duas implementações dessas rotinas. `antiraid/quarantine.py` concentra isolamento e liberação; o serviço principal coordena detecção e resposta. Os nomes internos dos cogs foram preservados para as integrações existentes.

Migrations, journals, testes e botões históricos permanecem. Arquivos ZIP e backups não participam do runtime e não foram alterados nesta reorganização. O código novo não aplica migrations, sincroniza comandos, reinicia o bot ou executa reset automaticamente durante os testes locais.
