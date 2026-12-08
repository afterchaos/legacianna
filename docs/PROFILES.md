# Legacy Security — módulo 04: usuários e perfis

O módulo inicia **desativado e em observação**. Reutiliza os filtros locais do módulo 02, downloads seguros, decodificação, OpenAI Moderation, cache visual e cotas do módulo 03, PostgreSQL e identidade administrativa do Security. Não adiciona dependências Python nem executa deploy.

## Instalação

1. Aplique `migrations/011_profile_moderation.sql` no Supabase, após as migrations dos módulos 02 e 03. São apenas duas tabelas novas: configuração e histórico de perfis. Ambas têm RLS e acesso público revogado. Arquivos de imagem e textos originais dos nomes não são armazenados.
2. Atualize e reinicie o bot. Os intents de membros e mensagens já existentes são mantidos; habilite Server Members Intent no Developer Portal para receber entradas e alterações de membros.
3. Abra `/profile config` como dono do servidor ou proprietário configurado do Security. Clique em **Editar configuração** e informe o canal privado em `log_channel_id`.
4. Defina `enabled:true`, mantendo inicialmente `observe:true`. Use `/profile scan` e confira os registros. Para aplicar alterações de apelido e notificações, mude `observe:false`.
5. O bot precisa de **Gerenciar apelidos** e posição superior ao membro para renomear. Também precisa de acesso de leitura/envio/embeds no canal privado de registros. Não é necessário Administrador.

```json
{
  "enabled": true,
  "observe": true,
  "images_enabled": true,
  "rename": true,
  "notify": true,
  "log_channel_id": 123456789012345678,
  "replacement": "Membro",
  "staff_roles": []
}
```

`replacement` é o prefixo de um apelido neutro com até 24 caracteres; o bot acrescenta os últimos seis dígitos do ID. O prefixo não pode ser bloqueado pelos próprios filtros. As configurações são parciais: campos omitidos são preservados. Os comandos são restritos aos mesmos proprietários do módulo 01.

## Comandos

| Comando | Comportamento |
| --- | --- |
| `/profile config` | Editar ativação, observação, imagens, substituição de apelido, notificações, cargos da administração e destino dos logs |
| `/profile scan member:...` | Consultar o membro atual e analisar manualmente, incluindo nova consulta do banner global; aplica as medidas do modo configurado, portanto não é um modo de teste sem ações |
| `/profile history member:...` | Consultar as últimas dez ocorrências do membro |
| `/profile exceptions` | Editar listas de IDs de usuários (`users`) e cargos (`roles`) dispensados da análise |

Proprietários do servidor/Security podem ser analisados e registrados, mas preservam a imunidade existente contra medidas automáticas. Bots são ignorados. Administradores comuns não recebem imunidade geral; para dispensar alguém explicitamente, use as exceções.

## Nomes e imitação da administração

O módulo verifica separadamente o nome de usuário global, o nome de exibição global e o apelido do servidor. Reutiliza palavras configuradas em `/seguranca filtro` e as regras locais existentes de comércio de contas, golpes, discriminação, assédio, conteúdo sexual, ameaças e proteção de dados. Citações/denúncias consideradas contextuais pelo filtro continuam para revisão.

A lista é consultada no próprio repositório do módulo de mensagens, inclusive nas verificações iniciais e periódicas, evitando um cache separado de palavras no módulo de perfis. `/profile config` informa quantas expressões estão cadastradas. Regras locais como `vendo conta hackeada` não exigem mencionar Roblox ou outra plataforma. Se o usuário voltar a colocar um apelido impróprio já corrigido, o cache e a deduplicação permitem nova correção desse apelido; os nomes globais que continuam iguais permanecem deduplicados.

Uma infração local confirmada pode substituir o nome **que está visível** por um apelido neutro no servidor. O bot não muda o nome global da conta; se já existir um apelido limpo escondendo o nome global impróprio, ele será preservado, com notificação/revisão do problema global. Hierarquia, permissão, exceções e modo são conferidos novamente antes da ação. Se o usuário corrigir o nome durante a análise, a medida antiga é cancelada. O ajuste preexistente de `Guest` para o prefixo do clã não é alterado.

A detecção de imitação compara nomes normalizados (incluindo normalização já usada pelos filtros) com membros em cache que sejam donos/proprietários do Security, administradores ou tenham um dos cargos em `staff_roles`. Coincidências são **suspeitas para revisão**, sem renomeação automática por essa razão: duas pessoas podem legitimamente usar o mesmo nome de exibição. Referências não presentes no cache do servidor e imitações que não coincidam após a normalização não são detectadas. Não há reconhecimento facial ou comparação de similaridade de avatares.

## Avatares e banners

Analisa o avatar global, o avatar do servidor, o banner global e o banner do servidor, quando disponibilizados pela biblioteca/API. A configuração `images_enabled` é independente da ativação do módulo 03, mas a configuração visual (`ai_enabled`, categorias, limiar, limites e cotas) vem de `/media config` e `/media filters`. É utilizada a mesma `OPENAI_API_KEY`; não há contratação nem nova integração de IA.

Quando disponível, reutiliza a mesma instância do provedor do módulo 03 para compartilhar o limite por minuto. O consumo diário é reservado atomicamente no mesmo `media_usage`, e classificações são armazenadas no `media_cache` com namespace de perfis. O cache visual considera hash do arquivo, modelo e política. GIFs são amostrados pelos limites existentes; nenhum resultado de amostragem comprova segurança integral. Não há OCR local/worker de vídeo envolvido no módulo de perfis.

Resultados sem alerta visual não geram infração. Resultados suspeitos são encaminhados à moderação, com notificação privada quando habilitada. Uma falha da API não acusa o usuário: apenas registra necessidade de revisão técnica; indisponibilidade de configuração é informada na resposta da verificação. O bot não pode remover ou substituir imagens de perfil de outras pessoas. Não há banimentos, expulsões ou timeouts neste módulo.

Sinais de proteção de menores nos nomes suspendem o envio das imagens à IA genérica. O módulo não é detector especializado dessa categoria. Logs contêm IDs e classificação resumida, sem nomes impróprios originais, imagens, miniaturas ou URLs dos arquivos.

## Eventos, cache e limites

Eventos: `on_member_join`, `on_member_update` (nomes, apelido, cargos e imagens disponíveis) e `on_user_update` (nome, nome de exibição e avatar; banner quando a alteração for exposta pelo Discord). O worker consulta o membro atual pela API oficial antes de analisar, como no scan manual, evitando depender de um perfil antigo em cache. Esses eventos dependem de intents e cache do Discord. Como recuperação de eventos ausentes, o envio de uma mensagem também pode agendar a verificação do autor: metadados iguais são limitados a uma checagem a cada cinco minutos, e alterações desses metadados permitem nova checagem. O texto da mensagem não é analisado por esse fallback. **Não há garantia de evento específico para cada mudança de banner global.** O banner global é consultado com `fetch_user` em entradas/alterações monitoradas, com cache de dez minutos, e sempre atualizado em `/profile scan`. Uma alteração de banner conhecida invalida esse cache. Veja a [referência oficial de eventos e User.banner](https://discordpy.readthedocs.io/en/stable/api.html#discord.User.banner).

Há uma fila de 100 usuários, um worker e prazo de 90 segundos por verificação. Eventos pendentes do mesmo usuário são agrupados. Perfil e política idênticos podem ser dispensados por cinco minutos. Os caches em memória são limitados a mil entradas. A deduplicação persistente considera o valor de cada campo e evita repetir sua ocorrência/medida por uma hora; a correção do apelido não cria novos registros dos nomes globais que permaneceram iguais. Mudanças no próprio campo, nos filtros, na configuração ou classificação permitem novos registros. Trocar de observação para aplicação permite uma nova ação. Os achados de vários campos na mesma análise aparecem em um único relatório privado, mantendo o histórico individual das ocorrências. Excesso de fila gera aviso técnico limitado a um a cada 30 segundos.

No início, uma tarefa verifica os nomes dos membros em cache com os filtros locais e encaminha somente os suspeitos à fila existente, aguardando espaço quando necessário. Essa checagem inicial ocorre uma vez por execução, sem repetir em reconexões. Enquanto estiver ligado, uma tarefa adicional consulta nomes atuais pela API oficial a cada 60 segundos, em páginas de até mil membros por servidor habilitado. Em servidores maiores, o cursor continua nos membros seguintes no próximo ciclo e volta ao início ao terminar. Assim, mudanças podem ser detectadas mesmo sem evento ou mensagem; a latência depende do tamanho do servidor, da fila e dos rate limits. Nenhuma das duas etapas baixa avatares/banners de todos os membros: somente nomes suspeitos são encaminhados à análise completa. Não são adicionados intents de presença. Para uma verificação completa imediata, use `/profile scan`. Falhas de mensagem privada não interrompem o registro da ocorrência.

Diagnóstico no console: `profile_runtime version=profile-auto-v5 schema_ready=True` confirma o carregamento desta versão e do schema. `profile_startup_names` informa os membros examinados na inicialização; `profile_name_poll` informa os examinados/agendados nas consultas periódicas. `profile_startup_failed`, `profile_name_poll_failed` e `profile_scan_failed` identificam falhas sem registrar nomes ou imagens. Um simples reinício não atualiza arquivos que ainda não foram enviados à hospedagem.

## Arquivos e testes

Criados: `security/profiles.py`, `cogs/profile.py`, `migrations/011_profile_moderation.sql`, `tests/test_profiles.py` e este guia. `main.py` carrega o novo cog e `README.md` aponta para o guia. As alterações anteriores de OCR que já estavam no workspace são preservadas.

Teste focado: `python -m unittest discover -s tests -p test_profiles.py`. Os testes usam nomes benignos e classificações visuais simuladas, sem material ilegal, chamadas reais da API, Discord ou Supabase. Validam nomes, exceções, suspeita de imitação, cache, hierarquia, observação, imunidade existente, atualização de perfil durante a análise, indisponibilidade e confidencialidade dos logs. É necessário homologar no Discord/Supabase após aplicar a migration manualmente.

Validação inicial: suíte completa com 784 testes aprovados. Após as correções de acionamento automático, consulta periódica e compartilhamento dos filtros, 50 testes focados aprovados. Inclui alteração de nome com cache antigo e sem evento/mensagem, limites de paginação, cursor, leitura de palavras da instância real de mensagens, mudanças nessa lista e nova correção de apelido. `git diff --check` sem erros. Nenhuma migration ou implantação foi executada em produção.
