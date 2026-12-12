# Moderação manual e provas

O módulo `cogs.moderation` adiciona banimento, timeout nativo do Discord, reversões e casos com provas. Reutiliza PostgreSQL, discord.py, a validação de canal privado e a coordenação de ações do projeto. Não exige dependências novas.

## Ativação

1. Execute `migrations/013_manual_moderation.sql` e reinicie o bot. A migration é aditiva e cria `moderation_settings` e `moderation_cases`.
2. Sincronize os comandos pelo procedimento já usado no servidor.
3. Abra `/moderacao configurar` como dono do servidor ou proprietário definido em `SECURITY_OWNER_IDS`.
4. Selecione primeiro um canal **privado** de logs. O bot precisa de Ver canal, Enviar mensagens, Inserir links e Anexar arquivos. Depois escolha separadamente os cargos que podem banir e os que podem mutar.
   O segundo seletor define o canal privado de **remoção de timeout**, que precisa ser diferente do arquivo de provas. Remoções pelo comando ou pela auditoria usam esse destino; anexos e complementos de provas continuam no arquivo. A opção JSON é `timeout_removal_channel_id`. Sem configuração, instalações existentes mantêm o destino anterior até escolher o novo canal. Não é necessária nova migration.
5. Conceda ao bot **Banir membros**, **Moderar membros** e **Ver registro de auditoria**. O cargo do bot deve estar acima dos alvos. Ver auditoria permite registrar também ações realizadas diretamente no Discord ou por outros módulos/bots.

Somente proprietários do Security alteram a configuração. Administradores não recebem acesso automático aos comandos de punição: precisam de um cargo ou usuário explicitamente autorizado, exceto os proprietários. As permissões delegadas no bot não alteram os cargos/permissões nativos do Discord.

## Comandos

| Comando | Uso |
| --- | --- |
| `/moderacao banir` | Membro, motivo e até três arquivos de prova e/ou link de mensagem |
| `/moderacao mutar` | Membro, duração, motivo e provas; duração como `10m`, `2h` ou `7d` |
| `/moderacao desmutar` | Membro e motivo para remover o timeout |
| `/moderacao desbanir` | ID numérico do usuário e motivo para remover o banimento |
| `/moderacao provas` | Número do caso e arquivos/link adicionais; também atende casos originados na auditoria |
| `/moderacao caso` | Consulta do caso, resultado e links para os registros de provas |
| `/moderacao historico` | Dez casos recentes de um usuário, pelo ID, filtrados pelas permissões de quem consulta |
| `/moderacao configurar` | Painel com seleção do canal, cargos de ban/mute e botão de opções/usuários |

Mute corresponde ao timeout nativo: de um minuto a 28 dias, restringindo mensagens e comunicação em voz conforme o Discord. Não é criado um cargo de silenciado. Um timeout mais longo já existente é preservado. Sua remoção e o desbanimento exigem autorização da mesma categoria e um motivo, mas não novas provas.

O bot revalida os membros e suas permissões antes da aplicação. O alvo deve estar abaixo tanto do bot quanto do moderador, exceto a comparação do moderador quando ele é o próprio dono do servidor. Não permite punir a si mesmo, este bot ou proprietários do Security; timeout não atinge bots nem administradores.

## Opções e usuários autorizados

No botão **Editar opções e usuários**, envie JSON com apenas os campos que deseja alterar:

```json
{
  "ban_roles": [],
  "mute_roles": [],
  "ban_users": [],
  "mute_users": [],
  "require_evidence": true,
  "notify_dm": true
}
```

As listas aceitam até 25 IDs numéricos. `ban_roles`/`ban_users` autorizam banir e desbanir; `mute_roles`/`mute_users` autorizam aplicar e remover timeout. As listas são substituídas por inteiro, sem alterar os campos omitidos. `log_channel_id` também pode ser definido por JSON, usando um ID numérico de canal privado válido. `@everyone` não pode ser usado para autorizar punições.

`require_evidence` começa ativado: ban e timeout exigem pelo menos um arquivo ou link de mensagem acessível. `notify_dm` envia ao punido o motivo, número do caso e, no timeout, o prazo. DM fechada não desfaz a punição.

## Preservação das provas

Cada comando aceita `prova`, `prova2` e `prova3`. O limite é de 8 MB por arquivo, respeitando também o limite de upload do servidor, e 20 MB no total. Arquivos são copiados para a mensagem do canal privado de registros antes da punição; não dependem apenas do link temporário do anexo original e não são executados ou analisados por IA.

O campo `mensagem` aceita um link de mensagem deste servidor. Tanto o moderador quanto o bot precisam poder ver o canal e ler seu histórico. São preservados autor, canal, ID, link, conteúdo textual e metadados de stickers. Anexos da mensagem são copiados até completar os três arquivos permitidos. Arquivos maiores causam recusa da operação; envie uma captura ou outro arquivo dentro do limite. Mensagens em outros servidores ou canais inacessíveis não são usadas como prova.

Os casos guardam responsável, alvo, motivo, ação, prazos, resultado, origem, arquivos e links dos registros. Provas posteriores viram uma nova mensagem no canal privado e são vinculadas ao caso com o responsável que as adicionou. Não há comando para apagar o histórico. A permanência dos arquivos depende de preservar o canal e suas mensagens no Discord.

## Resultado e recuperação

O caso é gravado antes da chamada de punição ao Discord. Falha ao enviar/persistir as provas impede a execução. Interações duplicadas não executam novamente a ação. Os resultados são `pending`, `applied`, `preserved`, `failed` e `uncertain`.

Erros de conexão ou respostas 5xx podem ter ocorrido depois da aplicação no Discord e são registrados como resultado incerto. O bot não repete automaticamente a punição. Confira o estado do alvo antes de tentar novamente. Casos interrompidos ainda pendentes após cinco minutos também são marcados como incertos. Falhas na atualização dos logs são tentadas novamente a cada minuto, sem reaplicar punições.

Banimentos, desbanimentos e mudanças de timeout da auditoria geram casos com o executor e o motivo disponíveis. As ações deste módulo não criam um segundo caso na auditoria. **A auditoria não fornece screenshots nem a mensagem que causou a infração**: nesses casos, o registro indica a ausência de provas, que podem ser anexadas depois com `/moderacao provas`. O bot não inventa provas nem exige anexos retroativamente para uma ação já feita diretamente no Discord. Expiração natural de timeout não é garantida como um novo evento de auditoria; o prazo original permanece no caso.

## Validação

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p 'test_moderation.py'
$env:MODERATION_TEST_DSN = 'postgresql://usuario@127.0.0.1:55439/banco_de_teste'
.\.venv\Scripts\python.exe -m unittest discover -s tests -p 'test_moderation_postgres.py'
```

Os testes PostgreSQL usam schemas aleatórios próprios e os removem ao terminar. Use apenas banco local de teste, com permissão de criar schemas e os papéis `anon` e `authenticated` utilizados pelas migrations do projeto. Não use o banco de produção.
