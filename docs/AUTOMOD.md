# Legacy Security — Módulo 02

Interface atual: [Central de segurança](SEGURANCA.md). Aplique também a migration 007 e sincronize `/seguranca`. JSON fica na opção avançada; a configuração comum usa seletores e formulários.

Moderação assíncrona de mensagens, independente da proteção de cargos do Módulo 01.
O padrão é **desativado**, com **observação ligada** e **IA desligada**.
Não foram adicionadas dependências. O pool de `database.py` é compartilhado.

Menções globais repetidas também contam como spam: o padrão `broadcast_count=3`
bloqueia três mensagens com `@everyone`/`@here` dentro de `window_seconds`, mesmo
em canais diferentes. A detecção usa o flag de menção real do Discord e não exige
seis marcações na mesma mensagem. Ajuste `broadcast_count` em `/seguranca painel`
(2 a 20). A limpeza inclui as mensagens anteriores da sequência.

## Instalação e ativação

1. Execute manualmente o conteúdo de `migrations/004_automod.sql` no SQL Editor
   do Supabase, usando o proprietário do banco. A migration é transacional,
   aditiva e pode ser executada novamente. Não altera as tabelas do Módulo 01.
2. Reinicie o bot. Sem a migration, somente o AutoMod fica indisponível.
3. Aplique também a migration 007, reinicie e, como proprietário do Security, use `+sincronizar` para registrar `/seguranca`.
4. Crie um canal privado para registros. Remova **Ver canal** de `@everyone`,
   permita o acesso dos administradores e do bot e confira os demais cargos.
5. Use `/seguranca configurar` para selecionar os canais e o cargo de quarentena. Configure limites e filtros em `/seguranca painel`.
6. Configure as listas e os limites abaixo. Use `/seguranca teste area:mensagens` com textos fictícios.
7. Execute `/seguranca modo modo:observar area:mensagens`. Em observação, o bot registra ocorrências sem
   excluir, advertir ou aplicar timeout.
8. Depois de revisar os registros, use `/seguranca modo modo:proteger area:mensagens` para habilitar punições. `modo:desligado` interrompe a moderação.

Não foi realizado deploy, sincronização com o Discord ou alteração no banco remoto.
Mantenha somente uma instância do bot, como no restante do projeto.

## Permissões e intents

Para moderação: **Ver canais**, **Ler histórico de mensagens**, **Gerenciar mensagens**,
**Moderar membros**, **Gerenciar cargos** e, no canal privado, **Enviar mensagens** e **Inserir links/embeds**.
O cargo do bot deve ficar acima dos membros que receberão timeout.
Proprietário do servidor e membros com Administrador não podem receber timeout
pelo Discord; a falha ou preservação do timeout aparece no registro.
O bot ainda tenta excluir o conteúdo desses membros quando permitido.

Scopes de instalação: `bot` e `applications.commands`.
Os intents `guilds` e `guild_messages` fazem parte dos intents padrão utilizados.
Ative **Message Content Intent** e **Server Members Intent** no Developer Portal;
o código existente já os habilita. Preserve as permissões do Módulo 01.

Administradores, proprietário do servidor e `SECURITY_OWNER_IDS` podem usar
comandos e controles do AutoMod. Cada interação verifica a autorização novamente.
Painéis são privados e expiram em cinco minutos. As exceções abaixo liberam
links e GIFs individuais; não concedem acesso administrativo
nem isenção de conteúdo/spam.

## Comandos

| Comando | Uso |
| --- | --- |
| `/seguranca painel` | Painel com menu de seções, botão de edição e observação |
| `/seguranca modo modo:proteger area:mensagens` | Ativar; exige canal privado de registros válido |
| `/seguranca modo modo:desligado area:mensagens` | Desativar |
| `/seguranca filtro [arquivo]` | Editar palavras proibidas ou importar uma lista JSON por anexo |
| `/seguranca filtro` | Editar domínios e códigos de convites autorizados |
| `/seguranca filtro` | Liberar links por canal, cargo e usuário |
| `/seguranca historico origem:mensagens member [incident_id]` | Últimas dez ocorrências ou uma ocorrência antiga pelo ID; seleção para anular e reverter |
| `/seguranca teste area:mensagens text` | Classificar sem punição nem registro de ocorrência |

O teste não altera contadores reais e não simula várias mensagens de flood ou
repetição. Ele utiliza as exceções do administrador e canal em que foi executado.
Com IA habilitada, um texto de teste suspeito e considerado seguro pode usar a Groq.

## Configuração

Os modais editam JSON, com nomes das opções em inglês. Use `true`, `false`,
IDs numéricos sem aspas e `null` para limpar o canal quando o módulo estiver
desativado. Cada lista substitui a lista anterior; `[]` limpa a lista.
Para ajustes extensos, salve por seção. Palavras proibidas aceitam até 500 itens e
40000 caracteres serializados. As demais listas têm no máximo 100 itens e
1000 caracteres serializados cada; textos individuais têm de 2 a 80 caracteres.

Na seção de palavras:

```json
{"words": ["expressão proibida"]}
```

Para uma lista que não cabe na caixa do Discord, salve esse mesmo JSON em um
arquivo UTF-8 `.json` ou `.txt` de até 64 KB. Depois de reiniciar e executar
`+sincronizar`, use `/seguranca filtro`, selecione a opção **arquivo** e anexe-o.
A importação valida o arquivo inteiro antes de salvar e substitui somente a
lista de palavras; as demais configurações são preservadas. Itens idênticos
são removidos. Para limpar a lista, importe `{"words": []}`.

Listas grandes não são colocadas no modal de 4000 caracteres. Nesse caso,
ele abre com `{}`, que mantém a configuração; para substituir a lista completa,
use o anexo. Padrões de palavras são compilados em cache e o texto da mensagem
é normalizado uma vez por análise da lista, para reduzir o custo de listas longas.

Na seção de links:

```json
{"domains": ["roblox.com"], "invites": ["CodigoExato"]}
```

Domínios liberam também subdomínios, respeitando o limite do nome: liberar
`roblox.com` não libera `falso-roblox.com` nem `roblox.com.exemplo.net`.
Use apenas o domínio, sem protocolo, caminho ou curinga. Convites Discord
precisam do código exato, incluindo maiúsculas, mesmo com o domínio liberado.
Encurtadores são bloqueados se não estiverem autorizados; nenhum link é visitado
e nenhum redirecionamento é resolvido. Autorizar um encurtador libera seus destinos
indiretamente, por isso prefira o domínio final conhecido.

Na seção de exceções:

```json
{"channels": [], "roles": [], "users": []}
```

Inclua IDs numéricos. Um canal liberado também libera suas threads.

| Opção de funcionamento | Padrão | Limite |
| --- | --- | --- |
| `observe` | `true` | Somente registrar |
| `ai_enabled` | `false` | Classificador contextual opcional |
| `log_channel_id` | `null` | Canal de texto privado |
| `window_seconds` | 10 | 2–120 segundos |
| `flood_count` | 7 | 2–100 mensagens por membro, somando canais |
| `repeat_count` | 3 | 2–30 mensagens iguais na janela |
| `mention_count` | 6 | 1–100 menções por mensagem |
| `emoji_count` | 20 | 1–200 emojis por mensagem |
| `link_count` | 3 | Campo legado de compatibilidade; a regra atual é fixa em 3 links/GIFs em 10 segundos e não usa esse campo salvo |
| `repeated_chars` | 20 | 5–200 caracteres iguais seguidos |
| `second_minutes` | 5 | 1–40320 minutos; timeout inicial por spam e segunda infração leve |
| `third_minutes` | 30 | 1–40320 minutos; terceira infração leve e posteriores |
| `severe_minutes` | 30 | 1–40320 minutos; graves e críticas confirmadas |
| `history_days` | 30 | 1–365 dias considerados na progressão |

Os limites disparam ao atingir a quantidade configurada. Emojis Unicode e
emojis personalizados são contados por componentes; sequências compostas
podem valer mais de um. Contadores de flood, repetição e links/GIFs reiniciam com o processo.

GIFs do seletor do Discord (Tenor/Giphy), anexos GIF e embeds animados (`gifv`)
são identificados por metadados, sem baixar o conteúdo.
Sem uma exceção ou domínio de origem autorizado, são bloqueados como links.
Stickers nativos do Discord, estáticos ou animados (PNG/APNG/Lottie/GIF), não são links e não entram no contador de links/GIFs. Mensagens com stickers continuam sujeitas ao limite normal de flood e à análise de texto e links escritos pelo usuário.
Imagens comuns também não são bloqueadas por essa regra. GIF sem origem
identificável exige exceção por canal, cargo ou usuário.

O contador de links tem janela própria: **3 links/GIFs em 10 segundos**, por membro e servidor, somados entre canais. Três links em uma mensagem também atingem o limite. A janela não depende de `window_seconds` nem dos valores antigos de `link_count`.
Um ou dois links não autorizados são apenas apagados, sem mensagem privada, timeout ou retirada de cargos, mesmo que haja histórico de outras infrações. Links isolados não entram na progressão das demais infrações leves. Ao atingir três, o timeout usa `second_minutes` (5 minutos por padrão), sem retirar cargos pelo simples spam de links. Filtros de conteúdo grave e abuso real de menções continuam independentes.
Não depende de repetir o mesmo endereço. Domínios liberados e exceções de links
continuam sujeitos a esse limite. Uma URL e o embed do mesmo GIF contam uma vez.
Ao atingir o limite, a limpeza inclui as mensagens com links/GIFs daquela janela após a tentativa de timeout. Edições do mesmo ID
atualizam a contagem sem adicionar outra mensagem, incluindo embeds e anexos
que aparecem após o envio. `/seguranca teste area:mensagens` continua aceitando apenas texto;
metadados de GIFs são verificados no fluxo real de mensagens.

## Detecção, contexto e privacidade

Filtros locais identificam padrões de credenciais, divulgação de dados pessoais,
ofensas graves e discriminação explícitas, conteúdo sexual explícito dirigido,
exploração de menores, solicitação de gore, comércio de contas Discord,
comércio Roblox explicitamente não autorizado, golpes e ameaças explicitamente
fora do jogo. São padrões conservadores, não uma compreensão universal de linguagem.
As regras locais usam uma visualização normalizada dos sinais de compra/venda,
plataformas, gore, golpes, conteúdo sexual, proteção de menores, ameaças,
credenciais e dados pessoais. Aceitam leetspeak, espaços/pontuação entre letras,
invisíveis e caracteres semelhantes conhecidos. Nos termos de quatro letras ou
mais, aceitam uma letra extra ou duas letras adjacentes invertidas quando há
um único termo de destino possível. Exemplos: `conmta`, `gorre`, `nudess`,
`sennha` e `matarr`. As combinações de contexto e gravidade continuam sendo
exigidas. Negações reconhecidas são desconsideradas e denúncias/citações
reconhecidas continuam indo para revisão.

Frases personalizadas com pelo menos duas palavras também recebem essa
tolerância a erros. Palavras personalizadas isoladas continuam exigindo
correspondência exata após a normalização existente, evitando ampliar bloqueios
por aproximação. A tolerância não remove letras nem substitui arbitrariamente
letras diferentes; números equivalentes continuam cobertos pelo leetspeak.
O texto original não é alterado, e os mesmos sinais sensíveis disfarçados
bloqueiam o envio à IA e a reprodução de evidências nos logs. Domínios e convites
autorizados não recebem comparação aproximada. Não há garantia de reconhecer
toda reescrita, sinônimo, omissão ou erro de digitação.

As palavras configuradas aceitam leetspeak, espaços, pontuação, caracteres invisíveis,
acentos e um conjunto de caracteres Unicode visualmente semelhantes. São exigidos
limites de palavra para evitar correspondências parciais em palavras legítimas.
Links detectam Markdown mascarado, domínios sem protocolo, pontos disfarçados,
invisíveis, esquemas e IPs comuns. Domínios Unicode são comparados por IDNA;
um domínio visualmente semelhante não herda a autorização do domínio legítimo.
Novas mensagens e edições, inclusive fora do cache, são verificadas.

Denúncias e citações que coincidam com padrões locais sensíveis geram somente
registro para revisão, sem punição. Palavras explicitamente proibidas pela
administração e exposição de segredos continuam sujeitas aos filtros locais.
Ameaças comuns de roleplay e discussões legítimas não bastam para punição.

Com `ai_enabled: true`, somente textos com sinais de suspeita e aprovados pelo
filtro de privacidade são enviados ao classificador Groq existente. Não são
incluídos IDs, nomes de usuário, histórico do canal ou anexos. Credenciais, sinais
de dados pessoais e de material ilegal impedem o envio; o mesmo bloqueio foi
adicionado à conversa comum da IA, incluindo contexto, respostas citadas,
histórico e prompt de conhecimento. Fatos de conhecimento considerados sensíveis
são omitidos do prompt, permanecendo no armazenamento local. Exceções do SDK
não são reproduzidas nos logs.

A IA retorna somente categoria e confiança. Resultados de ofensas, assédio e
discriminação não são aceitos pelo classificador de IA.
Esses assuntos, isoladamente, também não acionam consultas à IA; os filtros
locais e as palavras configuradas continuam funcionando.
Categorias desconhecidas, resultados
inválidos, confiança inferior a 95%, dúvida contextual e falhas não produzem punição
pela IA. No máximo uma solicitação a cada cinco segundos globalmente, timeout de
oito segundos e pausa de 30 segundos após falha. Os filtros locais continuam
operando com a IA desabilitada, sem chave ou indisponível. Não há banimento automático.

Nenhum filtro garante reconhecer toda linguagem, dado sensível, imagem ou novo
tipo de burla. O conteúdo de anexos, áudio, imagens e destinos de links não é
analisado; a identificação de GIFs usa somente os metadados fornecidos pelo Discord.
Sem IA, a cobertura contextual se limita às regras e à lista administrativa;
mesmo com IA, textos inconclusivos exigem revisão humana. Comece em observação.

## Punições, logs e reversão

Exceto links, a primeira infração leve gera exclusão e advertência por mensagem privada. Segunda:
exclusão e timeout de cinco minutos. Terceira e posteriores: trinta minutos.
Para spam confirmado, a contenção tem prioridade: tentativa de retirar os cargos
sensíveis, seguida de tentativa de timeout já na primeira rajada (`second_minutes`,
cinco minutos por padrão), e só então exclusão das mensagens. Na terceira infração
leve e posteriores, o timeout usa `third_minutes`. A advertência inicial continua
valendo para as demais infrações leves.
Graves e críticas confirmadas pulam a progressão e usam contenção temporária.
Críticas recebem destaque de **REVISÃO PRIORITÁRIA** no canal privado.
Falhas de exclusão, mensagem privada e timeout aparecem separadamente no resultado.
Timeouts existentes mais longos são preservados.

Nos demais tipos de spam, o bot também tenta retirar todos os cargos
do autor com Administrador, Gerenciar cargos/servidor/canais/webhooks, Banir membros,
Expulsar membros, Moderar membros ou Mencionar everyone. Administradores e exceções
de links continuam sujeitos à retirada. Somente o dono do servidor e os IDs de
`SECURITY_OWNER_IDS` ficam isentos da retirada de cargos.

Todo relatório de detecção e exclusão vai para **Mensagens e filtros**, mesmo quando houve timeout. Quando existe punição, tentativa de timeout ou contenção de poderes, **Punições** recebe um registro separado, com o mesmo número de ocorrência e os resultados da medida. O conteúdo da mensagem não é duplicado no registro de punição. Uma falha na entrega do relatório não impede a tentativa de entregar a punição no outro canal.

A contenção funciona somente com o módulo ativo e fora do modo de observação.
Aplica-se aos limites configurados de flood, repetição, links, menções, emojis e
caracteres repetidos. Links bloqueados e palavras personalizadas não impedem a
contagem de spam. Infrações graves simultâneas preservam sua gravidade e também
podem acionar a contenção por spam.

O bot consulta membro e cargos atuais, remove os cargos elegíveis individualmente
e preserva cargos comuns. Não é possível retirar `@everyone`, cargos de integração
ou cargos no mesmo nível/acima do cargo do bot. Essas limitações e falhas parciais
aparecem no embed, junto dos IDs dos cargos removidos. Não há tentativa de ignorar
a hierarquia imposta pelo Discord.

As tentativas e resultados são auditados em `security_logs`, vinculados ao número
da ocorrência AutoMod, sem nova migration. Se a gravação da intenção falhar, nenhuma
retirada é iniciada. As mudanças feitas pelo próprio bot são reconhecidas como
internas pelo Módulo 01. A reversão em `/seguranca historico origem:mensagens` continua anulando a infração
e restaurando o timeout correspondente; **cargos sensíveis retirados exigem revisão
e devolução manual por um proprietário**, para evitar restaurar privilégios de ataque.

O PostgreSQL é a fonte do histórico e da progressão. Observações e ocorrências
anuladas não contam na progressão. Há um registro único por servidor/mensagem,
inclusive entre envio e edições. Uma ocorrência existente não é punida novamente,
mesmo se foi registrada anteriormente em observação. Em falha de persistência,
não se inicia uma punição nova. Uma interrupção entre gravação e chamada ao Discord
pode deixar resultado pendente; revise manualmente, sem repetição automática.

Rajadas de spam em modo ativo são agrupadas em uma ocorrência por membro enquanto
continuam dentro de `window_seconds` da última detecção. As mensagens seguintes
continuam sendo apagadas sem repetir advertência, retirada de cargos, consulta de
histórico e log para cada mensagem. Uma nova rajada após esse intervalo avança a
progressão. Infrações graves adicionais continuam tendo ocorrências próprias.

Quando flood é confirmado, a limpeza inclui as mensagens desse membro que compõem
a janela da detecção, mesmo em mais de um canal. Em repetição, inclui apenas as
mensagens iguais; em excesso de emojis/menções/links/caracteres, inclui a mensagem
que disparou a regra. Mensagens de outros membros não entram na limpeza.
Assim, atingir o limite pode apagar também as primeiras mensagens da rajada,
que isoladamente ainda estavam abaixo do limite.

Os logs contêm IDs e referências ao usuário/canal, categoria, motivo padronizado,
ação, resultado da exclusão, horário, origem e número da ocorrência. O embed também
mostra o texto enviado e seus links em um bloco de texto, limitado a 900 caracteres,
com indicação de truncamento. Menções e delimitadores de formatação são neutralizados.
Credenciais, dados pessoais e conteúdos identificados como sensíveis são ocultados
por inteiro, inclusive quando a categoria principal foi link ou spam. Categorias de
proteção de menores, gore, conteúdo sexual e ocorrências críticas não exibem o texto.
O filtro é conservador e pode ocultar mensagens legítimas. URLs são verificadas
também após decodificação percentual para evitar expor segredos codificados.
Não são reenviados anexos, imagens ou prévias externas; nenhum link é acessado.
O conteúdo exibido fica somente no registro privado do Discord, sem coluna nova
no PostgreSQL. Registros antigos não são preenchidos retroativamente.
Se o canal perder a privacidade ou permissões, o envio é suspenso e há aviso técnico
no console; a ocorrência permanece no banco. Revise os cargos que acessam o canal.

Em `/seguranca historico origem:mensagens`, selecione uma ocorrência para anulá-la. Para uma ocorrência
antiga, informe seu `incident_id`. A anulação registra administrador e horário,
exclui a infração da progressão e restaura o timeout anterior somente quando o
timeout atual ainda corresponde ao aplicado naquela ocorrência. Alterações
independentes de outros moderadores são preservadas. Mensagens excluídas não
podem ser restauradas. O histórico é mantido para auditoria; `history_days`
controla a progressão, não exclui registros antigos.

## Banco e eficiência

A migration cria apenas `automod_settings` (uma configuração JSONB por servidor,
incluindo listas) e `automod_incidents` (histórico sem conteúdo). Inclui índice
para histórico, unicidade contra duplicação e RLS sem acesso de `anon`/`authenticated`.
A conexão PostgreSQL existente deve usar o proprietário ou uma conta de backend
com privilégios nas tabelas e sequência. Não use a chave pública do Supabase.

Configurações ficam em cache por até 60 segundos, invalidadas nas edições pelo bot,
limitado a 1000 servidores. Mensagens normais não fazem consultas de infração.
Contadores usam até 10000 membros e 100 assinaturas de 16 bytes por membro,
sem guardar os textos usados na comparação. Há quatro workers de análise, quatro
de punição/logs e dois de limpeza, com filas e locks separados. A entrada comporta
2000 eventos e a fila de punições, 500 ocorrências. Uma rajada já confirmada tem
seus IDs coletados diretamente na entrada, sem repetir consultas ou punições.
Os IDs ficam aguardando a tentativa de retirada dos cargos e de timeout; depois,
a limpeza é liberada e as mensagens seguintes entram diretamente nessa etapa.
Falhas nessas tentativas não impedem a limpeza. A limpeza agrupa até 100 IDs por chamada, com breve janela de
150 ms para juntar mensagens, deduplicação e cache limitado de resultados.
São mantidas no máximo 10000 exclusões pendentes, somando IDs aguardando contenção
e IDs na fila de limpeza, e 20000 resultados recentes.

Erros temporários de exclusão são tentados até três vezes, com espera progressiva,
além do controle de rate limits do discord.py. Se a exclusão em lote falhar, há
tentativa individual quando apropriado; mensagens com 14 dias ou mais usam
exclusão individual. Mensagens já apagadas contam como exclusão concluída.
Erros de permissão e limpeza parcial são registrados no console. Em sobrecarga
além da capacidade, eventos excedentes podem ser descartados com aviso limitado
a um a cada 30 segundos, sem criar backlog ilimitado. Não há tarefas por mensagem.
Permissões, indisponibilidade e limites do Discord impedem garantir 100% de
exclusão. A limpeza não depende de respostas da IA ou do envio de logs; ela aguarda
as tentativas de contenção e timeout antes de começar.

## Testes

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -q
```

Os testes usam dados fictícios, clientes e banco simulados. Cobrem filtros,
privacidade, exceções, progressão, observação, edições, duplicação, autorização,
reversão, indisponibilidade da IA e regressão do Módulo 01. Não acessam Discord,
Groq ou o banco de produção. A migration e as permissões reais precisam ser
validadas no ambiente de homologação antes da ativação com punições.

Validação atual: **282 testes aprovados** no projeto. A verificação
`git diff --check` também passou. Os testes adicionais
simulam rajadas de até 3000 mensagens coletadas durante contenção bloqueada e
apagadas após liberar as tentativas de contenção/timeout, limpeza
entre canais, mensagens de outros membros, repetição, modo de observação,
falhas temporárias, fallback individual e limites de memória.

## Arquivos da entrega

- `automod/__init__.py`, `automod/rules.py`, `automod/repository.py`,
  `automod/classifier.py`, `automod/service.py`: filtros, configuração, persistência,
  classificador, progressão, logs e reversão.
- `cogs/automod.py`: comandos, painéis e captura de mensagens/edições.
- `automod/cleanup.py`: limpeza em lote, deduplicação e retentativas.
- `automod/matching.py`: vocabulários em cache para normalização e tolerância limitada a erros de digitação.
- `automod/media.py`: identificação de GIFs por metadados, sem tratar stickers nativos como links.
- `security/presentation.py`: identificação da contenção por spam no histórico de segurança.
- `main.py`: carregamento do módulo e funcionamento sem chave da IA.
- `ai/groq_client.py`, `ai/persona.py`, `cogs/ia.py`: proteção de conteúdo sensível
  no envio ao serviço externo e no prompt de conhecimento.
- `migrations/004_automod.sql`: duas tabelas, índice, unicidade e RLS.
- `tests/test_automod.py`, `tests/test_automod_cleanup.py`, `tests/test_automod_media.py`: testes novos de mensagens, limpeza e mídias.
- `docs/AUTOMOD.md`, `README.md`, `docs/PROTECAO.md`: instruções atualizadas.
