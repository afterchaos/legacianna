# Níveis e XP

O módulo `cogs.levels` usa o PostgreSQL existente, discord.py e Pillow. Não há dependências Python novas. As fontes Montserrat em `assets/fonts` são reutilizadas.

## Ativação

1. Execute `migrations/012_levels.sql` no banco depois das migrations anteriores. Ela cria apenas as tabelas e índices do módulo; não altera os dados existentes.
2. Salve o **PNG base original, sem os dados do exemplo**, em `assets/rank-base.png`. A imagem mostrada na conversa não está disponível como arquivo no workspace. O bot não recria nem substitui a arte. `/rank` informa a ausência do arquivo enquanto ele não for fornecido.
3. Reinicie o bot e sincronize os comandos pelo procedimento já usado no servidor.
4. Use `/xp configurar` e salve `{"enabled": true}`. O módulo começa desativado. Com a migration ausente, somente este módulo fica indisponível.

O bot precisa de acesso às mensagens e aos estados de voz, do intent de membros já existente, de Enviar mensagens e Anexar arquivos para os cards, e de Gerenciar cargos para as recompensas. Cargos de recompensa precisam ser comuns e inferiores ao cargo do bot. Cargos administrativos ou sensíveis são recusados.

## Comandos

- `/rank [membro]`: avatar, nome, cargo mais alto do membro, nível, posição, XP do nível atual, XP necessário para completá-lo, barra e porcentagem. Sem cargo além de @everyone, exibe `LEGACY • MEMBRO`.
- `/ranking`: ranking por XP total, sempre como PNG sobre `assets/leaderboard-base.png`, com dez membros por página, avatar, nome, nível, XP e a posição de quem abriu no rodapé. Empates usam o ID do membro para manter a ordenação estável; somente quem abriu pode navegar. Os botões substituem a imagem na mesma mensagem. Nas páginas seguintes, a posição global aparece antes do nome, preservando os números de linha da arte.
- `/xp adicionar`, `/xp remover`, `/xp definir`, `/xp resetar`: operações administrativas atômicas, identificadas pela interação para impedir repetição.
- `/xp configurar`: modal JSON com alterações parciais. Apenas administradores e IDs de `IDS_AUTORIZADOS`, seguindo `utils/permissoes.py`, podem administrar XP.

Remover XP nunca deixa o saldo negativo. Definir altera apenas o saldo total; os contadores das fontes continuam históricos. Resetar zera saldo, nível, contadores, cooldown e histórico de recompensas recebidas; não retira cargos já concedidos no Discord.

## Configuração

Valores padrão em `levels/rules.py`, configurações de cada servidor em `xp_settings`:

```json
{
  "enabled": false,
  "message_min": 15,
  "message_max": 25,
  "cooldown": 60,
  "voice_xp": 10,
  "ignored_channels": [],
  "ignored_categories": [],
  "ignored_roles": [],
  "multipliers": {},
  "rewards": {},
  "notification_channel_id": null,
  "level_message": "Parabéns, {member}! Você alcançou o nível **{level}**! 🎉",
  "curve_base": 100,
  "curve_linear": 50,
  "curve_quadratic": 5
}
```

IDs de canais, categorias e cargos nas listas são números. `multipliers` relaciona o ID do cargo como chave ao fator, por exemplo `{"123456789012345678": 1.5}`. O maior fator dos cargos aplicáveis é usado uma única vez, sem somá-los. Também são aceitos fatores menores que 1. `rewards` relaciona o nível ao ID do cargo, por exemplo `{"5": 123456789012345678}`. Os objetos enviados substituem esse campo inteiro; as demais configurações permanecem intactas. Multiplicadores aceitam fatores maiores que zero e até 10. O cooldown pode aumentar, mas não ficar abaixo de 60 segundos.

A mensagem aceita somente `{member}`, `{level}` e `{guild}`. Menções de cargos e `@everyone` ficam desativadas. Sem canal de notificações, mensagens usam o canal de origem e chamadas usam o canal de sistema, quando disponível.

O custo de passar do nível `L` para o seguinte é `curve_base + curve_linear × L + curve_quadratic × L²`. O padrão é `100 + 50L + 5L²`. O XP total é cumulativo, o excedente é preservado e não há limite de nível imposto pela aplicação. Alterar a curva recalcula os níveis armazenados sem alterar o XP total; não envia notificações em massa nem remove cargos antigos.

## Mensagens, voz e integridade

Mensagens textuais humanas passam por uma espera de dez segundos para a moderação. O bot confere se a mensagem ainda existe e não mudou antes de conceder XP. Bots, webhooks, comandos por prefixo, conteúdo vazio, membros em timeout e os canais/cargos ignorados não recebem XP. Textos são normalizados e repetições dos últimos dez minutos são ignoradas. O cooldown persiste no banco e a duplicação do mesmo evento nunca concede XP novamente. Mensagens compostas apenas de anexos ou stickers não rendem XP.

Detecções confirmadas do AutoMod e da moderação de mídia bloqueiam ou revertem a recompensa. Spam também revoga o XP das mensagens anteriores que compõem a rajada. Exclusões simples ou em lote revertem o ganho uma única vez, inclusive quando a exclusão chega antes da concessão. Incidentes já persistidos também bloqueiam a concessão. Logs de falhas ficam em `legacianna.levels`.

Voz exige pelo menos dois humanos elegíveis no mesmo canal. Bots, membros em timeout, ensurdecidos, ouvintes suprimidos de palco, canais AFK, canais ignorados e canais sem acesso/conexão não qualificam. O módulo contabiliza intervalos com relógio monotônico, liquidados em mudanças de estado e a cada quinze segundos. Segundos válidos persistem no banco; cada minuto completo concede o XP configurado, com o multiplicador do intervalo em que o minuto foi completado. Frações de minuto persistidas podem ser completadas em outra chamada. Entrar e sair não cria segundos adicionais.

Cada intervalo tem ID único e é aplicado atomicamente. Ao perder a conexão, o estado em memória é descartado; ao reconectar ou reiniciar, a contagem parte do momento atual, sem recompensas retroativas por tempo desconectado. Um intervalo ainda não persistido pode ser perdido em encerramento abrupto. A contagem limita lacunas de execução a sessenta segundos por liquidação e não tenta recuperar intervalos com resultado incerto.

As tabelas `xp_members`, `xp_events` e `xp_rewards` guardam os saldos, contadores, deduplicação, ajustes e cargos recebidos. As operações de XP retornam a progressão resultante em uma única estrutura, que poderá servir de ponto de integração futuro; coins, missões e conquistas não foram implementados.

## Card

`levels/card_config.py` centraliza template, fontes, dimensões de referência, coordenadas, tamanhos, alinhamentos e cores, com base nas imagens de 1600 × 560 fornecidas. O renderizador mantém as dimensões do PNG carregado, usa máscara circular de alta resolução no avatar e reduz ou trunca textos extensos. Apenas os campos reservados recebem desenho. A renderização ocorre em uma thread, com no máximo dois cards simultâneos, e o PNG é produzido em memória.

As coordenadas precisam ser conferidas sobre o PNG original assim que o arquivo for disponibilizado. Nenhuma arte substituta foi gerada.

A leaderboard usa a arte original separada em `assets/leaderboard-base.png`. Salve o PNG fornecido nesse caminho; o bot informa a ausência do template sem substituir a imagem por um ranking textual. `levels/leaderboard_config.py` centraliza suas coordenadas e tamanhos. O renderizador reutiliza as fontes, o ajuste de texto e a máscara de avatar do card individual, mantém as dimensões originais e também gera o PNG em memória, fora do loop assíncrono.

## Testes

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p 'test_levels.py'
$env:XP_TEST_DSN = 'postgresql://usuario@127.0.0.1:55439/banco_de_teste'
.\.venv\Scripts\python.exe -m unittest discover -s tests -p 'test_levels_postgres.py'
```

Os testes PostgreSQL exigem um banco **local de teste** com permissão de criar schemas e os papéis `anon` e `authenticated`, usados pelas migrations existentes. Cada teste aplica as migrations em um schema aleatório próprio e o remove ao terminar. Nunca configure `XP_TEST_DSN` com o banco de produção.
