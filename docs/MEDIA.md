# Legacy Security — módulo 03: mídias

O módulo inicia **desativado**, em **observação**, sem IA e com envio de mídias negado até configurar as permissões. Não há deploy, contratação nem chamada de API durante a instalação ou os testes.

## Instalação e ativação

1. Aplique `migrations/010_media_moderation.sql` no SQL Editor do Supabase, depois das migrations existentes (a 004 fornece o histórico de punições). SQL aditivo, com RLS e acesso público revogado. Utilize a conexão PostgreSQL do bot existente, não as chaves públicas do Supabase.
2. Configure no ambiente do bot:

   ```dotenv
   OPENAI_API_KEY=...
   MEDIA_MODERATION_MODEL=omni-moderation-latest
   # OCR local: ativo por padrão; não requer API ou worker.
   MEDIA_LOCAL_OCR_ENABLED=true
   MEDIA_OCR_LANG=por+eng
   # Worker opcional: necessário para vídeo e QR:
   MEDIA_WORKER_URL=https://seu-worker.example/analyze
   MEDIA_WORKER_TOKEN=um-segredo-longo
   ```

3. Reinicie o bot. `/media config`: configure `log_channel_id` como canal privado, mantenha `observe: true` e habilite `ai_enabled` quando a chave estiver disponível.
4. `/media permissions`: configure quem pode enviar cada tipo. `/media filters`: escolha categorias e extensões. `/media limits`: ajuste os limites.
5. Use `/media test` apenas com arquivos benignos; depois `/media enable`. Confira os registros antes de desativar a observação no painel.

Os comandos são restritos ao dono do servidor e aos proprietários configurados do Security, usando a identidade do módulo 01. Permissões de envio podem reutilizar `trusted_users.trust_level`; confiança não dispensa análise. A imunidade de punições dos proprietários já existente é preservada: suas mídias são analisadas e registradas em observação.

O bot precisa de Message Content Intent e Server Members Intent (já solicitados em `main.py`), acesso aos canais monitorados, Ler histórico de mensagens para edições, Gerenciar mensagens, Moderar membros e acesso de leitura/envio/embeds no canal privado de registros. A posição do bot deve permitir moderar o membro. A opção nativa de permissões também exige Gerenciar permissões/Gerenciar cargos.

Os registros de mídia, incluindo alertas de fila, usam exclusivamente `log_channel_id` de `/media config`, independentemente do canal de palavras proibidas da central de segurança. O log identifica o remetente por menção, nome de usuário e ID, além do canal e ID da mensagem, sem reproduzir a mídia. As menções não geram notificações. Se o destino estiver inválido ou deixar de ser privado, não há redirecionamento para outro canal.

Mensagens com ocorrência de mídia que não forem excluídas recebem a reação 🔎, inclusive em observação ou quando há suspeita para revisão. Imagens sem infração detectada não geram ocorrência, log nem reação apenas pela cobertura parcial do modelo. A marca não confirma infração. O bot precisa de Adicionar reações e Ler histórico de mensagens. Se não puder reagir, o registro privado continua sendo enviado normalmente.

O campo Mensagem do log inclui **Ir para a mensagem** quando ela não foi excluída, permitindo abrir a publicação original no Discord. Não é um link direto ao arquivo. Para ocorrências de proteção de menores, somente o ID é exibido, sem link para o material suspeito.

## Comandos

| Comando | Uso |
| --- | --- |
| `/media config` | Painel com menu de seções, botão de edição por JSON e alternância de observação |
| `/media enable`, `/media disable` | Ativar ou desativar o módulo |
| `/media permissions` | Regras de envio por tipo; `channel` + `native_block:true` nega anexos e embeds de @everyone no canal |
| `/media filters` | Categorias bloqueadas, limiar e listas de extensões |
| `/media exceptions` | Domínios de download autorizados; `file_hash` invalida um SHA-256 no cache |
| `/media limits` | Tamanho, resolução, duração e número de quadros |
| `/media history member:...` | Últimas dez ocorrências de mídia; `incident_id` + `revert:true` anula a ocorrência e restaura o timeout correspondente quando possível |
| `/media stats` | Requisições reservadas hoje em UTC, ocorrências e fila |
| `/media test file:...` | Analisa sem punir, excluir ou criar infração; pode preencher o cache e consumir a cota de IA |

Cada tipo (`image`, `gif`, `video`, `file`, `sticker`, `embed`) tem uma regra independente:

```json
{
  "permissions": {
    "image": {"allow": true, "users": [], "roles": [123456789012345678], "channels": [], "categories": [], "trust_level": 2}
  }
}
```

`allow:true` permite somente os usuários/cargos/canais/categorias selecionados **ou** membros que alcancem a confiança indicada. `trust_level:0` desliga a autorização por confiança. `allow:false` permite todos, exceto as seleções. Para permitir imagens a todos, use `allow:false` com listas vazias e confiança zero. A autorização do formato real também é verificada: renomear um vídeo para PNG não concede permissão de imagem. Embeds e figurinhas precisam de sua autorização própria e da autorização do formato visual real.

As listas de `domains` autorizam downloads HTTPS diretos do domínio e subdomínios, além dos CDNs oficiais do Discord. Não são exceções de conteúdo. Páginas HTML de provedores como Tenor não são raspadas: mídias de embeds precisam ter URL direta acessível. Links diretos reconhecidos de imagem/vídeo também são analisados. Os filtros de links do módulo 02 continuam independentes; configure suas exceções se necessário. Os destinos encontrados por OCR/QR são avaliados com as listas de links do módulo 02, sem navegar até eles.

`native_block:false` remove os dois overwrites de @everyone (anexos e embeds), retornando à herança. Essa opção explícita não restaura um valor anterior; confira a configuração do canal antes de usá-la. Cargos com overwrites próprios e administradores podem prevalecer sobre @everyone. Restrições por tipo são aplicadas pelo bot após o envio.

## Análise, medidas e limites

O bot usa assinatura real do arquivo, SHA-256 e Pillow com limites de resolução, quantidade de quadros e pixels cumulativos. Arquivos executáveis comuns são recusados por assinatura mesmo quando renomeados; scripts são bloqueados por extensão. Não há execução de anexos, extração de arquivos compactados nem antivírus completo. Formatos desconhecidos/corrompidos ficam não verificáveis. Dados binários são temporários em memória no bot.

Imagens, GIFs/APNG/WebP animados, figurinhas raster, anexos e imagens/vídeos de embeds são processados. Figurinhas Lottie e formatos sem decodificador ficam não verificáveis. GIFs são amostrados ao longo da duração, incluindo o fim; quadros idênticos consecutivos não geram chamadas repetidas. GIFs acima de 300 quadros ou 60 milhões de pixels cumulativos não são decodificados. Vídeos e QR exigem o worker externo; somente OCR por Tesseract é habilitado localmente na Discloud. A aprovação de amostras nunca significa que todo o vídeo/GIF está seguro.

Padrões: 8 MiB/arquivo, 12 milhões de pixels, 60 segundos, até 6 quadros, fila de 50 mensagens, um processamento por vez, timeout de download de 15s, worker de 25s e IA de 10s por quadro. A análise total de uma mensagem tem prazo de 120s. Excesso de fila gera aviso técnico e alerta privado, limitado a um a cada 30 segundos; falhas de processamento geram aviso técnico com IDs, sem declarar segurança. A mensagem pode permanecer e exige revisão. URLs internas, credenciais em URLs, HTTP, redirecionamentos e respostas comprimidas são recusados. DNS é validado e a conexão usa os endereços públicos verificados.

Permissão negada ou arquivo proibido: exclusão e aviso; reincidência pode aplicar timeout (padrões: 5 e 30 minutos). Classificação sexual/gráfica acima do limiar configurado (padrão 0,98) pode excluir e aplicar timeout de 30 minutos. Os valores são definidos em código/configuração; o modelo não escolhe medidas. Infrações confirmadas pelos filtros locais no texto do OCR seguem as medidas da categoria, incluindo exclusão; links proibidos encontrados no OCR/QR são excluídos sem timeout. Denúncias/citações que o filtro considera contextuais, resultados visuais intermediários e automutilação continuam para revisão. Observação e imunidades existentes são preservadas. Não há banimento automático. Falhas de hierarquia/Discord são registradas; o bot não tenta contorná-las.

`unverified:"review"` mantém o conteúdo e registra a necessidade de revisão. `unverified:"delete"` permite excluir conteúdo não verificável/sinalizado para proteção de menores, **sem timeout nem escalada por esse resultado**. Um resultado válido sem alertas visuais tem categoria `partial`: continua exigindo revisão da cobertura restante, mas não é excluído pela política de falhas. Observação impede qualquer exclusão e punição. A reversão reutiliza a proteção existente para preservar timeouts independentes; mensagens excluídas não podem ser recuperadas.

As ocorrências e ações usam `automod_incidents`; `media_incidents` guarda tipo/hash/classificação, sem arquivo nem OCR. A chave de mensagem compartilhada evita duas punições pelos módulos 02 e 03. Uma ocorrência de mídia apenas observada pode ser atualizada para aplicação depois de uma edição; ocorrências anuladas não são reabertas automaticamente. Quando outro módulo já tomou uma medida para a mensagem, este módulo não aplica uma segunda medida.

O cache é isolado por servidor, hash, modelo configurado e versão da política (limiar, categorias, limites de amostragem, worker e filtros textuais). Guarda classificação estruturada, modelo retornado, data e expiração; não guarda bytes, textos extraídos, destinos de QR nem links das mídias. O TTL padrão é 7 dias. Falhas e suspeitas de proteção de menores não são cacheadas. Resultados parciais válidos são reutilizáveis, sempre com necessidade de revisão. Com o alias `latest`, mudanças do provedor podem anteceder a expiração: invalide o cache ou configure um snapshot disponível ao recalibrar a política. Para manutenção, remova periodicamente linhas expiradas de `media_cache` usando `expires_at < now()`.

## IA e consumo

Integração via aiohttp com `POST https://api.openai.com/v1/moderations`, usando **`omni-moderation-latest`** (o nome `mni-moderation-latest` não é utilizado). A integração Groq existente é textual e permanece nos módulos anteriores. A classe `OpenAIModeration` é injetável no serviço para outro provedor visual, preservando o contrato `Result`.

Segundo a [documentação da OpenAI](https://developers.openai.com/api/docs/guides/moderation), o endpoint é gratuito e aceita imagens para categorias sexuais, violência gráfica e automutilação. Violência genérica/armas não desencadeiam punições, reduzindo falsos positivos com Roblox e roleplay. O modelo não recebe prompts/instruções das imagens. Pontuações são sinais e exigem calibração; o classificador não distingue com garantia cenas reais, jogos ou contextos educativos.

O modelo **não cobre sozinho** ódio visual/símbolos extremistas, assédio visual, golpes, dados pessoais ou maus-tratos como categoria específica. OCR reutiliza os filtros existentes para sinais textuais dessas situações, mas não substitui um classificador visual especializado. Ausência de alertas mantém a classificação técnica **cobertura parcial** no cache, sem atestar segurança integral, mas não gera ocorrência ou marcação para o usuário. Essas categorias permanecem configuráveis para provedores compatíveis futuros; não são apresentadas como detectores visuais já disponíveis no modelo escolhido.

Cada quadro único exige até uma requisição. Exemplo: 100 imagens e 20 GIFs com 6 quadros = até 220 requisições antes do cache. Padrões: 20 requisições/minuto globais por processo e 500/dia por servidor, com reserva atômica no PostgreSQL; falhas também consomem a reserva para impedir tentativas ilimitadas. A capacidade por minuto admite pequenas rajadas, sem fila ilimitada de requisições. Limites atingidos ou falhas do provedor produzem resultado não verificável. O worker externo tem custos próprios da hospedagem; nenhum serviço é contratado automaticamente.

## OCR local na Discloud Gold

O OCR de imagens e dos quadros já amostrados de GIFs roda no próprio bot, sem API paga, worker HTTP ou nova dependência Python. O `discloud.config` inclui `APT=tesseract`. Reenvie/reimplante o aplicativo na Discloud para instalar esse pacote; apenas reiniciar uma instalação antiga pode não instalar a nova dependência.

`MEDIA_LOCAL_OCR_ENABLED` é `true` por padrão. `MEDIA_OCR_LANG` prefere `por+eng`: o bot consulta os idiomas disponíveis e usa os solicitados que estiverem instalados, recorrendo a `eng` se necessário. O pacote APT pode não incluir português; não há download automático de idiomas. O OCR em inglês também lê palavras em letras latinas, mas a acurácia com acentos pode variar.

Cada subprocesso usa uma thread (`OMP_THREAD_LIMIT=1`), recebe somente um quadro por vez pela entrada padrão e tem timeout de 5 segundos. A extração completa tem prazo de 20 segundos e limite de 12 mil caracteres, com até 12 quadros já reduzidos a 1280×1280 pelo pipeline. Não há shell nem gravação permanente de arquivos. Timeout, cancelamento ou excesso de saída encerram e aguardam o subprocesso. Falhas do OCR aplicam espera de 60 segundos antes de nova tentativa; não são cacheadas como resultado sem alerta e não impedem a classificação visual de confirmar uma infração.

Com `MEDIA_WORKER_URL` configurado, o worker externo continua tendo prioridade. Para usar só o OCR local, deixe essa variável vazia. QR Codes e vídeos continuam dependendo do worker externo, sem instalar OpenCV ou ffmpeg no bot. O módulo segue desativado por padrão e mantém observação, permissões, punições e imunidades existentes.

Depois da implantação, `/media test` com uma imagem benigna contendo `vendo conta discord dm!!` deve retornar `accounts`; o teste não exclui nem pune. Para aplicação nas mensagens, habilite o módulo e desative observação conforme as instruções acima.

Se o OCR falhar, o resultado distingue executável ausente, idioma indisponível, falta de permissão, timeout e código de saída do Tesseract, sem exibir a imagem ou a saída de erro do processo. A espera de 60 segundos preserva o motivo original. No console da hospedagem, `tesseract --version` verifica a instalação e `tesseract --list-langs` informa os idiomas disponíveis. Se o comando não existir, reimplante o aplicativo com `APT=tesseract` no arquivo enviado; não basta alterar o arquivo local ou reiniciar o processo antigo.

## Worker externo opcional

O código está em `scripts/media_worker.py`. Em máquina/container separado, instale as dependências normais do projeto, `scripts/media_worker_requirements.txt`, **ffmpeg/ffprobe** e **Tesseract** com idiomas `por` e `eng`. Execute a partir da raiz do projeto:

```sh
export MEDIA_WORKER_TOKEN='um-segredo-longo'
python -m scripts.media_worker
```

Exponha `/analyze` por proxy HTTPS autenticado pelo token, com limite de corpo de 20 MiB, sem logs de corpos. O processo escuta somente `127.0.0.1:8080`; configure `MEDIA_WORKER_PORT` e `MEDIA_OCR_LANG` se necessário. Execute isolado, sem privilégios, sem acesso a serviços internos/credenciais do bot, com limites de memória/CPU e área temporária restrita. O worker não precisa das credenciais Discord, PostgreSQL ou OpenAI. Atualize regularmente os decodificadores de mídia do host.

O worker aceita somente bytes de mídia, não URLs. Usa ffprobe para duração/resolução e ffmpeg para quadros distribuídos; Tesseract extrai texto e OpenCV decodifica QR, sem seguir seus destinos. Comandos são executados com argumentos fixos, sem shell; subprocessos têm timeout/limite de saída e são encerrados na falha. Vídeos são temporários em diretório removido ao terminar, inclusive após erros. Há somente uma requisição ativa; novas requisições recebem 503. A resposta traz quadros JPEG em base64, texto, destinos de QR e indicadores de conclusão; a resposta é validada pelo bot. Não existe armazenamento permanente de mídias.

### Opção gratuita para testes: Render

O repositório inclui `scripts/media_worker.Dockerfile`, que instala Tesseract (português/inglês), OpenCV e ffmpeg. Ele copia somente os diretórios de código necessários, sem copiar o `.env` da raiz, e executa o worker sem privilégios de root.

1. Envie as alterações para seu repositório GitHub.
2. No Render, crie **New → Web Service**, conecte o repositório e escolha **Docker**.
3. Deixe **Root Directory** vazio e informe **Dockerfile Path**: `scripts/media_worker.Dockerfile`.
4. Escolha a instância **Free**, desative o deploy automático se quiser publicar apenas manualmente, e cadastre `MEDIA_WORKER_TOKEN` como variável secreta com um valor longo e aleatório. Não coloque as chaves do bot/OpenAI/banco neste serviço.
5. Publique manualmente. Use a URL HTTPS gerada pelo Render acrescida de `/analyze` como `MEDIA_WORKER_URL` no ambiente do bot. Configure o mesmo `MEDIA_WORKER_TOKEN` nos dois ambientes e reinicie o bot.
6. Teste com uma imagem benigna em `/media test`, por exemplo contendo `vendo conta discord dm!!`; o resultado esperado com OCR funcionando é a categoria `accounts`. O teste não aplica medidas. Para mensagens normais, o módulo precisa estar habilitado e fora de observação para excluir.

O host é definido como `0.0.0.0` pelo Dockerfile; o worker respeita `PORT` fornecido pela hospedagem. A [instância gratuita do Render](https://render.com/docs/free) adormece após 15 minutos sem tráfego e pode levar cerca de um minuto para acordar. Isso excede o timeout de 25 segundos do cliente: a primeira análise pode ficar não verificável. Acorde o serviço abrindo sua URL no navegador e aguarde antes de testar novamente (um 404/405 após iniciar é normal, pois o endpoint usa POST autenticado). Há limites mensais de horas, banda e builds. Essa opção serve para testes e uso limitado; não garante OCR contínuo nem desempenho suficiente para vídeos. Nenhum deploy é executado pelo projeto automaticamente.

## Proteção de menores e limitações

Não existe um detector especializado autorizado configurado neste projeto. Sinais textuais em mensagem/nome de arquivo ou OCR/QR interrompem a análise genérica; suspeitas não são enviadas à OpenAI, reenviadas em logs ou cacheadas. Registros contêm somente IDs e motivo fixo. No worker, um sinal impede que quadros/textos sejam devolvidos ao bot. Não utilize `/media test` com material suspeito.

Esse bloqueio por sinais **não identifica com garantia material sem contexto textual**. `omni-moderation-latest` não é detector de exploração infantil em imagens. A detecção especializada e o procedimento de denúncia precisam ser providenciados pela administração com serviço autorizado; não foi implementado um envio genérico como substituto. A revisão deve seguir os mecanismos seguros de denúncia da plataforma, sem baixar, copiar ou publicar o material.

OCR/QR, amostragem e classificadores têm falsos negativos e falsos positivos. Não há cobertura integral de vídeo/áudio, arquivos compactados, steganografia, avatares, banners ou transmissões. Áudio não é analisado. Resultados sensíveis são simulados nos testes; nenhuma mídia ilegal é necessária ou utilizada.

## Arquivos e validação

Criados: `media_moderation/` (regras, downloads/quadros, provedor, worker client, repositório e serviço), `cogs/media.py`, `migrations/010_media_moderation.sql`, `scripts/media_worker.py`, `scripts/media_worker_requirements.txt`, `tests/test_media_moderation.py` e este documento. Modificados: `config.py`, `main.py`, `README.md` e os nomes de categorias compartilhados em `automod/service.py`.

Execute `python -m unittest discover -s tests -p 'test_media*.py'`. Os testes usam imagens benignas e respostas simuladas para permissões, formato real, GIFs, amostragem de vídeos, OCR/QR, cache, falhas da API, limites, SSRF, observação, edições, imunidade existente e ausência de punição duplicada. O OCR local tem testes de idiomas, fallback, serialização, texto benigno, comércio de contas, falhas e limites; os testes do executor usam subprocessos reais do Python para verificar entrada/saída, timeout e cancelamento. Não validam a acurácia real da IA, o Tesseract instalado na Discloud, os binários OCR/ffmpeg/OpenCV de um host externo nem uma conexão real ao Supabase/Discord. Faça a homologação em observação antes de habilitar medidas.

Validação inicial: suíte completa com 715 testes aprovados. Após a integração do OCR local e dos diagnósticos de falha, os 73 testes focados de mídia/OCR passaram. `git diff --check` não apontou erros. A migration, a instalação APT e os serviços externos não foram executados no ambiente real.
