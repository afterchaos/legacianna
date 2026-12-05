# Proteção de cargos

## Configurar

1. Deixe o cargo do bot acima dos administradores que ele deverá conter.
2. Dê ao bot **Gerenciar cargos** e **Ver registro de auditoria**.
3. Reinicie pelo `main.py`. Como proprietário, execute `+sincronizar` para remover
   os comandos antigos deste servidor e manter somente `/painel`.
4. Abra `/painel`, escolha **Configurações** no menu, defina o canal de avisos e confira o limite.
5. Volte a **Visão geral** pelo menu e clique em **Ligar proteção**, se estiver desligada.

A devolução automática vale somente para cargos protegidos seguros removidos sem
autorização. Cargos comuns removidos não são devolvidos, mesmo em alterações em massa.

No canal de avisos, o bot precisa de Ver canal, Enviar mensagens, Inserir links e
Ler histórico. Não é mais necessário canal de pedidos, whitelist nem regra de acesso.

## O que acontece

Alterações em cargos não protegidos abaixo do limite ficam livres. Por padrão, **5 cargos alterados
em 15 segundos pelo mesmo responsável** disparam a contenção. O limite pode ser
alterado no painel; o valor que já estiver salvo é preservado na atualização.

Conta tanto dar quanto tirar cargos, mesmo em pessoas diferentes.
Exemplos que atingem um limite de 5:

- Tirar 5 cargos de uma pessoa.
- Dar 5 cargos a uma pessoa.
- Dar 3 cargos e tirar outros 2.
- Tirar 2 cargos de uma pessoa e 3 de outra.

Ao atingir o limite:

1. O bot identifica o responsável pelo registro de auditoria.
2. Tenta remover os cargos com **Administrador** ou **Gerenciar cargos** dele.
3. Tenta retirar os cargos concedidos durante a sequência.
4. Registra o resultado no histórico e no canal de avisos.

A contenção em massa não devolve cargos removidos. A devolução é feita exclusivamente
pela proteção individual dos cargos cadastrados, com verificação de autorização e segurança.

Os cargos comuns do responsável são preservados. Se alguém devolver poder ao
responsável enquanto ele continua alterando cargos no incidente, o bot verifica
e tenta retirar esse poder novamente.

## Exceções e limites

- Dono real do servidor e proprietários definidos em `SECURITY_OWNER_IDS` são isentos.
- As ações do próprio bot não disparam punição contra ele.
- Outros administradores e bots também entram na contagem. Operações legítimas
  em massa também atingem o limite: configure-o conforme a rotina do servidor.
- Sem autoria identificada com segurança, há registro e aviso, sem punição automática.
- Cargos gerenciados por integrações e cargos acima do bot não podem ser removidos.
- Não há banimento automático. Se a retirada de poder falhar, o aviso informa a limitação.
- Cargos sensíveis removidos não são devolvidos, inclusive se recebem poderes
  sensíveis pelas configurações dos canais.
- Eventos antigos são registrados sem tentar restaurar um estado desatualizado.
- A proteção é reativa e depende dos eventos, da auditoria e dos limites da API
  do Discord. O histórico informa reversões e falhas; não há garantia de impedir
  toda alteração antes de ela acontecer.

## Punir ativação de Administrador

Em `/painel → Configurações`, escolha **Ativar punição por ativar Admin**.
A opção começa desligada e depende da proteção geral estar ligada.

Ao confirmar na auditoria que alguém habilitou **Administrador** em qualquer cargo,
inclusive na criação de um cargo, o bot tenta retirar os cargos com Administrador
ou Gerenciar cargos do responsável. Não depende de o cargo estar protegido nem
do limite de alterações em massa. Os cargos comuns do responsável são preservados.

A autoria precisa ser confirmada; proprietários configurados e o próprio bot são
isentos. A hierarquia e os cargos de integração continuam limitando a retirada.
Essa opção pune o responsável e desativa Administrador no cargo que ele editou,
preservando as demais permissões atuais desse cargo. A correção também é tentada
se a retirada dos cargos de poder do responsável falhar.
O resultado aparece no canal de avisos e no histórico.

Para disponibilizar a opção no banco, aplique `migrations/003_admin_activation_protection.sql`
e reinicie o bot. A migration adiciona a configuração desligada sem alterar os cadastros.

## Cadastrar cargos protegidos

1. Abra `/painel` → **Cargos protegidos**.
2. Em **Escolher cargo**, selecione o cargo e clique em **Proteger cargo**.
3. Em **Permissão**, escolha a pessoa e marque **Permitido dar e tirar**.
4. Para retirar essa permissão, escolha a mesma pessoa e marque **Bloqueado dar e tirar**.
5. **Autorizados**, no mesmo menu, mostra quem tem acesso ao cargo escolhido.

As seleções de cargo e pessoa permanecem ao trocar de seção. Depois de proteger
um cargo novo, o painel abre Permissão para você liberar alguém. Use o menu para
trocar de cargo ou voltar ao painel principal.

Pronto. Quem não estiver autorizado terá as alterações desse cargo desfeitas quando
o bot puder agir, mesmo que mexa em apenas um cargo. Isso inclui administradores.
Na primeira alteração sem autorização, o bot também tenta retirar imediatamente
os cargos com Administrador ou Gerenciar cargos do responsável. Não há espera por
repetições nem pelo limite de 15 segundos para essa punição individual.
Proprietários e o próprio bot continuam isentos. A autorização também pode ser dada
a outro bot, como Loritta, escolhendo-o na lista de pessoas.

Cada permissão vale só para a pessoa e o cargo escolhidos. Não há cadastro separado
de whitelist, e permitir um cargo não permite alterar os demais. Permissões antigas
parciais aparecem com Dar e Tirar separados; escolher Permitido libera ambas as ações.

- Somente cargos protegidos seguros removidos sem autorização são devolvidos automaticamente.
- Cargos com permissões sensíveis, inclusive nos canais, não são devolvidos
  automaticamente: o bot registra e avisa para revisão do proprietário. Adições
  desses cargos sem permissão continuam sendo removidas, quando gerenciáveis.
- A autorização individual não isenta do limite em massa. Uma pessoa autorizada
  que atingir esse limite continua sujeita à retirada de cargos de poder.
- Alterações individuais autorizadas não recebem a punição por cargo protegido.
- A retirada dos cargos de poder exige que sejam gerenciáveis e estejam abaixo
  do bot. Se falhar, a tentativa de corrigir o cargo protegido continua e o aviso
  informa a contenção parcial.
- A pessoa precisa ter Gerenciar cargos e hierarquia no Discord para agir manualmente.
- Desproteger um cargo apaga as permissões pessoais vinculadas somente àquele cargo.
- A proteção geral precisa estar ligada. Autoria desconhecida e hierarquia
  insuficiente continuam impedindo uma reversão segura.

Os cargos protegidos e permissões individuais anteriormente salvos são reaproveitados
e aparecem no painel. Nenhuma migration nova é necessária para esse cadastro.

## O que saiu da configuração

Não há mais menus de governo, aprovação ou comandos `/cargo dar`
e `/cargo tirar` no fluxo ativo. Pedidos antigos não são executados.
Os comandos prefixados `+adicionarcargo` e `+removercargo` foram removidos.
O comando de apelidos `+resetarnomes` continua disponível.

O banco e o histórico antigos foram preservados. A proteção usa o estado ligado ou
desligado, o canal e o limite já salvos; confira esses valores no primeiro uso.
As migrations 001 e 003 são necessárias para o módulo de segurança.
A migration 002 é apenas do armazenamento antigo de acessos.
