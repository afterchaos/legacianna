# Manutenção

## Arquivos importantes

- `main.py`: inicialização e carregamento dos módulos.
- `config.py`: opções do bot e IDs autorizados.
- `.env`: credenciais privadas; não compartilhar nem incluir em pacotes públicos.
- `database.py`: conexão PostgreSQL compartilhada pelos módulos.
- `requirements.txt`: dependências Python.
- `security_schema.json`: inventário de colunas e constraints inspecionado durante
  o desenvolvimento; é uma fotografia do banco, não uma garantia do estado atual.

`SECURITY_OWNER_IDS` controla proprietários do Security. `IDS_AUTORIZADOS` e a
permissão Administrador atendem ao reset de apelidos e gerenciamento da IA; são acessos
independentes. Proprietários do Security são isentos da punição automática.
O [guia de proteção](PROTECAO.md) explica o funcionamento atual.

## Banco

As atualizações existentes ficam em:

1. `migrations/001_security_module.sql`: campos e índices do módulo de segurança.
2. `migrations/002_government_policy.sql`: armazenamento do sistema antigo de acessos;
   preservada como histórico, sem uso pelo código atual.
3. `migrations/003_admin_activation_protection.sql`: opção para punir a ativação de
   Administrador e desativar essa permissão no cargo alterado.

Migrations são aplicadas manualmente, após backup e validação em ambiente de testes.
O bot não aplica SQL de migration ao iniciar. Use credenciais separadas para
migration e execução; a conta do bot deve ter apenas os privilégios necessários.
Preserve RLS e as permissões das sequences de identidade de pedidos e registros.

Para atualizar o inventário de metadados sem iniciar o bot:

```powershell
.\.venv\Scripts\python.exe scripts/inspect_security_schema.py
```

Esse script acessa o banco configurado no ambiente e sobrescreve
`docs/security_schema.json`. Não é necessário executá-lo para iniciar o bot.

## Discord e hospedagem

- Habilite Server Members Intent e Message Content Intent no Developer Portal.
- O bot precisa de Gerenciar cargos e Ver registro de auditoria. Seu cargo deve
  ficar acima dos cargos e membros administrados.
- No canal de avisos, conceda Ver canal, Enviar mensagens,
  Inserir links/embeds e Ler histórico. Preserve as permissões de apelidos e anexos
  usadas pelos outros módulos.
- Mantenha `main.py` como entrada. Ao atualizar a hospedagem, preserve as variáveis
  privadas e instale as dependências de `requirements.txt`.
- Exclua `.git/`, `.venv/`, caches e `backups/` do pacote de implantação.
- Quando houver mudanças nos comandos, um proprietário executa `+sincronizar`.
- Não mantenha uma instância local e outra na hospedagem com o mesmo token.

## Verificações locais

Execute na raiz do projeto:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -q
.\.venv\Scripts\python.exe -m compileall -q main.py database.py security cogs scripts tests
.\.venv\Scripts\python.exe -m pip check
```

Os testes usam simulações da API e da persistência. Não iniciam o bot nem substituem
a validação em um servidor Discord e PostgreSQL de testes.

O histórico de segurança fica no banco. Apagar mensagens do canal não apaga esse
histórico. O painel atual não oferece botão para limpar o histórico inteiro.

## Fiscalização de várias remoções

A auditoria dos cargos alterados no mesmo evento é consultada em lote. Há quatro
filas limitadas para alterações de membros, separadas da fila de eventos de cargos
e canais. Os eventos de um mesmo membro permanecem em ordem; falhas específicas de
um cargo não impedem a verificação dos outros cargos do evento.

As alterações continuam usando operações individuais e atômicas por cargo, sem
substituir toda a lista de cargos do membro. Isso preserva alterações concorrentes.
O limite soma concessões e remoções por responsável, inclusive em membros diferentes.
As contagens e a contenção do mesmo responsável são serializadas, mesmo quando os
eventos chegam por filas diferentes. Após a detecção, os cargos com Administrador
ou Gerenciar cargos são retirados antes das reversões. Proprietários e o próprio
bot são isentos. Autoria ambígua não gera punição automática.
O Discord pode impor limites de requisições. Apenas cargos protegidos seguros
removidos sem autorização são devolvidos, com autoria verificável e hierarquia suficiente.
Cargos sensíveis não são devolvidos automaticamente. Eventos antigos continuam
gerando registro sem intervenção, para evitar restaurar um estado desatualizado.

O painel atual fica em `cogs/protection_panel.py`, a detecção e contenção em
`security/mass_protection.py`, e as filas e consultas de auditoria em `security/guard.py`.
Os módulos antigos de governo, acessos e execução de pedidos foram removidos,
assim como os testes exclusivos desses fluxos. Os auxiliares compartilhados dos
testes atuais ficam em `tests/helpers.py`. O cadastro de cargos protegidos usa `protected_roles`
e as permissões específicas em `role_permissions`; o vínculo com `trusted_users`
é criado automaticamente, sem etapa de whitelist. Não há uso de regras antigas
por cargo gestor nessa autorização. Proprietários continuam isentos.
Os pedidos antigos não são executados, e os comandos de alteração de
cargos em massa pelo bot foram removidos. Os botões em mensagens de pedidos antigos
apenas informam que o fluxo foi desativado, sem consultar nem executar pedidos.
O único comando Slash ativo é `/seguranca painel`; `+resetarnomes` continua disponível.

Na proteção individual, a pré-checagem é feita em lote e uma consulta com JOIN
reúne o estado da proteção e a permissão da pessoa. Essa decisão é revalidada na
transação imediatamente anterior à reversão; não existe cache de autorização
entre eventos. O registro de reversão inclui `details.elapsed_ms`, medido desde a
entrada do evento até a conclusão da tentativa de corrigir o cargo.

A auditoria é consultada imediatamente e, se necessário, há uma tentativa extra
aos 250 ms. As tentativas anteriores são preservadas e a espera programada máxima
continua sendo 5,6 segundos. O Discord pode atrasar a auditoria ou impor limites
de requisições; nenhum responsável é presumido para acelerar uma punição.

Tentativas repetidas do mesmo cargo são correlacionadas sem reutilizar registros
de auditoria já atribuídos a eventos anteriores. Um conjunto de registros distintos
do mesmo executor pode ser consumido em ordem; os IDs candidatos ficam nos detalhes
do histórico. Registros de executores diferentes continuam sem atribuição automática
quando houver ambiguidade. Duplicatas consecutivas da mesma transição de cargos são
descartadas na entrada da fila; uma remoção seguida de nova concessão é preservada.

Após conter os poderes do executor, a correção do cargo protegido do evento atual
precede a reversão dos demais membros atingidos. Uma falha HTTP temporária de servidor
permite uma repetição adicional da reversão individual, com nova leitura de estado e
permissão, sem segurar o bloqueio do banco durante a espera.

Uma violação individual de cargo protegido também aciona a retirada dos cargos
de poder antes da reversão. A mesma rotina de contenção em massa é reutilizada,
mas nesse contexto revalida se o cargo continua protegido, a proteção ligada e
a pessoa sem autorização antes de cada retirada. As ações aparecem em
`protected_actor_power_removed` e `protected_actor_contained`, independentemente
de atingir o limite em massa.
