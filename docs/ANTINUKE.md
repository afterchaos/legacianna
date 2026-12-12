# Proteção administrativa — organização interna

As capacidades antes apresentadas como AntiNuke fazem parte da central de segurança. Para uso diário, consulte [SEGURANCA.md](SEGURANCA.md) e abra `/seguranca painel`.

## Responsabilidades

- Mensagens: conteúdo, links, flood e punições individuais.
- Entradas e ataques coordenados: comportamento coletivo, rajadas e verificação de entradas.
- Proteção administrativa: auditoria de destruição, permissões, bots adicionados, banimentos, expulsões, webhooks, alterações do servidor e regras AutoMod.
- Cargos protegidos: autorização individual e reversão de alterações indevidas.
- Emergência: medidas compartilhadas, journal e restauração das configurações.
- Recuperação: backup da estrutura real e restauração diferencial; reset pelo template como operação distinta.

O detector administrativo mantém limites por autor e ação, correlação de ações mistas, autorização por categoria e manutenção temporária. A mesma tabela `trusted_users` e as autorizações de `role_permissions` continuam sendo usadas. Contas confiáveis continuam monitoradas. Auditoria sem autoria segura não provoca punição arbitrária.

Para conter convites de bots sem autorização, a proteção administrativa precisa estar no modo **Protegendo**, com **Retirar poderes perigosos** e **Expulsar bots adicionados sem autorização** ativados. A expulsão vem desativada por padrão. O bot precisa de Gerenciar cargos, Expulsar membros e Ver registro de auditoria, com seu cargo acima do responsável e do bot convidado. A retirada afeta cargos com permissões perigosas; cargos comuns permanecem. Proprietários do Security são isentos, e convites explicitamente autorizados ou em manutenção não provocam a expulsão automática. Uma falha ao retirar poderes não impede a tentativa independente de expulsar o bot; novos bots também são tratados durante a janela de contenção do mesmo responsável. As limitações e falhas ficam nos registros.

## Arquivos canônicos

Se o registro indicar **detecção em observação**, a ocorrência não executou retirada de cargos nem expulsão. Em `/seguranca painel` → Proteção → Ajustar proteção administrativa, o botão **Ativar contenção de bots** permite revisar e ativar, em uma única alteração validada, o modo Protegendo para cargos e proteção administrativa, a retirada de poderes e a expulsão de bots não autorizados. O modo de observação continua sem punições até essa ativação explícita.

| Caminho | Responsabilidade |
| --- | --- |
| `cogs/seguranca.py` | Única entrada pública de segurança |
| `cogs/ui/security/console.py` | Navegação de áreas e ações, modos, membros e recuperação |
| `cogs/ui/security/administration.py` | Formulários administrativos e permissões |
| `cogs/security_administration.py` | Ciclo de vida do detector e do agendamento de backups |
| `security/administration/rules.py` | Limites e classificação de auditoria |
| `security/administration/service.py` | Detecção, evidências e contenção administrativa |
| `security/administration/repository.py` | Configuração, autorizações, incidentes e snapshots persistidos |
| `protection/common/containment.py` | Executor compartilhado de retirada de poderes |
| `protection/common/journal.py` | Intenções duráveis e resultados de contenção |
| `protection/common/emergency.py` | Medidas e transições de emergência compartilhadas |
| `protection/common/lockdown.py` | Solicitações persistidas de emergência |
| `protection/recovery/snapshots.py` | Captura saudável da estrutura real |
| `protection/recovery/snapshot_restore.py` | Restauração diferencial e mapa de IDs |
| `protection/recovery/engine.py` | Reconstrução pelo template |
| `protection/recovery/journal.py` | Execução durável e reconciliação de criações |

Os arquivos antigos em `antinuke/`, `antiraid/containment.py`, `cogs/antinuke.py` e `cogs/ui/security/antinuke.py` são imports de compatibilidade. A implementação não é duplicada. Chaves internas e tabelas com o nome antigo permanecem para preservar configurações, histórico e trabalhos já gravados. Não apague tabelas nem renomeie IDs manualmente.

## Recuperação independente

Backups automáticos são controlados por `backup_enabled`, independentemente de `enabled`. A alteração de modo preserva a política de backup atual. Para instalações antigas sem a chave explícita, a configuração mantém o comportamento previamente ativo; ao trocar o modo, esse valor é materializado. Novas instalações exigem ativação dos backups em Recuperação.

A captura exige estabilidade e preserva cópias saudáveis. Backups limitam os membros a 25 mil e o ícone a 2 MB. Snapshots não guardam tokens, URLs de webhook ou credenciais de conexão. A restauração usa o mesmo pool, as leases e os passos de recuperação existentes. O modo do detector não é um requisito para restaurar uma cópia.

O reset manual pelo template exige prévia e confirmação, mas cria automaticamente logs, verificação e quarentena quando necessário. Nenhum desses recursos precisa existir para iniciar a prévia. Comunidade, hierarquia, vagas e permissões continuam sendo verificadas.

## Compatibilidade e limites

Esta reorganização não exige nova migration. A migration `009_antinuke.sql` continua necessária para as tabelas de auditoria, backups e trabalhos manuais. Não houve mudança destrutiva de esquema.

Não são recuperados mensagens, anexos, threads, IDs antigos, webhooks antigos, membros expulsos ou cargos gerenciados por integrações. Detecção de alterações em emojis/figurinhas e AutoMod não implica recriação dos respectivos ativos/regras. Poderes perigosos não são concedidos novamente sem validação explícita.

Fallbacks antigos são mantidos para instalações anteriores. A rota administrativa ativa continua escolhendo um responsável pelas ações estruturais. A retirada de poderes e o estado de emergência usam implementações compartilhadas, em vez de cópias por detector.

## Verificação

Execute `.venv/Scripts/python.exe -m unittest discover -s tests -q`. Há testes de navegação, publicação dos comandos, confirmação de reset, permissões, backup independente, preservação de política e compatibilidade dos imports, além das regressões existentes. Os testes não acessam o Discord oficial nem aplicam SQL no Supabase.

Resultado local desta reorganização: **621 testes aprovados**, incluindo **17 testes novos da central simplificada e da independência de recuperação**, com compilação e verificação de whitespace concluídas. Versão interna: `2026-12-07-security-v9`.
