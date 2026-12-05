# Legacianna — Cidade Legacy

Bot do Discord com proteção contra alterações de cargos em massa, IA, boas-vindas,
ajuste de apelidos e registros do Roblox.

## Executar

Na pasta do projeto, usando o ambiente virtual existente:

```powershell
.\.venv\Scripts\python.exe main.py
```

Para instalar as dependências:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

O ponto de entrada é `main.py`. As configurações ficam em `config.py`, e as
credenciais ficam no `.env`. Mantenha somente uma instância com o mesmo token.

## Comandos de segurança

| Comando | Uso |
| --- | --- |
| `/painel` | Configurar proteção em massa, cargos protegidos, pessoas autorizadas e histórico |
| `+sincronizar` | Atualizar comandos neste servidor; exclusivo de proprietários do Security |

Para configurar: escolha o canal de avisos, confira o limite e ligue a proteção.
O padrão é 5 cargos alterados em 15 segundos por responsável, somando dar e tirar.
Ao atingir o limite, o bot tenta remover do responsável os cargos com Administrador
ou Gerenciar cargos e desfazer concessões recentes. Apenas cargos protegidos seguros
removidos sem autorização são devolvidos. Dono do servidor e IDs de
`SECURITY_OWNER_IDS` são isentos. A hierarquia do bot precisa permitir a contenção.
Em cargos cadastrados como protegidos, uma única alteração sem permissão já aciona
a retirada dos cargos de poder, sem esperar pelo limite em massa.

- [Como usar a proteção](docs/PROTECAO.md)
- [Manutenção, banco e testes](docs/MANUTENCAO.md)

## Pastas

| Pasta | Conteúdo |
| --- | --- |
| `cogs/` | Funcionalidades e comandos do bot |
| `security/` | Fiscalização, proteção de cargos e registros de segurança |
| `ai/` | Integração da IA e conhecimento |
| `utils/` | Funções compartilhadas |
| `assets/` | Imagens e fontes |
| `data/` | Personalidade e conhecimento salvos |
| `migrations/` | Atualizações manuais do banco |
| `scripts/` | Ferramentas de manutenção |
| `tests/` | Testes locais |
| `docs/` | Guias e inventário do banco |
| `backups/` | Cópias locais; ignoradas pelo Git |

O painel atual fica em `cogs/protection_panel.py`, e a contenção automática em
`security/mass_protection.py`. O cadastro individual fica em `cogs/protected_roles_panel.py`,
e sua fiscalização em `security/protected_roles.py`. Cargos protegidos e permissões
individuais já salvos aparecem no painel; revise esses registros ao atualizar.
O código dos antigos painéis de governo, acessos e aprovações foi removido.
Os registros e migrations históricos foram preservados. Botões de aprovação em
mensagens antigas apenas informam que o fluxo foi desativado.
O comando `+resetarnomes` continua disponível; `+adicionarcargo` e `+removercargo`
foram removidos.
