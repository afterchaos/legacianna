"""Configurações da Legacianna. Edite aqui, não precisa mexer no resto do código."""
import os
from dotenv import load_dotenv

load_dotenv()

# ---------- Chaves (ficam no arquivo .env) ----------
DISCORD_BOT_TOKEN = os.getenv("DISCORD_BOT_TOKEN") or os.getenv("DISCORD_TOKEN")
GROQ_API_KEY = os.getenv("GROQ_API_KEY")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")
MEDIA_MODERATION_MODEL = os.getenv("MEDIA_MODERATION_MODEL", "omni-moderation-latest")
MEDIA_WORKER_URL = os.getenv("MEDIA_WORKER_URL", "")
MEDIA_WORKER_TOKEN = os.getenv("MEDIA_WORKER_TOKEN", "")
MEDIA_LOCAL_OCR_ENABLED = os.getenv("MEDIA_LOCAL_OCR_ENABLED", "true").lower() in ("true", "1", "yes")
MEDIA_OCR_LANG = os.getenv("MEDIA_OCR_LANG", "por+eng")
GROQ_MODEL = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")
# Modelo reserva: usado automaticamente quando o limite do principal acaba (cada modelo tem limite próprio)
GROQ_FALLBACK_MODEL = os.getenv("GROQ_FALLBACK_MODEL", "openai/gpt-oss-20b")

# ---------- Bot ----------
PREFIX = "+"

# Proprietários do módulo Security em todos os servidores atendidos pelo bot.
# Use IDs numéricos, sem aspas. Reinicie o bot após alterar esta lista.
SECURITY_OWNER_IDS: list[int] = [
    1549372961591660650,
    1200171051225723003,
]

# IDs que podem usar comandos administrativos (além de quem tem permissão de Administrador)
IDS_AUTORIZADOS: list[int] = [
    1549372961591660650,
    1200171051225723003,
]

# IDs prioritários: ignoram o cooldown e a Legacianna os trata pelo título definido aqui
PRIORIZED_USERS: dict[int, str] = {
    1549372961591660650: "Fundador, withering",
    1200171051225723003: "Fundador, healing",

}

# ---------- IA ----------
CHAT_TIMEOUT = 120      # segundos sem conversar até ela "esquecer" o papo com a pessoa
MAX_HISTORY = 2         # quantas mensagens do papo (pessoa + bot) ela lembra
CONTEXT_MESSAGES = 3    # quantas mensagens recentes do canal ela lê como contexto
USER_COOLDOWN = 15      # segundos entre respostas para a mesma pessoa
GLOBAL_COOLDOWN = 10    # segundos entre uma resposta e outra, no geral (servidor inteiro)


# Contas que ignoram os dois limites acima (sempre são respondidas)
IDS_SEM_LIMITE: list[int] = [
    1549372961591660650,
    1200171051225723003,
]

MAX_FRASES = 2          # no máximo de frases por resposta
MAX_CHARS = 200         # no máximo de caracteres por resposta

GENERATION_CONFIG = {
    "temperature": 0.8,
    "max_output_tokens": 80,
    "top_p": 0.9,
}

# ---------- Apelidos ----------
PREFIXO_CLAN = "[Cl]"
VARRER_AO_LIGAR = True  # ao ligar, corrige quem já está no servidor com "Guest" no nome

# ---------- Status ----------
STATUS_INTERVAL = 30  # segundos entre cada troca
STATUS = [
    ("playing", "Legacy Guard ✌"),
]

# ---------- Boas-vindas (imagem com a foto da pessoa) ----------
CANAL_BEMVINDO_ID = 1312953083545780224   # ID do canal onde a imagem é enviada (0 = usa o canal de mensagens do sistema)
MENSAGEM_BEMVINDO = "Seja bem-vindo(a) à **Cidade Legacy**, {mencao}! 🏙️"
MOSTRAR_NUMERO_MEMBRO = True   # mostra "MEMBRO Nº ..." abaixo do nome
ESPERAR_BEMVINDO = 0           # segundos de espera antes de enviar (ex.: 10 para esperar o Bloxlink colocar o apelido)
