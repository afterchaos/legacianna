"""Imagem de boas-vindas: quando alguém entra, o bot monta o cartão com a foto da pessoa no meio."""
import asyncio
import io
import logging
from pathlib import Path

import discord
from discord.ext import commands
from PIL import Image, ImageDraw, ImageFilter, ImageFont

import config
from utils.permissoes import eh_autorizado

log = logging.getLogger("legacianna.bemvindo")

RAIZ = Path(__file__).resolve().parent.parent
TEMPLATE = RAIZ / "assets" / "bemvindo.png"
FONTE_BOLD = RAIZ / "assets" / "fonts" / "Montserrat-Bold.ttf"
FONTE_MEDIUM = RAIZ / "assets" / "fonts" / "Montserrat-Medium.ttf"

# Medidas do template (2048x900). Se trocar a arte, ajuste aqui.
BASE_W = 2048
CENTRO = (1024, 505)      # centro do anel dourado
RAIO_AVATAR = 128         # raio da foto (o anel dourado fica por fora)
Y_NOME = 715
Y_NUMERO = 775
DOURADO = (255, 206, 90, 255)

# Opções (podem ser definidas no config.py; se não existirem, usa estes padrões)
CANAL_ID = getattr(config, "CANAL_BEMVINDO_ID", 0)
MENSAGEM = getattr(config, "MENSAGEM_BEMVINDO", "Seja bem-vindo(a) à **Cidade Legacy**, {mencao}! 🏙️")
MOSTRAR_NUMERO = getattr(config, "MOSTRAR_NUMERO_MEMBRO", True)
ESPERAR = getattr(config, "ESPERAR_BEMVINDO", 0)  # segundos (ex.: 10 para esperar o Bloxlink colocar o apelido)


def limpar_nome(nome: str) -> str:
    """Mantém só caracteres que a fonte desenha (letras latinas, números, pontuação). Emojis ficam de fora."""
    ok = [c for c in nome if ord(c) < 0x250 or c in "’‘“”…–—"]
    return " ".join("".join(ok).split())


def _fonte(caminho: Path, tamanho: int) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(str(caminho), max(8, int(tamanho)))


def _texto_espacado(draw, cx, cy, texto, fonte, cor, espaco):
    larguras = [draw.textlength(c, font=fonte) for c in texto]
    x = cx - (sum(larguras) + espaco * (len(texto) - 1)) / 2
    for c, w in zip(texto, larguras):
        draw.text((x, cy), c, font=fonte, fill=cor, anchor="lm")
        x += w + espaco


def gerar_cartao(avatar_bytes: bytes | None, nome: str, numero: int | None) -> io.BytesIO:
    """Monta a imagem final (síncrono; rode com asyncio.to_thread)."""
    img = Image.open(TEMPLATE).convert("RGBA")
    s = img.width / BASE_W
    cx, cy, r = int(CENTRO[0] * s), int(CENTRO[1] * s), int(RAIO_AVATAR * s)
    d = 2 * r

    # --- foto redonda no centro ---
    if avatar_bytes:
        try:
            av = Image.open(io.BytesIO(avatar_bytes)).convert("RGBA")
        except Exception:
            av = None
    else:
        av = None
    if av is None:
        av = Image.new("RGBA", (d, d), (88, 96, 120, 255))
    lado = min(av.size)
    esq, topo = (av.width - lado) // 2, (av.height - lado) // 2
    av = av.crop((esq, topo, esq + lado, topo + lado)).resize((d, d), Image.LANCZOS)
    mascara = Image.new("L", (d * 4, d * 4), 0)
    ImageDraw.Draw(mascara).ellipse([0, 0, d * 4 - 1, d * 4 - 1], fill=255)
    mascara = mascara.resize((d, d), Image.LANCZOS)
    img.paste(av, (cx - r, cy - r), mascara)

    # --- nome (e número do membro) ---
    camada = Image.new("RGBA", img.size, (0, 0, 0, 0))
    dr = ImageDraw.Draw(camada)
    nome = limpar_nome(nome) or "Novo membro"
    tam = 56 * s
    fonte = _fonte(FONTE_BOLD, tam)
    limite = 1350 * s
    while dr.textlength(nome, font=fonte) > limite and tam > 30 * s:
        tam -= 2 * s
        fonte = _fonte(FONTE_BOLD, tam)
    while dr.textlength(nome, font=fonte) > limite and len(nome) > 3:
        nome = nome[:-2].rstrip() + "…"
    _texto_espacado(dr, cx, int(Y_NOME * s), nome, fonte, (255, 255, 255, 255), 3 * s)
    if MOSTRAR_NUMERO and numero:
        _texto_espacado(dr, cx, int(Y_NUMERO * s), f"MEMBRO Nº {numero}", _fonte(FONTE_MEDIUM, 28 * s), DOURADO, 6 * s)

    sombra = camada.filter(ImageFilter.GaussianBlur(14 * s))
    sombra.putalpha(sombra.split()[3].point(lambda v: min(255, int(v * 1.3))))
    sombra_preta = Image.new("RGBA", img.size, (0, 0, 0, 0))
    sombra_preta.putalpha(sombra.split()[3])
    img = Image.alpha_composite(img, sombra_preta)
    img = Image.alpha_composite(img, camada)

    buf = io.BytesIO()
    img.convert("RGB").save(buf, format="PNG")
    buf.seek(0)
    return buf


class BemVindo(commands.Cog):
    def __init__(self, bot: commands.Bot):
        self.bot = bot

    def _canal(self, guild: discord.Guild):
        canal = guild.get_channel(CANAL_ID) if CANAL_ID else guild.system_channel
        if canal is None:
            log.warning("Canal de boas-vindas não encontrado (defina CANAL_BEMVINDO_ID no config.py).")
        return canal

    async def _enviar(self, member: discord.Member, canal: discord.abc.Messageable):
        try:
            asset = member.display_avatar.replace(size=512, static_format="png")
            avatar = await asset.read()
        except discord.HTTPException as e:
            log.warning("Não consegui baixar o avatar de %s: %s", member, e)
            avatar = None
        cartao = await asyncio.to_thread(gerar_cartao, avatar, member.display_name, member.guild.member_count)
        await canal.send(
            content=MENSAGEM.format(mencao=member.mention, nome=member.display_name),
            file=discord.File(cartao, filename="bemvindo.png"),
            allowed_mentions=discord.AllowedMentions(users=[member]),
        )

    @commands.Cog.listener()
    async def on_member_join(self, member: discord.Member):
        if member.bot:
            return
        if ESPERAR:
            await asyncio.sleep(ESPERAR)
            member = member.guild.get_member(member.id) or member
        canal = self._canal(member.guild)
        if canal is None:
            return
        try:
            await self._enviar(member, canal)
        except discord.Forbidden:
            log.warning("Sem permissão para enviar no canal de boas-vindas (precisa de Enviar Mensagens e Anexar Arquivos).")
        except Exception:
            log.exception("Erro ao enviar boas-vindas para %s", member)

    @commands.command(name="testarbemvindo")
    async def testar(self, ctx: commands.Context):
        """Envia o cartão de boas-vindas para você, no canal atual (só administradores)."""
        if not eh_autorizado(ctx.author):
            return
        await self._enviar(ctx.author, ctx.channel)


async def setup(bot: commands.Bot):
    await bot.add_cog(BemVindo(bot))
