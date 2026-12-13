from __future__ import annotations

import re
import hashlib
import unicodedata
from functools import lru_cache
from collections import OrderedDict, deque
from dataclasses import dataclass
from time import monotonic
from urllib.parse import urlsplit
from automod.matching import vocabulary

DEFAULTS = dict(enabled=False, observe=True, ai_enabled=False, log_channel_id=None,
    flood_count=7, window_seconds=10, repeat_count=3, mention_count=6, broadcast_count=3,
    emoji_count=20, link_count=3, repeated_chars=20, second_minutes=5,
    third_minutes=30, severe_minutes=30, history_days=30,
    words=[], domains=[], invites=[], channels=[], roles=[], users=[])
LIMITS = dict(flood_count=(2, 100), window_seconds=(2, 120), repeat_count=(2, 30),
    mention_count=(1, 100), broadcast_count=(2, 20), emoji_count=(1, 200), link_count=(1, 50),
    repeated_chars=(5, 200), second_minutes=(1, 40320), third_minutes=(1, 40320),
    severe_minutes=(1, 40320), history_days=(1, 365))
LINK_SPAM_COUNT = 3
LINK_SPAM_WINDOW = 10
LINK_PATTERN = re.compile(r'(?:https?://|www\.)[^\s<>]+|(?:[\w-]+\.)+[a-z]{2,63}(?::\d+)?(?:/[^\s<>]*)?', re.I)


def without_links(text):
    """URL paths/queries are not statements made by the member."""
    return LINK_PATTERN.sub(' ', unicodedata.normalize('NFKC', text))
HOMOGLYPHS = str.maketrans('аесорхуіјѕΑΒΕΖΗΙΚΜΝΟΡΤΥΧ', 'aecopxyijsABEZHIKMNOPTYX')
LEET = str.maketrans({'0':'o', '1':'i', '3':'e', '4':'a', '5':'s', '7':'t', '@':'a', '$':'s'})
RULE_WORDS = tuple(sorted(set(('vendo compro comprar vender troco venda vendendo comprando conta contas discord roblox '
    'manda envia quero tenho nudes sexo pornografia infantil crianca menor idade csam '
    'vou enviar mandar postar compartilhar divulgar gore link video nitro robux gratis gratuito dobro login senha acesse clique '
    'sem autorizacao nao autorizada roubada hackeada matar voce vida real fora jogo rp '
    'porno chupar lamber gozar pau buceta penis vagina vai foder preto negro imundo '
    'password token key secret cpf telefone celular endereco address email denunciar denuncia denunciando '
    'reportar reportando citacao exemplo nunca nem envie mande venda pedofilia estupro vazado').split())))


def normalize(text: str) -> str:
    text = unicodedata.normalize('NFKD', text.translate(HOMOGLYPHS)).casefold()
    return ''.join(c for c in text if unicodedata.category(c) not in {'Mn', 'Cf'})


@lru_cache(maxsize=2048)
def word_pattern(word: str):
    word = normalize(word).translate(LEET)
    letters = [re.escape(c) for c in word if c.isalnum()]
    if not letters:
        return None
    return re.compile(r'(?<!\w)' + r'[\W_]*'.join(letters) + r'(?!\w)')


def matches_word(text: str, word: str) -> bool:
    pattern = word_pattern(word)
    return bool(pattern and pattern.search(normalize(text).translate(LEET)))


def account_word(word: str) -> bool:
    targets = {'conta', 'contas'}
    if word in targets:
        return True
    if 6 <= len(word) <= 7 and any(word[:index] + word[index + 1:] in targets for index in range(len(word))):
        return True
    return len(word) in {5, 6} and any(
        word[:index] + word[index + 1] + word[index] + word[index + 2:] in targets
        for index in range(len(word) - 1))


def discord_account_trade(normalized: str) -> bool:
    pattern = r'\b(?:vendo|compro|comprar|vender|troco|venda|vendendo|comprando)\b(?P<body>.{0,65}?)\bdiscord\b'
    for match in re.finditer(pattern, normalized):
        prefix = normalized[:match.start()]
        if re.search(r'\b(?:nao|nunca|nem)(?:\s+\w+){0,2}\s*$', prefix):
            continue
        body = match['body']
        if any(token.start() <= 25 and len(body) - token.end() <= 20 and account_word(token.group())
               for token in re.finditer(r'[a-z]+', body)):
            return True
    return False


def link_targets(text: str) -> list[tuple[str, str]]:
    text = unicodedata.normalize('NFKC', text)
    text = ''.join(c for c in text if unicodedata.category(c) != 'Cf')
    text = text.replace('\\', '/')
    text = re.sub(r'\s*(?:\[\s*\.\s*\]|\(\s*\.\s*\)|\[dot\]|\(dot\))\s*', '.', text)
    text = re.sub(r'(?<=\w)\s+(?:dot|ponto)\s+(?=\w)', '.', text, flags=re.I)
    text = re.sub(r'(?<=\w)\s*\.\s*(?=\w)', '.', text)
    text = re.sub(r'h\s*t\s*t\s*p\s*(s?)\s*:\s*/\s*/\s*', r'http\1://', text, flags=re.I)
    text = re.sub(r'hxxps?', 'https', text, flags=re.I)
    candidates = LINK_PATTERN.findall(text)
    targets = []
    for candidate in candidates:
        try:
            url = urlsplit(candidate if '://' in candidate else 'https://' + candidate)
            host = (url.hostname or '').encode('idna').decode('ascii').lower().rstrip('.')
            targets.append((host, url.path.rstrip(').,!?')))
        except (ValueError, UnicodeError):
            targets.append(('', ''))
    # Numeric IP links and non-HTTP schemes must also be blocked.
    if re.search(r'\b(?:ftp|file|javascript|data)\s*:', text):
        targets.append(('', ''))
    for address in re.findall(r'(?<!\w)(?:\d{1,3}\.){3}\d{1,3}(?!\w)', text):
        if not any(host == address for host, _ in targets):
            targets.append((address, ''))
    return targets


def link_exempt(message, settings):
    return (message.author.id in settings['users'] or message.channel.id in settings['channels'] or
        getattr(message.channel, 'parent_id', None) in settings['channels'] or
        any(role.id in settings['roles'] for role in getattr(message.author, 'roles', [])))


def allowed_link(host: str, path: str, settings: dict) -> bool:
    if host in {'discord.gg', 'discord.com', 'www.discord.com', 'discordapp.com'} and (
            host == 'discord.gg' or path.startswith('/invite/')):
        return path.rsplit('/', 1)[-1] in settings['invites']
    return bool(host) and any(host == domain or host.endswith('.' + domain) for domain in settings['domains'])


# These signals also gate every outbound conversational AI request.
PRIVATE = re.compile(r'(?i)(?:[\w.+-]+@[\w.-]+\.[a-z]{2,}|\b\d[\d .()+-]{8,}\d\b|'
    r'\b[\w_]*(?:password|token|key|secret)\s*[:=]\s*\S+|'
    r'\b(?:senha|password|token|api[_ -]?key|secret|cpf|rg|endereco|address|telefone|celular)\b|'
    r'\b(?:gsk_|sk-|mfa\.)[\w-]+|[\w-]{20,}\.[\w-]{5,}\.[\w-]{15,}|'
    r'(?:postgres(?:ql)?|mysql)://|-----BEGIN .*PRIVATE KEY|\b[A-Za-z0-9/+_=.-]{40,}\b|'
    r'\b(?:moro|mora|resido|reside)\b|\b(?:rua|avenida|travessa|alameda)\s+\w+)')
ILLEGAL = re.compile(r'\b(?:gore|cp|csam|pedof\w*|estupro|estupr\w*|crianca|menor|novinh\w*|vazad\w*)\b')


def safe_for_ai(text: str) -> bool:
    original = normalize(text)
    view = vocabulary(RULE_WORDS).view(original)
    normalized = view.translate(LEET)
    hidden = any(matches_word(view, word) for word in ('password', 'api key', 'senha', 'token', 'cpf', 'csam', 'pedofil', 'gore', 'crianca', 'menor de idade', 'porn', 'nudes', 'sexo', 'estupro', 'vazado'))
    return not hidden and not PRIVATE.search(original) and not PRIVATE.search(view) and not PRIVATE.search(normalized) and not ILLEGAL.search(normalized)


@dataclass(frozen=True)
class Finding:
    category: str
    severity: str
    reason: str
    source: str = 'rules'
    spam: bool = False


@lru_cache(maxsize=8)
def custom_phrase_matcher(words):
    phrases = []
    tokens = set(RULE_WORDS)
    for word in words:
        parts = re.findall(r'[^\W_]+', normalize(word).translate(LEET))
        if len(parts) >= 2:
            phrases.append(word_pattern(word))
            tokens.update(parts)
    return tuple(phrases), tuple(sorted(tokens))


def content_finding(text: str, settings: dict) -> Finding | None:
    original = normalize(text)
    plain = vocabulary(RULE_WORDS).view(original)
    if PRIVATE.search(original) or PRIVATE.search(plain):
        # A label alone is insufficient evidence of leaked credentials.
        if re.search(r'(?i)(?:[\w_]*(?:senha|password|token|key|secret))\s*[:=]\s*\S{4,}', plain) or re.search(
                r'(?:gsk_|sk-|mfa\.)[\w-]{12,}|[\w-]{20,}\.[\w-]{5,}\.[\w-]{15,}|(?:postgres(?:ql)?|mysql)://|-----begin .*private key', plain):
            return Finding('credentials', 'severe', 'Possível exposição de credenciais')
        if re.search(r'\b(?:cpf|telefone|celular|endereco|address|email|e-mail)\s*(?:dele|dela|do|da|e|:|=)', plain) and (
                re.search(r'\d{3}', plain) or re.search(r'[\w.+-]+@[\w.-]+\.[a-z]{2,}', plain)):
            return Finding('privacy', 'severe', 'Possível divulgação de dados pessoais')
    normalized = plain.translate(LEET)
    custom_view = original.translate(LEET)
    if any(pattern and pattern.search(custom_view) for pattern in map(word_pattern, settings['words'])):
        return Finding('custom', 'light', 'Expressão proibida pela administração')
    # Reports and quotations need a human assessment, not a keyword punishment.
    review = bool(re.search(r'\b(?:denunciar|denuncia|denunciando|reportar|reportando|citacao|exemplo|nao envie|nao mande|nao venda)\b', plain) or '"' in text or '>' in text)
    phrases, tokens = custom_phrase_matcher(tuple(settings['words']))
    if phrases:
        phrase_view = vocabulary(tokens).view(original).translate(LEET)
        if any(pattern and pattern.search(phrase_view) for pattern in phrases):
            return Finding('custom', 'light', 'Expressão proibida pela administração', 'review' if review else 'rules')
    if discord_account_trade(normalized):
        return Finding('accounts', 'severe', 'Comércio de contas Discord', 'review' if review else 'rules')
    for phrase, category, reason in [
        ('vai se foder', 'harassment', 'Ofensa grave dirigida'),
        ('preto imundo', 'discrimination', 'Expressão discriminatória explícita'),
        ('negro imundo', 'discrimination', 'Expressão discriminatória explícita'),
        ('quero chupar seu pau', 'sexual', 'Conteúdo sexual explícito dirigido'),
    ]:
        if matches_word(plain, phrase):
            return Finding(category, 'severe', reason, 'review' if review else 'rules')
    rules = [
        ('child_safety', 'critical', r'(?:vendo|manda|envia|quero|tenho|troco|nudes|sexo|porn\w*).{0,45}\b(?:crianca|menor de idade|csam|pornografia infantil)\b', 'Possível exploração de menores'),
        ('child_safety', 'critical', r'\b(?:crianca|menor de idade)\b.{0,45}\b(?:nudes|sexo|porn\w*)', 'Possível exploração de menores'),
        ('gore', 'severe', r'\b(?:vou\s+(?:enviar|mandar|postar|compartilhar|divulgar)|manda|envia|quero|vendo|link de|video de)\b.{0,25}\bgore\b', 'Solicitação ou divulgação de gore'),
        ('fraud', 'severe', r'\b(?:nitro|robux)\b.{0,35}\b(?:gratis|gratuito|dobro)\b.{0,50}\b(?:login|senha|acesse|clique|link)\b', 'Possível golpe de benefícios'),
        ('accounts', 'severe', r'\b(?:vendo|compro|comprar|vender|troco)\s+(?:(?:uma|umas|minha|minhas|a|as)\s+)?contas?\s+(?:roubad[ao]s?|hackead[ao]s?)\b', 'Comércio de contas roubadas ou hackeadas'),
        ('accounts', 'severe', r'\b(?:vendo|compro|comprar|vender|troco)\b.{0,25}\bconta\b.{0,20}\broblox\b.{0,30}\b(?:sem autorizacao|nao autorizada|roubada|hackeada)\b', 'Comércio não autorizado de contas Roblox'),
        ('threat', 'severe', r'\b(?:vou te matar|vou matar voce)\b.{0,50}\b(?:na vida real|fora do jogo|fora do rp)\b', 'Ameaça explícita fora do jogo'),
        ('sexual', 'severe', r'\b(?:manda|envia|vendo|compro|troco)\b.{0,20}\b(?:nudes|pornografia|video porno)\b', 'Solicitação ou divulgação sexual explícita'),
        ('sexual', 'severe', r'\b(?:chupar|lamber|gozar)\b.{0,20}\b(?:pau|buceta|penis|vagina)\b', 'Conteúdo sexual explícito'),
    ]
    for category, severity, pattern, reason in rules:
        candidates = re.finditer(pattern, normalized)
        if any(not re.search(r'\b(?:nao|nunca|nem)(?:\s+\w+){0,2}\s*$', normalized[:match.start()]) for match in candidates):
            return Finding(category, severity, reason, 'review' if review else 'rules')
    return None


def suspicious(text: str) -> bool:
    return bool(re.search(r'\b(?:matar|mato|morrer|ameac\w*|sexual|sexo|nudes|porn\w*|conta|robux|nitro|golpe)\b', normalize(text).translate(LEET)))


def broadcasts(text, actual=None):
    return bool(re.search(r'(?<![\\\w])@(?:everyone|here)\b', text)) if actual is None else bool(actual)


class MentionTracker:
    def __init__(self, capacity=2000):
        self.entries = OrderedDict()
        self.capacity = capacity

    def check(self, guild_id, user_id, message_id, text, *, count=3, window=10,
              mention_count=6, actual=None, now=None, channel_id=None, edited=False):
        now = monotonic() if now is None else now
        key = (guild_id, user_id)
        records = self.entries.pop(key, deque(maxlen=100))
        while records and now - records[0][0] > window:
            records.popleft()
        broadcast = broadcasts(text, actual)
        units = len(re.findall(r'<@!?\d+>|<@&\d+>', text))
        if broadcast:
            units += max(1, len(re.findall(r'@everyone|@here', text)))
        existing = next((row for row in records if row[1] == message_id), None)
        if existing and edited:
            records.remove(existing)
        if (broadcast or units >= mention_count) and (not existing or edited):
            records.append((existing[0] if existing else now, message_id, channel_id, broadcast))
        if records:
            self.entries[key] = records
        while len(self.entries) > self.capacity:
            self.entries.popitem(last=False)
        if units >= mention_count:
            return Finding('spam', 'light', 'Menções excessivas')
        if sum(row[3] for row in records) >= count:
            return Finding('spam', 'light', 'Menções globais repetidas')
        return None


class SpamTracker:
    def __init__(self, capacity=10000):
        self.entries = OrderedDict()
        self.capacity = capacity
        self.mentions = MentionTracker(capacity=capacity)
        self.link_entries = OrderedDict()

    def link_spam(self, key, message_id, channel_id, units, now):
        # Independent of historical infractions and old saved link_count/window settings.
        records = self.link_entries.pop(key, deque(maxlen=100))
        while records and now - records[0][0] > LINK_SPAM_WINDOW:
            records.popleft()
        previous = next((index for index, row in enumerate(records) if row[1] == message_id), None)
        if previous is not None:
            row = records[previous]
            records[previous] = (row[0], message_id, channel_id, max(row[3], units))
        elif units:
            records.append((now, message_id, channel_id, units))
        if records:
            self.link_entries[key] = records
        while len(self.link_entries) > self.capacity:
            self.link_entries.popitem(last=False)
        return units > 0 and sum(row[3] for row in records) >= LINK_SPAM_COUNT

    def check(self, guild_id, user_id, message_id, text, settings, *, edited=False, now=None, channel_id=None, media_count=0, mention_everyone=None, sticker_only=False):
        now = monotonic() if now is None else now
        mention = self.mentions.check(guild_id, user_id, message_id, text,
            count=settings.get('broadcast_count', 3), window=settings['window_seconds'],
            mention_count=settings['mention_count'], actual=mention_everyone, now=now,
            channel_id=channel_id, edited=edited)
        key = (guild_id, user_id)
        records = self.entries.pop(key, deque(maxlen=100))
        while records and now - records[0][0] > settings['window_seconds']:
            records.popleft()
        fingerprint = normalize(text).strip()
        digest = hashlib.blake2b(fingerprint.encode('utf-8'), digest_size=16).digest()
        link_units = len(link_targets(text)) + media_count
        link_spam = self.link_spam(key, message_id, channel_id, link_units, now)
        if not edited and not any(item[1] == message_id for item in records):
            records.append((now, message_id, digest, channel_id, link_units, sticker_only))
        elif edited:
            for index, record in enumerate(records):
                if record[1] == message_id:
                    records[index] = (record[0], message_id, digest, channel_id, max(record[4], link_units), sticker_only)
                    break
        self.entries[key] = records
        while len(self.entries) > self.capacity:
            self.entries.popitem(last=False)
        # Native stickers have their own flood count; two reactions must not
        # inherit a text burst or an old aggressive flood configuration.
        flood_records = [row for row in records if row[5] == sticker_only and
            (not sticker_only or now - row[0] <= 10)]
        flood_count = max(DEFAULTS['flood_count'], settings['flood_count']) if sticker_only else settings['flood_count']
        checks = [
            (not edited and len(flood_records) >= flood_count, 'Flood de mensagens'),
            (not edited and bool(fingerprint) and sum(item[2] == digest for item in records) >= settings['repeat_count'], 'Mensagens repetidas'),
            (len(re.findall(r'<a?:\w+:\d+>|[\U0001F000-\U0001FAFF\u2600-\u27BF]', text)) >= settings['emoji_count'], 'Emojis excessivos'),
            (bool(re.search(r'(.)\1{' + str(settings['repeated_chars'] - 1) + r',}', fingerprint)), 'Caracteres repetidos'),
        ]
        if mention:
            return mention
        if link_spam:
            return Finding('spam', 'light', 'Spam de links')
        # Link messages have their own threshold; repeat/character limits must
        # not turn the first or second normal URL into an immediate timeout.
        if link_units:
            return None
        return next((Finding('spam', 'light', reason) for match, reason in checks if match), None)

    def cleanup_targets(self, guild_id, user_id, message_id, reason):
        if reason == 'Menções globais repetidas':
            return [(row[2], row[1]) for row in self.mentions.entries.get((guild_id, user_id), ()) if row[3]]
        records = self.entries.get((guild_id, user_id), ())
        if reason == 'Flood de mensagens':
            current = next((record for record in records if record[1] == message_id), None)
            return [(record[3], record[1]) for record in records if current is not None and
                record[5] == current[5] and (not current[5] or current[0] - record[0] <= 10)]
        if reason == 'Mensagens repetidas':
            digest = next((record[2] for record in records if record[1] == message_id), None)
            return [(record[3], record[1]) for record in records if record[2] == digest]
        if reason == 'Spam de links':
            return [(row[2], row[1]) for row in self.link_entries.get((guild_id, user_id), ())]
        return []


def validate_settings(changes: dict) -> dict:
    if not isinstance(changes, dict) or set(changes) - set(DEFAULTS):
        raise ValueError('Configuração desconhecida.')
    for key, value in changes.items():
        if key in LIMITS:
            low, high = LIMITS[key]
            if type(value) is not int or not low <= value <= high:
                raise ValueError(f'{key}: informe um inteiro entre {low} e {high}.')
        elif key in {'enabled', 'observe', 'ai_enabled'}:
            if type(value) is not bool:
                raise ValueError(f'{key}: use true ou false.')
        elif key == 'log_channel_id':
            if value is not None and (type(value) is not int or not 0 < value < 2**63):
                raise ValueError('ID de canal inválido.')
        else:
            item_limit = 500 if key == 'words' else 100
            if not isinstance(value, list) or len(value) > item_limit:
                raise ValueError(f'{key}: use uma lista de até {item_limit} itens.')
            if key in {'channels', 'roles', 'users'}:
                if any(type(item) is not int or not 0 < item < 2**63 for item in value):
                    raise ValueError('Use IDs numéricos válidos.')
            elif any(not isinstance(item, str) or not 2 <= len(item) <= 80 for item in value):
                raise ValueError('Use textos entre 2 e 80 caracteres.')
            if key == 'domains':
                changes[key] = [item.lower().encode('idna').decode('ascii') for item in value]
                if any(not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,63}', item) for item in changes[key]):
                    raise ValueError('Informe domínios sem protocolo, caminho ou curingas.')
            if key == 'invites' and any(not re.fullmatch(r'[\w-]{2,80}', item) for item in value):
                raise ValueError('Informe somente os códigos dos convites.')
            char_limit = 40000 if key == 'words' else 1000
            if len(str(value)) > char_limit:
                raise ValueError(f'Lista muito extensa; limite esta lista a {char_limit} caracteres.')
    return changes
