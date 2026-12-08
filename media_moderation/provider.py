import base64
import math
from collections import deque
from time import monotonic

import aiohttp

import config
from media_moderation.rules import Result, unverified

MAPPING = {'sexual': ('sexual', 'severe', 'Possível conteúdo sexual explícito'),
    'violence/graphic': ('gore', 'severe', 'Possível violência gráfica'),
    'self-harm': ('self_harm', 'critical', 'Possível incentivo ou representação de automutilação'),
    'self-harm/intent': ('self_harm', 'critical', 'Possível risco de automutilação'),
    'self-harm/instructions': ('self_harm', 'critical', 'Possível incentivo à automutilação')}


def parse_response(data, settings):
    model = data.get('model')
    rows = data.get('results')
    if not isinstance(model, str) or not model or not isinstance(rows, list) or len(rows) != 1:
        raise ValueError('Invalid moderation response')
    row = rows[0]
    scores, flags, applied = (row[key] for key in ('category_scores', 'categories', 'category_applied_input_types'))
    results = []
    for key, (category, severity, reason) in MAPPING.items():
        score = scores.get(key)
        if type(score) not in (int, float) or not math.isfinite(score) or not 0 <= score <= 1 or type(flags.get(key)) is not bool:
            raise ValueError('Invalid moderation score')
        if 'image' not in applied.get(key, []):
            raise ValueError('Missing image classification')
        if flags[key] and category in settings['blocked_categories']:
            # Contextual categories and intermediate scores always require human review.
            review = score < settings['threshold'] or category == 'self_harm'
            results.append(Result(category, severity, score, reason, review, model))
    if results:
        return max(results, key=lambda item: (not item.review, item.score))
    # The model does not cover visual hate, scams, OCR, personal data or harassment.
    return Result('partial', reason='Categorias visuais consultadas sem alerta; cobertura parcial', model=model)


class OpenAIModeration:
    def __init__(self, repository):
        self.repo = repository
        self.next_request = 0
        self.requests = deque()

    @property
    def version(self):
        return config.MEDIA_MODERATION_MODEL

    async def classify(self, frame, guild_id, settings):
        if not config.OPENAI_API_KEY or not settings['ai_enabled']:
            return unverified('IA visual não configurada')
        if monotonic() < self.next_request:
            return unverified('Limite de requisições ou indisponibilidade temporária da IA')
        while self.requests and monotonic() - self.requests[0] >= 60:
            self.requests.popleft()
        if len(self.requests) >= settings['requests_per_minute']:
            return unverified('Limite de requisições por minuto atingido')
        if not await self.repo.reserve(guild_id, settings['daily_limit']):
            return unverified('Limite diário de análises atingido')
        self.requests.append(monotonic())
        payload = dict(model=self.version, input=[dict(type='image_url', image_url={
            'url': 'data:image/jpeg;base64,' + base64.b64encode(frame).decode('ascii')})])
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10), trust_env=False) as session:
                async with session.post('https://api.openai.com/v1/moderations', json=payload,
                        headers={'Authorization': f'Bearer {config.OPENAI_API_KEY}'}, allow_redirects=False) as response:
                    if response.status != 200:
                        raise ValueError('Provider unavailable')
                    body = bytearray()
                    async for chunk in response.content.iter_chunked(16384):
                        body.extend(chunk)
                        if len(body) > 65536:
                            raise ValueError('Oversize response')
                    import json
                    return parse_response(json.loads(body), settings)
        except (aiohttp.ClientError, TimeoutError, ValueError, KeyError, TypeError, AttributeError):
            self.next_request = monotonic() + 30
            return unverified('IA indisponível ou resposta inválida')
