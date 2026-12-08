from __future__ import annotations

import hashlib
from collections import deque
from dataclasses import dataclass
from time import monotonic

from automod.rules import DEFAULTS as SPAM_DEFAULTS, MentionTracker, SpamTracker, broadcasts, link_targets, normalize
from automod.media import rich_message_text

LEVELS = ('NORMAL', 'ALERTA', 'RAID', 'CRÍTICO')
DEFAULTS = dict(enabled=False, observe=True, log_channel_id=None, quarantine_role_id=None,
    verification_channel_id=None, verification_message_id=None, lockdown_channels=[], authorized_bots=[],
    alert_count=5, alert_window=10, raid_count=10, raid_window=15,
    critical_count=20, critical_window=15, young_days=7, young_count=5,
    coordinated_users=4, coordinated_window=15, critical_users=10,
    stability_seconds=300, minimum_stay=120, verification_days=7,
    quarantine_new=False, verify_alert=False, pause_invites=True,
    restrict_messages=True, block_links=True, strict_spam=True,
    restrict_mentions=True, slowmode=True, slowmode_seconds=15,
    broadcast_count=3, broadcast_window=10, mention_count=6,
    remove_attacker_roles=True, timeout_attackers=True, timeout_minutes=30,
    channel_delete_count=2, channel_create_count=5, destructive_window=5,
    burst_count=12, burst_window=3, recovery_enabled=False, recovery_quiet_seconds=10,
    recovery_require_structure=True)
LIMITS = dict(alert_count=(2, 500), alert_window=(2, 120), raid_count=(3, 500),
    raid_window=(2, 120), critical_count=(4, 1000), critical_window=(2, 120),
    young_days=(1, 365), young_count=(2, 500), coordinated_users=(3, 100),
    coordinated_window=(2, 120), critical_users=(4, 500), stability_seconds=(60, 86400),
    minimum_stay=(10, 86400), verification_days=(1, 365), slowmode_seconds=(1, 21600),
    broadcast_count=(2, 20), broadcast_window=(2, 120), mention_count=(1, 100), timeout_minutes=(1, 40320),
    channel_delete_count=(2, 50), channel_create_count=(3, 100), destructive_window=(1, 30),
    burst_count=(6, 100), burst_window=(1, 30), recovery_quiet_seconds=(5, 600))


def validate(changes):
    if not isinstance(changes, dict) or changes.keys() - DEFAULTS.keys():
        raise ValueError('Configuração desconhecida.')
    for key, value in changes.items():
        if key in LIMITS:
            low, high = LIMITS[key]
            if type(value) is not int or not low <= value <= high:
                raise ValueError(f'{key}: use um inteiro entre {low} e {high}.')
        elif isinstance(DEFAULTS[key], bool):
            if type(value) is not bool:
                raise ValueError(f'{key}: use true ou false.')
        elif key.endswith('_id'):
            if value is not None and (type(value) is not int or not 0 < value < 2**63):
                raise ValueError('ID inválido.')
        elif not isinstance(value, list) or len(value) > 100 or any(
                type(item) is not int or not 0 < item < 2**63 for item in value):
            raise ValueError('Use listas de até 100 IDs numéricos.')
    merged = {**DEFAULTS, **changes}
    if not merged['alert_count'] <= merged['raid_count'] <= merged['critical_count']:
        raise ValueError('Os limites de entradas devem ser crescentes.')
    if merged['critical_users'] < merged['coordinated_users']:
        raise ValueError('O limite crítico deve ser maior que o limite de coordenação.')
    return changes


@dataclass(frozen=True)
class Evidence:
    level: int
    joins: int
    young: int
    signals: tuple[str, ...]
    suspects: frozenset[int]


def server_attack(evidence):
    return evidence is not None and bool(set(evidence.signals) & {
        'channel_delete', 'channel_create', 'coordinated_attack', 'administrative_mass_attack', 'administrative_manual'})


class Detector:
    def __init__(self, spam=None, mentions=None):
        self.joins = deque(maxlen=1000)
        self.messages = deque(maxlen=2000)
        self.spam = spam or SpamTracker(capacity=256)
        self.mentions = mentions or MentionTracker(capacity=256)
        self.mention_finding = None

    def join(self, member, settings, *, now=None):
        now = monotonic() if now is None else now
        young = (member.joined_at - member.created_at).total_seconds() < settings['young_days'] * 86400
        bot = member.bot and member.id not in settings['authorized_bots']
        if not any(item[1] == member.id for item in self.joins):
            self.joins.append((now, member.id, young, bot))
        return self.evaluate(settings, now=now)

    def message(self, message, settings, *, now=None):
        now = monotonic() if now is None else now
        self.mention_finding = None
        if any(item[1] == message.id for item in self.messages):
            return self.evaluate(settings, now=now)
        rich_text = rich_message_text(message)
        text = normalize(rich_text).strip()
        digest = hashlib.blake2b(text.encode(), digest_size=16).digest() if len(text) >= 16 else None
        links = tuple(sorted(set(host for host, _ in link_targets(rich_text))))[:10]
        actual = getattr(message, 'mention_everyone', None)
        spam = self.spam.check(message.guild.id, message.author.id, message.id,
            message.content, SPAM_DEFAULTS, now=now, channel_id=message.channel.id, mention_everyone=actual)
        self.mention_finding = self.mentions.check(message.guild.id, message.author.id, message.id,
            message.content, count=settings['broadcast_count'], window=settings['broadcast_window'],
            mention_count=settings['mention_count'], actual=actual, now=now, channel_id=message.channel.id)
        mentions = bool(self.mention_finding) or broadcasts(message.content, actual)
        self.messages.append((now, message.id, message.author.id, digest, links, bool(spam), mentions,
                              bool(self.mention_finding), message.channel.id))
        return self.evaluate(settings, now=now)

    def evaluate(self, settings, *, now=None):
        now = monotonic() if now is None else now
        while self.joins and now - self.joins[0][0] > 120:
            self.joins.popleft()
        while self.messages and now - self.messages[0][0] > settings['coordinated_window']:
            self.messages.popleft()
        counts = {name: sum(now - row[0] <= settings[name + '_window'] for row in self.joins)
                  for name in ('alert', 'raid', 'critical')}
        recent = [r for r in self.joins if now - r[0] <= settings['raid_window']]
        young = sum(r[2] for r in recent)
        bots = {r[1] for r in recent if r[3]}
        groups, spam, mentions, offenders = {}, set(), set(), set()
        for _, _, user, digest, links, bad, mass, abuse, _channel in self.messages:
            if digest:
                groups.setdefault(('text', digest), set()).add(user)
            for host in links:
                groups.setdefault(('link', host), set()).add(user)
            if bad:
                spam.add(user)
            if mass:
                mentions.add(user)
            if abuse:
                offenders.add(user)
        signals, suspects = [], set()
        for kind, users in [(key[0], users) for key, users in groups.items()] + [('spam', spam), ('mentions', mentions)]:
            if len(users) >= settings['coordinated_users']:
                signals.append(kind)
                suspects.update(users)
        if offenders:
            signals.append('mention_abuse')
            suspects.update(offenders)
        if bots:
            signals.append('unauthorized_bots')
            suspects.update(bots)
        if young >= settings['young_count']:
            signals.append('young_wave')
        # Join volume plus age alone never confirms an attack.
        level = int(counts['alert'] >= settings['alert_count'] or bool(offenders or bots)
                    or len(spam) >= settings['coordinated_users'])
        # Shared greetings, links and several ordinary floods do not prove a raid.
        # Require many actual abusive pingers sharing a payload across channels.
        coordinated_attack = set()
        for users in groups.values():
            abusive = users & offenders
            if len(abusive) >= max(settings['critical_users'], settings['coordinated_users']):
                coordinated_attack.update(abusive)
        channels = {row[8] for row in self.messages if row[2] in coordinated_attack}
        if coordinated_attack and len(channels) >= 2:
            signals.append('coordinated_attack')
            suspects = coordinated_attack
            level = 3
        return Evidence(level, max(counts.values()), young, tuple(sorted(set(signals))), frozenset(suspects))
