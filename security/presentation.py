"""Shared presentation for administrative messages, without Discord API lookups."""
from __future__ import annotations

import discord

PAGE_SIZE = 10
ACTIONS = {
    'bypass_added': 'Bypass de moderação adicionado',
    'bypass_removed': 'Bypass de moderação removido',
    'protection_config': 'Configuração da central de segurança',
    'managed_bot_power_containment': 'Poderes de bot gerenciado retirados',
    'antiraid_attacker_containment': 'Contenção de atacante • AntiRaid',
    'mass_action_observed': 'Timeout ou exclusão de canal observado',
    'mass_action_unidentified': 'Timeout ou canal excluído sem autoria identificada',
    'mass_action_attack': 'Timeouts ou canais excluídos em massa',
    'mass_action_contained': 'Contenção por timeouts ou canais em massa',
    'mass_timeout_reversal': 'Reversão de timeout em massa',
    'automod_spam_containment': 'Retirada de cargos sensíveis por spam',
    'admin_activation_blocked': 'Administrador ativado em cargo',
    'admin_activation_contained': 'Contenção por ativar Administrador',
    'protected_actor_power_removed': 'Cargo de poder retirado por violação',
    'protected_actor_contained': 'Contenção por alteração de cargo protegido',
    'protected_role_access': 'Permissão para cargo protegido', 'protected_role_authorized': 'Alteração protegida autorizada',
    'protected_role_blocked': 'Cargo protegido alterado sem permissão', 'protected_role_reversal': 'Reversão de cargo protegido',
    'mass_role_attack': 'Alterações em massa detectadas', 'mass_role_followup': 'Continuação de alteração em massa',
    'mass_role_contained': 'Resultado da contenção', 'role_changes_observed': 'Alterações de cargos observadas',
    'role_changes_unidentified': 'Alterações sem responsável identificado',
    'person_access_changed': 'Acesso pessoal alterado',
    'government_policy_changed': 'Acesso por cargo alterado',
    'trust_changed': 'Confiança alterada', 'role_protection': 'Proteção de cargo alterada',
    'role_authorization': 'Autorização de cargo alterada', 'role_requested': 'Alteração de cargo solicitada',
    'role_intent': 'Operação registrada', 'role_approved': 'Solicitação aprovada',
    'role_denied': 'Solicitação recusada', 'role_granted': 'Cargo concedido',
    'role_revoked': 'Cargo removido', 'security_config': 'Configuração alterada',
    'external_role_grant': 'Concessão externa', 'external_role_removal': 'Remoção externa',
    'request_expired': 'Solicitação expirada', 'reconciliation_required': 'Revisão necessária',
    'member_departed': 'Membro saiu do servidor', 'command_rejected': 'Comando recusado',
    'sensitive_role_created': 'Cargo sensível criado', 'protected_role_deleted': 'Cargo protegido excluído',
    'role_permissions_or_position': 'Permissões ou posição de cargo alteradas',
    'role_permissions_changed': 'Permissões de cargo alteradas',
    'role_position_changed': 'Cargo movido • edição confirmada',
    'role_position_observed': 'Variação de posição observada',
    'channel_privilege_overwrite': 'Permissões de canal ampliadas', 'legacy_bulk_role': 'Alteração de cargos em massa',
}

def reference(entity_id: int | None, kind: str = 'member') -> str:
    if type(entity_id) is not int or not 0 < entity_id < 2**63:
        return 'Não identificado'
    prefix = {'member': '@', 'role': '@&', 'channel': '#'}[kind]
    return f'<{prefix}{entity_id}>\nID: `{entity_id}`'

def yes_no(value: bool) -> str:
    return 'Sim' if value else 'Não'

def safe_text(value: str, limit: int = 900) -> str:
    return discord.utils.escape_mentions(discord.utils.escape_markdown(str(value)))[:limit]

def operation_fields(actor_id=None, target_id=None, role_id=None, reason=None, number=None) -> list[tuple[str, str, bool]]:
    fields = []
    if target_id is not None:
        fields.append(('Membro', reference(target_id), True))
    if role_id is not None:
        fields.append(('Cargo', reference(role_id, 'role'), True))
    if actor_id is not None:
        fields.append(('Responsável', reference(actor_id), True))
    if number is not None:
        fields.append(('Protocolo', f'`{number}`', False))
    if reason:
        fields.append(('Motivo', safe_text(reason), False))
    return fields

def setting_fields(changes: dict) -> list[tuple[str, str, bool]]:
    labels = {'enabled': 'Proteção', 'lockdown': 'Trava de emergência', 'contain_unknown': 'Conter responsável desconhecido',
              'restore_removals': 'Restaurar remoções seguras', 'mass_threshold': 'Limite de alterações em massa',
              'block_admin_activation': 'Punir ativação de Administrador',
              'request_ttl': 'Validade dos pedidos', 'log_channel_id': 'Canal de registros',
              'approval_channel_id': 'Canal de aprovações'}
    fields = []
    for key, value in changes.items():
        if key in {'log_channel_id', 'approval_channel_id'}:
            text = reference(value, 'channel')
        elif type(value) is bool:
            text = 'Ativado' if value else 'Desativado'
        elif key == 'request_ttl':
            text = f'{value // 60} minutos'
        elif key == 'mass_threshold':
            text = f'{value} alterações em 15 segundos'
        else:
            text = safe_text(value)
        fields.append((labels.get(key, 'Configuração'), text, True))
    return fields

def result_label(value: str | None) -> str:
    return {'already_reverted': 'O cargo já estava no estado correto',
            'unsafe_restore_skipped': 'Não devolvido: cargo com permissões sensíveis. Revisão do proprietário necessária.',
            'protected_reversal_failed': 'Não foi possível reverter. Confira a hierarquia e as permissões do bot.',
            'partial': 'Contenção parcial • confira os limites do bot', 'stale': 'Evento antigo • somente registro',
            'containment_pending': 'Contenção iniciada', 'authorized': 'Autorizada', 'unauthorized': 'Não autorizada',
            'unidentified': 'Responsável não identificado', 'success': 'Concluída',
            'manual_review': 'Revisão manual necessária', 'alert_only': 'Alerta para revisão',
            'observed_only': 'Posição observada • edição direta não confirmada',
            'unauthorized_containment_failed': 'Não autorizada • falha na contenção',
            'unidentified_containment_failed': 'Responsável desconhecido • falha na contenção',
            'trust_and_permissions_revoked': 'Confiança e autorizações revogadas'}.get(value, 'Registrada para auditoria')
