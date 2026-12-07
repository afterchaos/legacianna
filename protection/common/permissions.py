BLOCKED = dict(view_channel=False, send_messages=False, send_messages_in_threads=False,
               create_public_threads=False, create_private_threads=False, connect=False,
               speak=False, add_reactions=False)
CHAT_BLOCKED = dict(send_messages=False, send_messages_in_threads=False,
                    create_public_threads=False, create_private_threads=False)


def restore_fields(current, original, applied):
    restored, conflicts = {}, []
    for key, value in applied.items():
        if key.startswith('_'):
            continue
        if current.get(key) == value:
            restored[key] = original.get(key)
        elif current.get(key) != original.get(key):
            conflicts.append(key)
    return restored, conflicts


