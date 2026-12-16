import argparse
import json

from .settings import Settings
from .store import Store


def main():
    parser = argparse.ArgumentParser(description='Independent Legacianna Discord MCP')
    sub = parser.add_subparsers(dest='command')
    approve = sub.add_parser('approve', help='Human-only local approval; never exposed as an MCP tool')
    approve.add_argument('plan_id')
    approve.add_argument('--confirm', required=True)
    args = parser.parse_args()
    if args.command == 'approve':
        settings = Settings.load()
        store = Store(settings.storage)
        try:
            plan = store.plan(args.plan_id)
            if args.confirm != f'APPROVE {args.plan_id}':
                raise ValueError('Expected --confirm "APPROVE <plan_id>"')
            if plan['payload']['guild_id'] != settings.guild_id:
                raise ValueError('Guild mismatch')
            store.transition(args.plan_id, 'pending', 'approved')
            store.audit('local_approval', 'approved', {'plan_id': args.plan_id, 'change': plan['payload']['change']})
            print(json.dumps({'plan_id': args.plan_id, 'status': 'approved'}, indent=2))
        finally:
            store.db.close()
    else:
        from .server import create_server
        create_server().run(transport='stdio')


if __name__ == '__main__':
    main()
