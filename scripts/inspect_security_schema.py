"""Read-only schema inventory. Never prints the DSN or table contents."""
import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import database

TABLES = ('trusted_users', 'protected_roles', 'role_permissions', 'role_requests',
          'security_logs', 'security_settings')


async def main() -> None:
    try:
        await database.connect_database()
        async with database.pool.acquire() as connection:
            async with connection.transaction(readonly=True):
                columns = await connection.fetch("""
                    SELECT table_name, column_name, data_type, is_nullable, column_default,
                           is_identity, identity_generation
                    FROM information_schema.columns
                    WHERE table_schema='public' AND table_name=ANY($1::text[])
                    ORDER BY table_name, ordinal_position
                """, list(TABLES))
                constraints = await connection.fetch("""
                    SELECT c.relname AS table_name, pg_get_constraintdef(k.oid) AS definition
                    FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid
                    JOIN pg_namespace n ON n.oid=c.relnamespace
                    WHERE n.nspname='public' AND c.relname=ANY($1::text[])
                """, list(TABLES))
                policies = await connection.fetch("""
                    SELECT c.relname AS table_name, c.relrowsecurity AS rls
                    FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                    WHERE n.nspname='public' AND c.relname=ANY($1::text[])
                """, list(TABLES))
        result = {'columns': [dict(r) for r in columns],
                  'constraints': [dict(r) for r in constraints],
                  'rls': [dict(r) for r in policies]}
        target = Path(__file__).resolve().parents[1] / 'docs' / 'security_schema.json'
        target.parent.mkdir(exist_ok=True)
        target.write_text(json.dumps(result, indent=2), encoding='utf-8')
        print(target.read_text(encoding='utf-8'))
    except Exception as error:
        print(f'Schema inspection failed: {type(error).__name__}', file=sys.stderr)
        raise SystemExit(1) from None
    finally:
        await database.close_database()


if __name__ == '__main__':
    asyncio.run(main())
