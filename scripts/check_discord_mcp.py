"""Read-only integration check using the official MCP stdio client."""
import asyncio
import json
import os
from pathlib import Path
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parent.parent


async def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--guild-id', required=True)
    args = parser.parse_args()
    env = dict(os.environ, DISCORD_MCP_GUILD_ID=args.guild_id, DISCORD_MCP_ENABLE_WRITES='false')
    parameters = StdioServerParameters(command=sys.executable, args=['-m', 'discord_mcp'], cwd=str(ROOT), env=env)
    async with stdio_client(parameters) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            listing = await session.list_tools()
            names = {tool.name for tool in listing.tools}
            assert len(names) == 14, names
            results = {}

            async def call(name, arguments=None):
                result = await session.call_tool(name, arguments or {})
                if result.isError:
                    raise RuntimeError(f'{name} failed: {result.content}')
                results[name] = 'ok'
                structured = result.structuredContent
                if structured is not None:
                    return structured.get('result', structured)
                return json.loads(next(item.text for item in result.content if item.type == 'text'))

            guild = await call('read_server_info')
            assert guild['id'] == args.guild_id
            roles = await call('read_roles')
            channels = await call('read_channels')
            member = await call('read_member', {'member_id': guild['owner_id']})
            await call('read_members', {'limit': 1})
            for kind in ('emojis', 'stickers'):
                await call('read_assets', {'kind': kind})
            if channels:
                await call('read_permissions', {'member_id': member['user']['id'], 'channel_id': channels[0]['id']})
            await call('read_structure_issues')
            exported = await call('read_export_structure')
            assert exported['guild']['id'] == args.guild_id
            await call('read_operations', {'limit': 5})
            print(json.dumps({'tools_discovered': len(names), 'guild_id': guild['id'],
                              'roles': len(roles), 'channels': len(channels), 'reads': results}, indent=2))


if __name__ == '__main__':
    asyncio.run(main())
