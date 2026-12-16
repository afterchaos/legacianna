import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent


def snowflake(value: str) -> str:
    if not isinstance(value, str) or not value.isascii() or not value.isdigit() or not 0 < int(value) < 2**64:
        raise ValueError('Expected a Discord snowflake as a decimal string')
    return value


@dataclass(frozen=True)
class Settings:
    token: str
    guild_id: str
    storage: Path
    writes: bool = False

    @classmethod
    def load(cls):
        load_dotenv(ROOT / '.env')
        token = os.getenv('DISCORD_BOT_TOKEN') or os.getenv('DISCORD_TOKEN')
        if not token:
            raise ValueError('DISCORD_BOT_TOKEN or DISCORD_TOKEN is required')
        guild = snowflake(os.getenv('DISCORD_MCP_GUILD_ID', ''))
        return cls(token, guild, ROOT / 'backups' / 'discord_mcp' / guild,
                   os.getenv('DISCORD_MCP_ENABLE_WRITES', 'false').lower() == 'true')
