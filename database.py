
import os
import asyncpg
from dotenv import load_dotenv

load_dotenv()

pool = None


async def connect_database():
    global pool

    if pool is not None:
        return pool

    database_url = os.getenv("DATABASE_URL")

    if not database_url:
        raise RuntimeError("DATABASE_URL not configured.")

    new_pool = await asyncpg.create_pool(
        dsn=database_url,
        min_size=1,
        max_size=5,
        command_timeout=30,
        ssl="require",
        timeout=15,
        statement_cache_size=0,
    )

    try:
        async with new_pool.acquire() as connection:
            await connection.fetchval("SELECT 1")
    except BaseException:
        await new_pool.close()
        raise
    pool = new_pool

    print("[DATABASE] Successfully connected to PostgreSQL.")


async def close_database():
    global pool

    if pool is not None:
        await pool.close()
        pool = None
