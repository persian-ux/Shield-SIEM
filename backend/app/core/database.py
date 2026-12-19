import asyncio
import os

from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

DEFAULT_DATABASE_URL = (
    "sqlite+aiosqlite:////tmp/shield_siem.db"
    if os.environ.get("VERCEL")
    else "sqlite+aiosqlite:///./shield_siem.db"
)

DATABASE_URL = os.environ.get("DATABASE_URL", DEFAULT_DATABASE_URL)

engine = create_async_engine(
    DATABASE_URL,
    echo=False
)

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    expire_on_commit=False
)

_init_lock = asyncio.Lock()
_initialized = False


class Base(DeclarativeBase):
    pass


async def init_db():
    global _initialized
    async with _init_lock:
        if _initialized and not DATABASE_URL.startswith("sqlite+aiosqlite:////tmp/"):
            return
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        _initialized = True


async def get_db():
    if not _initialized:
        await init_db()
    async with AsyncSessionLocal() as session:
        yield session
