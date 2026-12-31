from contextlib import contextmanager
import logging
import os
from pathlib import Path
from typing import Any, Iterator

from dotenv import load_dotenv

_BACKEND_DIR = Path(__file__).resolve().parents[2]
_ROOT_DIR = _BACKEND_DIR.parent
load_dotenv(_BACKEND_DIR / ".env", override=False)
load_dotenv(_ROOT_DIR / ".env", override=False)

logger = logging.getLogger("neon_db")

try:
    import psycopg2
    from psycopg2.extras import Json, RealDictCursor
    from psycopg2.pool import SimpleConnectionPool

    PSYCOPG2_AVAILABLE = True
except ImportError:  # pragma: no cover
    psycopg2 = None
    Json = None
    RealDictCursor = None
    SimpleConnectionPool = None
    PSYCOPG2_AVAILABLE = False

_pool = None


def _get_database_url() -> str:
    url = os.getenv("DATABASE_URL", "").strip()
    if url.startswith("postgresql+psycopg2://"):
        url = "postgresql://" + url[len("postgresql+psycopg2://"):]
    return url


def db_enabled() -> bool:
    return PSYCOPG2_AVAILABLE and bool(_get_database_url())


def get_pool():
    global _pool
    if not db_enabled():
        return None
    if _pool is None or _pool.closed:
        _pool = SimpleConnectionPool(
            minconn=1,
            maxconn=10,
            dsn=_get_database_url(),
            connect_timeout=10,
        )
    return _pool


@contextmanager
def get_conn() -> Iterator[Any]:
    pool = get_pool()
    if pool is None:
        raise RuntimeError("DATABASE_URL is not configured or psycopg2 is not installed.")
    conn = pool.getconn()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        pool.putconn(conn)


def query_all(sql: str, params: tuple | list = ()) -> list[dict]:
    with get_conn() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(sql, params)
            return [dict(row) for row in cur.fetchall()]


def query_one(sql: str, params: tuple | list = ()) -> dict | None:
    with get_conn() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(sql, params)
            row = cur.fetchone()
            return dict(row) if row is not None else None


def execute(sql: str, params: tuple | list = ()) -> int:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.rowcount


def to_json(value: Any):
    return Json(value) if Json is not None else value
