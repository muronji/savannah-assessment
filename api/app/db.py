"""PostgreSQL access through a connection pool.

Rule: every query uses parameters (%s placeholders). Values are never formatted into SQL text,
so user input can't change the meaning of a query (prevents SQL injection).
"""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool


class Database:
    def __init__(self, url: str) -> None:
        self._pool = ConnectionPool(
            url,
            min_size=1,
            max_size=10,
            open=False,
            kwargs={"row_factory": dict_row},
            name="claims-api",
            # F-023: test each connection before handing it out; replace it if the server closed it
            # (e.g. after a database restart). Without this, the first request on a dead connection gets HTTP 500.
            check=ConnectionPool.check_connection,
        )

    def open(self) -> None:
        self._pool.open(wait=True, timeout=15)

    def close(self) -> None:
        self._pool.close()

    @contextmanager
    def transaction(self) -> Iterator[psycopg.Connection]:
        """One connection, one transaction: committed on success, rolled back on any error."""
        with self._pool.connection() as conn:
            with conn.transaction():
                yield conn

    def fetch_one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        with self.transaction() as conn:
            return conn.execute(sql, params).fetchone()

    def fetch_all(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            return conn.execute(sql, params).fetchall()

    def ping(self) -> bool:
        try:
            return self.fetch_one("SELECT 1 AS ok") is not None
        except psycopg.Error:
            return False
