"""Alembic environment: DB_URL is taken from the environment."""

from __future__ import annotations

import os

from alembic import context
from sqlalchemy import create_engine

from app.db.models import Base

target_metadata = Base.metadata


def run_migrations_online() -> None:
    url = os.environ.get("DB_URL", "postgresql+psycopg://fido2:fido2@localhost:55432/fido2")
    engine = create_engine(url)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


run_migrations_online()
