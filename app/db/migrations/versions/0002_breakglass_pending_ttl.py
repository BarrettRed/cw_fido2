"""Add pending_expires_at to breakglass_requests.

Revision ID: 0002_breakglass_pending_ttl
Revises: 0001_initial
"""

from __future__ import annotations

from alembic import op

revision = "0002_breakglass_pending_ttl"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE breakglass_requests ADD COLUMN IF NOT EXISTS pending_expires_at TIMESTAMPTZ")


def downgrade() -> None:
    op.execute("ALTER TABLE breakglass_requests DROP COLUMN IF EXISTS pending_expires_at")
