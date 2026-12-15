"""Initial schema.

The schema is created from the SQLAlchemy metadata, so the migration and app/db/models.py
cannot diverge.

Revision ID: 0001_initial
Revises:
"""

from alembic import op

from app.db.models import Base

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    Base.metadata.create_all(bind=op.get_bind())


def downgrade() -> None:
    Base.metadata.drop_all(bind=op.get_bind())
