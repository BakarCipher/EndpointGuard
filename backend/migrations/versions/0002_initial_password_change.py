"""Require initial bootstrap passwords to be changed."""
from alembic import op
import sqlalchemy as sa
revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None

def upgrade():
    # 0001 supports pre-existing development schemas and creates current metadata
    # for fresh databases; only add the column when upgrading an older schema.
    columns = {c['name'] for c in sa.inspect(op.get_bind()).get_columns('users')}
    if 'must_change_password' not in columns:
        op.add_column('users', sa.Column('must_change_password', sa.Boolean(), nullable=False, server_default=sa.false()))

def downgrade():
    with op.batch_alter_table('users') as batch:
        batch.drop_column('must_change_password')
