"""The permission outbox and conversations (plan sections 8.1 and 9.1)."""

from alembic import op

revision = "0003"
down_revision = "0002"

TENANT = "tenant_id = (SELECT current_setting('app.tenant', true))"
OWNER = "user_id = (SELECT current_setting('app.user', true))"
OWN_CONVERSATION = "IN (SELECT id FROM conversations)"
OWN_MESSAGE = "IN (SELECT id FROM messages)"
# Each table relies on the policy of the one above it, so the owner rule exists once.
POLICIES = {
    "conversations": f"{TENANT} AND {OWNER}",
    "messages": f"{TENANT} AND conversation_id {OWN_CONVERSATION}",
    "message_sources": f"{TENANT} AND message_id {OWN_MESSAGE}",
}


def upgrade() -> None:
    # Normally created by deploy/postgres/roles.sql. Test databases do not run that file.
    op.execute("""
        DO $$ BEGIN
            IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'secure_rag_worker') THEN
                CREATE ROLE secure_rag_worker NOLOGIN NOSUPERUSER NOBYPASSRLS;
            END IF;
        END $$
    """)
    op.execute("""
        CREATE TABLE permission_outbox (
            id uuid PRIMARY KEY DEFAULT uuidv7(),
            tenant_id text NOT NULL,
            document_id uuid NOT NULL,
            status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'done')),
            created_at timestamptz NOT NULL DEFAULT now(),
            due_at timestamptz NOT NULL,
            FOREIGN KEY (tenant_id, document_id)
                REFERENCES documents (tenant_id, id) ON DELETE CASCADE
        )
    """)
    op.execute(
        "CREATE INDEX permission_outbox_due ON permission_outbox (due_at) WHERE status = 'pending'"
    )
    op.execute("ALTER TABLE users ADD UNIQUE (tenant_id, id)")
    op.execute("""
        CREATE TABLE conversations (
            id uuid PRIMARY KEY DEFAULT uuidv7(),
            tenant_id text NOT NULL,
            user_id text NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            UNIQUE (tenant_id, id),
            FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
        )
    """)
    op.execute("CREATE INDEX conversations_owner ON conversations (tenant_id, user_id)")
    op.execute("""
        CREATE TABLE messages (
            id uuid PRIMARY KEY DEFAULT uuidv7(),
            tenant_id text NOT NULL,
            conversation_id uuid NOT NULL,
            question text NOT NULL,
            answer text NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            UNIQUE (tenant_id, id),
            FOREIGN KEY (tenant_id, conversation_id)
                REFERENCES conversations (tenant_id, id) ON DELETE CASCADE
        )
    """)
    op.execute("CREATE INDEX messages_conversation ON messages (conversation_id, created_at)")
    # No foreign key to documents on purpose. Deleting a document would remove its row here, and
    # the answer built on it would look as if it had no source and could be reused.
    op.execute("""
        CREATE TABLE message_sources (
            tenant_id text NOT NULL,
            message_id uuid NOT NULL,
            document_id uuid NOT NULL,
            PRIMARY KEY (message_id, document_id),
            FOREIGN KEY (tenant_id, message_id) REFERENCES messages (tenant_id, id)
                ON DELETE CASCADE
        )
    """)
    for table in ("permission_outbox", *POLICIES):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    for table, condition in POLICIES.items():
        op.execute(f"CREATE POLICY read ON {table} FOR SELECT USING ({condition})")
        op.execute(f"CREATE POLICY add ON {table} FOR INSERT WITH CHECK ({condition})")
        op.execute(f"GRANT SELECT, INSERT ON {table} TO secure_rag_app")
    # The application announces a change. Only the worker reads it and writes `document_acl`.
    op.execute(
        f"CREATE POLICY add ON permission_outbox FOR INSERT TO secure_rag_app WITH CHECK ({TENANT})"
    )
    op.execute("GRANT INSERT ON permission_outbox TO secure_rag_app")
    op.execute("CREATE POLICY work ON permission_outbox TO secure_rag_worker USING (true)")
    op.execute("GRANT SELECT, UPDATE ON permission_outbox TO secure_rag_worker")
    op.execute("CREATE POLICY work ON document_acl TO secure_rag_worker USING (true)")
    op.execute("GRANT SELECT, INSERT, DELETE ON document_acl TO secure_rag_worker")


def downgrade() -> None:
    op.execute("DROP POLICY work ON document_acl")
    op.execute("REVOKE ALL ON document_acl FROM secure_rag_worker")
    op.execute("DROP TABLE message_sources, messages, conversations, permission_outbox")
    op.execute("ALTER TABLE users DROP CONSTRAINT users_tenant_id_id_key")
