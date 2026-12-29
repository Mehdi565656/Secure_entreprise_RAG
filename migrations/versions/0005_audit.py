"""The audit log, and the list of documents an admin manages (plan sections 7, 8.5 and 9.1)."""

from alembic import op

revision = "0005"
down_revision = "0004"

TENANT = "tenant_id = (SELECT current_setting('app.tenant', true))"
USER = "user_id = (SELECT current_setting('app.user', true))"
AUDITOR = "(SELECT current_setting('app.auditor', true)) = 'true'"
MANAGED = """owner_department = ANY (
    (SELECT nullif(current_setting('app.manages', true), '')::text[])::text[])"""


def upgrade() -> None:
    # The checks leave no column that could hold a question, a title or document text.
    op.execute(r"""
        CREATE TABLE audit_events (
            id uuid PRIMARY KEY DEFAULT uuidv7(),
            tenant_id text NOT NULL REFERENCES tenants,
            user_id text NOT NULL,
            event_type text NOT NULL CHECK (event_type IN ('sign_in', 'chat', 'open_document',
                'manage', 'grant', 'revoke', 'upload', 'delete', 'audit')),
            decision text NOT NULL CHECK (
                decision IN ('allowed', 'denied', 'answered', 'no_answer', 'failed')),
            document_ids uuid[] NOT NULL DEFAULT '{}',
            target text CHECK (target ~ '^(user|group|upload):[^\s:#*]{1,200}$'),
            latency_ms integer,
            query_hash text CHECK (query_hash ~ '^[0-9a-f]{64}$'),
            created_at timestamptz NOT NULL DEFAULT now()
        )
    """)
    op.execute("CREATE INDEX audit_events_newest ON audit_events (tenant_id, id)")
    op.execute("ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE audit_events FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY read ON audit_events FOR SELECT TO secure_rag_app"
        f" USING ({TENANT} AND {AUDITOR})"
    )
    op.execute(
        f"CREATE POLICY add ON audit_events FOR INSERT TO secure_rag_app"
        f" WITH CHECK ({TENANT} AND {USER})"
    )
    # No UPDATE, DELETE or TRUNCATE, so the application can only add (S22).
    op.execute("GRANT SELECT, INSERT ON audit_events TO secure_rag_app")
    # A row of `documents` holds the title and labels. The text is in `chunks`, which has no
    # policy like this one, so managing a document still does not show what it says.
    op.execute(
        f"CREATE POLICY manage ON documents FOR SELECT TO secure_rag_app"
        f" USING ({TENANT} AND {MANAGED})"
    )


def downgrade() -> None:
    op.execute("DROP POLICY manage ON documents")
    op.execute("DROP TABLE audit_events")
