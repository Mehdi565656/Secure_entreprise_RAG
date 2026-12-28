"""Uploads and their queue (plan sections 7 and 8.2)."""

from alembic import op

revision = "0004"
down_revision = "0003"

OWN = """tenant_id = (SELECT current_setting('app.tenant', true))
    AND user_id = (SELECT current_setting('app.user', true))"""
# What the ingestion worker may do. It serves every tenant, so its policies have no condition.
WORK = {
    "documents": "SELECT, INSERT, UPDATE, DELETE",
    "chunks": "SELECT, INSERT, DELETE",
    "document_acl": "SELECT, INSERT, DELETE",
    "ingestion_jobs": "SELECT, UPDATE",
}


def upgrade() -> None:
    # Normally created by deploy/postgres/roles.sql. Test databases do not run that file.
    op.execute("""
        DO $$ BEGIN
            IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'secure_rag_ingest') THEN
                CREATE ROLE secure_rag_ingest NOLOGIN NOSUPERUSER NOBYPASSRLS;
            END IF;
        END $$
    """)
    op.execute("""
        ALTER TABLE documents
            ADD COLUMN uploader text,
            ADD COLUMN flags text[] NOT NULL DEFAULT '{}'
    """)
    op.execute("""
        CREATE TABLE ingestion_jobs (
            id uuid PRIMARY KEY DEFAULT uuidv7(),
            tenant_id text NOT NULL,
            user_id text NOT NULL,
            action text NOT NULL CHECK (action IN ('upload', 'delete')),
            document_id uuid,
            file_name text NOT NULL,
            department text NOT NULL,
            project text,
            sensitivity text NOT NULL,
            content bytea NOT NULL,
            status text NOT NULL DEFAULT 'waiting'
                CHECK (status IN ('waiting', 'done', 'quarantined', 'failed')),
            reason text NOT NULL DEFAULT '',
            flags text[] NOT NULL DEFAULT '{}',
            created_at timestamptz NOT NULL DEFAULT now(),
            FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
        )
    """)
    op.execute(
        "CREATE INDEX ingestion_jobs_waiting ON ingestion_jobs (created_at)"
        " WHERE status = 'waiting'"
    )
    op.execute("ALTER TABLE ingestion_jobs ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ingestion_jobs FORCE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY read ON ingestion_jobs FOR SELECT TO secure_rag_app USING ({OWN})")
    op.execute(
        f"CREATE POLICY add ON ingestion_jobs FOR INSERT TO secure_rag_app WITH CHECK ({OWN}"
        " AND status = 'waiting')"
    )
    # Not `content`: a file cannot be read back before it has been checked.
    op.execute(
        "GRANT SELECT (id, tenant_id, user_id, action, document_id, status, reason, flags)"
        " ON ingestion_jobs TO secure_rag_app"
    )
    op.execute("GRANT INSERT ON ingestion_jobs TO secure_rag_app")
    for table, rights in WORK.items():
        op.execute(f"CREATE POLICY ingest ON {table} TO secure_rag_ingest USING (true)")
        op.execute(f"GRANT {rights} ON {table} TO secure_rag_ingest")


def downgrade() -> None:
    op.execute("DROP TABLE ingestion_jobs")
    for table in ("documents", "chunks", "document_acl"):
        op.execute(f"DROP POLICY ingest ON {table}")
        op.execute(f"REVOKE ALL ON {table} FROM secure_rag_ingest")
    op.execute("ALTER TABLE documents DROP COLUMN uploader, DROP COLUMN flags")
