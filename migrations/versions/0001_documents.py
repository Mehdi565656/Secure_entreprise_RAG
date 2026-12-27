"""Tenants, documents and chunks (plan section 9.1)."""

from alembic import op

revision = "0001"
down_revision = None


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS vector")
    op.execute("""
        CREATE TABLE tenants (
            id text PRIMARY KEY,
            name text NOT NULL
        )
    """)
    op.execute("""
        CREATE TABLE documents (
            id uuid PRIMARY KEY DEFAULT uuidv7(),
            tenant_id text NOT NULL REFERENCES tenants,
            source_id text NOT NULL,
            source_type text NOT NULL,
            title text NOT NULL,
            owner_department text NOT NULL,
            project text,
            sensitivity text NOT NULL CHECK (
                sensitivity IN ('public_internal', 'department', 'confidential', 'restricted')
            ),
            trust_level text NOT NULL CHECK (trust_level IN ('official', 'normal', 'external')),
            version integer NOT NULL DEFAULT 1,
            content_hash text NOT NULL,
            UNIQUE (tenant_id, source_id),
            UNIQUE (tenant_id, id)
        )
    """)
    # The composite key stops a chunk from pointing at another tenant's document.
    op.execute("""
        CREATE TABLE chunks (
            id uuid PRIMARY KEY DEFAULT uuidv7(),
            tenant_id text NOT NULL,
            document_id uuid NOT NULL,
            ordinal integer NOT NULL,
            content text NOT NULL,
            embedding vector(384) NOT NULL,
            search_vector tsvector NOT NULL,
            UNIQUE (document_id, ordinal),
            FOREIGN KEY (tenant_id, document_id)
                REFERENCES documents (tenant_id, id) ON DELETE CASCADE
        )
    """)
    op.execute("CREATE INDEX chunks_search_vector ON chunks USING gin (search_vector)")


def downgrade() -> None:
    op.execute("DROP TABLE chunks, documents, tenants")
