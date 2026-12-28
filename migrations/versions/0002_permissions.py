"""Users, the ACL projection and row-level security (plan sections 8.1 and 9.1)."""

from alembic import op

revision = "0002"
down_revision = "0001"

# A setting that was never set is NULL, and one from an earlier transaction is ''. Both match
# nothing. The inner SELECT makes PostgreSQL read it once, not once for each row.
TENANT = "tenant_id = (SELECT current_setting('app.tenant', true))"
SUBJECT = "oidc_subject = (SELECT current_setting('app.subject', true))"
PRINCIPAL = """principal_id = ANY (
    (SELECT nullif(current_setting('app.principals', true), '')::text[])::text[])"""
# The policy on document_acl applies here too, so this lists only the caller's documents.
LISTED = "IN (SELECT document_id FROM document_acl)"


def upgrade() -> None:
    # Normally created by deploy/postgres/roles.sql. Test databases do not run that file.
    op.execute("""
        DO $$ BEGIN
            IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'secure_rag_app') THEN
                CREATE ROLE secure_rag_app NOLOGIN NOSUPERUSER NOBYPASSRLS;
            END IF;
        END $$
    """)
    op.execute("""
        CREATE TABLE users (
            id text PRIMARY KEY,
            tenant_id text NOT NULL REFERENCES tenants,
            oidc_subject text NOT NULL UNIQUE,
            status text NOT NULL CHECK (status IN ('active', 'removed'))
        )
    """)
    op.execute("""
        CREATE TABLE document_acl (
            tenant_id text NOT NULL,
            document_id uuid NOT NULL,
            principal_id text NOT NULL,
            PRIMARY KEY (document_id, principal_id),
            FOREIGN KEY (tenant_id, document_id)
                REFERENCES documents (tenant_id, id) ON DELETE CASCADE
        )
    """)
    op.execute(
        "CREATE INDEX document_acl_principal ON document_acl (tenant_id, principal_id, document_id)"
    )
    policies = {
        "tenants": None,  # the application never reads it
        "users": f"{TENANT} AND {SUBJECT}",
        "documents": f"{TENANT} AND id {LISTED}",
        "chunks": f"{TENANT} AND document_id {LISTED}",
        "document_acl": f"{TENANT} AND {PRINCIPAL}",
    }
    for table, condition in policies.items():
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        if condition:
            op.execute(f"CREATE POLICY read ON {table} FOR SELECT USING ({condition})")
            op.execute(f"GRANT SELECT ON {table} TO secure_rag_app")


def downgrade() -> None:
    op.execute("DROP TABLE document_acl, users CASCADE")
    for table in ("documents", "chunks", "tenants"):
        op.execute(f"DROP POLICY IF EXISTS read ON {table}")
        op.execute(f"REVOKE ALL ON {table} FROM secure_rag_app")
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
