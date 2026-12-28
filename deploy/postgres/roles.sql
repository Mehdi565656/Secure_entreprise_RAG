-- Runs at every start, so an existing database also gets roles added later. Repeating it is safe.
\set ON_ERROR_STOP on
\getenv app_password APP_DB_PASSWORD
\getenv worker_password WORKER_DB_PASSWORD
\getenv ingest_password INGEST_DB_PASSWORD
\getenv openfga_password OPENFGA_DB_PASSWORD
\getenv keycloak_password KEYCLOAK_DB_PASSWORD

SELECT format('CREATE ROLE %I', name)
FROM unnest(ARRAY['secure_rag_app', 'secure_rag_worker', 'secure_rag_ingest', 'openfga', 'keycloak']) AS name
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = name) \gexec

-- S3: the application never owns tables and cannot bypass row-level security.
ALTER ROLE secure_rag_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD :'app_password';
-- Copies permissions from OpenFGA to document_acl. It cannot read documents.
ALTER ROLE secure_rag_worker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD :'worker_password';
-- Stores uploaded documents. Only this role and the owner can change them.
ALTER ROLE secure_rag_ingest LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD :'ingest_password';
ALTER ROLE openfga LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD :'openfga_password';
ALTER ROLE keycloak LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD :'keycloak_password';

SELECT format('CREATE DATABASE %I OWNER %I', name, name)
FROM unnest(ARRAY['openfga', 'keycloak']) AS name
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = name) \gexec

-- Each role can only connect to its own database.
REVOKE CONNECT ON DATABASE openfga, keycloak, secure_rag FROM PUBLIC;
GRANT CONNECT ON DATABASE secure_rag TO secure_rag_app, secure_rag_worker, secure_rag_ingest;
