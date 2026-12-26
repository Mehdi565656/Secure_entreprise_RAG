-- Runs once, when the data volume is first created.
\getenv app_password APP_DB_PASSWORD
\getenv openfga_password OPENFGA_DB_PASSWORD

-- S3: the application never owns tables and cannot bypass row-level security.
CREATE ROLE secure_rag_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD :'app_password';

CREATE ROLE openfga LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD :'openfga_password';
CREATE DATABASE openfga OWNER openfga;

-- Each role can only connect to its own database.
REVOKE CONNECT ON DATABASE openfga, secure_rag FROM PUBLIC;
GRANT CONNECT ON DATABASE secure_rag TO secure_rag_app;
