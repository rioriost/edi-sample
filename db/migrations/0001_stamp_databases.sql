-- Invoked by register-principals.py --create-databases after the separate registration step.
\set ON_ERROR_STOP on
\unset stamp_schema_db
\set stamp_verify_only on
\ir ../../deployments/database-per-tenant/scripts/register-principals.sql
\unset stamp_verify_only
SET search_path = pg_catalog, pg_temp;

CREATE DATABASE edi_dbt_a TEMPLATE template0 ALLOW_CONNECTIONS false;
CREATE DATABASE edi_dbt_b TEMPLATE template0 ALLOW_CONNECTIONS false;

BEGIN;
SET LOCAL createrole_self_grant = '';
CREATE ROLE edi_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
REVOKE ALL ON DATABASE edi_dbt_a, edi_dbt_b FROM PUBLIC;
ALTER DATABASE edi_dbt_a ALLOW_CONNECTIONS true;
ALTER DATABASE edi_dbt_b ALLOW_CONNECTIONS true;
COMMIT;
SELECT pg_advisory_unlock(761530284680) AS unlocked \gset
