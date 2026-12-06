\set ON_ERROR_STOP on
SET search_path = pg_catalog;

DO $preflight$
BEGIN
    IF current_database() <> 'postgres'
       OR session_user <> 'id-edi-horizondb-p3-ha-pitr-bootstrap'
       OR current_user <> session_user OR pg_is_in_recovery()
       OR current_setting('server_version_num')::integer / 10000 <> 17
       OR NOT EXISTS (
           SELECT FROM pg_roles WHERE rolname = current_user AND rolcreatedb AND rolcreaterole AND NOT rolsuper
       ) THEN
        RAISE EXCEPTION 'expected the dedicated PITR source bootstrap';
    END IF;
    IF NOT pg_try_advisory_lock(1822628374, 17) THEN
        RAISE EXCEPTION 'PITR bootstrap already active';
    END IF;
    IF EXISTS (SELECT FROM pg_database WHERE datname = 'edi_p2')
       OR EXISTS (SELECT FROM pg_roles WHERE rolname IN ('edi_tenant_a', 'edi_tenant_b', 'edi_runtime')) THEN
        RAISE EXCEPTION 'expected a fresh PITR source';
    END IF;
END
$preflight$;

BEGIN;
SET LOCAL createrole_self_grant = '';
CREATE ROLE edi_tenant_a LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD NULL;
CREATE ROLE edi_tenant_b LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD NULL;
COMMIT;

CREATE DATABASE edi_p2 TEMPLATE template0 ALLOW_CONNECTIONS false;
BEGIN;
REVOKE ALL ON DATABASE edi_p2 FROM PUBLIC;
ALTER DATABASE edi_p2 ALLOW_CONNECTIONS true;
COMMIT;

\connect -reuse-previous=on edi_p2
SET createrole_self_grant = '';
\ir ../../db/migrations/0001_p2_edi.sql
\ir schema.sql
SELECT json_build_object('status', 'pass', 'mode', 'bootstrap', 'database', current_database());
