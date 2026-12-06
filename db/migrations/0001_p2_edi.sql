-- First application only, to a fresh and separately approved P2 lab database.
-- The lab bootstrap must register and verify the Entra identities separately.
-- The connecting database owner retains ownership of the EDI schema and tables.
\set ON_ERROR_STOP on

BEGIN;

SET LOCAL search_path = pg_catalog;

DO $preflight$
DECLARE
    target pg_database%ROWTYPE;
    tenant_name name;
    tenant_oid oid;
BEGIN
    IF current_database() <> 'edi_p2' THEN
        RAISE EXCEPTION 'P2 migration requires database edi_p2';
    END IF;
    IF current_setting('server_version_num')::integer / 10000 <> 17 THEN
        RAISE EXCEPTION 'P2 migration requires PostgreSQL 17';
    END IF;

    SELECT * INTO STRICT target FROM pg_database WHERE datname = current_database();
    IF current_user <> session_user OR NOT EXISTS (
        SELECT FROM pg_roles
        WHERE oid = target.datdba AND rolname = current_user
          AND rolname NOT IN ('edi_tenant_a', 'edi_tenant_b', 'edi_runtime')
          AND (rolcreaterole OR rolsuper)
    ) THEN
        RAISE EXCEPTION 'P2 migration requires a direct login as the edi_p2 owner with CREATEROLE';
    END IF;

    IF to_regnamespace('edi') IS NOT NULL OR to_regrole('edi_runtime') IS NOT NULL THEN
        RAISE EXCEPTION 'P2 migration requires a fresh lab without schema edi or role edi_runtime';
    END IF;

    -- Unrelated default grants would add access beyond the common schema ACL.
    IF EXISTS (
        SELECT FROM pg_default_acl d CROSS JOIN LATERAL aclexplode(d.defaclacl) a
        WHERE d.defaclrole = target.datdba AND d.defaclnamespace = 0
          AND d.defaclobjtype IN ('n', 'r') AND a.grantee <> d.defaclrole
    ) THEN
        RAISE EXCEPTION 'P2 migration requires no non-owner default grants on schemas or tables';
    END IF;

    FOREACH tenant_name IN ARRAY ARRAY['edi_tenant_a'::name, 'edi_tenant_b'::name] LOOP
        SELECT oid INTO tenant_oid FROM pg_roles
        WHERE rolname = tenant_name AND rolcanlogin AND rolinherit
          AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls);
        IF NOT FOUND THEN
            RAISE EXCEPTION 'P2 migration requires existing non-admin LOGIN INHERIT role %', tenant_name;
        END IF;

        IF EXISTS (
            SELECT FROM pg_roles r
            WHERE r.oid <> tenant_oid AND pg_has_role(tenant_oid, r.oid, 'MEMBER')
              AND (r.oid = target.datdba
                   OR r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls
                   OR r.rolname IN ('edi_tenant_a', 'edi_tenant_b', 'azure_pg_admin', 'azuresu',
                                   'pg_read_all_data', 'pg_write_all_data',
                                   'pg_read_server_files', 'pg_write_server_files', 'pg_execute_server_program'))
        ) THEN
            RAISE EXCEPTION 'P2 migration found unexpected role memberships for %', tenant_name;
        END IF;

        -- PUBLIC grants are removed by the common include; other grants would survive.
        IF EXISTS (
            SELECT FROM aclexplode(target.datacl) a JOIN pg_roles r ON r.oid = a.grantee
            WHERE a.privilege_type IN ('CREATE', 'TEMPORARY') AND pg_has_role(tenant_oid, r.oid, 'MEMBER')
        ) THEN
            RAISE EXCEPTION 'P2 migration found unexpected database CREATE or TEMPORARY grants for %', tenant_name;
        END IF;
    END LOOP;
END;
$preflight$;

CREATE ROLE edi_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
REVOKE CONNECT ON DATABASE edi_p2 FROM PUBLIC;
GRANT CONNECT ON DATABASE edi_p2 TO edi_runtime;

\ir _0001_edi_schema.sql

COMMIT;
