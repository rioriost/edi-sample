-- Invoked by register-principals.py --install-schema with the verified database and role OIDs.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $preflight$
DECLARE
    target pg_database%ROWTYPE;
    runtime oid := to_regrole('edi_runtime');
BEGIN
    SELECT * INTO STRICT target FROM pg_database WHERE datname = current_database();
    IF current_database() NOT IN ('edi_dbt_a', 'edi_dbt_b') OR current_user <> session_user
       OR current_setting('server_version_num')::integer / 10000 <> 17 OR pg_is_in_recovery()
       OR NOT EXISTS (
           SELECT FROM pg_roles WHERE oid = target.datdba AND rolname = current_user
             AND rolname NOT IN ('edi_tenant_a', 'edi_tenant_b')
             AND (rolcreaterole OR rolsuper)
       ) THEN
        RAISE EXCEPTION 'stamp migration requires a direct owner login to a dedicated PostgreSQL 17 writer database';
    END IF;
    IF NOT pg_try_advisory_xact_lock(761530284681) THEN
        RAISE EXCEPTION 'stamp migration is already running';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_roles WHERE oid = runtime
          AND NOT (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication)
          AND NOT EXISTS (SELECT FROM pg_auth_members m WHERE m.member = runtime)
    ) OR (SELECT count(*) FROM pg_roles r
          WHERE r.rolname IN ('edi_tenant_a', 'edi_tenant_b') AND r.rolcanlogin AND r.rolinherit
            AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
            AND NOT EXISTS (
                SELECT FROM pg_auth_members m
                WHERE (m.member = r.oid AND (m.roleid <> runtime OR m.admin_option OR NOT m.inherit_option))
                   OR (m.roleid = r.oid AND NOT (
                       m.member = target.datdba AND m.admin_option AND NOT m.inherit_option
                       AND NOT m.set_option AND EXISTS (SELECT FROM pg_roles g WHERE g.oid = m.grantor AND g.rolsuper)
                   ))
            )
    ) <> 2 THEN
        RAISE EXCEPTION 'stamp migration requires the dedicated non-admin tenant and runtime roles';
    END IF;
    IF to_regnamespace('edi') IS NOT NULL
       OR EXISTS (
           SELECT FROM aclexplode(coalesce(target.datacl, acldefault('d', target.datdba))) a
           WHERE a.grantee <> target.datdba
       )
       OR EXISTS (
           SELECT FROM pg_default_acl d CROSS JOIN LATERAL aclexplode(d.defaclacl) a
           WHERE d.defaclrole = target.datdba AND d.defaclobjtype IN ('n', 'r') AND a.grantee <> d.defaclrole
       ) THEN
        RAISE EXCEPTION 'stamp migration requires a fresh database with owner-only access';
    END IF;
END;
$preflight$;

SELECT :{?stamp_schema_db} AND :{?stamp_database_oid} AND :{?stamp_role_a_oid} AND :{?stamp_role_b_oid}
       AS stamp_verified_inputs \gset
\if :stamp_verified_inputs
  SELECT coalesce(current_database() = :'stamp_schema_db'
    AND EXISTS (SELECT FROM pg_database WHERE datname = current_database() AND oid = :'stamp_database_oid'::oid)
    AND to_regrole('edi_tenant_a')::oid = :'stamp_role_a_oid'::oid
    AND to_regrole('edi_tenant_b')::oid = :'stamp_role_b_oid'::oid, false) AS stamp_verified_target \gset
  \if :stamp_verified_target
  \else
    DO $$ BEGIN RAISE EXCEPTION 'stamp schema target or tenant SQL roles changed after verification'; END $$;
  \endif
\else
  DO $$ BEGIN RAISE EXCEPTION 'stamp schema migration requires the target verified by register-principals.py'; END $$;
\endif

REVOKE ALL ON SCHEMA public FROM PUBLIC;
\ir _0001_edi_schema.sql

DO $placement$
DECLARE
    tenant name := CASE current_database() WHEN 'edi_dbt_a' THEN 'edi_tenant_a' ELSE 'edi_tenant_b' END;
    relation name;
BEGIN
    FOR relation IN SELECT tablename FROM pg_tables WHERE schemaname = 'edi' LOOP
        EXECUTE format('CREATE POLICY dedicated_tenant ON edi.%I AS RESTRICTIVE TO edi_runtime
                        USING (tenant_id = %L) WITH CHECK (tenant_id = %L)', relation, tenant, tenant);
    END LOOP;
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), tenant);
END;
$placement$;
COMMIT;
