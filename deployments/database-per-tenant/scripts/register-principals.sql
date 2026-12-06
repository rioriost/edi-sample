-- Use register-principals.py to read and pin the approved Stamp bindings before running this file.
\set ON_ERROR_STOP on
\if :{?stamp_verify_only}
\else
  \set stamp_verify_only false
\endif
\if :{?stamp_schema_db}
  \set stamp_verify_only true
  \set stamp_allow_runtime true
\else
  \set stamp_allow_runtime false
\endif
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;
SET LOCAL createrole_self_grant = '';

SELECT :{?bootstrap} AND :{?bootstrap_oid} AND :{?bootstrap_type} AND :{?tenant_id} AND :{?a_oid} AND :{?b_oid}
       AS inputs_present \gset
\if :inputs_present
\else
  DO $$ BEGIN RAISE EXCEPTION 'stamp principal check requires the inputs supplied by register-principals.py'; END $$;
\endif

SELECT current_database() = 'postgres' AND SESSION_USER = :'bootstrap' AND CURRENT_USER = SESSION_USER
       AND octet_length(:'bootstrap') BETWEEN 1 AND 63 AND :'bootstrap_type' IN ('user', 'service')
       AND current_setting('server_version_num')::integer / 10000 = 17 AND NOT pg_is_in_recovery()
       AND EXISTS (SELECT FROM pg_roles WHERE rolname = SESSION_USER AND rolcanlogin AND rolcreatedb AND rolcreaterole)
       AS bootstrap_ready
\gset
\if :bootstrap_ready
\else
  DO $$ BEGIN RAISE EXCEPTION 'stamp principal registration requires the approved direct admin login to postgres on the PostgreSQL 17 writer'; END $$;
\endif

SELECT count(DISTINCT id) = 4 AND bool_and(id ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
    AND id <> '00000000-0000-0000-0000-000000000000') AS ids_valid
FROM (VALUES (:'bootstrap_oid'), (:'tenant_id'), (:'a_oid'), (:'b_oid')) AS ids(id)
\gset
\if :ids_valid
\else
  DO $$ BEGIN RAISE EXCEPTION 'stamp principal IDs must be canonical, nonzero and distinct'; END $$;
\endif

-- Keep the lock across COMMIT if the caller is about to run CREATE DATABASE.
SELECT pg_try_advisory_lock(761530284680) AS locked \gset
\if :locked
\else
  DO $$ BEGIN RAISE EXCEPTION 'stamp bootstrap is already running'; END $$;
\endif

\if :stamp_allow_runtime
  SELECT count(*) = 2 AND coalesce(bool_and(datallowconn AND NOT datistemplate
            AND datdba = to_regrole(quote_ident(session_user))), false)
         AND :'stamp_schema_db' IN ('edi_dbt_a', 'edi_dbt_b')
         AND to_regrole('edi_runtime') IS NOT NULL
         AND NOT EXISTS (SELECT FROM pg_database WHERE datname = 'edi_p2') AS databases_ready,
         max(oid::bigint) FILTER (WHERE datname = :'stamp_schema_db') AS stamp_database_oid
  FROM pg_database WHERE datname IN ('edi_dbt_a', 'edi_dbt_b')
  \gset
  \if :databases_ready
  \else
    DO $$ BEGIN RAISE EXCEPTION 'stamp schema installation requires both dedicated databases owned by the approved admin'; END $$;
  \endif
\else
  SELECT to_regrole('edi_runtime') IS NULL AND NOT EXISTS (
      SELECT FROM pg_database WHERE datname IN ('edi_p2', 'edi_dbt_a', 'edi_dbt_b')
  ) AS fresh
  \gset
  \if :fresh
  \else
    DO $$ BEGIN RAISE EXCEPTION 'stamp principal registration requires a fresh dedicated cluster'; END $$;
  \endif
\endif

-- The same provider API contract verified by the P2 HorizonDB lab.
WITH expected(function_name, signature, result, input_names, default_count, defaults) AS (
  VALUES ('pgaadauth_create_principal_with_oid',
          'pg_catalog.pgaadauth_create_principal_with_oid(text,text,text,boolean,boolean,text,boolean)',
          'text', ARRAY['rolename','objectid','objecttype','isadmin','ismfa','tenantid','skipvalidation'],
          2, 'NULL::text, false'),
         ('pgaadauth_list_principals', 'pg_catalog.pgaadauth_list_principals(boolean)',
          'table(rolname name, principaltype text, objectid text, tenantid text, ismfa integer, isadmin integer)',
          ARRAY['isadminvalue'], 0, NULL)
)
SELECT count(*) = 2 AND count(*) FILTER (WHERE
    p.prokind = 'f' AND p.provariadic = 0 AND p.pronargdefaults = e.default_count
    AND p.proargnames[1:p.pronargs] = e.input_names
    AND pg_get_expr(p.proargdefaults, 0) IS NOT DISTINCT FROM e.defaults
    AND p.proretset = (e.result <> 'text') AND l.lanname = 'plpgsql'
    AND p.proowner = n.nspowner AND owner.rolsuper AND NOT p.prosecdef
    AND lower(replace(pg_get_function_result(p.oid), '"', '')) = e.result
    AND has_function_privilege(p.oid, 'EXECUTE')
    AND EXISTS (
      SELECT FROM pg_depend d JOIN pg_extension x ON x.oid = d.refobjid
      WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid
        AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e' AND x.extname = 'pgaadauth')
  ) = 2
  AND NOT has_schema_privilege('pg_catalog', 'CREATE')
  AND (SELECT count(*) = 2 FROM pg_proc p
       WHERE p.pronamespace = 'pg_catalog'::regnamespace
         AND p.proname IN (SELECT function_name FROM expected)) AS supported
FROM expected e JOIN pg_proc p ON p.oid = to_regprocedure(e.signature)
JOIN pg_language l ON l.oid = p.prolang
JOIN pg_namespace n ON n.oid = p.pronamespace
JOIN pg_roles owner ON owner.oid = p.proowner
\gset
\if :supported
\else
  DO $$ BEGIN RAISE EXCEPTION 'unsupported HorizonDB principal API'; END $$;
\endif

\ir _principal-bindings.sql
\if :admin_ok
\else
  DO $$ BEGIN RAISE EXCEPTION 'stamp admin principal binding mismatch'; END $$;
\endif
\if :both_present
  -- Verification and exact registration replay do not change roles.
\elif :stamp_verify_only
  DO $$ BEGIN RAISE EXCEPTION 'stamp verification requires two exact existing tenant principal bindings'; END $$;
\elif :both_absent
  SELECT pg_catalog.pgaadauth_create_principal_with_oid('edi_tenant_a', :'a_oid', 'service', false, false) AS created \gset
  SELECT pg_catalog.pgaadauth_create_principal_with_oid('edi_tenant_b', :'b_oid', 'service', false, false) AS created \gset
  \ir _principal-bindings.sql
  \if :admin_ok
    \if :both_present
    \else
      DO $$ BEGIN RAISE EXCEPTION 'stamp tenant principal readback mismatch'; END $$;
    \endif
  \else
    DO $$ BEGIN RAISE EXCEPTION 'stamp admin principal readback mismatch'; END $$;
  \endif
\else
  DO $$ BEGIN RAISE EXCEPTION 'stamp tenant principal binding mismatch or partial registration'; END $$;
\endif
COMMIT;
\if :stamp_verify_only
\else
  SELECT pg_advisory_unlock(761530284680) AS unlocked \gset
\endif
