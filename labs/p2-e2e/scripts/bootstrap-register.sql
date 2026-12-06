\set ON_ERROR_STOP on

BEGIN;
SET LOCAL search_path = pg_catalog;

SELECT current_database() = 'postgres' AND SESSION_USER = :'bootstrap' AND CURRENT_USER = SESSION_USER
       AND current_setting('server_version_num')::integer / 10000 = 17 AND NOT pg_is_in_recovery()
       AND EXISTS (SELECT FROM pg_roles WHERE rolname = SESSION_USER AND rolcanlogin AND rolcreatedb AND rolcreaterole)
       AS bootstrap_ready
\gset
\if :bootstrap_ready
\else
  \echo bootstrap-session-or-capabilities
  \quit
\endif

-- Match the observed HorizonDB overloads and defaults before calling either function.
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
  \echo unsupported-horizondb-principal-api
  \quit
\endif

WITH principals AS MATERIALIZED (
  SELECT * FROM pg_catalog.pgaadauth_list_principals(false)
)
SELECT count(*) = 1 AND COALESCE(bool_and(rolname = :'bootstrap' AND lower(objectid) = :'bootstrap_oid'
    AND lower(tenantid) = :'tenant_id' AND principaltype = 'service' AND isadmin = 1), false) AS bootstrap_ok
FROM principals WHERE rolname = :'bootstrap' OR lower(objectid) = :'bootstrap_oid'
\gset
\if :bootstrap_ok
\else
  \echo bootstrap-principal-mismatch
  \quit
\endif

-- The session lock covers both role registration and standalone CREATE DATABASE.
SELECT pg_try_advisory_lock(761530284679) AS locked \gset
\if :locked
\else
  \echo bootstrap-busy
  \quit
\endif

SELECT NOT EXISTS (SELECT FROM pg_database WHERE datname = 'edi_p2')
       AND to_regrole('edi_runtime') IS NULL AS fresh
\gset
\if :fresh
\else
  \echo fresh-database-required
  \quit
\endif

\ir bootstrap-tenants.sql
\if :bindings_ok
\else
  \echo tenant-principal-mismatch
  \quit
\endif

-- Both inputs were checked before the first write. Do not pass tenantid or skipvalidation.
\if :a_missing
  SELECT pg_catalog.pgaadauth_create_principal_with_oid('edi_tenant_a'::text, :'a_oid'::text,
                                                         'service'::text, false, false) AS created \gset
\endif
\if :b_missing
  SELECT pg_catalog.pgaadauth_create_principal_with_oid('edi_tenant_b'::text, :'b_oid'::text,
                                                         'service'::text, false, false) AS created \gset
\endif

\ir bootstrap-tenants.sql
\if :bindings_ok
  \if :a_missing
    \echo tenant-principal-mismatch
    \quit
  \endif
  \if :b_missing
    \echo tenant-principal-mismatch
    \quit
  \endif
\else
  \echo tenant-principal-mismatch
  \quit
\endif
COMMIT;

CREATE DATABASE edi_p2 TEMPLATE template0 ALLOW_CONNECTIONS false;
BEGIN;
REVOKE ALL ON DATABASE edi_p2 FROM PUBLIC;
ALTER DATABASE edi_p2 ALLOW_CONNECTIONS true;
SELECT oid AS created_db_oid FROM pg_database WHERE datname = 'edi_p2' \gset
COMMIT;
\echo db-created :created_db_oid
