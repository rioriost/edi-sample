\set ON_ERROR_STOP on
\set QUIET on

BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog, pg_temp;
SET LOCAL statement_timeout = '5s';
SET LOCAL lock_timeout = '2s';

SELECT pg_catalog.current_database() = 'postgres'
   AND SESSION_USER = 'id-edi-horizondb-p3-edi-ha-bootstrap' AND CURRENT_USER = SESSION_USER
   AND pg_catalog.current_setting('server_version_num')::integer / 10000 = 17
   AND NOT pg_catalog.pg_is_in_recovery()
   AND :'observer_tenant' IN ('a', 'b')
   AND :'observer_object_id' COLLATE "C" ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
   AND :'entra_tenant_id' COLLATE "C" ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
   AND '00000000-0000-0000-0000-000000000000' NOT IN (:'observer_object_id', :'entra_tenant_id')
 AS session_ok
\gset
\if :session_ok
\else
  \echo observer-binding-session
  \quit
\endif

-- Match the managed profile observed in P2 before any provider function is called.
SELECT EXISTS (
    SELECT FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
    JOIN pg_catalog.pg_language l ON l.oid = p.prolang
    JOIN pg_catalog.pg_roles o ON o.oid = p.proowner
    WHERE p.oid = pg_catalog.to_regprocedure('pg_catalog.pgaadauth_list_principals(boolean)')
      AND n.nspname = 'pg_catalog' AND p.proowner = n.nspowner AND o.rolsuper
      AND p.prokind = 'f' AND NOT p.prosecdef AND p.proretset AND l.lanname = 'plpgsql'
      AND p.pronargs = 1 AND p.provariadic = 0 AND p.pronargdefaults = 0 AND p.proargdefaults IS NULL
      AND p.prorettype = 'pg_catalog.record'::regtype
      AND p.proallargtypes = ARRAY['pg_catalog.bool'::regtype, 'pg_catalog.name'::regtype,
          'pg_catalog.text'::regtype, 'pg_catalog.text'::regtype, 'pg_catalog.text'::regtype,
          'pg_catalog.int4'::regtype, 'pg_catalog.int4'::regtype]::oid[]
      AND p.proargmodes = ARRAY['i', 't', 't', 't', 't', 't', 't']::"char"[]
      AND p.proargnames = ARRAY['isadminvalue','rolname','principaltype','objectid','tenantid','ismfa','isadmin']
      AND pg_catalog.has_function_privilege(p.oid, 'EXECUTE')
      AND EXISTS (
          SELECT FROM pg_catalog.pg_depend d JOIN pg_catalog.pg_extension e ON e.oid = d.refobjid
          WHERE d.classid = 'pg_catalog.pg_proc'::regclass AND d.objid = p.oid AND d.objsubid = 0
            AND d.refclassid = 'pg_catalog.pg_extension'::regclass AND d.refobjsubid = 0
            AND d.deptype = 'e' AND e.extname = 'pgaadauth'
      )
) AND NOT pg_catalog.has_schema_privilege('pg_catalog', 'CREATE')
  AND (SELECT count(*) = 1 FROM pg_catalog.pg_proc p
       WHERE p.pronamespace = 'pg_catalog'::regnamespace
         AND p.proname = 'pgaadauth_list_principals') AS profile_ok
\gset
\if :profile_ok
\else
  \echo observer-binding-profile
  \quit
\endif

WITH expected AS (
    SELECT CASE :'observer_tenant' WHEN 'a' THEN 'edi_observer_a'::name ELSE 'edi_observer_b'::name END AS login
), all_principals AS MATERIALIZED (
    SELECT * FROM pg_catalog.pgaadauth_list_principals(false::boolean)
)
SELECT count(*) = 1 AND count(*) FILTER (
    WHERE p.rolname = e.login AND pg_catalog.lower(p.objectid COLLATE "C") = :'observer_object_id'
      AND pg_catalog.lower(p.tenantid COLLATE "C") = :'entra_tenant_id'
      AND p.principaltype COLLATE "C" = 'service' AND p.ismfa = 0 AND p.isadmin = 0
) = 1 AS principal_ok
FROM all_principals p CROSS JOIN expected e
WHERE p.rolname = e.login OR pg_catalog.lower(p.objectid COLLATE "C") = :'observer_object_id'
\gset
\if :principal_ok
\else
  \echo observer-binding-principal
  \quit
\endif

SELECT EXISTS (
    SELECT FROM pg_catalog.pg_roles r
    WHERE r.rolname = CASE :'observer_tenant' WHEN 'a' THEN 'edi_observer_a'::name ELSE 'edi_observer_b'::name END
      AND r.rolcanlogin AND r.rolconnlimit <> 0
      AND NOT (r.rolinherit OR r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls)
      AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members m WHERE m.member = r.oid OR m.roleid = r.oid)
) AS role_ok
\gset
ROLLBACK;
\if :role_ok
  \echo observer-binding-ok
\else
  \echo observer-binding-role
\endif
