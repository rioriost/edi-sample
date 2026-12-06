\set ON_ERROR_STOP on
\set QUIET on

\if :{?capability_database}
\else
  \echo observer-capability-session
  \quit
\endif

BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog, pg_temp;
SET LOCAL statement_timeout = '5s';
SET LOCAL lock_timeout = '2s';

-- Use the pinned lookup path: explicit pg_catalog qualification requires schema USAGE.
SELECT current_database()::text COLLATE "C" = :'capability_database'
   AND SESSION_USER = 'id-edi-horizondb-p3-edi-ha-bootstrap' AND CURRENT_USER = SESSION_USER
   AND current_setting('server_version_num')::integer / 10000 = 17
   AND NOT pg_is_in_recovery() AND pg_my_temp_schema() = 0 AS session_ok
\gset
\if :session_ok
\else
  ROLLBACK;
  \echo observer-capability-session
  \quit
\endif

-- A NULL ACL uses the object's built-in default; grantee zero is PUBLIC.
SELECT COALESCE((
    SELECT format(
        'observer-capability-observed owner-bootstrap=%s owner-catalog=%s owner-superuser=%s public-execute=%s public-usage=%s',
        (r.rolname = SESSION_USER)::integer, (p.proowner = n.nspowner)::integer, r.rolsuper::integer,
        (EXISTS (
            SELECT FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a
            WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE'
        ))::integer,
        (EXISTS (
            SELECT FROM aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) a
            WHERE a.grantee = 0 AND a.privilege_type = 'USAGE'
        ))::integer)
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    JOIN pg_roles r ON r.oid = p.proowner
    WHERE n.nspname = 'pg_catalog' AND p.oid = to_regprocedure('lo_create(oid)')
      AND p.prokind = 'f' AND NOT p.proretset AND p.prorettype = 'oid'::regtype
), 'observer-capability-profile') AS diagnostic
\gset
ROLLBACK;
\echo :diagnostic
