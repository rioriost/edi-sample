\set ON_ERROR_STOP on

SELECT current_database() = 'edi_p2' AND SESSION_USER = :'bootstrap' AND CURRENT_USER = SESSION_USER
       AND current_setting('server_version_num')::integer / 10000 = 17 AND NOT pg_is_in_recovery()
       AND EXISTS (
         SELECT FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba
         WHERE d.datname = 'edi_p2' AND d.oid = :'database_oid'::oid
           AND d.datallowconn AND NOT d.datistemplate AND r.rolname = SESSION_USER
           AND r.rolcreatedb AND r.rolcreaterole
           AND NOT EXISTS (SELECT FROM aclexplode(COALESCE(d.datacl, acldefault('d', d.datdba))) a
                           WHERE a.grantee <> d.datdba)
       )
       AND to_regrole('edi_runtime') IS NULL AND to_regnamespace('edi') IS NULL
       AS target_ready
\gset
\if :target_ready
\else
  \echo migration-preflight
  \quit
\endif

\ir ../../../db/migrations/0001_p2_edi.sql

-- The committed migration must have given both tenant roles CONNECT through edi_runtime.
SELECT count(*) = 2 AND bool_and(has_database_privilege(r.oid, 'edi_p2', 'CONNECT')) AS migration_ready
FROM pg_roles r JOIN pg_roles runtime ON runtime.rolname = 'edi_runtime'
JOIN pg_auth_members m ON m.member = r.oid AND m.roleid = runtime.oid AND m.inherit_option
WHERE r.rolname IN ('edi_tenant_a', 'edi_tenant_b')
\gset
\if :migration_ready
  \echo migration-ready
\else
  \echo migration-postflight
\endif
