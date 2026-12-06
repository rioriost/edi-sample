-- Check both directions; an alias or a SQL-only role is not a match.
-- PostgreSQL 17 may give the creating admin ADMIN OPTION without SET or INHERIT.
WITH expected(rolename, objectid, principaltype, isadmin) AS (
    VALUES (:'bootstrap'::name, :'bootstrap_oid', :'bootstrap_type', 1),
           ('edi_tenant_a'::name, :'a_oid', 'service', 0), ('edi_tenant_b'::name, :'b_oid', 'service', 0)
), principals AS MATERIALIZED (
    SELECT * FROM pg_catalog.pgaadauth_list_principals(false)
), status AS (
    SELECT e.rolename, e.isadmin, r.oid, r.oid IS NULL AND b.total = 0 AS absent,
           r.oid IS NOT NULL AND b.total = 1 AND b.exact = 1 AND (
               e.isadmin = 1 OR (
                   r.rolcanlogin AND r.rolinherit
                   AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
                   AND NOT has_schema_privilege(r.oid, 'public', 'CREATE')
                   AND NOT EXISTS (
                       SELECT FROM pg_auth_members m
                       WHERE (m.member = r.oid AND NOT coalesce((
                           :stamp_allow_runtime AND m.roleid = to_regrole('edi_runtime')
                           AND m.inherit_option AND NOT m.admin_option
                       ), false)) OR (m.roleid = r.oid AND NOT (
                           m.member = to_regrole(quote_ident(session_user)) AND m.admin_option AND NOT m.inherit_option
                           AND NOT m.set_option AND EXISTS (SELECT FROM pg_roles g WHERE g.oid = m.grantor AND g.rolsuper)
                       ))
                   )
               )
           ) AS verified
    FROM expected e LEFT JOIN pg_roles r ON r.rolname = e.rolename
    CROSS JOIN LATERAL (
        SELECT count(*) AS total,
               count(*) FILTER (WHERE p.rolname = e.rolename AND lower(p.objectid) = e.objectid
                   AND lower(p.tenantid) = :'tenant_id' AND p.principaltype = e.principaltype
                   AND (p.ismfa = 0 OR (e.principaltype = 'user' AND p.ismfa = 1))
                   AND p.isadmin = e.isadmin) AS exact
        FROM principals p WHERE p.rolname = e.rolename OR lower(p.objectid) = e.objectid
    ) b
)
SELECT bool_and(verified) FILTER (WHERE isadmin = 1) AS admin_ok,
       bool_and(absent) FILTER (WHERE isadmin = 0) AS both_absent,
       bool_and(verified) FILTER (WHERE isadmin = 0) AS both_present,
       max(oid::bigint) FILTER (WHERE rolename = 'edi_tenant_a' AND verified) AS stamp_role_a_oid,
       max(oid::bigint) FILTER (WHERE rolename = 'edi_tenant_b' AND verified) AS stamp_role_b_oid
FROM status
\gset
