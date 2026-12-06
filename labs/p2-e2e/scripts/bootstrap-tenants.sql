-- Verify both directions (role to object ID and object ID to role), including aliases.
WITH expected(rolename, objectid) AS (
  VALUES ('edi_tenant_a'::name, :'a_oid'), ('edi_tenant_b'::name, :'b_oid')
), principals AS MATERIALIZED (
  SELECT * FROM pg_catalog.pgaadauth_list_principals(false)
)
SELECT bool_or(e.rolename = 'edi_tenant_a' AND r.oid IS NULL) AS a_missing,
       bool_or(e.rolename = 'edi_tenant_b' AND r.oid IS NULL) AS b_missing,
       bool_and(CASE WHEN r.oid IS NULL THEN binding.total = 0 ELSE
         r.rolcanlogin AND r.rolinherit
         AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
         AND NOT EXISTS (SELECT FROM pg_auth_members m WHERE m.member = r.oid)
         AND NOT has_schema_privilege(r.oid, 'public', 'CREATE')
         AND binding.total = 1 AND binding.exact = 1
       END) AS bindings_ok
FROM expected e LEFT JOIN pg_roles r ON r.rolname = e.rolename
CROSS JOIN LATERAL (
  SELECT count(*) AS total,
         count(*) FILTER (WHERE p.rolname = e.rolename AND lower(p.objectid) = e.objectid
           AND lower(p.tenantid) = :'tenant_id' AND p.principaltype = 'service'
           AND p.ismfa = 0 AND p.isadmin = 0) AS exact
  FROM principals p WHERE p.rolname = e.rolename OR lower(p.objectid) = e.objectid
) binding
\gset
