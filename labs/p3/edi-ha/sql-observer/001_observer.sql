-- Disposable PostgreSQL 17 qualification only; adding the stored column rewrites the outbox.
-- The two observer LOGINs must already exist.
\set ON_ERROR_STOP on

BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;
SET LOCAL lock_timeout = '5s';

DO $observer$
DECLARE
    columns constant jsonb := '{
        "inbox":"state,raw_hash,fence,lease_until",
        "dedup_conflict":"observed_hash",
        "orders":"order_id,quantity,unit_price_minor,total_minor,currency",
        "effect_ledger":"effect_type,business_key",
        "outbox":"published,payload_sha256",
        "audit":"event",
        "consumer_ledger":"consumer",
        "delivery":"state",
        "delivery_attempt":"delivery_id",
        "ack":"kind,accepted"
    }';
    key_columns constant text[] := ARRAY['tenant_id', 'agreement_id', 'message_key'];
    observer_predicate constant text := $using$
((tenant_id = current_setting('edi.tenant_id'::text, true)) AND (((SESSION_USER = 'edi_observer_a'::name) AND (tenant_id = 'edi_tenant_a'::text)) OR ((SESSION_USER = 'edi_observer_b'::name) AND (tenant_id = 'edi_tenant_b'::text))))
$using$;
    writer_predicate constant text := $using$
((tenant_id = (SESSION_USER)::text) AND (tenant_id = NULLIF(current_setting('edi.tenant_id'::text, true), ''::text)))
$using$;
    owner_oid oid := to_regrole(current_user);
    database_oid oid;
    schema_oid oid;
    runtime_oid oid := to_regrole('edi_runtime');
    observer_oids oid[];
    table_oids oid[];
    outbox_oid oid;
    table_names text;
    target record;
    policy_count integer;
    installed boolean;
    digest_exists boolean;
    acl_drift boolean;
BEGIN
    IF current_database() <> 'edi_p2'
       OR current_setting('server_version_num')::integer / 10000 <> 17
       OR inet_server_addr() IS NOT NULL OR current_setting('listen_addresses') <> ''
       OR current_user <> session_user THEN
        RAISE EXCEPTION 'observer migration requires direct PostgreSQL 17 edi_p2 owner login on a socket-only server';
    END IF;
    SELECT oid INTO database_oid FROM pg_database WHERE datname = 'edi_p2' AND datdba = owner_oid;
    SELECT oid INTO schema_oid FROM pg_namespace WHERE nspname = 'edi' AND nspowner = owner_oid;
    IF database_oid IS NULL OR schema_oid IS NULL OR runtime_oid IS NULL THEN
        RAISE EXCEPTION 'observer migration requires the existing owner-controlled P2 schema';
    END IF;

    PERFORM pg_advisory_xact_lock(3041703);
    SELECT array_agg(oid ORDER BY oid) INTO observer_oids FROM pg_roles
    WHERE rolname IN ('edi_observer_a', 'edi_observer_b') AND rolcanlogin
      AND NOT (rolsuper OR rolinherit OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls);
    IF cardinality(observer_oids) IS DISTINCT FROM 2 OR owner_oid = ANY(observer_oids)
       OR EXISTS (SELECT FROM pg_auth_members WHERE member = ANY(observer_oids) OR roleid = ANY(observer_oids))
       OR EXISTS (
           SELECT FROM pg_db_role_setting s WHERE s.setrole = ANY(observer_oids)
             OR (s.setrole = 0 AND s.setdatabase IN (0, database_oid) AND EXISTS (
                 SELECT FROM unnest(s.setconfig) AS setting WHERE split_part(setting, '=', 1) = 'edi.tenant_id'
             ))
       ) THEN
        RAISE EXCEPTION 'observer roles must be isolated non-admin NOINHERIT LOGINs without memberships or startup scope';
    END IF;

    SELECT string_agg(format('ONLY edi.%I', name), ', ' ORDER BY name) INTO table_names
    FROM jsonb_object_keys(columns) AS spec(name);
    EXECUTE 'LOCK TABLE ' || table_names || ' IN ACCESS EXCLUSIVE MODE';

    SELECT array_agg(oid ORDER BY oid) INTO table_oids FROM pg_class
    WHERE relnamespace = schema_oid AND columns ? relname::text
      AND relowner = owner_oid AND relkind = 'r' AND relrowsecurity AND relforcerowsecurity;
    IF cardinality(table_oids) IS DISTINCT FROM 10 OR EXISTS (
        SELECT FROM pg_inherits WHERE inhrelid = ANY(table_oids) OR inhparent = ANY(table_oids)
    ) THEN
        RAISE EXCEPTION 'observer migration requires ten owned P2 tables with forced RLS and no inheritance';
    END IF;

    IF EXISTS (
        SELECT FROM pg_class c
        CROSS JOIN LATERAL unnest(key_columns || string_to_array(columns ->> c.relname::text, ',')) AS col(name)
        LEFT JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname::text = col.name
                                AND a.attnum > 0 AND NOT a.attisdropped
        WHERE c.oid = ANY(table_oids) AND col.name <> 'payload_sha256'
          AND (a.attnum IS NULL OR (col.name = 'tenant_id' AND
               (a.atttypid <> 'text'::regtype OR a.attcollation <> '"C"'::regcollation OR NOT a.attnotnull)))
    ) THEN
        RAISE EXCEPTION 'observer inventory columns differ from the expected P2 schema';
    END IF;

    outbox_oid := 'edi.outbox'::regclass;
    IF NOT EXISTS (
        SELECT FROM pg_attribute a
        WHERE a.attrelid = outbox_oid AND a.attname = 'payload' AND a.attnum > 0 AND NOT a.attisdropped
          AND a.atttypid = 'bytea'::regtype AND a.atttypmod = -1 AND a.attndims = 0 AND a.attnotnull
          AND NOT a.atthasdef AND a.attidentity = '' AND a.attgenerated = ''
    ) THEN
        RAISE EXCEPTION 'outbox payload column differs from the expected P2 schema';
    END IF;

    FOR target IN SELECT oid, relname FROM pg_class WHERE oid = ANY(table_oids) LOOP
        IF NOT EXISTS (
            SELECT FROM pg_policy WHERE polrelid = target.oid AND polname = 'tenant_scope'
              AND polcmd = '*' AND polpermissive AND polroles = ARRAY[runtime_oid]
              AND pg_get_expr(polqual, polrelid) = btrim(writer_predicate, E'\n')
              AND pg_get_expr(polwithcheck, polrelid) = pg_get_expr(polqual, polrelid)
        ) OR (target.relname = 'delivery' AND NOT EXISTS (
            SELECT FROM pg_policy WHERE polrelid = target.oid AND polname = 'delivery_no_requeue'
              AND polcmd = 'w' AND NOT polpermissive AND polroles = ARRAY[runtime_oid]
              AND pg_get_expr(polqual, polrelid) = btrim(writer_predicate, E'\n')
              AND pg_get_expr(polwithcheck, polrelid) =
                  left(btrim(writer_predicate, E'\n'), -1) || ' AND (state <> ''queued''::text))'
        )) THEN
            RAISE EXCEPTION 'P2 writer policy drift on edi.%', target.relname;
        END IF;
    END LOOP;

    SELECT count(*) INTO policy_count FROM pg_policy
    WHERE polrelid = ANY(table_oids) AND polname = 'p3_inventory_observer';
    IF policy_count NOT IN (0, cardinality(table_oids)) THEN
        RAISE EXCEPTION 'partial observer policy installation';
    END IF;
    installed := policy_count <> 0;
    SELECT EXISTS (
        SELECT FROM pg_attribute a
        WHERE a.attrelid = outbox_oid AND a.attname = 'payload_sha256' AND a.attnum > 0 AND NOT a.attisdropped
    ) INTO digest_exists;
    IF installed AND NOT digest_exists THEN
        RAISE EXCEPTION 'observer policies without payload_sha256: legacy raw-payload installation or drift; recreate the disposable fixture';
    ELSIF NOT installed AND digest_exists THEN
        RAISE EXCEPTION 'unexpected payload_sha256 without observer installation';
    END IF;

    FOR pass IN 1..2 LOOP
        IF installed AND NOT EXISTS (
            SELECT FROM pg_attribute a JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
            WHERE a.attrelid = outbox_oid AND a.attname = 'payload_sha256' AND a.attnum > 0 AND NOT a.attisdropped
              AND a.atttypid = 'bytea'::regtype AND a.atttypmod = -1 AND a.attndims = 0 AND NOT a.attnotnull
              AND a.atthasdef AND a.attidentity = '' AND a.attgenerated = 's'
              AND pg_get_expr(d.adbin, d.adrelid) = 'sha256(payload)'
        ) THEN
            RAISE EXCEPTION 'outbox payload_sha256 column differs from the exact stored SHA-256 contract';
        END IF;

        IF EXISTS (
            SELECT FROM pg_policy p WHERE p.polrelid = ANY(table_oids)
              AND (p.polname = 'p3_inventory_observer' OR 0 = ANY(p.polroles) OR p.polroles && observer_oids)
              AND NOT (p.polname = 'p3_inventory_observer' AND p.polcmd = 'r' AND p.polpermissive
                       AND cardinality(p.polroles) = 2 AND p.polroles @> observer_oids
                       AND pg_get_expr(p.polqual, p.polrelid) IS NOT DISTINCT FROM btrim(observer_predicate, E'\n')
                       AND p.polwithcheck IS NULL)
        ) THEN
            RAISE EXCEPTION 'unexpected observer-applicable policy';
        END IF;

        WITH wanted(kind, object_id, sub_id, grantee, grantor, privilege_type, is_grantable) AS (
            SELECT 'database'::text, database_oid, 0, ob, owner_oid, 'CONNECT'::text, false
            FROM unnest(observer_oids) AS ob WHERE installed
            UNION ALL
            SELECT 'schema', schema_oid, 0, ob, owner_oid, 'USAGE', false
            FROM unnest(observer_oids) AS ob WHERE installed
            UNION ALL
            SELECT 'table', a.attrelid, a.attnum, ob, owner_oid, 'SELECT', false
            FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid CROSS JOIN unnest(observer_oids) AS ob
            WHERE installed AND c.oid = ANY(table_oids) AND a.attnum > 0 AND NOT a.attisdropped
              AND a.attname::text = ANY(key_columns || string_to_array(columns ->> c.relname::text, ','))
        ), actual AS (
            SELECT obj.kind, obj.object_id, obj.sub_id, acl.*
            FROM (
                SELECT 'database'::text AS kind, oid AS object_id, 0 AS sub_id,
                       coalesce(datacl, acldefault('d', owner_oid)) AS acl
                FROM pg_database WHERE oid = database_oid
                UNION ALL
                SELECT 'schema', oid, 0, nspacl FROM pg_namespace WHERE oid = schema_oid
                UNION ALL
                SELECT 'table', oid, 0, relacl FROM pg_class WHERE oid = ANY(table_oids)
                UNION ALL
                SELECT 'table', attrelid, attnum, attacl FROM pg_attribute WHERE attrelid = ANY(table_oids)
            ) AS obj CROSS JOIN LATERAL
                aclexplode(obj.acl) AS acl(grantor, grantee, privilege_type, is_grantable)
            WHERE acl.grantee = 0 OR acl.grantee = ANY(observer_oids)
        )
        SELECT EXISTS (
            (SELECT * FROM wanted EXCEPT ALL
             SELECT kind, object_id, sub_id, grantee, grantor, privilege_type, is_grantable FROM actual)
            UNION ALL
            (SELECT kind, object_id, sub_id, grantee, grantor, privilege_type, is_grantable FROM actual
             EXCEPT ALL SELECT * FROM wanted)
        ) INTO acl_drift;
        IF acl_drift THEN
            RAISE EXCEPTION 'unexpected observer or PUBLIC inventory privileges';
        END IF;

        IF EXISTS (
            SELECT FROM pg_shdepend d WHERE d.refclassid = 'pg_authid'::regclass
              AND d.refobjid = ANY(observer_oids)
              AND NOT (
                  (d.deptype = 'a' AND (
                      (d.dbid = 0 AND d.classid = 'pg_database'::regclass AND d.objid = database_oid)
                      OR (d.dbid = database_oid AND d.classid = 'pg_namespace'::regclass AND d.objid = schema_oid)
                      OR (d.dbid = database_oid AND d.classid = 'pg_class'::regclass AND d.objid = ANY(table_oids))
                  )) OR (d.deptype = 'r' AND d.dbid = database_oid AND d.classid = 'pg_policy'::regclass AND EXISTS (
                      SELECT FROM pg_policy p WHERE p.oid = d.objid AND p.polrelid = ANY(table_oids)
                        AND p.polname = 'p3_inventory_observer'
                  ))
              )
        ) THEN
            RAISE EXCEPTION 'unexpected observer ownership, ACL, policy or other object dependency';
        END IF;

        -- Normal OIDs (>= 16384) catch user/extension-created objects even in pg_catalog.
        IF EXISTS (
            SELECT FROM unnest(observer_oids) AS ob
            WHERE EXISTS (SELECT FROM pg_namespace n WHERE has_schema_privilege(ob, n.oid, 'CREATE'))
               OR EXISTS (
                   SELECT FROM pg_proc p
                   WHERE (p.oid >= 16384 OR p.oid IN (
                       'lo_create(oid)'::regprocedure, 'lo_creat(integer)'::regprocedure,
                       'lo_from_bytea(oid,bytea)'::regprocedure, 'lo_import(text)'::regprocedure,
                       'lo_import(text,oid)'::regprocedure, 'lo_export(oid,text)'::regprocedure,
                       'pg_logical_emit_message(boolean,text,text,boolean)'::regprocedure,
                       'pg_logical_emit_message(boolean,text,bytea,boolean)'::regprocedure
                   )) AND has_schema_privilege(ob, p.pronamespace, 'USAGE')
                       AND has_function_privilege(ob, p.oid, 'EXECUTE')
               ) OR EXISTS (
                   SELECT FROM pg_class c
                   WHERE c.oid >= 16384 AND c.oid <> ALL(table_oids) AND c.relkind IN ('r','p','v','m','f','S')
                     AND has_schema_privilege(ob, c.relnamespace, 'USAGE')
                     AND CASE WHEN c.relkind = 'S' THEN has_sequence_privilege(ob, c.oid, 'SELECT,USAGE,UPDATE')
                              ELSE has_table_privilege(ob, c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
                                   OR has_any_column_privilege(ob, c.oid, 'SELECT,INSERT,UPDATE,REFERENCES') END
               )
        ) OR EXISTS (
            SELECT FROM pg_largeobject_metadata m CROSS JOIN LATERAL aclexplode(m.lomacl) acl WHERE acl.grantee = 0
        ) THEN
            RAISE EXCEPTION 'ambient PUBLIC privileges exceed the local observer baseline';
        END IF;

        EXIT WHEN installed;
        ALTER TABLE edi.outbox ADD COLUMN payload_sha256 bytea
            GENERATED ALWAYS AS (pg_catalog.sha256(payload)) STORED;
        GRANT CONNECT ON DATABASE edi_p2 TO edi_observer_a, edi_observer_b;
        GRANT USAGE ON SCHEMA edi TO edi_observer_a, edi_observer_b;
        FOR target IN SELECT key AS name, value AS extra FROM jsonb_each_text(columns) LOOP
            EXECUTE format('CREATE POLICY p3_inventory_observer ON edi.%I AS PERMISSIVE FOR SELECT
                           TO edi_observer_a, edi_observer_b USING %s', target.name, observer_predicate);
            EXECUTE format('GRANT SELECT (%s) ON edi.%I TO edi_observer_a, edi_observer_b',
                           array_to_string(key_columns, ',') || ',' || target.extra, target.name);
        END LOOP;
        installed := true;
    END LOOP;
END;
$observer$;
COMMIT;
