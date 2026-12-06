\set ON_ERROR_STOP on

BEGIN;
SET LOCAL search_path = pg_catalog;

DO $preflight$
BEGIN
    IF current_user <> 'id-edi-horizondb-p3-ha-pitr-bootstrap' OR session_user <> current_user
       OR current_database() <> 'edi_p2' OR pg_is_in_recovery()
       OR current_setting('server_version_num')::integer / 10000 <> 17
       OR NOT EXISTS (SELECT FROM pg_roles WHERE rolname = current_user AND rolcreaterole AND NOT rolsuper)
       OR NOT EXISTS (
           SELECT FROM pg_database WHERE datname = current_database()
             AND pg_get_userbyid(datdba) = current_user
             AND shobj_description(oid, 'pg_database') IS NULL
       ) OR NOT EXISTS (
           SELECT FROM pg_namespace WHERE nspname = 'edi' AND pg_get_userbyid(nspowner) = current_user
       ) OR to_regrole('edi_runtime') IS NULL THEN
        RAISE EXCEPTION 'expected the isolated PITR source after the native migration';
    END IF;
    IF NOT pg_try_advisory_xact_lock(1822628374, 17) THEN
        RAISE EXCEPTION 'PITR source finalization already active';
    END IF;
END
$preflight$;

GRANT edi_tenant_a, edi_tenant_b TO "id-edi-horizondb-p3-ha-pitr-bootstrap"
    WITH ADMIN FALSE, INHERIT FALSE, SET TRUE;

DO $policies$
DECLARE
    bootstrap_oid constant oid := (SELECT oid FROM pg_roles WHERE rolname = session_user);
    relation name;
    guard constant text := $scope$
        (session_user = current_user OR session_user = 'id-edi-horizondb-p3-ha-pitr-bootstrap')
        AND tenant_id = current_user::text
        AND tenant_id = nullif(current_setting('edi.tenant_id', true), '')
    $scope$;
BEGIN
    -- HorizonDB reports ambient administrator privileges even before the SET-only grant.
    IF EXISTS (
        WITH RECURSIVE inherited(roleid) AS (
            SELECT bootstrap_oid
            UNION
            SELECT m.roleid FROM pg_auth_members m JOIN inherited i ON m.member = i.roleid
            WHERE m.inherit_option
        )
        SELECT FROM inherited i JOIN pg_roles r ON r.oid = i.roleid
        WHERE r.rolname IN ('edi_tenant_a', 'edi_tenant_b')
    ) OR (
        SELECT count(DISTINCT r.oid) FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid
        WHERE m.member = bootstrap_oid AND m.set_option AND NOT m.inherit_option
          AND r.rolname IN ('edi_tenant_a', 'edi_tenant_b')
    ) <> 2 THEN
        RAISE EXCEPTION 'bootstrap tenant grants must be SET-only';
    END IF;

    FOREACH relation IN ARRAY ARRAY[
        'inbox', 'dedup_conflict', 'orders', 'effect_ledger', 'outbox', 'audit',
        'consumer_ledger', 'delivery', 'delivery_attempt', 'ack'
    ] LOOP
        EXECUTE format('ALTER POLICY tenant_scope ON edi.%I USING (%s) WITH CHECK (%s)',
                       relation, guard, guard);
    END LOOP;

    EXECUTE format(
        'ALTER POLICY delivery_no_requeue ON edi.delivery USING (%s) WITH CHECK (%s AND state <> %L)',
        guard, guard, 'queued'
    );
END
$policies$;

COMMENT ON DATABASE edi_p2 IS 'edi-p3-ha-pitr-rust-v1';
COMMIT;
