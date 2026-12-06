-- Use the fixed observation projection under the already leased ledger owner.
CREATE FUNCTION edi_p3_audit_checkpoint.observe() RETURNS jsonb
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
BEGIN ATOMIC
    SELECT CASE WHEN session_user = 'id-edi-horizondb-p3-audit-worm-db-checkpoint'
                     AND current_setting('transaction_read_only') = 'on'
                     AND current_setting('transaction_isolation') = 'repeatable read'
                THEN (:p3_checkpoint_select)
                ELSE '{"error":"invalid_checkpoint_session"}'::jsonb
           END;
END;
\unset p3_checkpoint_select

REVOKE ALL ON SCHEMA edi_p3_audit_checkpoint FROM PUBLIC;
REVOKE ALL ON FUNCTION edi_p3_audit_checkpoint.observe() FROM PUBLIC;
GRANT USAGE ON SCHEMA edi_p3_audit_checkpoint TO "id-edi-horizondb-p3-audit-worm-db-checkpoint";
GRANT EXECUTE ON FUNCTION edi_p3_audit_checkpoint.observe() TO "id-edi-horizondb-p3-audit-worm-db-checkpoint";
