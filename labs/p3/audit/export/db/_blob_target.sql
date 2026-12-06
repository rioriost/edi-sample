-- Internal include: run as the export owner in a guarded migration transaction.
SELECT set_config('edi_p3_audit_export.blob_account', :'blob_account', true) AS p3_blob_account \gset

-- Manual claim/ack callers take this lock even when they skip the advisory lock.
LOCK TABLE edi_p3_audit_export.batches IN SHARE ROW EXCLUSIVE MODE;

CREATE TABLE IF NOT EXISTS edi_p3_audit_export.blob_destination (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    account text COLLATE "C" NOT NULL CHECK (account ~ '^[a-z0-9]{3,24}$'),
    ledger_id uuid NOT NULL
);

DO $bind$
DECLARE
    requested_account text := current_setting('edi_p3_audit_export.blob_account');
    existing_account text;
BEGIN
    IF requested_account COLLATE "C" !~ '^[a-z0-9]{3,24}$' THEN
        RAISE EXCEPTION 'psql --set blob_account must specify 3-24 lowercase ASCII letters or digits'
            USING ERRCODE = '22023';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_class
        WHERE oid = 'edi_p3_audit_export.blob_destination'::regclass
          AND relkind = 'r' AND relowner = current_user::regrole
    ) THEN
        RAISE EXCEPTION 'Unexpected P3 Blob destination table ownership or type';
    END IF;
    SELECT account INTO existing_account FROM edi_p3_audit_export.blob_destination WHERE singleton;
    IF FOUND THEN
        IF requested_account COLLATE "C" <> existing_account THEN
            RAISE EXCEPTION 'P3 export ledger is already bound to another Blob account'
                USING ERRCODE = '55000';
        END IF;
    ELSIF EXISTS (SELECT FROM edi_p3_audit_export.batches)
       OR EXISTS (SELECT FROM edi_p3_audit_export.claimed_events) THEN
        RAISE EXCEPTION 'P3 Blob target requires a fresh export ledger with no claimed or acknowledged batches'
            USING ERRCODE = '55000';
    ELSE
        INSERT INTO edi_p3_audit_export.blob_destination (account, ledger_id)
        VALUES (requested_account, gen_random_uuid());
    END IF;
END;
$bind$;

CREATE OR REPLACE FUNCTION edi_p3_audit_export.blob_target() RETURNS jsonb
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $target$
    SELECT jsonb_build_object('account', account, 'ledgerId', replace(ledger_id::text, '-', ''))
    FROM edi_p3_audit_export.blob_destination WHERE singleton;
$target$;

REVOKE ALL ON edi_p3_audit_export.blob_destination FROM PUBLIC, edi_p3_audit_export_executor;
REVOKE ALL ON FUNCTION edi_p3_audit_export.blob_target() FROM PUBLIC, edi_p3_audit_export_executor;
GRANT EXECUTE ON FUNCTION edi_p3_audit_export.blob_target() TO edi_p3_audit_export_executor;

DO $acl$
BEGIN
    IF EXISTS (
        SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        WHERE c.oid = 'edi_p3_audit_export.blob_destination'::regclass AND a.grantee <> c.relowner
    ) OR EXISTS (
        SELECT FROM pg_attribute c CROSS JOIN LATERAL aclexplode(c.attacl) a
        WHERE c.attrelid = 'edi_p3_audit_export.blob_destination'::regclass AND a.grantee <> current_user::regrole
    ) OR EXISTS (
        SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a
        WHERE p.oid = 'edi_p3_audit_export.blob_target()'::regprocedure
          AND a.grantee <> p.proowner AND (a.grantee <> 'edi_p3_audit_export_executor'::regrole OR a.is_grantable)
    ) THEN
        RAISE EXCEPTION 'Unexpected P3 Blob destination privileges';
    END IF;
END;
$acl$;
