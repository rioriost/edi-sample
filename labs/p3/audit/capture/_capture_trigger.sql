-- Internal include: run in the transaction of a guarded capture entrypoint.
CREATE OR REPLACE TRIGGER p3_capture
    AFTER INSERT ON edi.audit
    FOR EACH ROW EXECUTE FUNCTION edi_p3_audit.capture_event();
