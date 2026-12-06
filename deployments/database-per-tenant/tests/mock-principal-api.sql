-- Disposable PostgreSQL only. The real script rejects this extension's provenance.
CREATE ROLE "stamp-admin@example.test" LOGIN CREATEDB CREATEROLE;
CREATE TABLE public.stamp_test_principals (
    rolname name PRIMARY KEY, principaltype text, objectid text, tenantid text, ismfa integer, isadmin integer
);
ALTER TABLE public.stamp_test_principals OWNER TO "stamp-admin@example.test";
INSERT INTO public.stamp_test_principals VALUES ('stamp-admin@example.test', 'user',
    '00000000-0000-0000-0000-000000000001', '00000000-0000-0000-0000-000000000002', 1, 1);

CREATE FUNCTION pg_catalog.pgaadauth_list_principals(isadminvalue boolean)
RETURNS TABLE(rolname name, principaltype text, objectid text, tenantid text, ismfa integer, isadmin integer)
LANGUAGE plpgsql AS $$
BEGIN
    RETURN QUERY SELECT * FROM public.stamp_test_principals;
END;
$$;

CREATE FUNCTION pg_catalog.pgaadauth_create_principal_with_oid(
    rolename text, objectid text, objecttype text, isadmin boolean, ismfa boolean,
    tenantid text DEFAULT NULL, skipvalidation boolean DEFAULT false
) RETURNS text LANGUAGE plpgsql AS $$
DECLARE
    readback_tenant text := '00000000-0000-0000-0000-000000000002';
BEGIN
    IF isadmin OR ismfa OR objecttype <> 'service' OR skipvalidation OR tenantid IS NOT NULL THEN
        RAISE EXCEPTION 'fixture expected the five-argument non-admin API';
    END IF;
    IF rolename = 'edi_tenant_b' THEN
        IF current_setting('edi_fixture.failure', true) = 'second-write' THEN
            RAISE EXCEPTION 'fixture failure during the second registration';
        END IF;
        IF current_setting('edi_fixture.failure', true) = 'wrong-readback' THEN
            readback_tenant := '00000000-0000-0000-0000-000000000099';
        END IF;
    END IF;
    EXECUTE format('CREATE ROLE %I LOGIN', rolename);
    INSERT INTO public.stamp_test_principals VALUES (rolename, objecttype, objectid, readback_tenant, 0, 0);
    RETURN 'registered';
END;
$$;

ALTER EXTENSION plpgsql ADD FUNCTION pg_catalog.pgaadauth_list_principals(boolean);
ALTER EXTENSION plpgsql ADD FUNCTION pg_catalog.pgaadauth_create_principal_with_oid(text,text,text,boolean,boolean,text,boolean);
