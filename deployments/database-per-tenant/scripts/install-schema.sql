-- The CLI supplies the slot and pins the writer, TLS configuration and direct admin login.
\set ON_ERROR_STOP on
\if :{?stamp_schema_db}
\else
  DO $$ BEGIN RAISE EXCEPTION 'stamp schema installation requires an explicit slot'; END $$;
\endif
\ir register-principals.sql
\connect -reuse-previous=on :stamp_schema_db
\ir ../../../db/migrations/0001_stamp_edi.sql
