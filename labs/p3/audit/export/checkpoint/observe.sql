-- One bounded metadata observation of the entire independently sealed ledger.
-- Direct baseline for a disposable trusted operator; use observe-reader.sql for the login.
\set ON_ERROR_STOP on
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog, pg_temp;
SET LOCAL statement_timeout = '5s';
SET LOCAL lock_timeout = '1500ms';
SET LOCAL idle_in_transaction_session_timeout = '5s';

\ir _observation.sql
:p3_checkpoint_select
;
\unset p3_checkpoint_select

COMMIT;
