-- 004_definer_lockdown.sql
-- Fixes a critical privilege escalation found by red-team review of 0.4.0 (CHANGELOG 0.4.0):
-- part11.record_signatures ran dynamic SQL as the schema owner against ANY relation the
-- caller named. The application role could name a temporary view whose columns call its own
-- function, and that function then ran with the owner's privileges (forging audit entries,
-- hard-deleting records, disabling and restoring controls).
--
-- Rule established here, checked by tests: a privileged function may run dynamic SQL only
-- against a relation resolved through part11.regulated_table, never against a caller-supplied
-- relation directly.

-- ---------------------------------------------------------------------------
-- 1. record_signatures: only registered regulated tables (CORE-SYS-005)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.record_signatures(p_table regclass, p_record_id text)
RETURNS TABLE (
    signature_id uuid, record_version integer, meaning text, meaning_display text,
    signer_actor text, signer_name text, signer_username text, comment text,
    signed_at timestamptz, applies_to_current boolean, verified boolean
)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET TimeZone = 'UTC' SET DateStyle = 'ISO, YMD' SET IntervalStyle = 'postgres'
SET extra_float_digits = 3 SET bytea_output = 'hex'
AS $$
DECLARE
    v_table   text;
    v_oid     oid;
    v_current jsonb;
BEGIN
    SELECT rt.table_oid, rt.table_name INTO v_oid, v_table
    FROM part11.regulated_table rt
    JOIN pg_class c ON c.oid = rt.table_oid
    WHERE rt.table_oid = p_table AND c.relkind = 'r' AND c.relpersistence <> 't';
    IF v_oid IS NULL THEN
        RAISE EXCEPTION 'part11: % is not a registered regulated table', p_table USING ERRCODE = 'P1204';
    END IF;

    EXECUTE format('SELECT to_jsonb(t) FROM %s t WHERE t.id::text = $1', v_oid::regclass)
        INTO v_current USING p_record_id;

    RETURN QUERY
    SELECT s.id, s.record_version, s.meaning, m.display, s.signer_actor, s.signer_name,
           s.signer_username, s.comment, s.signed_at,
           (v_current IS NOT NULL
            AND NOT (v_current ->> 'is_deleted')::boolean
            AND part11.content_hash(v_current) = s.content_hash),
           (EXISTS (
               SELECT 1 FROM part11.audit_log a
               WHERE a.table_name = s.table_name AND a.record_id = s.record_id
                 AND a.record_version = s.record_version AND a.action IN ('INSERT', 'UPDATE')
                 AND part11.content_hash(a.new_data) = s.content_hash
           ) AND EXISTS (
               -- the signature row is exactly as audited, by the signer, when it was signed
               SELECT 1 FROM part11.audit_log a
               WHERE a.table_name = s.table_name AND a.record_id = s.record_id
                 AND a.action = 'SIGN' AND a.new_data = to_jsonb(s)
                 AND a.actor = s.signer_actor
                 AND abs(extract(epoch FROM a.occurred_at - s.signed_at)) < 60
           ) AND s.auth_time = date_trunc('second', s.auth_time)
             -- the authentication was plausibly fresh under the strictest allowed settings
             AND s.auth_time BETWEEN s.signed_at - interval '3900 seconds'
                                 AND s.signed_at + interval '300 seconds')
    FROM part11.signature s
    JOIN part11.signature_meaning m ON m.code = s.meaning
    WHERE s.table_name = v_table AND s.record_id = p_record_id
    ORDER BY s.signed_at, s.id;
END
$$;

-- ---------------------------------------------------------------------------
-- 2. register_table: never a temporary table (defense in depth)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.register_table(p_table regclass) RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, part11, pg_temp
AS $$
DECLARE
    v_invalid text;
    v_name    text;
    v_trigger text;
BEGIN
    SELECT n.nspname || '.' || c.relname INTO v_name
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.oid = p_table AND c.relkind = 'r' AND c.relpersistence <> 't';
    IF v_name IS NULL THEN
        RAISE EXCEPTION 'part11: % is not an ordinary, non-temporary table', p_table;
    END IF;
    IF v_name LIKE 'part11.%' THEN
        RAISE EXCEPTION 'part11: core tables cannot be registered as regulated tables';
    END IF;

    -- CORE-REC-005: required columns, with the right types and NOT NULL
    SELECT string_agg(req.col || ' ' || req.spec, ', ') INTO v_invalid
    FROM (VALUES ('id', 'NOT NULL'), ('version', 'integer NOT NULL'),
                 ('is_deleted', 'boolean NOT NULL')) AS req(col, spec)
    WHERE NOT EXISTS (
        SELECT 1 FROM pg_attribute a
        WHERE a.attrelid = p_table AND a.attname = req.col AND a.attnum > 0
          AND NOT a.attisdropped AND a.attnotnull
          AND (req.col = 'id' OR format_type(a.atttypid, a.atttypmod) = split_part(req.spec, ' ', 1))
    );
    IF v_invalid IS NOT NULL THEN
        RAISE EXCEPTION 'part11: % is missing or has invalid required column(s): %', v_name, v_invalid;
    END IF;

    -- id must be a type with one canonical text form and deterministic comparison, so the
    -- record ID in the audit trail cannot be changed by reformatting (CORE-REC-005)
    IF NOT EXISTS (
        SELECT 1 FROM pg_attribute a
        LEFT JOIN pg_collation co ON co.oid = a.attcollation
        WHERE a.attrelid = p_table AND a.attname = 'id'
          AND a.atttypid IN ('uuid'::regtype, 'int2'::regtype, 'int4'::regtype, 'int8'::regtype,
                             'text'::regtype, 'varchar'::regtype)
          AND (a.attcollation = 0 OR co.collisdeterministic)
    ) THEN
        RAISE EXCEPTION 'part11: % id must be uuid, smallint, integer, bigint, text or varchar with a deterministic collation', v_name;
    END IF;

    -- Inheritance would let rows outside the controls appear in reads of the table
    IF EXISTS (SELECT 1 FROM pg_inherits WHERE inhrelid = p_table OR inhparent = p_table) THEN
        RAISE EXCEPTION 'part11: % takes part in table inheritance or partitioning', v_name;
    END IF;

    -- id must be the single-column primary key, so every audit and signature reference is unique
    IF NOT EXISTS (
        SELECT 1 FROM pg_index i
        JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
        WHERE i.indrelid = p_table AND i.indisprimary AND i.indnkeyatts = 1 AND a.attname = 'id'
    ) THEN
        RAISE EXCEPTION 'part11: % must have id as its single-column primary key', v_name;
    END IF;

    EXECUTE format('CREATE TRIGGER part11_before_write BEFORE INSERT OR UPDATE ON %s '
                   'FOR EACH ROW EXECUTE FUNCTION part11.regulated_before_write()', p_table);
    EXECUTE format('CREATE TRIGGER part11_no_delete BEFORE DELETE ON %s '
                   'FOR EACH ROW EXECUTE FUNCTION part11.regulated_reject_delete()', p_table);
    EXECUTE format('CREATE TRIGGER part11_no_truncate BEFORE TRUNCATE ON %s '
                   'FOR EACH STATEMENT EXECUTE FUNCTION part11.regulated_reject_delete()', p_table);
    EXECUTE format('CREATE TRIGGER part11_after_write AFTER INSERT OR UPDATE ON %s '
                   'FOR EACH ROW EXECUTE FUNCTION part11.regulated_after_write()', p_table);
    FOREACH v_trigger IN ARRAY ARRAY['part11_before_write', 'part11_no_delete',
                                     'part11_no_truncate', 'part11_after_write'] LOOP
        EXECUTE format('ALTER TABLE %s ENABLE ALWAYS TRIGGER %I', p_table, v_trigger);
    END LOOP;

    EXECUTE format('REVOKE ALL ON %s FROM PUBLIC', p_table);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON %s TO part11_app', p_table);

    INSERT INTO part11.regulated_table (table_oid, table_name) VALUES (p_table, v_name);
END
$$;


-- ---------------------------------------------------------------------------
-- 3. No core function is executable by PUBLIC (CORE-SYS-002)
-- Trigger functions keep working: PostgreSQL checks EXECUTE when a trigger is created, not
-- when it fires.
-- ---------------------------------------------------------------------------
DO $$
DECLARE
    r record;
BEGIN
    FOR r IN SELECT p.oid::regprocedure AS fn FROM pg_proc p
             JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'part11' LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', r.fn);
    END LOOP;
END
$$;
GRANT EXECUTE ON FUNCTION part11.sign_record(regclass, text, integer, text, text, text, timestamptz, text) TO part11_app;
GRANT EXECUTE ON FUNCTION part11.record_signatures(regclass, text) TO part11_app;
GRANT EXECUTE ON FUNCTION part11.verify_audit_chain() TO part11_app;
GRANT EXECUTE ON FUNCTION part11.audit_chain_head() TO part11_app;
GRANT EXECUTE ON FUNCTION part11.verify_controls() TO part11_app;

-- New core functions created after this migration default to no PUBLIC access.
ALTER DEFAULT PRIVILEGES IN SCHEMA part11 REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 4. Remove temporary-object creation from PUBLIC on this database (CORE-SYS-005)
-- Needs the database owner or a superuser. If the migration role lacks that right, the
-- revoke is skipped with a notice and verify_controls keeps reporting it until a DBA runs:
--     REVOKE TEMPORARY ON DATABASE <db> FROM PUBLIC;
-- ---------------------------------------------------------------------------
DO $$
BEGIN
    EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
EXCEPTION WHEN insufficient_privilege THEN
    RAISE NOTICE 'part11: could not revoke TEMPORARY from PUBLIC; a DBA must do it (verify_controls will report it)';
END
$$;

-- ---------------------------------------------------------------------------
-- 5. verify_controls: also flags PUBLIC execute on any core function and temp rights
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.verify_controls()
RETURNS TABLE (object_name text, problem text)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
AS $$
DECLARE
    r       record;
    v_state "char";
    v_int   integer;
BEGIN
    -- Regulated tables still exist
    FOR r IN SELECT rt.table_name FROM part11.regulated_table rt
             WHERE NOT EXISTS (SELECT 1 FROM pg_class c WHERE c.oid = rt.table_oid) LOOP
        object_name := r.table_name;
        problem := 'registered regulated table no longer exists';
        RETURN NEXT;
    END LOOP;

    -- Every expected trigger exists and fires ALWAYS
    FOR r IN
        SELECT t.tbl, t.tbl_name, t.tg FROM (
            SELECT c.oid AS tbl, 'part11.' || c.relname AS tbl_name, x.tg
            FROM (VALUES
                ('audit_log', 'audit_log_no_update_delete'), ('audit_log', 'audit_log_no_truncate'),
                ('signature', 'signature_no_update_delete'), ('signature', 'signature_no_truncate'),
                ('setting', 'setting_audit'), ('setting', 'setting_no_truncate'),
                ('signature_meaning', 'signature_meaning_audit'),
                ('signature_meaning', 'signature_meaning_no_truncate'),
                ('signature_exclusion', 'signature_exclusion_audit'),
                ('signature_exclusion', 'signature_exclusion_no_truncate'),
                ('signature', 'signature_insert_guard'),
                ('regulated_table', 'regulated_table_no_change'),
                ('regulated_table', 'regulated_table_no_truncate')
            ) AS x(rel, tg)
            JOIN pg_class c ON c.relname = x.rel
            JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'part11'
            UNION ALL
            SELECT rt.table_oid, rt.table_name, g.tg
            FROM part11.regulated_table rt
            CROSS JOIN unnest(ARRAY['part11_before_write', 'part11_no_delete',
                                    'part11_no_truncate', 'part11_after_write']) AS g(tg)
            WHERE EXISTS (SELECT 1 FROM pg_class c WHERE c.oid = rt.table_oid)
        ) t
    LOOP
        SELECT tgenabled INTO v_state FROM pg_trigger WHERE tgrelid = r.tbl AND tgname = r.tg;
        IF NOT FOUND THEN
            object_name := r.tbl_name;
            problem := format('control trigger %s is missing', r.tg);
            RETURN NEXT;
        ELSIF v_state <> 'A' THEN
            object_name := r.tbl_name;
            problem := format('control trigger %s is not enabled ALWAYS (state %s)', r.tg, v_state);
            RETURN NEXT;
        END IF;
    END LOOP;

    -- No triggers other than the core's own on regulated tables (a foreign trigger could
    -- rewrite rows after the core's checks)
    FOR r IN
        SELECT rt.table_name AS tbl_name, t.tgname
        FROM part11.regulated_table rt JOIN pg_trigger t ON t.tgrelid = rt.table_oid
        WHERE NOT t.tgisinternal
          AND t.tgname NOT IN ('part11_before_write', 'part11_no_delete', 'part11_no_truncate', 'part11_after_write')
    LOOP
        object_name := r.tbl_name;
        problem := format('unexpected trigger %s on a regulated table', r.tgname);
        RETURN NEXT;
    END LOOP;

    -- No inheritance or partitioning involving regulated tables
    FOR r IN
        SELECT rt.table_name AS tbl_name
        FROM part11.regulated_table rt
        WHERE EXISTS (SELECT 1 FROM pg_inherits WHERE inhrelid = rt.table_oid OR inhparent = rt.table_oid)
    LOOP
        object_name := r.tbl_name;
        problem := 'regulated table takes part in inheritance or partitioning';
        RETURN NEXT;
    END LOOP;

    -- Registered names match the live tables (a rename is harmless to the audit trail, which
    -- uses the registered name, but must be deliberate and documented)
    FOR r IN
        SELECT rt.table_name AS tbl_name, n.nspname || '.' || c.relname AS live_name
        FROM part11.regulated_table rt
        JOIN pg_class c ON c.oid = rt.table_oid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname || '.' || c.relname <> rt.table_name
    LOOP
        object_name := r.tbl_name;
        problem := format('regulated table was renamed to %s after registration', r.live_name);
        RETURN NEXT;
    END LOOP;

    -- Every table with audited record history is still registered
    FOR r IN
        SELECT DISTINCT a.table_name AS tbl_name
        FROM part11.audit_log a
        WHERE a.action IN ('INSERT', 'UPDATE', 'SOFT_DELETE', 'SIGN', 'SCHEMA')
          AND NOT EXISTS (SELECT 1 FROM part11.regulated_table rt WHERE rt.table_name = a.table_name)
    LOOP
        object_name := r.tbl_name;
        problem := 'table has audited history but is no longer registered';
        RETURN NEXT;
    END LOOP;

    -- No rewrite rules on core or regulated tables (rules can redirect writes around triggers)
    FOR r IN
        SELECT ru.rulename, n.nspname || '.' || c.relname AS tbl_name
        FROM pg_rewrite ru
        JOIN pg_class c ON c.oid = ru.ev_class
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE ru.rulename <> '_RETURN'
          AND (n.nspname = 'part11' OR c.oid IN (SELECT table_oid FROM part11.regulated_table))
    LOOP
        object_name := r.tbl_name;
        problem := format('rewrite rule %s could bypass the controls', r.rulename);
        RETURN NEXT;
    END LOOP;

    -- Only the owner may modify core tables
    FOR r IN
        SELECT 'part11.' || c.relname AS tbl_name, a.privilege_type,
               CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END AS grantee
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) a
        WHERE n.nspname = 'part11' AND c.relkind = 'r' AND a.grantee <> c.relowner
          AND a.privilege_type IN ('INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'TRIGGER')
    LOOP
        object_name := r.tbl_name;
        problem := format('%s holds %s on a core table', r.grantee, r.privilege_type);
        RETURN NEXT;
    END LOOP;

    -- Nobody but the owner may delete, truncate or add triggers on regulated tables, and
    -- PUBLIC has no access at all
    FOR r IN
        SELECT rt.table_name AS tbl_name, a.privilege_type,
               CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END AS grantee
        FROM part11.regulated_table rt
        JOIN pg_class c ON c.oid = rt.table_oid
        CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) a
        WHERE a.grantee <> c.relowner
          AND (a.grantee = 0 OR a.privilege_type IN ('DELETE', 'TRUNCATE', 'TRIGGER'))
    LOOP
        object_name := r.tbl_name;
        problem := format('%s holds %s on a regulated table', r.grantee, r.privilege_type);
        RETURN NEXT;
    END LOOP;

    -- No core function is executable by PUBLIC, and privileged functions are pinned
    FOR r IN
        SELECT p.oid::regprocedure::text AS fn, p.proconfig, p.prosecdef,
               has_function_privilege('public', p.oid, 'EXECUTE') AS public_exec
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'part11'
    LOOP
        IF r.public_exec THEN
            object_name := r.fn;
            problem := 'core function is executable by PUBLIC';
            RETURN NEXT;
        END IF;
        IF r.prosecdef AND NOT EXISTS (
            SELECT 1 FROM unnest(coalesce(r.proconfig, '{}'::text[])) cfg
            WHERE cfg LIKE 'search_path=%' AND replace(cfg, ' ', '') LIKE '%,pg_temp'
        ) THEN
            object_name := r.fn;
            problem := 'privileged function does not pin search_path with pg_temp last';
            RETURN NEXT;
        END IF;
    END LOOP;

    -- The application role cannot create temporary objects (closes the class of attacks that
    -- plant temporary views or functions for privileged code to execute)
    IF has_database_privilege('part11_app', current_database(), 'TEMPORARY') THEN
        object_name := current_database();
        problem := 'part11_app (directly or through PUBLIC) may create temporary objects';
        RETURN NEXT;
    END IF;

    -- Nobody but the owner may create objects in the core schema
    IF has_schema_privilege('public', 'part11', 'CREATE')
       OR has_schema_privilege('part11_app', 'part11', 'CREATE') THEN
        object_name := 'part11';
        problem := 'PUBLIC or part11_app may create objects in the core schema';
        RETURN NEXT;
    END IF;

    -- Signature settings are present and within range
    BEGIN
        v_int := part11.setting_int('signature_reauth_seconds');
        IF v_int IS NULL OR v_int < 0 OR v_int > 3600 THEN
            RAISE EXCEPTION 'out of range';
        END IF;
        v_int := part11.setting_int('clock_skew_seconds');
        IF v_int IS NULL OR v_int < 0 OR v_int > 300 THEN
            RAISE EXCEPTION 'out of range';
        END IF;
    EXCEPTION WHEN others THEN
        object_name := 'part11.setting';
        problem := 'signature settings are missing or invalid (signing is disabled)';
        RETURN NEXT;
    END;

    -- The chain state row exists
    IF (SELECT count(*) FROM part11.chain_state) <> 1 THEN
        object_name := 'part11.chain_state';
        problem := 'chain state row is missing (audited writes are blocked)';
        RETURN NEXT;
    END IF;
END
$$;

REVOKE ALL ON FUNCTION part11.verify_controls() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION part11.verify_controls() TO part11_app;

-- ===========================================================================
-- Red-team findings, second set (CHANGELOG 0.4.0). Every function that renders values as
-- JSON or hashes them pins the session settings that affect rendering (TimeZone, DateStyle,
-- IntervalStyle, extra_float_digits, bytea_output), so results never depend on the session.
-- ===========================================================================

ALTER TABLE part11.audit_log DROP CONSTRAINT audit_log_action_check;
ALTER TABLE part11.audit_log ADD CONSTRAINT audit_log_action_check
    CHECK (action IN ('INSERT', 'UPDATE', 'SOFT_DELETE', 'SIGN', 'CONFIG', 'SCHEMA'));

-- No control characters in attribution fields: they could forge log lines or shift the
-- field boundaries of the hash input (CORE-AUD-003, CORE-AUD-006)
ALTER TABLE part11.audit_log
    ADD CONSTRAINT audit_log_actor_printable CHECK (actor !~ '[[:cntrl:]]'),
    ADD CONSTRAINT audit_log_reason_printable CHECK (reason IS NULL OR reason !~ '[[:cntrl:]]'),
    ADD CONSTRAINT audit_log_record_id_printable CHECK (record_id !~ '[[:cntrl:]]'),
    ADD CONSTRAINT audit_log_table_printable CHECK (table_name !~ '[[:cntrl:]]');

-- ---------------------------------------------------------------------------
-- 6. Attribution must be set in the current transaction (CORE-AUD-002)
-- A session-level setting carries a stale transaction ID and is refused.
-- ---------------------------------------------------------------------------
CREATE FUNCTION part11.current_actor() RETURNS text
LANGUAGE plpgsql VOLATILE
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_actor text := nullif(btrim(current_setting('part11.actor', true)), '');
BEGIN
    IF v_actor IS NULL
       OR current_setting('part11.txid', true) IS DISTINCT FROM txid_current()::text THEN
        RAISE EXCEPTION 'part11: no user is attributed to this transaction' USING ERRCODE = 'P1101';
    END IF;
    RETURN v_actor;
END
$$;
REVOKE ALL ON FUNCTION part11.current_actor() FROM PUBLIC;

CREATE OR REPLACE FUNCTION part11.write_audit(
    p_table_name text, p_record_id text, p_action text, p_record_version integer,
    p_old_data jsonb, p_new_data jsonb
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
AS $$
DECLARE
    v_actor  text := part11.current_actor();                           -- CORE-AUD-002
    v_reason text := nullif(btrim(current_setting('part11.reason', true)), '');
    v_prev   text;
    v_id     bigint;
    v_at     timestamptz;
    v_hash   text;
BEGIN
    IF p_action IN ('UPDATE', 'SOFT_DELETE', 'CONFIG', 'SCHEMA') AND v_reason IS NULL THEN
        RAISE EXCEPTION 'part11: a reason for change is required for %', p_action
            USING ERRCODE = 'P1102';
    END IF;

    UPDATE part11.chain_state SET last_id = last_id + 1 WHERE singleton
        RETURNING last_id, last_hash INTO v_id, v_prev;
    IF v_id IS NULL THEN
        RAISE EXCEPTION 'part11: chain state is missing; audited writes are blocked' USING ERRCODE = 'P1108';
    END IF;

    v_at   := clock_timestamp();
    v_hash := part11.audit_row_hash(v_prev, v_id, v_at, v_actor, v_reason, p_table_name,
                                    p_record_id, p_action, p_record_version, p_old_data,
                                    p_new_data);
    INSERT INTO part11.audit_log (
        id, occurred_at, actor, reason, table_name, record_id, action, record_version,
        old_data, new_data, prev_hash, row_hash
    ) VALUES (
        v_id, v_at, v_actor, v_reason, p_table_name, p_record_id, p_action, p_record_version,
        p_old_data, p_new_data, v_prev, v_hash
    );
    UPDATE part11.chain_state SET last_hash = v_hash WHERE singleton;
END
$$;
REVOKE ALL ON FUNCTION part11.write_audit(text, text, text, integer, jsonb, jsonb) FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 7. Record ID changes are detected by text form, not type equality (CORE-REC-003)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.regulated_before_write() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.is_deleted THEN
            RAISE EXCEPTION 'part11: a record cannot be created in a deleted state' USING ERRCODE = 'P1104';
        END IF;
        NEW.version := 1;
        RETURN NEW;
    END IF;
    IF OLD.is_deleted THEN
        RAISE EXCEPTION 'part11: record % is deleted and cannot be changed', OLD.id USING ERRCODE = 'P1105';
    END IF;
    IF NEW.id::text IS DISTINCT FROM OLD.id::text THEN
        RAISE EXCEPTION 'part11: a record ID cannot be changed' USING ERRCODE = 'P1106';
    END IF;
    NEW.version := OLD.version + 1;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION part11.regulated_before_write() FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 8. Audit entries use the registered table name, so a rename cannot split history (CORE-REC-006)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.regulated_after_write() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET TimeZone = 'UTC' SET DateStyle = 'ISO, YMD' SET IntervalStyle = 'postgres'
SET extra_float_digits = 3 SET bytea_output = 'hex'
AS $$
DECLARE
    v_action text;
    v_table  text;
BEGIN
    SELECT table_name INTO v_table FROM part11.regulated_table WHERE table_oid = TG_RELID;
    IF v_table IS NULL THEN
        RAISE EXCEPTION 'part11: % carries part11 controls but is not registered', TG_TABLE_NAME
            USING ERRCODE = 'P1204';
    END IF;
    IF TG_OP = 'INSERT' THEN
        v_action := 'INSERT';
    ELSIF NEW.is_deleted AND NOT OLD.is_deleted THEN
        v_action := 'SOFT_DELETE';
    ELSE
        v_action := 'UPDATE';
    END IF;
    PERFORM part11.write_audit(
        v_table, NEW.id::text, v_action, NEW.version,
        CASE WHEN TG_OP = 'INSERT' THEN NULL ELSE to_jsonb(OLD) END,
        to_jsonb(NEW)
    );
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION part11.regulated_after_write() FROM PUBLIC;

CREATE OR REPLACE FUNCTION part11.config_after_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET TimeZone = 'UTC' SET DateStyle = 'ISO, YMD' SET IntervalStyle = 'postgres'
SET extra_float_digits = 3 SET bytea_output = 'hex'
AS $$
DECLARE
    v_old jsonb := CASE WHEN TG_OP = 'INSERT' THEN NULL ELSE to_jsonb(OLD) END;
    v_new jsonb := CASE WHEN TG_OP = 'DELETE' THEN 'null'::jsonb ELSE to_jsonb(NEW) END;
    v_row jsonb := coalesce(nullif(v_new, 'null'::jsonb), v_old);
BEGIN
    PERFORM part11.write_audit(
        TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME,
        coalesce(v_row ->> 'key', v_row ->> 'code',
                 (v_row ->> 'meaning') || '/' || (v_row ->> 'excluded_meaning')),
        'CONFIG', 0, v_old, v_new
    );
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION part11.config_after_change() FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 9. Registry is append-only; signatures only through sign_record (CORE-SIG-008, CORE-SYS-003)
-- ---------------------------------------------------------------------------
CREATE TRIGGER regulated_table_no_change BEFORE UPDATE OR DELETE ON part11.regulated_table
    FOR EACH ROW EXECUTE FUNCTION part11.reject_audit_change();
CREATE TRIGGER regulated_table_no_truncate BEFORE TRUNCATE ON part11.regulated_table
    FOR EACH STATEMENT EXECUTE FUNCTION part11.reject_audit_change();
ALTER TABLE part11.regulated_table ENABLE ALWAYS TRIGGER regulated_table_no_change;
ALTER TABLE part11.regulated_table ENABLE ALWAYS TRIGGER regulated_table_no_truncate;

CREATE FUNCTION part11.signature_insert_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF current_setting('part11.signing', true) IS DISTINCT FROM txid_current()::text THEN
        RAISE EXCEPTION 'part11: signatures can be created only by part11.sign_record'
            USING ERRCODE = 'P1212';
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION part11.signature_insert_guard() FROM PUBLIC;
CREATE TRIGGER signature_insert_guard BEFORE INSERT ON part11.signature
    FOR EACH ROW EXECUTE FUNCTION part11.signature_insert_guard();
ALTER TABLE part11.signature ENABLE ALWAYS TRIGGER signature_insert_guard;

-- ---------------------------------------------------------------------------
-- 10. sign_record: serialized per record, whole-second auth_time, guarded insert
--     (CORE-SIG-006 race, CORE-SIG-010 microsecond reuse)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.sign_record(
    p_table            regclass,
    p_record_id        text,
    p_expected_version integer,
    p_meaning          text,
    p_signer_name      text,
    p_signer_username  text,
    p_auth_time        timestamptz,
    p_comment          text DEFAULT NULL
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET TimeZone = 'UTC' SET DateStyle = 'ISO, YMD' SET IntervalStyle = 'postgres'
SET extra_float_digits = 3 SET bytea_output = 'hex'
AS $$
DECLARE
    v_actor      text := part11.current_actor();
    v_now        timestamptz := clock_timestamp();
    v_window     integer;
    v_skew       integer;
    v_table      text;
    v_oid        oid;
    v_row        jsonb;
    v_conflict   text;
    v_id         uuid;
    v_constraint text;
BEGIN
    IF nullif(btrim(p_signer_name), '') IS NULL OR p_signer_name ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION 'part11: a signature requires the signer''s printed name' USING ERRCODE = 'P1201';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM part11.signature_meaning WHERE code = p_meaning) THEN
        RAISE EXCEPTION 'part11: % is not a configured signature meaning', p_meaning USING ERRCODE = 'P1202';
    END IF;

    BEGIN
        v_window := part11.setting_int('signature_reauth_seconds');
        v_skew   := part11.setting_int('clock_skew_seconds');
    EXCEPTION WHEN others THEN
        v_window := NULL;
    END;
    IF v_window IS NULL OR v_skew IS NULL OR v_window < 0 OR v_skew < 0 OR v_window > 3600 OR v_skew > 300 THEN
        RAISE EXCEPTION 'part11: signature settings are missing or invalid; signing is disabled'
            USING ERRCODE = 'P1211';
    END IF;

    -- Identity providers issue auth_time in whole seconds; anything finer is not a real
    -- authentication time and could be used to dodge the one-signature-per-login rule.
    IF p_auth_time IS NULL
       OR p_auth_time <> date_trunc('second', p_auth_time)
       OR p_auth_time > v_now + make_interval(secs => v_skew)
       OR p_auth_time < v_now - make_interval(secs => v_window + v_skew) THEN
        RAISE EXCEPTION 'part11: re-authentication within % seconds is required to sign', v_window
            USING ERRCODE = 'P1203';
    END IF;

    SELECT rt.table_oid, rt.table_name INTO v_oid, v_table
    FROM part11.regulated_table rt JOIN pg_class c ON c.oid = rt.table_oid
    WHERE rt.table_oid = p_table AND c.relkind = 'r' AND c.relpersistence <> 't';
    IF v_oid IS NULL THEN
        RAISE EXCEPTION 'part11: % is not a registered regulated table', p_table USING ERRCODE = 'P1204';
    END IF;

    -- FOR UPDATE serializes every signer of this record: the checks below then see each
    -- other's committed signatures, closing the separation-of-duties race.
    EXECUTE format('SELECT to_jsonb(t) FROM %s t WHERE t.id::text = $1 FOR UPDATE', v_oid::regclass)
        INTO v_row USING p_record_id;
    IF v_row IS NULL THEN
        RAISE EXCEPTION 'part11: record % not found in %', p_record_id, v_table USING ERRCODE = 'P1205';
    END IF;
    IF (v_row ->> 'is_deleted')::boolean THEN
        RAISE EXCEPTION 'part11: a deleted record cannot be signed' USING ERRCODE = 'P1206';
    END IF;
    IF (v_row ->> 'version')::integer <> p_expected_version THEN
        RAISE EXCEPTION 'part11: record changed since it was displayed (signing version %, current version %)',
            p_expected_version, v_row ->> 'version' USING ERRCODE = 'P1207';
    END IF;

    SELECT s.meaning INTO v_conflict
    FROM part11.signature s
    JOIN part11.signature_exclusion x ON x.excluded_meaning = s.meaning AND x.meaning = p_meaning
    WHERE s.table_name = v_table AND s.record_id = p_record_id
      AND s.record_version = p_expected_version AND s.signer_actor = v_actor
    LIMIT 1;
    IF v_conflict IS NOT NULL THEN
        RAISE EXCEPTION 'part11: the same person cannot sign a record version as both % and %',
            v_conflict, p_meaning USING ERRCODE = 'P1208';
    END IF;
    IF EXISTS (
        SELECT 1 FROM part11.signature s
        WHERE s.table_name = v_table AND s.record_id = p_record_id
          AND s.record_version = p_expected_version AND s.signer_actor = v_actor
          AND s.meaning = p_meaning
    ) THEN
        RAISE EXCEPTION 'part11: this person has already signed this record version as %', p_meaning
            USING ERRCODE = 'P1209';
    END IF;
    IF EXISTS (SELECT 1 FROM part11.signature s WHERE s.signer_actor = v_actor AND s.auth_time = p_auth_time) THEN
        RAISE EXCEPTION 'part11: each signature requires a new authentication; this one was already used to sign'
            USING ERRCODE = 'P1210';
    END IF;

    BEGIN
        PERFORM set_config('part11.signing', txid_current()::text, true);
        INSERT INTO part11.signature (
            table_name, record_id, record_version, content_hash, signer_actor, signer_name,
            signer_username, meaning, comment, signed_at, auth_time
        ) VALUES (
            v_table, p_record_id, p_expected_version, part11.content_hash(v_row), v_actor,
            btrim(p_signer_name), coalesce(p_signer_username, ''), p_meaning,
            nullif(btrim(p_comment), ''), v_now, p_auth_time
        ) RETURNING id INTO v_id;
        PERFORM set_config('part11.signing', '', true);
    EXCEPTION WHEN unique_violation THEN
        -- A concurrent signing on another record raced this one; report it like the checks above
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        IF v_constraint = 'signature_one_per_authentication' THEN
            RAISE EXCEPTION 'part11: each signature requires a new authentication; this one was already used to sign'
                USING ERRCODE = 'P1210';
        END IF;
        RAISE EXCEPTION 'part11: this person has already signed this record version as %', p_meaning
            USING ERRCODE = 'P1209';
    END;

    PERFORM part11.write_audit(
        v_table, p_record_id, 'SIGN', p_expected_version, NULL,
        (SELECT to_jsonb(s) FROM part11.signature s WHERE s.id = v_id)
    );
    RETURN v_id;
END
$$;
REVOKE ALL ON FUNCTION part11.sign_record(regclass, text, integer, text, text, text, timestamptz, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION part11.sign_record(regclass, text, integer, text, text, text, timestamptz, text) TO part11_app;

-- ---------------------------------------------------------------------------
-- 11. Chain verification also requires gapless IDs starting at 1 (CORE-AUD-006)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.verify_audit_chain()
RETURNS TABLE (entry_id bigint, problem text)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
AS $$
DECLARE
    r      part11.audit_log%ROWTYPE;
    v_prev text := part11.genesis_hash();
    v_last bigint := 0;
BEGIN
    FOR r IN SELECT * FROM part11.audit_log ORDER BY id LOOP
        IF r.id <> v_last + 1 THEN
            entry_id := r.id;
            problem  := format('entry IDs are not consecutive (expected %s)', v_last + 1);
            RETURN NEXT;
        END IF;
        IF r.prev_hash <> v_prev THEN
            entry_id := r.id;
            problem  := 'prev_hash does not match the preceding entry (entry missing or reordered)';
            RETURN NEXT;
        END IF;
        IF r.row_hash <> part11.audit_row_hash(r.prev_hash, r.id, r.occurred_at, r.actor, r.reason,
                                               r.table_name, r.record_id, r.action,
                                               r.record_version, r.old_data, r.new_data) THEN
            entry_id := r.id;
            problem  := 'row_hash does not match the entry content (entry altered)';
            RETURN NEXT;
        END IF;
        v_prev := r.row_hash;
        v_last := r.id;
    END LOOP;

    IF NOT EXISTS (
        SELECT 1 FROM part11.chain_state WHERE last_id = v_last AND last_hash = v_prev
    ) THEN
        entry_id := v_last;
        problem  := 'chain state does not match the newest entry (newest entries removed or added)';
        RETURN NEXT;
    END IF;
END
$$;
REVOKE ALL ON FUNCTION part11.verify_audit_chain() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION part11.verify_audit_chain() TO part11_app;

-- ---------------------------------------------------------------------------
-- 12. verify_records: live data reconciles with the audit trail (CORE-AUD-011)
-- Every live row must equal its newest audited state; every audited record must still exist;
-- every signature must match its SIGN entry and the reverse. This detects data changed behind
-- the controls, including by DDL (ALTER COLUMN ... TYPE, DROP COLUMN) and inherited rows.
-- ---------------------------------------------------------------------------
CREATE FUNCTION part11.verify_records()
RETURNS TABLE (table_name text, record_id text, problem text)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET TimeZone = 'UTC' SET DateStyle = 'ISO, YMD' SET IntervalStyle = 'postgres'
SET extra_float_digits = 3 SET bytea_output = 'hex'
AS $$
#variable_conflict use_column
DECLARE
    r record;
BEGIN
    FOR r IN
        SELECT rt.table_oid, rt.table_name AS tname
        FROM part11.regulated_table rt JOIN pg_class c ON c.oid = rt.table_oid
    LOOP
        -- no ONLY: rows of any inheriting table are included, and have no audit entry
        RETURN QUERY EXECUTE format($q$
            WITH latest AS (
                SELECT DISTINCT ON (a.record_id) a.record_id, a.new_data
                FROM part11.audit_log a
                WHERE a.table_name = $1 AND a.action IN ('INSERT', 'UPDATE', 'SOFT_DELETE', 'SCHEMA')
                ORDER BY a.record_id, a.id DESC
            ), live AS (
                SELECT t.id::text AS record_id, to_jsonb(t) AS data FROM %s t
            )
            SELECT $1::text, coalesce(live.record_id, latest.record_id),
                   CASE WHEN live.record_id IS NULL THEN 'audited record is missing from the table'
                        WHEN latest.record_id IS NULL THEN 'record has no audit entry'
                        ELSE 'record differs from its last audited state' END
            FROM live FULL JOIN latest ON latest.record_id = live.record_id
            WHERE live.record_id IS NULL OR latest.record_id IS NULL OR live.data <> latest.new_data
        $q$, r.table_oid::regclass) USING r.tname;
    END LOOP;

    RETURN QUERY
        SELECT a.table_name, a.record_id, 'signature in the audit trail is missing from the signature table'::text
        FROM part11.audit_log a
        WHERE a.action = 'SIGN'
          AND NOT EXISTS (SELECT 1 FROM part11.signature s WHERE to_jsonb(s) = a.new_data);
    RETURN QUERY
        SELECT s.table_name, s.record_id, 'signature has no matching audit entry'::text
        FROM part11.signature s
        WHERE NOT EXISTS (SELECT 1 FROM part11.audit_log a WHERE a.action = 'SIGN' AND a.new_data = to_jsonb(s));
END
$$;
REVOKE ALL ON FUNCTION part11.verify_records() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION part11.verify_records() TO part11_app;

-- ---------------------------------------------------------------------------
-- 13. rebaseline_table: record a validated schema change in the audit trail (CORE-AUD-011)
-- After an approved change such as ADD COLUMN, run in an audited transaction as the schema
-- owner with the change control reference as the reason. Each row whose live state differs
-- from its newest audited state gets a SCHEMA entry with old and new values. Missing rows are
-- never rebaselined; they remain reported by verify_records.
-- ---------------------------------------------------------------------------
CREATE FUNCTION part11.rebaseline_table(p_table regclass) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET TimeZone = 'UTC' SET DateStyle = 'ISO, YMD' SET IntervalStyle = 'postgres'
SET extra_float_digits = 3 SET bytea_output = 'hex'
AS $$
DECLARE
    v_table text;
    v_oid   oid;
    r       record;
    v_count integer := 0;
BEGIN
    PERFORM part11.current_actor();
    SELECT rt.table_oid, rt.table_name INTO v_oid, v_table
    FROM part11.regulated_table rt WHERE rt.table_oid = p_table;
    IF v_oid IS NULL THEN
        RAISE EXCEPTION 'part11: % is not a registered regulated table', p_table USING ERRCODE = 'P1204';
    END IF;

    FOR r IN EXECUTE format($q$
        WITH latest AS (
            SELECT DISTINCT ON (a.record_id) a.record_id, a.new_data
            FROM part11.audit_log a
            WHERE a.table_name = $1 AND a.action IN ('INSERT', 'UPDATE', 'SOFT_DELETE', 'SCHEMA')
            ORDER BY a.record_id, a.id DESC
        )
        SELECT t.id::text AS record_id, (to_jsonb(t) ->> 'version')::integer AS version,
               latest.new_data AS old_data, to_jsonb(t) AS new_data
        FROM ONLY %s t LEFT JOIN latest ON latest.record_id = t.id::text
        WHERE latest.new_data IS DISTINCT FROM to_jsonb(t)
        ORDER BY 1
    $q$, v_oid::regclass) USING v_table
    LOOP
        PERFORM part11.write_audit(v_table, r.record_id, 'SCHEMA', r.version, r.old_data, r.new_data);
        v_count := v_count + 1;
    END LOOP;
    RETURN v_count;
END
$$;
REVOKE ALL ON FUNCTION part11.rebaseline_table(regclass) FROM PUBLIC;

-- The application may read (never write) the chain state, so it can verify the chain
-- independently in its own process (CORE-AUD-012).
GRANT SELECT ON part11.chain_state TO part11_app;
