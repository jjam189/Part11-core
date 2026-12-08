-- 007_config_and_dependencies.sql
-- Red-team round 3 findings (CHANGELOG 0.7.0):
--   * A regulated table could depend on a custom helper whose own helper was swapped, invisible
--     to every fingerprint. Regulated tables may now depend only on built-in and core functions.
--   * Configuration (settings, meanings, separation-of-duties rules) changed behind the controls
--     went unnoticed; the seed rows were never audited. Both are now reconciled.
--   * Dropping an index on a regulated table was only detected, not change-controlled.
--   * Two tables could share one registered name (dotted names, or drop and recreate), sharing
--     history and signatures. Names are now quoted, unique, and never reused.
--   * A signature on a version created by an approved rebaseline never verified.
--   * Signing and signature lookups scanned the whole table instead of using the primary key.
--   * Unlogged tables and money columns (locale-dependent text) could be registered.
--   * Registering a table left no audit entry.

-- ---------------------------------------------------------------------------
-- 1. The audited structure of a regulated table: its newest DDL snapshot, else registration
-- ---------------------------------------------------------------------------
CREATE FUNCTION part11.audited_structure(p_table_name text) RETURNS jsonb
LANGUAGE sql STABLE
SET search_path = pg_catalog, part11, pg_temp
AS $$
    SELECT coalesce(
        (SELECT a.new_data -> 'structure' FROM part11.audit_log a
         WHERE a.action = 'DDL' AND a.table_name = p_table_name AND a.new_data ? 'structure'
         ORDER BY a.id DESC LIMIT 1),
        (SELECT rt.structure FROM part11.regulated_table rt WHERE rt.table_name = p_table_name))
$$;
REVOKE ALL ON FUNCTION part11.audited_structure(text) FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 2. Registered names are unique (CORE-REC-006)
-- ---------------------------------------------------------------------------
ALTER TABLE part11.regulated_table ADD CONSTRAINT regulated_table_name_unique UNIQUE (table_name);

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
    v_idtype  text;
BEGIN
    SELECT rt.table_oid, rt.table_name INTO v_oid, v_table
    FROM part11.regulated_table rt
    JOIN pg_class c ON c.oid = rt.table_oid
    WHERE rt.table_oid = p_table AND c.relkind = 'r' AND c.relpersistence <> 't';
    IF v_oid IS NULL THEN
        RAISE EXCEPTION 'part11: % is not a registered regulated table', p_table USING ERRCODE = 'P1204';
    END IF;

    -- Look the record up through its primary key index (a cast of the text ID), while still
    -- requiring the exact canonical text form. An ID that cannot be cast is simply not found.
    SELECT format_type(a.atttypid, a.atttypmod) INTO v_idtype
    FROM pg_attribute a WHERE a.attrelid = v_oid AND a.attname = 'id';
    BEGIN
        EXECUTE format('SELECT to_jsonb(t) FROM %s t WHERE t.id = CAST($1 AS %s) AND t.id::text = $1 ',
                       v_oid::regclass, v_idtype)
            INTO v_current USING p_record_id;
    EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range OR string_data_right_truncation THEN
        v_current := NULL;
    END;

    RETURN QUERY
    SELECT s.id, s.record_version, s.meaning, m.display, s.signer_actor, s.signer_name,
           s.signer_username, s.comment, s.signed_at,
           (v_current IS NOT NULL
            AND NOT (v_current ->> 'is_deleted')::boolean
            AND part11.content_hash(v_current) = s.content_hash),
           (EXISTS (
               SELECT 1 FROM part11.audit_log a
               WHERE a.table_name = s.table_name AND a.record_id = s.record_id
                 AND a.record_version = s.record_version AND a.action IN ('INSERT', 'UPDATE', 'SCHEMA')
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

REVOKE ALL ON FUNCTION part11.record_signatures(regclass, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION part11.record_signatures(regclass, text) TO part11_app;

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
    v_idtype     text;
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
    -- Look the record up through its primary key index (a cast of the text ID), while still
    -- requiring the exact canonical text form. An ID that cannot be cast is simply not found.
    SELECT format_type(a.atttypid, a.atttypmod) INTO v_idtype
    FROM pg_attribute a WHERE a.attrelid = v_oid AND a.attname = 'id';
    BEGIN
        EXECUTE format('SELECT to_jsonb(t) FROM %s t WHERE t.id = CAST($1 AS %s) AND t.id::text = $1 FOR UPDATE',
                       v_oid::regclass, v_idtype)
            INTO v_row USING p_record_id;
    EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range OR string_data_right_truncation THEN
        v_row := NULL;
    END;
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

    -- Take the chain position now, after the record lock, and only then fix the signing time:
    -- signed_at and the SIGN audit entry then agree however long another writer held the
    -- chain, and the re-authentication window is judged at the moment of signing.
    PERFORM 1 FROM part11.chain_state WHERE singleton FOR UPDATE;
    v_now := clock_timestamp();
    IF p_auth_time > v_now + make_interval(secs => v_skew)
       OR p_auth_time < v_now - make_interval(secs => v_window + v_skew) THEN
        RAISE EXCEPTION 'part11: re-authentication within % seconds is required to sign', v_window
            USING ERRCODE = 'P1203';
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
        v_table, p_record_id, 'SIGN', p_expected_version, 'null'::jsonb,
        (SELECT to_jsonb(s) FROM part11.signature s WHERE s.id = v_id)
    );
    RETURN v_id;
END
$$;
REVOKE ALL ON FUNCTION part11.sign_record(regclass, text, integer, text, text, text, timestamptz, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION part11.sign_record(regclass, text, integer, text, text, text, timestamptz, text) TO part11_app;

CREATE OR REPLACE FUNCTION part11.register_table(p_table regclass) RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, part11, pg_temp
AS $$
DECLARE
    v_invalid text;
    v_name    text;
    v_trigger text;
BEGIN
    -- The registered name is the quoted identifier, so no two tables can produce the same
    -- name (for example "lab.qc".batch and lab."qc.batch") (CORE-REC-006). Unlogged tables
    -- are refused because their rows vanish after a crash without any audit entry.
    SELECT format('%I.%I', n.nspname, c.relname) INTO v_name
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.oid = p_table AND c.relkind = 'r' AND c.relpersistence = 'p';
    IF v_name IS NULL THEN
        RAISE EXCEPTION 'part11: % is not an ordinary, logged, non-temporary table', p_table
            USING ERRCODE = 'P1301';
    END IF;
    IF v_name LIKE 'part11.%' THEN
        RAISE EXCEPTION 'part11: core tables cannot be registered as regulated tables'
            USING ERRCODE = 'P1301';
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
        RAISE EXCEPTION 'part11: % is missing or has invalid required column(s): %', v_name, v_invalid
            USING ERRCODE = 'P1301';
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
        RAISE EXCEPTION 'part11: % id must be uuid, smallint, integer, bigint, text or varchar with a deterministic collation', v_name
            USING ERRCODE = 'P1301';
    END IF;

    -- Inheritance would let rows outside the controls appear in reads of the table
    IF EXISTS (SELECT 1 FROM pg_inherits WHERE inhrelid = p_table OR inhparent = p_table) THEN
        RAISE EXCEPTION 'part11: % takes part in table inheritance or partitioning', v_name
            USING ERRCODE = 'P1301';
    END IF;

    -- money renders through the session's lc_monetary, so its audited text would depend on the session
    IF EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = p_table AND a.attnum > 0
               AND NOT a.attisdropped AND a.atttypid = 'money'::regtype) THEN
        RAISE EXCEPTION 'part11: % has a money column; use numeric with a currency column instead', v_name
            USING ERRCODE = 'P1301';
    END IF;

    -- A name with audit history is never reused: a new table under an old name would inherit
    -- that history and its signatures (CORE-REC-006)
    IF EXISTS (SELECT 1 FROM part11.audit_log a WHERE a.table_name = v_name)
       OR EXISTS (SELECT 1 FROM part11.regulated_table rt WHERE rt.table_name = v_name) THEN
        RAISE EXCEPTION 'part11: the name % already has audit history; register the table under a new name', v_name
            USING ERRCODE = 'P1301';
    END IF;

    -- id must be the single-column primary key, so every audit and signature reference is unique
    IF NOT EXISTS (
        SELECT 1 FROM pg_index i
        JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
        WHERE i.indrelid = p_table AND i.indisprimary AND i.indnkeyatts = 1 AND a.attname = 'id'
    ) THEN
        RAISE EXCEPTION 'part11: % must have id as its single-column primary key', v_name
            USING ERRCODE = 'P1301';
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

    -- A regulated table may depend only on PostgreSQL's built-in functions and the core's own
    -- (CORE-SYS-010). PostgreSQL does not record which functions a function calls, so a custom
    -- helper (or a helper's helper) could be swapped without any fingerprint changing.
    IF part11.table_structure(p_table) -> 'functions' <> 'null'::jsonb THEN
        RAISE EXCEPTION 'part11: % depends on functions outside pg_catalog and part11: %', v_name,
            part11.table_structure(p_table) -> 'functions' USING ERRCODE = 'P1301';
    END IF;

    INSERT INTO part11.regulated_table (table_oid, table_name, structure)
        VALUES (p_table, v_name, part11.table_structure(p_table));

    -- Registration is itself an attributed, audited configuration change
    PERFORM part11.write_audit(v_name, v_name, 'CONFIG', 0, 'null'::jsonb,
        jsonb_build_object('registered', true, 'structure', part11.table_structure(p_table)));
END
$$;


REVOKE ALL ON FUNCTION part11.register_table(regclass) FROM PUBLIC;

CREATE OR REPLACE FUNCTION part11.ddl_drop_control() RETURNS event_trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET TimeZone = 'UTC' SET DateStyle = 'ISO, YMD' SET IntervalStyle = 'postgres'
SET extra_float_digits = 3 SET bytea_output = 'hex'
AS $$
DECLARE
    r       record;
    v_table text;
    v_oid   oid;
BEGIN
    FOR r IN SELECT * FROM pg_event_trigger_dropped_objects() LOOP
        -- Resolve the owning table from the structured address (schema, table, ...), which is
        -- exact for quoted identifiers, instead of matching the printed identity. Dropped
        -- indexes carry no table in their address; they are caught by the structure check.
        v_oid := NULL;
        IF r.classid = 'pg_class'::regclass AND r.object_type = 'table' THEN
            v_oid := r.objid;
        ELSIF r.object_type IN ('trigger', 'rule', 'table constraint', 'default value', 'policy', 'table column')
              AND array_length(r.address_names, 1) >= 2 THEN
            v_oid := to_regclass(format('%I.%I', r.address_names[1], r.address_names[2]));
        END IF;
        -- A dropped index's address names only its schema and itself; find its table in the
        -- audited structures (CORE-SYS-008)
        IF v_oid IS NULL AND r.object_type = 'index' AND array_length(r.address_names, 1) >= 2 THEN
            SELECT rt.table_oid INTO v_oid
            FROM part11.regulated_table rt
            JOIN pg_class c ON c.oid = rt.table_oid
            WHERE c.relnamespace = to_regnamespace(quote_ident(r.address_names[1]))
              AND EXISTS (
                SELECT 1 FROM jsonb_array_elements_text(part11.audited_structure(rt.table_name) -> 'indexes') d
                WHERE right(split_part(d, ' ON ', 1), length(quote_ident(r.address_names[2])) + 1)
                      = ' ' || quote_ident(r.address_names[2]))
            LIMIT 1;
        END IF;
        SELECT rt.table_name INTO v_table FROM part11.regulated_table rt WHERE rt.table_oid = v_oid;
        IF v_table IS NULL AND r.schema_name IS DISTINCT FROM 'part11' THEN
            CONTINUE;
        END IF;
        PERFORM part11.write_audit(
            coalesce(v_table, 'part11'),
            coalesce(r.object_identity, r.object_type),
            'DDL', 0, 'null'::jsonb,
            jsonb_build_object('command_tag', tg_tag, 'object_type', r.object_type,
                               'object_identity', r.object_identity, 'dropped', true)
            || CASE WHEN r.object_type <> 'table' AND v_oid IS NOT NULL
                         AND EXISTS (SELECT 1 FROM pg_class WHERE oid = v_oid)
                    THEN jsonb_build_object('structure', part11.table_structure(v_oid))
                    ELSE '{}'::jsonb END
        );
    END LOOP;
END
$$;
REVOKE ALL ON FUNCTION part11.ddl_drop_control() FROM PUBLIC;

CREATE OR REPLACE FUNCTION part11.ddl_change_control() RETURNS event_trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET TimeZone = 'UTC' SET DateStyle = 'ISO, YMD' SET IntervalStyle = 'postgres'
SET extra_float_digits = 3 SET bytea_output = 'hex'
AS $$
DECLARE
    r       record;
    v_table text;
    v_oid   oid;
BEGIN
    FOR r IN SELECT * FROM pg_event_trigger_ddl_commands() LOOP
        SELECT rt.table_name, rt.table_oid INTO v_table, v_oid
        FROM part11.regulated_table rt
        WHERE rt.table_oid = part11.ddl_target_table(r.classid, r.objid);
        IF v_table IS NULL AND r.schema_name IS DISTINCT FROM 'part11' THEN
            CONTINUE;
        END IF;
        -- Prevention as well as detection: a regulated table may not come to depend on a
        -- function outside pg_catalog and part11 (CORE-SYS-010)
        IF v_oid IS NOT NULL AND EXISTS (SELECT 1 FROM pg_class WHERE oid = v_oid)
           AND part11.table_structure(v_oid) -> 'functions' <> 'null'::jsonb THEN
            RAISE EXCEPTION 'part11: % would depend on functions outside pg_catalog and part11: %',
                v_table, part11.table_structure(v_oid) -> 'functions' USING ERRCODE = 'P1303';
        END IF;
        -- write_audit refuses an unattributed or unreasoned change, rolling back the DDL
        PERFORM part11.write_audit(
            coalesce(v_table, 'part11'),
            coalesce(r.object_identity, r.command_tag),
            'DDL', 0, 'null'::jsonb,
            jsonb_build_object('command_tag', r.command_tag, 'object_type', r.object_type,
                               'object_identity', r.object_identity)
            || CASE WHEN v_oid IS NOT NULL AND EXISTS (SELECT 1 FROM pg_class WHERE oid = v_oid)
                    THEN jsonb_build_object('structure', part11.table_structure(v_oid))
                    ELSE '{}'::jsonb END
        );
    END LOOP;
END
$$;
REVOKE ALL ON FUNCTION part11.ddl_change_control() FROM PUBLIC;

CREATE OR REPLACE FUNCTION part11.verify_controls()
RETURNS TABLE (object_name text, problem text)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET TimeZone = 'UTC' SET DateStyle = 'ISO, YMD' SET IntervalStyle = 'postgres'
SET extra_float_digits = 3 SET bytea_output = 'hex'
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
                ('regulated_table', 'regulated_table_no_truncate'),
                ('schema_migration', 'schema_migration_no_change'),
                ('schema_migration', 'schema_migration_no_truncate')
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
          AND (a.grantee = 0 OR a.privilege_type IN ('DELETE', 'TRUNCATE', 'TRIGGER')
               OR (a.privilege_type IN ('INSERT', 'UPDATE') AND a.grantee <> 'part11_app'::regrole))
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

    -- Core table triggers call the shipped functions on the shipped events (a same-named
    -- trigger pointed at a no-op would otherwise pass)
    FOR r IN
        SELECT 'part11.' || c.relname AS tbl_name, g.tgname, g.tgfoid::regproc::text AS fn
        FROM pg_trigger g JOIN pg_class c ON c.oid = g.tgrelid
        WHERE c.relnamespace = 'part11'::regnamespace AND NOT g.tgisinternal
          AND g.tgfoid NOT IN ('part11.reject_audit_change()'::regprocedure,
                               'part11.config_after_change()'::regprocedure,
                               'part11.signature_insert_guard()'::regprocedure)
    LOOP
        object_name := r.tbl_name;
        problem := format('core trigger %s calls unexpected function %s', r.tgname, r.fn);
        RETURN NEXT;
    END LOOP;
    FOR r IN
        SELECT 'part11.' || c.relname AS tbl_name, g.tgname
        FROM pg_trigger g JOIN pg_class c ON c.oid = g.tgrelid
        WHERE c.relnamespace = 'part11'::regnamespace AND NOT g.tgisinternal
          AND ((g.tgname LIKE '%no_update_delete' OR g.tgname LIKE '%no_change')
                AND (g.tgtype & 2 = 0 OR g.tgtype & 24 <> 24 OR g.tgfoid <> 'part11.reject_audit_change()'::regprocedure)
            OR g.tgname LIKE '%no_truncate'
                AND (g.tgtype & 32 = 0 OR g.tgfoid <> 'part11.reject_audit_change()'::regprocedure))
    LOOP
        object_name := r.tbl_name;
        problem := format('core trigger %s does not block the operations it is named for', r.tgname);
        RETURN NEXT;
    END LOOP;

    -- DDL change control is installed exactly as shipped: right event, right function, no tag
    -- filter, firing in every session mode (CORE-SYS-008)
    FOR r IN
        SELECT x.evt, x.event, x.fn, e.evtenabled, e.evtevent, e.evtfoid, e.evttags
        FROM (VALUES ('part11_ddl_change_control', 'ddl_command_end', 'part11.ddl_change_control()'::regprocedure),
                     ('part11_ddl_drop_control', 'sql_drop', 'part11.ddl_drop_control()'::regprocedure)) AS x(evt, event, fn)
        LEFT JOIN pg_event_trigger e ON e.evtname = x.evt
    LOOP
        IF r.evtenabled IS NULL THEN
            object_name := r.evt;
            problem := 'DDL change control event trigger is not installed';
            RETURN NEXT;
        ELSIF r.evtenabled <> 'A' OR r.evtevent <> r.event OR r.evtfoid <> r.fn OR r.evttags IS NOT NULL THEN
            object_name := r.evt;
            problem := format('DDL change control event trigger is not enabled ALWAYS or differs from the shipped definition (state %s, event %s, function %s, tags %s)',
                              r.evtenabled, r.evtevent, r.evtfoid::regproc, r.evttags);
            RETURN NEXT;
        END IF;
    END LOOP;

    -- No core function is STRICT (a STRICT function is skipped silently on a NULL argument)
    FOR r IN SELECT p.oid::regprocedure::text AS fn FROM pg_proc p
             WHERE p.pronamespace = 'part11'::regnamespace AND p.proisstrict LOOP
        object_name := r.fn;
        problem := 'core function is marked STRICT';
        RETURN NEXT;
    END LOOP;

    -- Every core object is owned by the core schema's owner
    FOR r IN
        SELECT 'part11.' || c.relname AS obj FROM pg_class c
        WHERE c.relnamespace = 'part11'::regnamespace
          AND c.relowner <> (SELECT nspowner FROM pg_namespace WHERE nspname = 'part11')
        UNION ALL
        SELECT p.oid::regprocedure::text FROM pg_proc p
        WHERE p.pronamespace = 'part11'::regnamespace
          AND p.proowner <> (SELECT nspowner FROM pg_namespace WHERE nspname = 'part11')
    LOOP
        object_name := r.obj;
        problem := 'core object is not owned by the core schema owner';
        RETURN NEXT;
    END LOOP;

    -- Core relations are plain tables with no row level security, so every check sees every row
    FOR r IN
        SELECT 'part11.' || c.relname AS obj, c.relkind, c.relrowsecurity, c.relforcerowsecurity,
               EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid) AS has_policy
        FROM pg_class c
        WHERE c.relnamespace = 'part11'::regnamespace AND c.relkind IN ('r', 'v', 'm', 'f', 'p')
    LOOP
        IF r.relkind <> 'r' OR r.relrowsecurity OR r.relforcerowsecurity OR r.has_policy THEN
            object_name := r.obj;
            problem := 'core relation is not a plain table or has row level security';
            RETURN NEXT;
        END IF;
    END LOOP;

    -- Regulated table structure matches its last audited state (registration or DDL entry),
    -- which catches structural changes made outside change control however they were made
    FOR r IN
        SELECT rt.table_name AS tbl_name, rt.table_oid,
               part11.audited_structure(rt.table_name) AS audited
        FROM part11.regulated_table rt
        WHERE EXISTS (SELECT 1 FROM pg_class c WHERE c.oid = rt.table_oid)
    LOOP
        IF r.audited IS NULL OR r.audited <> part11.table_structure(r.table_oid) THEN
            object_name := r.tbl_name;
            problem := 'table structure differs from its last audited state (change made outside change control)';
            RETURN NEXT;
        END IF;
    END LOOP;

    -- Regulated tables depend on no function outside pg_catalog and part11 (CORE-SYS-010)
    FOR r IN
        SELECT rt.table_name AS tbl_name, part11.table_structure(rt.table_oid) -> 'functions' AS fns
        FROM part11.regulated_table rt
        WHERE EXISTS (SELECT 1 FROM pg_class c WHERE c.oid = rt.table_oid)
    LOOP
        IF r.fns IS NOT NULL AND r.fns <> 'null'::jsonb THEN
            object_name := r.tbl_name;
            problem := format('regulated table depends on functions outside pg_catalog and part11: %s', r.fns);
            RETURN NEXT;
        END IF;
    END LOOP;

    -- Configuration matches its newest audited state (CORE-AUD-008): settings, signature
    -- meanings and separation-of-duties rules changed behind the controls are reported
    FOR r IN
        WITH live AS (
            SELECT 'part11.setting' AS t, s.key AS k, to_jsonb(s) AS v FROM part11.setting s
            UNION ALL
            SELECT 'part11.signature_meaning', m.code, to_jsonb(m) FROM part11.signature_meaning m
            UNION ALL
            SELECT 'part11.signature_exclusion', x.meaning || '/' || x.excluded_meaning, to_jsonb(x)
            FROM part11.signature_exclusion x
        ), audited AS (
            SELECT DISTINCT ON (a.table_name, a.record_id) a.table_name AS t, a.record_id AS k, a.new_data AS v
            FROM part11.audit_log a
            WHERE a.action = 'CONFIG'
              AND a.table_name IN ('part11.setting', 'part11.signature_meaning', 'part11.signature_exclusion')
            ORDER BY a.table_name, a.record_id, a.id DESC
        )
        SELECT coalesce(l.t, au.t) AS t, coalesce(l.k, au.k) AS k
        FROM live l
        FULL JOIN (SELECT * FROM audited WHERE v <> 'null'::jsonb) au ON au.t = l.t AND au.k = l.k
        WHERE l.k IS NULL OR au.k IS NULL OR l.v <> au.v
    LOOP
        object_name := r.t;
        problem := format('configuration %s differs from its audited state', r.k);
        RETURN NEXT;
    END LOOP;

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

-- ---------------------------------------------------------------------------
-- 3. Baseline the configuration seeded before auditing existed (CORE-AUD-008). Runs under the
-- migration runner's attribution, so the seed values become attributed audit entries.
-- ---------------------------------------------------------------------------
DO $$
DECLARE
    r record;
BEGIN
    FOR r IN
        SELECT 'part11.setting' AS t, s.key AS k, to_jsonb(s) AS v FROM part11.setting s
        UNION ALL
        SELECT 'part11.signature_meaning', m.code, to_jsonb(m) FROM part11.signature_meaning m
        UNION ALL
        SELECT 'part11.signature_exclusion', x.meaning || '/' || x.excluded_meaning, to_jsonb(x)
        FROM part11.signature_exclusion x
    LOOP
        IF NOT EXISTS (SELECT 1 FROM part11.audit_log a
                       WHERE a.action = 'CONFIG' AND a.table_name = r.t AND a.record_id = r.k) THEN
            PERFORM part11.write_audit(r.t, r.k, 'CONFIG', 0, 'null'::jsonb, r.v);
        END IF;
    END LOOP;
END
$$;
