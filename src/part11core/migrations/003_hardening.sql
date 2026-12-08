-- 003_hardening.sql
-- Part 11 core, audit-driven hardening. Shipped as a new migration rather than edits to 001
-- and 002, so the checksum ledger shows exactly what changed and when.
--
-- Findings addressed (see CHANGELOG 0.4.0):
--   * Controls could be bypassed by a superuser setting session_replication_role = replica.
--   * One authentication event could be used for any number of signatures (11.200(a)(1)).
--   * Signing failed open if the re-authentication settings were missing or invalid.
--   * register_table accepted tables whose id was not the primary key.
--   * No in-database check that the controls themselves are intact.

-- ---------------------------------------------------------------------------
-- 1. Controls fire ALWAYS, including under session_replication_role = replica (CORE-SYS-003)
-- ---------------------------------------------------------------------------
ALTER TABLE part11.audit_log ENABLE ALWAYS TRIGGER audit_log_no_update_delete;
ALTER TABLE part11.audit_log ENABLE ALWAYS TRIGGER audit_log_no_truncate;
ALTER TABLE part11.signature ENABLE ALWAYS TRIGGER signature_no_update_delete;
ALTER TABLE part11.signature ENABLE ALWAYS TRIGGER signature_no_truncate;
ALTER TABLE part11.setting ENABLE ALWAYS TRIGGER setting_audit;
ALTER TABLE part11.setting ENABLE ALWAYS TRIGGER setting_no_truncate;
ALTER TABLE part11.signature_meaning ENABLE ALWAYS TRIGGER signature_meaning_audit;
ALTER TABLE part11.signature_meaning ENABLE ALWAYS TRIGGER signature_meaning_no_truncate;
ALTER TABLE part11.signature_exclusion ENABLE ALWAYS TRIGGER signature_exclusion_audit;
ALTER TABLE part11.signature_exclusion ENABLE ALWAYS TRIGGER signature_exclusion_no_truncate;

-- ---------------------------------------------------------------------------
-- 2. Registry of regulated tables, so the controls on each can be verified (CORE-SYS-003)
-- ---------------------------------------------------------------------------
CREATE TABLE part11.regulated_table (
    table_oid      oid         PRIMARY KEY,
    table_name     text        NOT NULL,
    registered_at  timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON part11.regulated_table FROM PUBLIC;
GRANT SELECT ON part11.regulated_table TO part11_app;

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
    WHERE c.oid = p_table AND c.relkind = 'r';
    IF v_name IS NULL THEN
        RAISE EXCEPTION 'part11: % is not an ordinary table', p_table;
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

REVOKE ALL ON FUNCTION part11.register_table(regclass) FROM PUBLIC;

-- Backfill any table registered before this migration
DO $$
DECLARE
    r record;
    v_trigger text;
BEGIN
    FOR r IN
        SELECT DISTINCT t.tgrelid AS oid, n.nspname || '.' || c.relname AS name
        FROM pg_trigger t
        JOIN pg_class c ON c.oid = t.tgrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE t.tgname = 'part11_after_write'
    LOOP
        INSERT INTO part11.regulated_table (table_oid, table_name) VALUES (r.oid, r.name)
            ON CONFLICT DO NOTHING;
        FOREACH v_trigger IN ARRAY ARRAY['part11_before_write', 'part11_no_delete',
                                         'part11_no_truncate', 'part11_after_write'] LOOP
            EXECUTE format('ALTER TABLE %s ENABLE ALWAYS TRIGGER %I', r.oid::regclass, v_trigger);
        END LOOP;
    END LOOP;
END
$$;

-- ---------------------------------------------------------------------------
-- 3. One signature per authentication event (CORE-SIG-010, 21 CFR 11.200(a)(1))
-- Each signing must be preceded by its own interactive authentication, identified by the
-- signer and the identity provider's auth_time. This is stricter than 11.200(a)(1)(i), which
-- would allow later signings in a continuous session to use one component; batch signing,
-- if ever needed, will be designed as its own control.
-- ---------------------------------------------------------------------------
ALTER TABLE part11.signature
    ADD CONSTRAINT signature_one_per_authentication UNIQUE (signer_actor, auth_time);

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
AS $$
DECLARE
    v_actor     text := nullif(btrim(current_setting('part11.actor', true)), '');
    v_now       timestamptz := clock_timestamp();
    v_window    integer;
    v_skew      integer;
    v_table     text;
    v_row       jsonb;
    v_conflict  text;
    v_id        uuid;
BEGIN
    IF v_actor IS NULL THEN
        RAISE EXCEPTION 'part11: no user is attributed to this transaction' USING ERRCODE = 'P1101';
    END IF;
    IF nullif(btrim(p_signer_name), '') IS NULL THEN
        RAISE EXCEPTION 'part11: a signature requires the signer''s printed name' USING ERRCODE = 'P1201';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM part11.signature_meaning WHERE code = p_meaning) THEN
        RAISE EXCEPTION 'part11: % is not a configured signature meaning', p_meaning USING ERRCODE = 'P1202';
    END IF;

    -- Fail closed: missing or invalid settings refuse every signature (CORE-SIG-003)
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

    IF p_auth_time IS NULL
       OR p_auth_time > v_now + make_interval(secs => v_skew)
       OR p_auth_time < v_now - make_interval(secs => v_window + v_skew) THEN
        RAISE EXCEPTION 'part11: re-authentication within % seconds is required to sign', v_window
            USING ERRCODE = 'P1203';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM part11.regulated_table WHERE table_oid = p_table) THEN
        RAISE EXCEPTION 'part11: % is not a registered regulated table', p_table USING ERRCODE = 'P1204';
    END IF;
    SELECT table_name INTO v_table FROM part11.regulated_table WHERE table_oid = p_table;

    EXECUTE format('SELECT to_jsonb(t) FROM %s t WHERE t.id::text = $1 FOR SHARE', p_table)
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

    INSERT INTO part11.signature (
        table_name, record_id, record_version, content_hash, signer_actor, signer_name,
        signer_username, meaning, comment, signed_at, auth_time
    ) VALUES (
        v_table, p_record_id, p_expected_version, part11.content_hash(v_row), v_actor,
        btrim(p_signer_name), coalesce(p_signer_username, ''), p_meaning,
        nullif(btrim(p_comment), ''), v_now, p_auth_time
    ) RETURNING id INTO v_id;

    PERFORM part11.write_audit(
        v_table, p_record_id, 'SIGN', p_expected_version, NULL,
        (SELECT to_jsonb(s) FROM part11.signature s WHERE s.id = v_id)
    );

    RETURN v_id;
END
$$;

-- ---------------------------------------------------------------------------
-- 4. verify_controls: checks that the controls themselves are intact (CORE-SYS-003).
-- Returns one row per problem; no rows means every control is in place.
-- ---------------------------------------------------------------------------
CREATE FUNCTION part11.verify_controls()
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
                ('signature_exclusion', 'signature_exclusion_no_truncate')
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

    -- Privileged functions are pinned and not executable by PUBLIC
    FOR r IN
        SELECT p.oid::regprocedure::text AS fn, p.proconfig,
               has_function_privilege('public', p.oid, 'EXECUTE') AS public_exec
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'part11' AND p.prosecdef
    LOOP
        IF r.public_exec THEN
            object_name := r.fn;
            problem := 'privileged function is executable by PUBLIC';
            RETURN NEXT;
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM unnest(coalesce(r.proconfig, '{}'::text[])) cfg
            WHERE cfg LIKE 'search_path=%' AND replace(cfg, ' ', '') LIKE '%,pg_temp'
        ) THEN
            object_name := r.fn;
            problem := 'privileged function does not pin search_path with pg_temp last';
            RETURN NEXT;
        END IF;
    END LOOP;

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

-- ---------------------------------------------------------------------------
-- 5. Bounded, meaningful attribution data (CORE-AUD-003)
-- A reason for change must be at least 5 characters, so one-letter placeholders are refused.
-- Lengths are capped so no field can be used to flood the audit trail.
-- ---------------------------------------------------------------------------
ALTER TABLE part11.audit_log
    ADD CONSTRAINT audit_log_actor_length CHECK (char_length(actor) BETWEEN 1 AND 256),
    ADD CONSTRAINT audit_log_reason_length CHECK (reason IS NULL OR char_length(reason) BETWEEN 5 AND 2000);

ALTER TABLE part11.signature
    ADD CONSTRAINT signature_name_length CHECK (char_length(signer_name) BETWEEN 1 AND 256),
    ADD CONSTRAINT signature_username_length CHECK (char_length(signer_username) <= 256),
    ADD CONSTRAINT signature_comment_length CHECK (comment IS NULL OR char_length(comment) <= 2000);
