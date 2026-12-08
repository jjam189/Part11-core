-- 002_esignatures.sql
-- Part 11 core, increment 3: electronic signatures bound to an exact record version.
--
-- 21 CFR 11.50 (manifestation), 11.70 (signature/record linking), 11.100 (uniqueness),
-- 11.200 (signature components). Requirement IDs: CORE-SIG-001 to CORE-SIG-008.

-- ---------------------------------------------------------------------------
-- Settings and configurable meanings
-- ---------------------------------------------------------------------------
CREATE TABLE part11.setting (
    key    text PRIMARY KEY,
    value  text NOT NULL
);
INSERT INTO part11.setting (key, value) VALUES
    ('signature_reauth_seconds', '300'),   -- signer must have authenticated in the last 5 minutes
    ('clock_skew_seconds', '60');

CREATE TABLE part11.signature_meaning (
    code     text PRIMARY KEY CHECK (code ~ '^[A-Z][A-Z_]*$'),
    display  text NOT NULL
);
INSERT INTO part11.signature_meaning (code, display) VALUES
    ('REVIEWED', 'Reviewed'),
    ('APPROVED', 'Approved');

-- Separation of duties: a person who signed with excluded_meaning on a record version may not
-- also sign it with meaning (CORE-SIG-006). Configurable per client by the schema owner.
CREATE TABLE part11.signature_exclusion (
    meaning           text NOT NULL REFERENCES part11.signature_meaning (code),
    excluded_meaning  text NOT NULL REFERENCES part11.signature_meaning (code),
    PRIMARY KEY (meaning, excluded_meaning)
);
INSERT INTO part11.signature_exclusion (meaning, excluded_meaning) VALUES
    ('APPROVED', 'REVIEWED'),
    ('REVIEWED', 'APPROVED');

REVOKE ALL ON part11.setting, part11.signature_meaning, part11.signature_exclusion FROM PUBLIC;
GRANT SELECT ON part11.setting, part11.signature_meaning, part11.signature_exclusion TO part11_app;

-- ---------------------------------------------------------------------------
-- Signatures
-- ---------------------------------------------------------------------------
ALTER TABLE part11.audit_log DROP CONSTRAINT audit_log_action_check;
ALTER TABLE part11.audit_log ADD CONSTRAINT audit_log_action_check
    CHECK (action IN ('INSERT', 'UPDATE', 'SOFT_DELETE', 'SIGN', 'CONFIG'));

CREATE TABLE part11.signature (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    table_name      text        NOT NULL,
    record_id       text        NOT NULL,
    record_version  integer     NOT NULL,
    content_hash    text        NOT NULL,          -- SHA-256 of the signed record content
    signer_actor    text        NOT NULL,          -- stable directory ID
    signer_name     text        NOT NULL,          -- printed name (11.50)
    signer_username text        NOT NULL,
    meaning         text        NOT NULL REFERENCES part11.signature_meaning (code),
    comment         text,
    signed_at       timestamptz NOT NULL,          -- server clock
    auth_time       timestamptz NOT NULL,          -- when the signer last authenticated
    UNIQUE (table_name, record_id, record_version, signer_actor, meaning)
);

CREATE INDEX signature_record_idx ON part11.signature (table_name, record_id);

REVOKE ALL ON part11.signature FROM PUBLIC;
GRANT SELECT ON part11.signature TO part11_app;

CREATE TRIGGER signature_no_update_delete
    BEFORE UPDATE OR DELETE ON part11.signature
    FOR EACH ROW EXECUTE FUNCTION part11.reject_audit_change();
CREATE TRIGGER signature_no_truncate
    BEFORE TRUNCATE ON part11.signature
    FOR EACH STATEMENT EXECUTE FUNCTION part11.reject_audit_change();

CREATE FUNCTION part11.content_hash(p_content jsonb) RETURNS text
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog, pg_temp
AS $$ SELECT encode(sha256(convert_to(p_content::text, 'UTF8')), 'hex') $$;

CREATE FUNCTION part11.setting_int(p_key text) RETURNS integer
LANGUAGE sql STABLE
SET search_path = pg_catalog, part11, pg_temp
AS $$ SELECT value::integer FROM part11.setting WHERE key = p_key $$;

-- ---------------------------------------------------------------------------
-- sign_record: the only way to create a signature (CORE-SIG-001 to CORE-SIG-007).
-- The signer is the transaction's attributed actor. The application vouches for the signer's
-- name and last authentication time from the validated token; the database enforces the
-- freshness window against its own clock.
-- ---------------------------------------------------------------------------
CREATE FUNCTION part11.sign_record(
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
    v_window    integer := part11.setting_int('signature_reauth_seconds');
    v_skew      integer := part11.setting_int('clock_skew_seconds');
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

    -- CORE-SIG-003: the signer must have re-authenticated within the window
    IF p_auth_time IS NULL
       OR p_auth_time > v_now + make_interval(secs => v_skew)
       OR p_auth_time < v_now - make_interval(secs => v_window + v_skew) THEN
        RAISE EXCEPTION 'part11: re-authentication within % seconds is required to sign', v_window
            USING ERRCODE = 'P1203';
    END IF;

    -- Only registered regulated tables can be signed
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = p_table AND tgname = 'part11_after_write') THEN
        RAISE EXCEPTION 'part11: % is not a registered regulated table', p_table USING ERRCODE = 'P1204';
    END IF;

    SELECT n.nspname || '.' || c.relname INTO v_table
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.oid = p_table;

    -- Lock the record so it cannot change between the version check and the signature
    EXECUTE format('SELECT to_jsonb(t) FROM %s t WHERE t.id::text = $1 FOR SHARE', p_table)
        INTO v_row USING p_record_id;

    IF v_row IS NULL THEN
        RAISE EXCEPTION 'part11: record % not found in %', p_record_id, v_table USING ERRCODE = 'P1205';
    END IF;
    IF (v_row ->> 'is_deleted')::boolean THEN
        RAISE EXCEPTION 'part11: a deleted record cannot be signed' USING ERRCODE = 'P1206';
    END IF;
    -- CORE-SIG-002: the signer signs exactly the version they reviewed
    IF (v_row ->> 'version')::integer <> p_expected_version THEN
        RAISE EXCEPTION 'part11: record changed since it was displayed (signing version %, current version %)',
            p_expected_version, v_row ->> 'version' USING ERRCODE = 'P1207';
    END IF;

    -- CORE-SIG-006: separation of duties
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

    INSERT INTO part11.signature (
        table_name, record_id, record_version, content_hash, signer_actor, signer_name,
        signer_username, meaning, comment, signed_at, auth_time
    ) VALUES (
        v_table, p_record_id, p_expected_version, part11.content_hash(v_row), v_actor,
        btrim(p_signer_name), coalesce(p_signer_username, ''), p_meaning,
        nullif(btrim(p_comment), ''), v_now, p_auth_time
    ) RETURNING id INTO v_id;

    -- CORE-SIG-008: the signing event is itself in the audit trail
    PERFORM part11.write_audit(
        v_table, p_record_id, 'SIGN', p_expected_version, NULL,
        (SELECT to_jsonb(s) FROM part11.signature s WHERE s.id = v_id)
    );

    RETURN v_id;
EXCEPTION
    WHEN unique_violation THEN
        RAISE EXCEPTION 'part11: this person has already signed this record version as %', p_meaning
            USING ERRCODE = 'P1209';
END
$$;

REVOKE ALL ON FUNCTION part11.sign_record(regclass, text, integer, text, text, text, timestamptz, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION part11.sign_record(regclass, text, integer, text, text, text, timestamptz, text) TO part11_app;

-- ---------------------------------------------------------------------------
-- record_signatures: every signature on a record, with whether it applies to the current
-- content (CORE-SIG-004) and whether it verifies against the audited content of the version
-- it was applied to (CORE-SIG-005).
-- ---------------------------------------------------------------------------
CREATE FUNCTION part11.record_signatures(p_table regclass, p_record_id text)
RETURNS TABLE (
    signature_id uuid, record_version integer, meaning text, meaning_display text,
    signer_actor text, signer_name text, signer_username text, comment text,
    signed_at timestamptz, applies_to_current boolean, verified boolean
)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
AS $$
DECLARE
    v_table   text;
    v_current jsonb;
BEGIN
    SELECT n.nspname || '.' || c.relname INTO v_table
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.oid = p_table;

    EXECUTE format('SELECT to_jsonb(t) FROM %s t WHERE t.id::text = $1', p_table)
        INTO v_current USING p_record_id;

    RETURN QUERY
    SELECT s.id, s.record_version, s.meaning, m.display, s.signer_actor, s.signer_name,
           s.signer_username, s.comment, s.signed_at,
           (v_current IS NOT NULL
            AND NOT (v_current ->> 'is_deleted')::boolean
            AND part11.content_hash(v_current) = s.content_hash),
           (EXISTS (
               -- the signed content matches the audited content of that version
               SELECT 1 FROM part11.audit_log a
               WHERE a.table_name = s.table_name AND a.record_id = s.record_id
                 AND a.record_version = s.record_version AND a.action IN ('INSERT', 'UPDATE')
                 AND part11.content_hash(a.new_data) = s.content_hash
           ) AND EXISTS (
               -- the signature itself is exactly as it was when the signing was audited
               SELECT 1 FROM part11.audit_log a
               WHERE a.table_name = s.table_name AND a.record_id = s.record_id
                 AND a.action = 'SIGN' AND a.new_data = to_jsonb(s)
           ))
    FROM part11.signature s
    JOIN part11.signature_meaning m ON m.code = s.meaning
    WHERE s.table_name = v_table AND s.record_id = p_record_id
    ORDER BY s.signed_at, s.id;
END
$$;

REVOKE ALL ON FUNCTION part11.record_signatures(regclass, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION part11.record_signatures(regclass, text) TO part11_app;

-- ---------------------------------------------------------------------------
-- Configuration changes are audited (CORE-AUD-008). Created after the seed rows above, so
-- any later change to settings, meanings or exclusions needs an attributed user and a reason.
-- ---------------------------------------------------------------------------
CREATE FUNCTION part11.config_after_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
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

CREATE TRIGGER setting_audit AFTER INSERT OR UPDATE OR DELETE ON part11.setting
    FOR EACH ROW EXECUTE FUNCTION part11.config_after_change();
CREATE TRIGGER signature_meaning_audit AFTER INSERT OR UPDATE OR DELETE ON part11.signature_meaning
    FOR EACH ROW EXECUTE FUNCTION part11.config_after_change();
CREATE TRIGGER signature_exclusion_audit AFTER INSERT OR UPDATE OR DELETE ON part11.signature_exclusion
    FOR EACH ROW EXECUTE FUNCTION part11.config_after_change();

CREATE TRIGGER setting_no_truncate BEFORE TRUNCATE ON part11.setting
    FOR EACH STATEMENT EXECUTE FUNCTION part11.reject_audit_change();
CREATE TRIGGER signature_meaning_no_truncate BEFORE TRUNCATE ON part11.signature_meaning
    FOR EACH STATEMENT EXECUTE FUNCTION part11.reject_audit_change();
CREATE TRIGGER signature_exclusion_no_truncate BEFORE TRUNCATE ON part11.signature_exclusion
    FOR EACH STATEMENT EXECUTE FUNCTION part11.reject_audit_change();
