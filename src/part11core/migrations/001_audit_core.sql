-- 001_audit_core.sql
-- Part 11 core: versioned regulated records and a hash-chained, append-only audit trail.
--
-- Requirement IDs (see REQUIREMENTS.md) are noted beside the controls that implement them.
-- This migration must be applied by the schema owner (the migration role), never by the
-- application role. The application connects as a role that is a member of part11_app.

CREATE SCHEMA IF NOT EXISTS part11;
CREATE EXTENSION IF NOT EXISTS pgcrypto;  -- gen_random_uuid() for regulated tables

-- ---------------------------------------------------------------------------
-- Application role. The app gets read access to the audit trail and read/insert/update
-- on registered tables. It never gets DELETE, TRUNCATE, or direct writes to the audit log.
-- ---------------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'part11_app') THEN
        CREATE ROLE part11_app NOLOGIN;
    END IF;
END
$$;

REVOKE ALL ON SCHEMA part11 FROM PUBLIC;
GRANT USAGE ON SCHEMA part11 TO part11_app;

-- ---------------------------------------------------------------------------
-- Audit log (CORE-AUD-001)
-- ---------------------------------------------------------------------------
CREATE TABLE part11.audit_log (
    id              bigint      PRIMARY KEY,
    occurred_at     timestamptz NOT NULL,           -- server clock (CORE-AUD-007)
    actor           text        NOT NULL,
    reason          text,
    table_name      text        NOT NULL,
    record_id       text        NOT NULL,
    action          text        NOT NULL CHECK (action IN ('INSERT', 'UPDATE', 'SOFT_DELETE')),
    record_version  integer     NOT NULL,
    old_data        jsonb,
    new_data        jsonb       NOT NULL,
    prev_hash       text        NOT NULL,
    row_hash        text        NOT NULL
);

CREATE INDEX audit_log_record_idx ON part11.audit_log (table_name, record_id, id);

REVOKE ALL ON part11.audit_log FROM PUBLIC;
GRANT SELECT ON part11.audit_log TO part11_app;

-- Chain state: a single row holding the newest entry's ID and hash. Every audit write updates
-- this row, which serializes chain extension under any isolation level: READ COMMITTED writers
-- queue behind each other, and a REPEATABLE READ or SERIALIZABLE writer with a stale snapshot
-- fails with a serialization error instead of forking the chain (CORE-AUD-006). IDs are
-- assigned from this row, so they are gapless.
CREATE TABLE part11.chain_state (
    singleton  boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    last_id    bigint  NOT NULL,
    last_hash  text    NOT NULL
);
INSERT INTO part11.chain_state (last_id, last_hash) VALUES (0, repeat('0', 64));
REVOKE ALL ON part11.chain_state FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- Hashing (CORE-AUD-006)
-- Fields are joined with the ASCII unit separator (0x1F) so that no field boundary is
-- ambiguous. jsonb::text is PostgreSQL's normalized form, so it is stable for a given value.
-- ---------------------------------------------------------------------------
CREATE FUNCTION part11.audit_row_hash(
    p_prev_hash text, p_id bigint, p_occurred_at timestamptz, p_actor text, p_reason text,
    p_table_name text, p_record_id text, p_action text, p_record_version integer,
    p_old_data jsonb, p_new_data jsonb
) RETURNS text
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT encode(sha256(convert_to(concat_ws(E'\x1f',
        p_prev_hash,
        p_id::text,
        to_char(p_occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
        p_actor,
        coalesce(p_reason, ''),
        p_table_name,
        p_record_id,
        p_action,
        p_record_version::text,
        coalesce(p_old_data::text, ''),
        p_new_data::text
    ), 'UTF8')), 'hex')
$$;

CREATE FUNCTION part11.genesis_hash() RETURNS text
LANGUAGE sql IMMUTABLE AS $$ SELECT repeat('0', 64) $$;

-- ---------------------------------------------------------------------------
-- Audit writer. SECURITY DEFINER so it runs as the schema owner; EXECUTE is revoked from
-- everyone else, so the only paths into the audit log are the core's own controls
-- (CORE-AUD-005).
-- ---------------------------------------------------------------------------
CREATE FUNCTION part11.write_audit(
    p_table_name text, p_record_id text, p_action text, p_record_version integer,
    p_old_data jsonb, p_new_data jsonb
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
AS $$
DECLARE
    v_actor  text := nullif(btrim(current_setting('part11.actor', true)), '');
    v_reason text := nullif(btrim(current_setting('part11.reason', true)), '');
    v_prev   text;
    v_id     bigint;
    v_at     timestamptz;
    v_hash   text;
BEGIN
    IF v_actor IS NULL THEN                                            -- CORE-AUD-002
        RAISE EXCEPTION 'part11: no user is attributed to this transaction'
            USING ERRCODE = 'P1101';
    END IF;

    IF p_action IN ('UPDATE', 'SOFT_DELETE', 'CONFIG') AND v_reason IS NULL THEN -- CORE-AUD-003
        RAISE EXCEPTION 'part11: a reason for change is required for %', p_action
            USING ERRCODE = 'P1102';
    END IF;

    -- Claim the next position in the chain (row lock held until commit)
    UPDATE part11.chain_state SET last_id = last_id + 1 WHERE singleton
        RETURNING last_id, last_hash INTO v_id, v_prev;

    v_at   := clock_timestamp();                                       -- CORE-AUD-007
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
-- The audit log is append-only for every user while triggers are enabled (CORE-AUD-004).
-- Tampering by a superuser who disables triggers is caught by chain verification.
-- ---------------------------------------------------------------------------
CREATE FUNCTION part11.reject_audit_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'part11: the audit trail is append-only (% blocked)', TG_OP
        USING ERRCODE = 'P1103';
END
$$;

CREATE TRIGGER audit_log_no_update_delete
    BEFORE UPDATE OR DELETE ON part11.audit_log
    FOR EACH ROW EXECUTE FUNCTION part11.reject_audit_change();

CREATE TRIGGER audit_log_no_truncate
    BEFORE TRUNCATE ON part11.audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION part11.reject_audit_change();

-- ---------------------------------------------------------------------------
-- Regulated record triggers (CORE-REC-001 to CORE-REC-004)
-- ---------------------------------------------------------------------------
CREATE FUNCTION part11.regulated_before_write() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.is_deleted THEN
            RAISE EXCEPTION 'part11: a record cannot be created in a deleted state'
                USING ERRCODE = 'P1104';
        END IF;
        NEW.version := 1;                                              -- CORE-REC-002
        RETURN NEW;
    END IF;

    -- UPDATE
    IF OLD.is_deleted THEN                                             -- CORE-REC-003
        RAISE EXCEPTION 'part11: record % is deleted and cannot be changed', OLD.id
            USING ERRCODE = 'P1105';
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id THEN
        RAISE EXCEPTION 'part11: a record ID cannot be changed'
            USING ERRCODE = 'P1106';
    END IF;
    NEW.version := OLD.version + 1;                                    -- CORE-REC-002
    RETURN NEW;
END
$$;

CREATE FUNCTION part11.regulated_reject_delete() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'part11: hard deletion is not permitted on %; set is_deleted instead (%)',
        TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'P1107';                                       -- CORE-REC-001, -004
END
$$;

CREATE FUNCTION part11.regulated_after_write() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
AS $$
DECLARE
    v_action text;
BEGIN
    IF TG_OP = 'INSERT' THEN
        v_action := 'INSERT';
    ELSIF NEW.is_deleted AND NOT OLD.is_deleted THEN
        v_action := 'SOFT_DELETE';
    ELSE
        v_action := 'UPDATE';
    END IF;

    PERFORM part11.write_audit(
        TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME,
        NEW.id::text,
        v_action,
        NEW.version,
        CASE WHEN TG_OP = 'INSERT' THEN NULL ELSE to_jsonb(OLD) END,
        to_jsonb(NEW)
    );
    RETURN NULL;
END
$$;

REVOKE ALL ON FUNCTION part11.regulated_after_write() FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- register_table: attach the controls to a table that has id, version and is_deleted.
-- Run by the migration role when a client module creates a regulated table.
-- ---------------------------------------------------------------------------
CREATE FUNCTION part11.register_table(p_table regclass) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
    v_missing text;
BEGIN
    SELECT string_agg(c, ', ') INTO v_missing
    FROM unnest(ARRAY['id', 'version', 'is_deleted']) AS c
    WHERE NOT EXISTS (
        SELECT 1 FROM pg_attribute
        WHERE attrelid = p_table AND attname = c AND NOT attisdropped
    );
    IF v_missing IS NOT NULL THEN
        RAISE EXCEPTION 'part11: % is missing required column(s): %', p_table, v_missing;
    END IF;

    EXECUTE format('CREATE TRIGGER part11_before_write BEFORE INSERT OR UPDATE ON %s '
                   'FOR EACH ROW EXECUTE FUNCTION part11.regulated_before_write()', p_table);
    EXECUTE format('CREATE TRIGGER part11_no_delete BEFORE DELETE ON %s '
                   'FOR EACH ROW EXECUTE FUNCTION part11.regulated_reject_delete()', p_table);
    EXECUTE format('CREATE TRIGGER part11_no_truncate BEFORE TRUNCATE ON %s '
                   'FOR EACH STATEMENT EXECUTE FUNCTION part11.regulated_reject_delete()', p_table);
    EXECUTE format('CREATE TRIGGER part11_after_write AFTER INSERT OR UPDATE ON %s '
                   'FOR EACH ROW EXECUTE FUNCTION part11.regulated_after_write()', p_table);

    EXECUTE format('REVOKE ALL ON %s FROM PUBLIC', p_table);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON %s TO part11_app', p_table);
END
$$;

REVOKE ALL ON FUNCTION part11.register_table(regclass) FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- Chain verification (CORE-AUD-006). Returns one row per problem; no rows means intact.
-- ---------------------------------------------------------------------------
CREATE FUNCTION part11.verify_audit_chain()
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

CREATE FUNCTION part11.audit_chain_head() RETURNS TABLE (entry_id bigint, row_hash text)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
AS $$ SELECT last_id, last_hash FROM part11.chain_state WHERE last_id > 0 $$;

REVOKE ALL ON FUNCTION part11.audit_chain_head() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION part11.audit_chain_head() TO part11_app;
