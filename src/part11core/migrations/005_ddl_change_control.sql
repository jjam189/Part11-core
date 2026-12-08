-- 005_ddl_change_control.sql
-- Schema changes that touch regulated data or the core are put under change control
-- (CORE-SYS-008). Every DDL command on the core schema or on a registered table (including
-- ALTER TABLE ... DISABLE TRIGGER, RENAME, ADD/DROP/ALTER COLUMN, CREATE/DROP TRIGGER or RULE,
-- and DROP TABLE) must run in an attributed transaction with a reason, and is written to the
-- audit trail as a DDL entry. Unattributed DDL is rolled back.
--
-- Event triggers can only be created by a superuser. If the migration role is not one, the
-- triggers are skipped with a notice and verify_controls reports them as missing until a
-- superuser installs them (see README, "DDL change control").

ALTER TABLE part11.audit_log DROP CONSTRAINT audit_log_action_check;
ALTER TABLE part11.audit_log ADD CONSTRAINT audit_log_action_check
    CHECK (action IN ('INSERT', 'UPDATE', 'SOFT_DELETE', 'SIGN', 'CONFIG', 'SCHEMA', 'DDL'));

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
    IF p_action IN ('UPDATE', 'SOFT_DELETE', 'CONFIG', 'SCHEMA', 'DDL') AND v_reason IS NULL THEN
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

-- Resolve the table a catalog object belongs to (a table, its index, trigger, rule,
-- constraint or policy), so DDL on any part of a regulated table is recognized.
CREATE FUNCTION part11.ddl_target_table(p_classid oid, p_objid oid) RETURNS oid
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT CASE p_classid
        WHEN 'pg_class'::regclass THEN
            coalesce((SELECT indrelid FROM pg_index WHERE indexrelid = p_objid), p_objid)
        WHEN 'pg_trigger'::regclass THEN (SELECT tgrelid FROM pg_trigger WHERE oid = p_objid)
        WHEN 'pg_rewrite'::regclass THEN (SELECT ev_class FROM pg_rewrite WHERE oid = p_objid)
        WHEN 'pg_constraint'::regclass THEN (SELECT conrelid FROM pg_constraint WHERE oid = p_objid)
        WHEN 'pg_policy'::regclass THEN (SELECT polrelid FROM pg_policy WHERE oid = p_objid)
        WHEN 'pg_attrdef'::regclass THEN (SELECT adrelid FROM pg_attrdef WHERE oid = p_objid)
    END
$$;
REVOKE ALL ON FUNCTION part11.ddl_target_table(oid, oid) FROM PUBLIC;

CREATE FUNCTION part11.ddl_change_control() RETURNS event_trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET TimeZone = 'UTC'
AS $$
DECLARE
    r       record;
    v_table text;
BEGIN
    FOR r IN SELECT * FROM pg_event_trigger_ddl_commands() LOOP
        SELECT rt.table_name INTO v_table
        FROM part11.regulated_table rt
        WHERE rt.table_oid = part11.ddl_target_table(r.classid, r.objid);
        IF v_table IS NULL AND r.schema_name IS DISTINCT FROM 'part11' THEN
            CONTINUE;
        END IF;
        -- write_audit refuses an unattributed or unreasoned change, rolling back the DDL
        PERFORM part11.write_audit(
            coalesce(v_table, 'part11'),
            coalesce(r.object_identity, r.command_tag),
            'DDL', 0, NULL,
            jsonb_build_object('command_tag', r.command_tag, 'object_type', r.object_type,
                               'object_identity', r.object_identity)
        );
    END LOOP;
END
$$;
REVOKE ALL ON FUNCTION part11.ddl_change_control() FROM PUBLIC;

CREATE FUNCTION part11.ddl_drop_control() RETURNS event_trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET TimeZone = 'UTC'
AS $$
DECLARE
    r       record;
    v_table text;
BEGIN
    FOR r IN SELECT * FROM pg_event_trigger_dropped_objects() LOOP
        SELECT rt.table_name INTO v_table
        FROM part11.regulated_table rt
        WHERE (r.classid = 'pg_class'::regclass AND rt.table_oid = r.objid)
           OR (r.object_type IN ('trigger', 'rule', 'table constraint', 'index', 'default value', 'policy')
               AND r.object_identity LIKE '% on ' || rt.table_name || '%')
           OR (r.object_type = 'table column' AND r.object_identity LIKE rt.table_name || '.%');
        IF v_table IS NULL AND r.schema_name IS DISTINCT FROM 'part11' THEN
            CONTINUE;
        END IF;
        PERFORM part11.write_audit(
            coalesce(v_table, 'part11'),
            coalesce(r.object_identity, r.object_type),
            'DDL', 0, NULL,
            jsonb_build_object('command_tag', tg_tag, 'object_type', r.object_type,
                               'object_identity', r.object_identity, 'dropped', true)
        );
    END LOOP;
END
$$;
REVOKE ALL ON FUNCTION part11.ddl_drop_control() FROM PUBLIC;

DO $$
BEGIN
    CREATE EVENT TRIGGER part11_ddl_change_control ON ddl_command_end
        EXECUTE FUNCTION part11.ddl_change_control();
    CREATE EVENT TRIGGER part11_ddl_drop_control ON sql_drop
        EXECUTE FUNCTION part11.ddl_drop_control();
    ALTER EVENT TRIGGER part11_ddl_change_control ENABLE ALWAYS;
    ALTER EVENT TRIGGER part11_ddl_drop_control ENABLE ALWAYS;
EXCEPTION WHEN insufficient_privilege THEN
    RAISE NOTICE 'part11: event triggers need a superuser; DDL change control not installed (verify_controls will report it)';
END
$$;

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

    -- DDL change control is installed and fires in every session mode (CORE-SYS-008)
    FOR r IN
        SELECT x.evt, e.evtenabled
        FROM unnest(ARRAY['part11_ddl_change_control', 'part11_ddl_drop_control']) AS x(evt)
        LEFT JOIN pg_event_trigger e ON e.evtname = x.evt
    LOOP
        IF r.evtenabled IS NULL THEN
            object_name := r.evt;
            problem := 'DDL change control event trigger is not installed';
            RETURN NEXT;
        ELSIF r.evtenabled <> 'A' THEN
            object_name := r.evt;
            problem := format('DDL change control event trigger is not enabled ALWAYS (state %s)', r.evtenabled);
            RETURN NEXT;
        END IF;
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
