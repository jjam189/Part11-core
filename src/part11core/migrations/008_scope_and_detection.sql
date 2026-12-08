-- 008_scope_and_detection.sql
-- Red-team round 4 findings (CHANGELOG 0.8.0). The regulated-table rules are narrowed so that
-- every accepted table can be fully controlled, and the detection gaps are closed:
--   * The structural baseline lived in an unchained registry column; it now comes only from
--     the hash-chained audit trail.
--   * Column-level grants, EXECUTE grants to roles other than PUBLIC, and other excess
--     privileges went unreported; privileges are now checked against an allowlist.
--   * Array, json, domain, enum and other types could be audited lossily or changed outside
--     change control; regulated tables now accept only an allowlist of plain types, and their
--     constraints, defaults, indexes and policies may use only built-in objects.
--   * CONCURRENTLY index operations could not be attributed and left half-done indexes; they
--     are refused before they start.
--   * Configuration keys renamed in place left permanent false alarms; renames are refused.
--   * Quoted table names raised a permanent false "renamed" alarm.
--   * Races: registration validated before locking, signing read its settings before its
--     locks, and verification compared data across concurrent approved changes.
--   * Text that renders deceptively (bidirectional controls, zero-width and line separator
--     characters) was accepted in attributions, reasons, record IDs and signatures.

-- ---------------------------------------------------------------------------
-- 1. One definition of text that is safe to record and display (CORE-AUD-003, CORE-SIG-012):
--    no control characters (except a line feed where allowed), and no invisible or
--    bidirectional formatting characters that could make recorded text display as something
--    else. Python mirrors this exactly (part11core.db.is_safe_text).
-- ---------------------------------------------------------------------------
CREATE FUNCTION part11.is_safe_text(p_text text, p_allow_newline boolean DEFAULT false)
RETURNS boolean
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT CASE WHEN p_text IS NULL THEN NULL
                ELSE (CASE WHEN p_allow_newline THEN replace(p_text, E'\n', '') ELSE p_text END)
                     !~ '[\u0001-\u001f\u007f-\u009f؜᠎​‎‏ -‮⁠-⁤⁦-⁯﻿￹-￻]'
           END
$$;
REVOKE ALL ON FUNCTION part11.is_safe_text(text, boolean) FROM PUBLIC;
-- The record ID check in the BEFORE trigger runs as the writing (application) user
GRANT EXECUTE ON FUNCTION part11.is_safe_text(text, boolean) TO part11_app;

-- ---------------------------------------------------------------------------
-- 2. The regulated-table rules, in one place (CORE-REC-005, CORE-SYS-010). Registration
--    refuses a table that breaks any rule, change control refuses DDL that would break one,
--    and verify_controls reports any table that breaks one however it happened.
-- ---------------------------------------------------------------------------
CREATE FUNCTION part11.table_problems(p_oid oid) RETURNS SETOF text
LANGUAGE plpgsql STABLE
SET search_path = pg_catalog, part11, pg_temp
SET "TimeZone" = 'UTC'
SET "DateStyle" = 'ISO, YMD'
SET "IntervalStyle" = 'postgres'
SET extra_float_digits = 3
SET bytea_output = 'hex'
AS $$
DECLARE
    c        record;
    r        record;
    v_list   text;
    -- Types whose stored value is exactly what to_jsonb records, rendered the same in every
    -- session: no arrays (lower bounds are lost), json (duplicate keys are lost), floats,
    -- money, domains, enums or other user-defined types.
    v_types  oid[] := ARRAY['bool'::regtype, 'int2'::regtype, 'int4'::regtype, 'int8'::regtype,
                            'numeric'::regtype, 'text'::regtype, 'varchar'::regtype,
                            'date'::regtype, 'timestamp'::regtype, 'timestamptz'::regtype,
                            'uuid'::regtype, 'jsonb'::regtype]::oid[];
    -- Volatile built-ins allowed in defaults: they generate values, they do not run code
    v_volatile_ok text[] := ARRAY['nextval', 'gen_random_uuid', 'random', 'clock_timestamp', 'timeofday'];
BEGIN
    SELECT cl.relkind, cl.relpersistence, cl.relnamespace, cl.relam, cl.relrowsecurity,
           cl.relforcerowsecurity
    INTO c FROM pg_class cl WHERE cl.oid = p_oid;
    IF NOT FOUND THEN
        RETURN NEXT 'table does not exist';
        RETURN;
    END IF;
    IF c.relkind <> 'r' OR c.relpersistence <> 'p' THEN
        RETURN NEXT 'is not an ordinary, logged, non-temporary table';
    END IF;
    IF c.relnamespace = 'part11'::regnamespace THEN
        RETURN NEXT 'is a core table (core tables cannot be registered as regulated tables)';
    END IF;
    IF c.relkind = 'r' AND c.relam IS DISTINCT FROM (SELECT oid FROM pg_am WHERE amname = 'heap') THEN
        RETURN NEXT 'uses a table access method other than heap';
    END IF;
    IF c.relrowsecurity OR c.relforcerowsecurity
       OR EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = p_oid) THEN
        RETURN NEXT 'has row level security or policies';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_inherits WHERE inhrelid = p_oid OR inhparent = p_oid) THEN
        RETURN NEXT 'takes part in table inheritance or partitioning';
    END IF;

    -- Required columns, with the right types and NOT NULL
    SELECT string_agg(req.col || ' ' || req.spec, ', ') INTO v_list
    FROM (VALUES ('id', 'NOT NULL'), ('version', 'integer NOT NULL'),
                 ('is_deleted', 'boolean NOT NULL')) AS req(col, spec)
    WHERE NOT EXISTS (
        SELECT 1 FROM pg_attribute a
        WHERE a.attrelid = p_oid AND a.attname = req.col AND a.attnum > 0
          AND NOT a.attisdropped AND a.attnotnull
          AND (req.col = 'id' OR format_type(a.atttypid, a.atttypmod) = split_part(req.spec, ' ', 1))
    );
    IF v_list IS NOT NULL THEN
        RETURN NEXT format('is missing or has invalid required column(s): %s', v_list);
    END IF;

    -- id has one canonical text form and deterministic comparison, and is the primary key
    IF NOT EXISTS (
        SELECT 1 FROM pg_attribute a
        LEFT JOIN pg_collation co ON co.oid = a.attcollation
        WHERE a.attrelid = p_oid AND a.attname = 'id' AND NOT a.attisdropped
          AND a.atttypid IN ('uuid'::regtype, 'int2'::regtype, 'int4'::regtype, 'int8'::regtype,
                             'text'::regtype, 'varchar'::regtype)
          AND (a.attcollation = 0 OR co.collisdeterministic)
    ) THEN
        RETURN NEXT 'id must be uuid, smallint, integer, bigint, text or varchar with a deterministic collation';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_index i
        JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
        WHERE i.indrelid = p_oid AND i.indisprimary AND i.indnkeyatts = 1 AND a.attname = 'id'
    ) THEN
        RETURN NEXT 'must have id as its single-column primary key';
    END IF;

    -- Column types and collations
    FOR r IN
        SELECT a.attname, a.atttypid, a.attcollation FROM pg_attribute a
        WHERE a.attrelid = p_oid AND a.attnum > 0 AND NOT a.attisdropped
        ORDER BY a.attnum
    LOOP
        IF NOT r.atttypid = ANY (v_types) THEN
            RETURN NEXT format('column %I has type %s; regulated tables allow only boolean, smallint, integer, bigint, numeric, text, varchar, date, timestamp, timestamptz, uuid and jsonb',
                               r.attname, format_type(r.atttypid, NULL));
        END IF;
        IF r.attcollation <> 0 AND r.attcollation >= 16384 THEN
            RETURN NEXT format('column %I uses a collation that is not built in', r.attname);
        END IF;
    END LOOP;

    -- Only the core's own triggers, and no rewrite rules
    FOR r IN
        SELECT g.tgname, g.tgfoid FROM pg_trigger g
        WHERE g.tgrelid = p_oid AND NOT g.tgisinternal
          AND NOT ((g.tgname, g.tgfoid) IN (
                ('part11_before_write', 'part11.regulated_before_write()'::regprocedure),
                ('part11_after_write', 'part11.regulated_after_write()'::regprocedure),
                ('part11_no_delete', 'part11.regulated_reject_delete()'::regprocedure),
                ('part11_no_truncate', 'part11.regulated_reject_delete()'::regprocedure))
               AND g.tgqual IS NULL)
    LOOP
        RETURN NEXT format('has unexpected trigger %s, which is not a core control', r.tgname);
    END LOOP;
    FOR r IN SELECT w.rulename FROM pg_rewrite w WHERE w.ev_class = p_oid AND w.rulename <> '_RETURN' LOOP
        RETURN NEXT format('has rewrite rule %I', r.rulename);
    END LOOP;

    -- Indexes: valid, built-in access methods, operator classes and collations
    FOR r IN
        SELECT i.indexrelid::regclass::text AS idx, i.indisvalid, i.indisready, ic.relam,
               i.indclass::oid[] AS opclasses, i.indcollation::oid[] AS collations
        FROM pg_index i JOIN pg_class ic ON ic.oid = i.indexrelid
        WHERE i.indrelid = p_oid
    LOOP
        IF NOT (r.indisvalid AND r.indisready) THEN
            RETURN NEXT format('index %s is not valid', r.idx);
        END IF;
        IF r.relam >= 16384
           OR EXISTS (SELECT 1 FROM unnest(r.opclasses) o WHERE o >= 16384)
           OR EXISTS (SELECT 1 FROM unnest(r.collations) o WHERE o >= 16384) THEN
            RETURN NEXT format('index %s uses an access method, operator class or collation that is not built in', r.idx);
        END IF;
    END LOOP;
    IF EXISTS (SELECT 1 FROM pg_constraint k, unnest(k.conexclop) o
               WHERE k.conrelid = p_oid AND o >= 16384) THEN
        RETURN NEXT 'an exclusion constraint uses an operator that is not built in';
    END IF;

    -- Expressions (CHECK constraints, defaults, generated columns, index expressions and
    -- predicates, policies, trigger conditions) may use only built-in functions, operators,
    -- types and collations. The parsed expression trees are read directly, because
    -- PostgreSQL records no dependency on built-in objects, and a built-in can itself run
    -- arbitrary SQL (query_to_xml) or change the session (set_config).
    FOR r IN
        WITH trees AS (
            SELECT k.conbin::text AS t FROM pg_constraint k WHERE k.conrelid = p_oid AND k.conbin IS NOT NULL
            UNION ALL SELECT d.adbin::text FROM pg_attrdef d WHERE d.adrelid = p_oid
            UNION ALL SELECT i.indexprs::text FROM pg_index i WHERE i.indrelid = p_oid AND i.indexprs IS NOT NULL
            UNION ALL SELECT i.indpred::text FROM pg_index i WHERE i.indrelid = p_oid AND i.indpred IS NOT NULL
            UNION ALL SELECT p.polqual::text FROM pg_policy p WHERE p.polrelid = p_oid AND p.polqual IS NOT NULL
            UNION ALL SELECT p.polwithcheck::text FROM pg_policy p WHERE p.polrelid = p_oid AND p.polwithcheck IS NOT NULL
            UNION ALL SELECT g.tgqual::text FROM pg_trigger g WHERE g.tgrelid = p_oid AND g.tgqual IS NOT NULL
        ), refs AS (
            SELECT 'function' AS kind, m[1]::oid AS ref FROM trees,
                   regexp_matches(trees.t, ':(?:funcid|opfuncid|aggfnoid|winfnoid) (\d+)', 'g') m
            UNION
            SELECT 'operator', m[1]::oid FROM trees, regexp_matches(trees.t, ':opno (\d+)', 'g') m
            UNION
            SELECT 'type', m[1]::oid FROM trees, regexp_matches(trees.t, ':[a-z_]*(?:type|typeid) (\d+)', 'g') m
            UNION
            SELECT 'collation', m[1]::oid FROM trees, regexp_matches(trees.t, ':[a-zA-Z_]*coll(?:id|Oid) (\d+)', 'g') m
        )
        SELECT refs.kind, refs.ref, p.proname, p.provolatile
        FROM refs LEFT JOIN pg_proc p ON refs.kind = 'function' AND p.oid = refs.ref
        WHERE refs.ref <> 0
        ORDER BY 1, 2
    LOOP
        IF r.ref >= 16384 THEN
            RETURN NEXT format('an expression uses a %s that is not built in (%s)', r.kind,
                CASE r.kind WHEN 'function' THEN r.ref::regprocedure::text
                            WHEN 'operator' THEN r.ref::regoperator::text
                            WHEN 'type' THEN r.ref::regtype::text
                            ELSE r.ref::text END);
        ELSIF r.kind = 'function' AND (r.proname ~ '_to_xml' OR r.proname IN ('ts_stat', 'ts_rewrite')) THEN
            RETURN NEXT format('an expression uses %s, which can run arbitrary SQL', r.proname);
        ELSIF r.kind = 'function' AND r.provolatile = 'v' AND NOT r.proname = ANY (v_volatile_ok) THEN
            RETURN NEXT format('an expression uses the volatile function %s; only %s are allowed',
                               r.proname, array_to_string(v_volatile_ok, ', '));
        END IF;
    END LOOP;

    -- No recorded dependency of the table or its parts on code that is not built in, other
    -- than the core's own trigger functions
    FOR r IN
        SELECT DISTINCT pg_describe_object(dep.refclassid, dep.refobjid, 0) AS obj
        FROM pg_depend dep
        WHERE dep.refobjid >= 16384
          AND dep.refclassid IN ('pg_proc'::regclass, 'pg_operator'::regclass, 'pg_type'::regclass,
                                 'pg_collation'::regclass, 'pg_opclass'::regclass,
                                 'pg_opfamily'::regclass, 'pg_ts_config'::regclass,
                                 'pg_ts_dict'::regclass, 'pg_ts_parser'::regclass,
                                 'pg_ts_template'::regclass, 'pg_extension'::regclass)
          AND (   (dep.classid = 'pg_class'::regclass AND dep.objid = p_oid)
               OR (dep.classid = 'pg_class'::regclass AND dep.objid IN (SELECT i.indexrelid FROM pg_index i WHERE i.indrelid = p_oid))
               OR (dep.classid = 'pg_constraint'::regclass AND dep.objid IN (SELECT k.oid FROM pg_constraint k WHERE k.conrelid = p_oid))
               OR (dep.classid = 'pg_attrdef'::regclass AND dep.objid IN (SELECT d.oid FROM pg_attrdef d WHERE d.adrelid = p_oid))
               OR (dep.classid = 'pg_policy'::regclass AND dep.objid IN (SELECT p.oid FROM pg_policy p WHERE p.polrelid = p_oid))
               OR (dep.classid = 'pg_rewrite'::regclass AND dep.objid IN (SELECT w.oid FROM pg_rewrite w WHERE w.ev_class = p_oid))
               OR (dep.classid = 'pg_trigger'::regclass AND dep.objid IN (SELECT g.oid FROM pg_trigger g WHERE g.tgrelid = p_oid)
                   AND NOT (dep.refclassid = 'pg_proc'::regclass
                            AND dep.refobjid IN (SELECT pp.oid FROM pg_proc pp WHERE pp.pronamespace = 'part11'::regnamespace))))
        ORDER BY 1
    LOOP
        RETURN NEXT format('depends on %s, which is not built in', r.obj);
    END LOOP;
END
$$;
REVOKE ALL ON FUNCTION part11.table_problems(oid) FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 3. Table structure fingerprint, version 2: adds the table access method and each column's
--    identity and generated flags, and treats any function created after initdb (OID 16384
--    or above) outside the core as non-built-in, wherever it lives (a superuser can create
--    functions in pg_catalog).
-- ---------------------------------------------------------------------------
CREATE FUNCTION part11.table_structure_v2(p_oid oid) RETURNS jsonb
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
SET "TimeZone" = 'UTC'
SET "DateStyle" = 'ISO, YMD'
SET "IntervalStyle" = 'postgres'
SET extra_float_digits = 3
SET bytea_output = 'hex'
AS $$
    SELECT jsonb_build_object(
        'owner', pg_get_userbyid(c.relowner),
        'relkind', c.relkind,
        'persistence', c.relpersistence,
        'access_method', (SELECT am.amname FROM pg_am am WHERE am.oid = c.relam),
        'rls', c.relrowsecurity,
        'force_rls', c.relforcerowsecurity,
        'columns', (
            SELECT jsonb_agg(jsonb_build_object(
                'name', a.attname,
                'type', format_type(a.atttypid, a.atttypmod),
                'notnull', a.attnotnull,
                'default', pg_get_expr(d.adbin, d.adrelid),
                'identity', a.attidentity,
                'generated', a.attgenerated,
                'collation', a.attcollation,
                'domain_checks', CASE WHEN t.typtype = 'd' THEN (
                    SELECT jsonb_agg(pg_get_constraintdef(k.oid) ORDER BY k.conname)
                    FROM pg_constraint k WHERE k.contypid = t.oid) END,
                'enum_labels', CASE WHEN t.typtype = 'e' THEN (
                    SELECT jsonb_agg(e.enumlabel ORDER BY e.enumsortorder)
                    FROM pg_enum e WHERE e.enumtypid = t.oid) END
            ) ORDER BY a.attnum)
            FROM pg_attribute a
            JOIN pg_type t ON t.oid = a.atttypid
            LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
            WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped),
        'constraints', (
            SELECT jsonb_agg(jsonb_build_object('name', k.conname, 'def', pg_get_constraintdef(k.oid)) ORDER BY k.conname)
            FROM pg_constraint k WHERE k.conrelid = c.oid),
        'indexes', (
            SELECT jsonb_agg(pg_get_indexdef(i.indexrelid) ORDER BY 1)
            FROM pg_index i WHERE i.indrelid = c.oid),
        'triggers', (
            SELECT jsonb_agg(jsonb_build_object('def', pg_get_triggerdef(g.oid), 'enabled', g.tgenabled) ORDER BY g.tgname)
            FROM pg_trigger g WHERE g.tgrelid = c.oid AND NOT g.tgisinternal),
        'rules', (
            SELECT jsonb_agg(pg_get_ruledef(w.oid) ORDER BY w.rulename)
            FROM pg_rewrite w WHERE w.ev_class = c.oid AND w.rulename <> '_RETURN'),
        'policies', (
            SELECT jsonb_agg(jsonb_build_object('name', p.polname, 'cmd', p.polcmd,
                   'qual', pg_get_expr(p.polqual, p.polrelid), 'check', pg_get_expr(p.polwithcheck, p.polrelid)) ORDER BY p.polname)
            FROM pg_policy p WHERE p.polrelid = c.oid),
        'functions', (
            SELECT jsonb_agg(f ORDER BY f ->> 'fn') FROM (
                SELECT DISTINCT jsonb_build_object('fn', fp.oid::regprocedure::text,
                                                   'def', md5(pg_get_functiondef(fp.oid))) AS f
                FROM pg_depend dep
                JOIN pg_proc fp ON fp.oid = dep.refobjid
                WHERE dep.refclassid = 'pg_proc'::regclass
                  AND fp.prokind IN ('f', 'p')
                  AND fp.oid >= 16384
                  AND fp.pronamespace <> 'part11'::regnamespace
                  AND (   (dep.classid = 'pg_constraint'::regclass AND dep.objid IN (
                               SELECT k.oid FROM pg_constraint k WHERE k.conrelid = c.oid
                               OR k.contypid IN (SELECT a2.atttypid FROM pg_attribute a2
                                                 WHERE a2.attrelid = c.oid AND a2.attnum > 0)))
                       OR (dep.classid = 'pg_attrdef'::regclass AND dep.objid IN (
                               SELECT d2.oid FROM pg_attrdef d2 WHERE d2.adrelid = c.oid))
                       OR (dep.classid = 'pg_class'::regclass AND dep.objid IN (
                               SELECT i2.indexrelid FROM pg_index i2 WHERE i2.indrelid = c.oid))
                       OR (dep.classid = 'pg_trigger'::regclass AND dep.objid IN (
                               SELECT g2.oid FROM pg_trigger g2 WHERE g2.tgrelid = c.oid))
                       OR (dep.classid = 'pg_policy'::regclass AND dep.objid IN (
                               SELECT p2.oid FROM pg_policy p2 WHERE p2.polrelid = c.oid)))
            ) deps)
    )
    FROM pg_class c WHERE c.oid = p_oid
$$;

-- ---------------------------------------------------------------------------
-- 4. Re-baseline every registered table in the hash chain, so the structural baseline no
--    longer depends on the unchained registry column. A table whose structure already
--    differed from its audited state (newest chained structure first, then the registry
--    column for tables registered before 0.7.0) is NOT re-baselined: its registration is
--    chained, but it keeps being reported until an attributed change records its structure.
-- ---------------------------------------------------------------------------
DO $$
DECLARE
    r         record;
    v_audited jsonb;
BEGIN
    FOR r IN
        SELECT rt.table_oid, rt.table_name, rt.structure
        FROM part11.regulated_table rt
        WHERE EXISTS (SELECT 1 FROM pg_class c WHERE c.oid = rt.table_oid)
        ORDER BY rt.table_name
    LOOP
        v_audited := coalesce(
            (SELECT a.new_data -> 'structure' FROM part11.audit_log a
             WHERE a.action IN ('DDL', 'CONFIG') AND a.table_name = r.table_name
               AND a.new_data ? 'structure'
             ORDER BY a.id DESC LIMIT 1),
            r.structure);
        IF v_audited IS NOT NULL AND v_audited = part11.table_structure(r.table_oid) THEN
            PERFORM part11.write_audit(r.table_name, r.table_name, 'CONFIG', 0, 'null'::jsonb,
                jsonb_build_object('registered', true, 'table_oid', r.table_oid, 'baseline', '0.8.0',
                                   'structure', part11.table_structure_v2(r.table_oid)));
        ELSE
            PERFORM part11.write_audit(r.table_name, r.table_name, 'CONFIG', 0, 'null'::jsonb,
                jsonb_build_object('registered', true, 'table_oid', r.table_oid, 'baseline', '0.8.0',
                                   'structure_unverified', 'the structure differed from its audited state at upgrade'));
        END IF;
    END LOOP;
END
$$;

CREATE OR REPLACE FUNCTION part11.table_structure(p_oid oid) RETURNS jsonb
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
SET "TimeZone" = 'UTC'
SET "DateStyle" = 'ISO, YMD'
SET "IntervalStyle" = 'postgres'
SET extra_float_digits = 3
SET bytea_output = 'hex'
AS $$
    SELECT jsonb_build_object(
        'owner', pg_get_userbyid(c.relowner),
        'relkind', c.relkind,
        'persistence', c.relpersistence,
        'access_method', (SELECT am.amname FROM pg_am am WHERE am.oid = c.relam),
        'rls', c.relrowsecurity,
        'force_rls', c.relforcerowsecurity,
        'columns', (
            SELECT jsonb_agg(jsonb_build_object(
                'name', a.attname,
                'type', format_type(a.atttypid, a.atttypmod),
                'notnull', a.attnotnull,
                'default', pg_get_expr(d.adbin, d.adrelid),
                'identity', a.attidentity,
                'generated', a.attgenerated,
                'collation', a.attcollation,
                'domain_checks', CASE WHEN t.typtype = 'd' THEN (
                    SELECT jsonb_agg(pg_get_constraintdef(k.oid) ORDER BY k.conname)
                    FROM pg_constraint k WHERE k.contypid = t.oid) END,
                'enum_labels', CASE WHEN t.typtype = 'e' THEN (
                    SELECT jsonb_agg(e.enumlabel ORDER BY e.enumsortorder)
                    FROM pg_enum e WHERE e.enumtypid = t.oid) END
            ) ORDER BY a.attnum)
            FROM pg_attribute a
            JOIN pg_type t ON t.oid = a.atttypid
            LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
            WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped),
        'constraints', (
            SELECT jsonb_agg(jsonb_build_object('name', k.conname, 'def', pg_get_constraintdef(k.oid)) ORDER BY k.conname)
            FROM pg_constraint k WHERE k.conrelid = c.oid),
        'indexes', (
            SELECT jsonb_agg(pg_get_indexdef(i.indexrelid) ORDER BY 1)
            FROM pg_index i WHERE i.indrelid = c.oid),
        'triggers', (
            SELECT jsonb_agg(jsonb_build_object('def', pg_get_triggerdef(g.oid), 'enabled', g.tgenabled) ORDER BY g.tgname)
            FROM pg_trigger g WHERE g.tgrelid = c.oid AND NOT g.tgisinternal),
        'rules', (
            SELECT jsonb_agg(pg_get_ruledef(w.oid) ORDER BY w.rulename)
            FROM pg_rewrite w WHERE w.ev_class = c.oid AND w.rulename <> '_RETURN'),
        'policies', (
            SELECT jsonb_agg(jsonb_build_object('name', p.polname, 'cmd', p.polcmd,
                   'qual', pg_get_expr(p.polqual, p.polrelid), 'check', pg_get_expr(p.polwithcheck, p.polrelid)) ORDER BY p.polname)
            FROM pg_policy p WHERE p.polrelid = c.oid),
        'functions', (
            SELECT jsonb_agg(f ORDER BY f ->> 'fn') FROM (
                SELECT DISTINCT jsonb_build_object('fn', fp.oid::regprocedure::text,
                                                   'def', md5(pg_get_functiondef(fp.oid))) AS f
                FROM pg_depend dep
                JOIN pg_proc fp ON fp.oid = dep.refobjid
                WHERE dep.refclassid = 'pg_proc'::regclass
                  AND fp.prokind IN ('f', 'p')
                  AND fp.oid >= 16384
                  AND fp.pronamespace <> 'part11'::regnamespace
                  AND (   (dep.classid = 'pg_constraint'::regclass AND dep.objid IN (
                               SELECT k.oid FROM pg_constraint k WHERE k.conrelid = c.oid
                               OR k.contypid IN (SELECT a2.atttypid FROM pg_attribute a2
                                                 WHERE a2.attrelid = c.oid AND a2.attnum > 0)))
                       OR (dep.classid = 'pg_attrdef'::regclass AND dep.objid IN (
                               SELECT d2.oid FROM pg_attrdef d2 WHERE d2.adrelid = c.oid))
                       OR (dep.classid = 'pg_class'::regclass AND dep.objid IN (
                               SELECT i2.indexrelid FROM pg_index i2 WHERE i2.indrelid = c.oid))
                       OR (dep.classid = 'pg_trigger'::regclass AND dep.objid IN (
                               SELECT g2.oid FROM pg_trigger g2 WHERE g2.tgrelid = c.oid))
                       OR (dep.classid = 'pg_policy'::regclass AND dep.objid IN (
                               SELECT p2.oid FROM pg_policy p2 WHERE p2.polrelid = c.oid)))
            ) deps)
    )
    FROM pg_class c WHERE c.oid = p_oid
$$;
DROP FUNCTION part11.table_structure_v2(oid);
REVOKE ALL ON FUNCTION part11.table_structure(oid) FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 5. The audited structure comes only from the hash-chained audit trail: the newest
--    registration, baseline or DDL entry that recorded the table's structure (CORE-SYS-010)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.audited_structure(p_table_name text) RETURNS jsonb
LANGUAGE sql STABLE
SET search_path = pg_catalog, part11, pg_temp
AS $$
    SELECT a.new_data -> 'structure' FROM part11.audit_log a
    WHERE a.action IN ('DDL', 'CONFIG') AND a.table_name = p_table_name AND a.new_data ? 'structure'
    ORDER BY a.id DESC LIMIT 1
$$;
REVOKE ALL ON FUNCTION part11.audited_structure(text) FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 6. Attribution and reasons are refused with a P1xxx code when they are too long or carry
--    unsafe characters, before any table constraint could see them (CORE-AUD-002, -003)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.current_actor() RETURNS text
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_actor text := nullif(btrim(current_setting('part11.actor', true)), '');
BEGIN
    IF v_actor IS NULL
       OR current_setting('part11.txid', true) IS DISTINCT FROM txid_current()::text THEN
        RAISE EXCEPTION 'part11: no user is attributed to this transaction' USING ERRCODE = 'P1101';
    END IF;
    IF char_length(v_actor) > 256 OR NOT part11.is_safe_text(v_actor) THEN
        RAISE EXCEPTION 'part11: the attributed user identifier is longer than 256 characters or contains unsafe characters'
            USING ERRCODE = 'P1101';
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
    v_hint   text;
    v_tid    tid;
    -- Callers pass jsonb 'null' instead of SQL NULL, so marking this function STRICT can never
    -- make PostgreSQL skip it silently. It is stored as SQL NULL, as before.
    v_old    jsonb := nullif(p_old_data, 'null'::jsonb);
BEGIN
    IF p_action IN ('UPDATE', 'SOFT_DELETE', 'CONFIG', 'SCHEMA', 'DDL') AND v_reason IS NULL THEN
        RAISE EXCEPTION 'part11: a reason for change is required for %', p_action
            USING ERRCODE = 'P1102';
    END IF;
    IF v_reason IS NOT NULL
       AND (char_length(v_reason) NOT BETWEEN 5 AND 2000 OR NOT part11.is_safe_text(v_reason)) THEN
        RAISE EXCEPTION 'part11: a reason for change must be 5 to 2000 characters with no unsafe characters'
            USING ERRCODE = 'P1110';
    END IF;

    -- The chain position. Within one transaction every entry updates the same row, and each
    -- update leaves a row version that a lookup through the primary key must step over, so
    -- the cost of each entry grew with the number of entries already written. The current
    -- version's location is kept for the rest of the transaction and read directly; if it is
    -- missing, malformed or no longer the visible version, the row is found by its key.
    v_hint := current_setting('part11.chain_tid', true);
    IF v_hint ~ '^\(\d+,\d+\)$' THEN
        SELECT ctid, last_id + 1, last_hash INTO v_tid, v_id, v_prev
        FROM part11.chain_state WHERE ctid = v_hint::tid AND singleton FOR UPDATE;
    END IF;
    IF v_id IS NULL THEN
        SELECT ctid, last_id + 1, last_hash INTO v_tid, v_id, v_prev
        FROM part11.chain_state WHERE singleton FOR UPDATE;
    END IF;
    IF v_id IS NULL THEN
        RAISE EXCEPTION 'part11: chain state is missing; audited writes are blocked' USING ERRCODE = 'P1108';
    END IF;

    v_at   := clock_timestamp();
    v_hash := part11.audit_row_hash(v_prev, v_id, v_at, v_actor, v_reason, p_table_name,
                                    p_record_id, p_action, p_record_version, v_old,
                                    p_new_data);
    INSERT INTO part11.audit_log (
        id, occurred_at, actor, reason, table_name, record_id, action, record_version,
        old_data, new_data, prev_hash, row_hash
    ) VALUES (
        v_id, v_at, v_actor, v_reason, p_table_name, p_record_id, p_action, p_record_version,
        v_old, p_new_data, v_prev, v_hash
    );
    UPDATE part11.chain_state SET last_id = v_id, last_hash = v_hash
    WHERE ctid = v_tid AND singleton RETURNING ctid INTO v_tid;
    IF v_tid IS NULL THEN
        RAISE EXCEPTION 'part11: chain state could not be advanced' USING ERRCODE = 'P1108';
    END IF;
    PERFORM set_config('part11.chain_tid', v_tid::text, true);
END
$$;
REVOKE ALL ON FUNCTION part11.write_audit(text, text, text, integer, jsonb, jsonb) FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 7. Regulated-table triggers read the record ID through to_jsonb, never through a typed
--    NEW.id reference: a session that cached a typed plan would otherwise fail every write
--    after an approved change of the id column's type. Record IDs must be 1 to 256 safe
--    characters, so every record that can be written can also be signed (CORE-REC-005).
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.regulated_before_write() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_new_id text := to_jsonb(NEW) ->> 'id';
BEGIN
    IF v_new_id IS NULL OR char_length(v_new_id) NOT BETWEEN 1 AND 256
       OR NOT part11.is_safe_text(v_new_id) THEN
        RAISE EXCEPTION 'part11: a record ID must be 1 to 256 characters with no unsafe characters'
            USING ERRCODE = 'P1109';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.is_deleted THEN
            RAISE EXCEPTION 'part11: a record cannot be created in a deleted state' USING ERRCODE = 'P1104';
        END IF;
        NEW.version := 1;
        RETURN NEW;
    END IF;
    IF OLD.is_deleted THEN
        RAISE EXCEPTION 'part11: record % is deleted and cannot be changed', to_jsonb(OLD) ->> 'id'
            USING ERRCODE = 'P1105';
    END IF;
    IF v_new_id IS DISTINCT FROM to_jsonb(OLD) ->> 'id' THEN
        RAISE EXCEPTION 'part11: a record ID cannot be changed' USING ERRCODE = 'P1106';
    END IF;
    NEW.version := OLD.version + 1;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION part11.regulated_before_write() FROM PUBLIC;

CREATE OR REPLACE FUNCTION part11.regulated_after_write() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET "TimeZone" = 'UTC'
SET "DateStyle" = 'ISO, YMD'
SET "IntervalStyle" = 'postgres'
SET extra_float_digits = 3
SET bytea_output = 'hex'
AS $$
DECLARE
    v_action text;
    v_table  text;
    v_new    jsonb := to_jsonb(NEW);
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
        v_table, v_new ->> 'id', v_action, NEW.version,
        CASE WHEN TG_OP = 'INSERT' THEN 'null'::jsonb ELSE to_jsonb(OLD) END,
        v_new
    );
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION part11.regulated_after_write() FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 8. Registration locks the table before checking it, refuses a table that already holds
--    rows (they would have no audit entry and could never be reconciled), and applies the
--    shared rules (CORE-REC-005, CORE-REC-006)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.register_table(p_table regclass) RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, part11, pg_temp
AS $$
DECLARE
    v_name     text;
    v_problems text;
    v_has_rows boolean;
    v_trigger  text;
BEGIN
    -- Lock first, so nothing can change the table between the checks and the registration
    EXECUTE format('LOCK TABLE %s IN ACCESS EXCLUSIVE MODE', p_table);

    SELECT format('%I.%I', n.nspname, c.relname) INTO v_name
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.oid = p_table;

    SELECT string_agg(p, '; ') INTO v_problems FROM part11.table_problems(p_table) AS p;
    IF v_problems IS NOT NULL THEN
        RAISE EXCEPTION 'part11: % cannot be registered: %', coalesce(v_name, p_table::text), v_problems
            USING ERRCODE = 'P1301';
    END IF;

    EXECUTE format('SELECT EXISTS (SELECT 1 FROM ONLY %s)', p_table) INTO v_has_rows;
    IF v_has_rows THEN
        RAISE EXCEPTION 'part11: % already holds rows; register a table before any data is written to it', v_name
            USING ERRCODE = 'P1301';
    END IF;

    -- A name with audit history is never reused: a new table under an old name would inherit
    -- that history and its signatures (CORE-REC-006)
    IF EXISTS (SELECT 1 FROM part11.audit_log a WHERE a.table_name = v_name)
       OR EXISTS (SELECT 1 FROM part11.regulated_table rt WHERE rt.table_name = v_name OR rt.table_oid = p_table) THEN
        RAISE EXCEPTION 'part11: the name % already has audit history; register the table under a new name', v_name
            USING ERRCODE = 'P1301';
    END IF;

    PERFORM part11.current_actor();   -- registration is an attributed change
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

    -- Table and column privileges are reset: PUBLIC and every role other than the owner
    -- lose all access, and the application role gets exactly SELECT, INSERT and UPDATE
    EXECUTE format('REVOKE ALL ON %s FROM PUBLIC', p_table);
    DECLARE
        g record;
    BEGIN
        FOR g IN
            SELECT DISTINCT a.grantee FROM pg_class c, aclexplode(c.relacl) a
            WHERE c.oid = p_table AND a.grantee NOT IN (0, c.relowner)
        LOOP
            EXECUTE format('REVOKE ALL ON %s FROM %I', p_table, g.grantee::regrole::text);
        END LOOP;
        FOR g IN
            SELECT DISTINCT at.attname, a.grantee FROM pg_attribute at, aclexplode(at.attacl) a
            WHERE at.attrelid = p_table AND at.attacl IS NOT NULL AND a.grantee <> 0
              AND a.grantee <> (SELECT relowner FROM pg_class WHERE oid = p_table)
        LOOP
            EXECUTE format('REVOKE ALL (%I) ON %s FROM %I', g.attname, p_table, g.grantee::regrole::text);
        END LOOP;
        FOR g IN
            SELECT DISTINCT at.attname FROM pg_attribute at, aclexplode(at.attacl) a
            WHERE at.attrelid = p_table AND at.attacl IS NOT NULL AND a.grantee = 0
        LOOP
            EXECUTE format('REVOKE ALL (%I) ON %s FROM PUBLIC', g.attname, p_table);
        END LOOP;
    END;
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON %s TO part11_app', p_table);
    -- Sequences behind serial columns, so the application role can use their defaults
    DECLARE
        q record;
    BEGIN
        FOR q IN
            SELECT d.objid::regclass AS seq FROM pg_depend d JOIN pg_class s ON s.oid = d.objid
            WHERE d.refobjid = p_table AND d.classid = 'pg_class'::regclass AND s.relkind = 'S'
              AND d.deptype IN ('a', 'i')
        LOOP
            EXECUTE format('GRANT USAGE ON SEQUENCE %s TO part11_app', q.seq);
        END LOOP;
    END;

    INSERT INTO part11.regulated_table (table_oid, table_name, structure)
        VALUES (p_table, v_name, part11.table_structure(p_table));

    -- Registration is itself an attributed, audited configuration change, and its chained
    -- structure is the table's structural baseline
    PERFORM part11.write_audit(v_name, v_name, 'CONFIG', 0, 'null'::jsonb,
        jsonb_build_object('registered', true, 'table_oid', p_table::oid,
                           'structure', part11.table_structure(p_table)));
END
$$;
REVOKE ALL ON FUNCTION part11.register_table(regclass) FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 9. Configuration keys cannot be renamed in place: a renamed key would leave its old
--    audited state behind. Delete it and add the new one, both under attribution.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.config_after_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET "TimeZone" = 'UTC'
SET "DateStyle" = 'ISO, YMD'
SET "IntervalStyle" = 'postgres'
SET extra_float_digits = 3
SET bytea_output = 'hex'
AS $$
DECLARE
    v_old jsonb := CASE WHEN TG_OP = 'INSERT' THEN NULL ELSE to_jsonb(OLD) END;
    v_new jsonb := CASE WHEN TG_OP = 'DELETE' THEN 'null'::jsonb ELSE to_jsonb(NEW) END;
    v_row jsonb := coalesce(nullif(v_new, 'null'::jsonb), v_old);
BEGIN
    IF TG_OP = 'UPDATE'
       AND coalesce(v_old ->> 'key', v_old ->> 'code', (v_old ->> 'meaning') || '/' || (v_old ->> 'excluded_meaning'))
           IS DISTINCT FROM
           coalesce(v_new ->> 'key', v_new ->> 'code', (v_new ->> 'meaning') || '/' || (v_new ->> 'excluded_meaning')) THEN
        RAISE EXCEPTION 'part11: a configuration key cannot be renamed; delete it and add the new one'
            USING ERRCODE = 'P1304';
    END IF;
    PERFORM part11.write_audit(
        TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME,
        coalesce(v_row ->> 'key', v_row ->> 'code',
                 (v_row ->> 'meaning') || '/' || (v_row ->> 'excluded_meaning')),
        'CONFIG', 0, coalesce(v_old, 'null'::jsonb), v_new
    );
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION part11.config_after_change() FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 10. CREATE INDEX CONCURRENTLY and DROP INDEX CONCURRENTLY cannot run inside a transaction,
--     so they can never be attributed, and refusing them at the end leaves a half-built or
--     half-dropped index. They are refused before they start, anywhere in the database.
-- ---------------------------------------------------------------------------
CREATE FUNCTION part11.ddl_start_control() RETURNS event_trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF tg_tag IN ('CREATE INDEX', 'DROP INDEX') AND current_query() ~* '\mconcurrently\M' THEN
        RAISE EXCEPTION 'part11: CREATE INDEX CONCURRENTLY and DROP INDEX CONCURRENTLY are refused: they cannot run inside an attributed transaction. Use the ordinary form inside an audited transaction.'
            USING ERRCODE = 'P1305';
    END IF;
END
$$;
REVOKE ALL ON FUNCTION part11.ddl_start_control() FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 11. Change control refuses DDL that would break the regulated-table rules, or rename a
--     regulated table or its schema (the registered name is permanent), even when attributed
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.ddl_change_control() RETURNS event_trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET "TimeZone" = 'UTC'
SET "DateStyle" = 'ISO, YMD'
SET "IntervalStyle" = 'postgres'
SET extra_float_digits = 3
SET bytea_output = 'hex'
AS $$
DECLARE
    r          record;
    v_table    text;
    v_oid      oid;
    v_live     text;
    v_problems text;
BEGIN
    FOR r IN SELECT * FROM pg_event_trigger_ddl_commands() LOOP
        -- Renaming a schema renames every regulated table in it
        IF r.classid = 'pg_namespace'::regclass AND EXISTS (
            SELECT 1 FROM part11.regulated_table rt JOIN pg_class c ON c.oid = rt.table_oid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.oid = r.objid AND format('%I.%I', n.nspname, c.relname) <> rt.table_name) THEN
            RAISE EXCEPTION 'part11: a schema holding regulated tables cannot be renamed'
                USING ERRCODE = 'P1303';
        END IF;

        v_table := NULL;
        SELECT rt.table_name, rt.table_oid INTO v_table, v_oid
        FROM part11.regulated_table rt
        WHERE rt.table_oid = part11.ddl_target_table(r.classid, r.objid);
        IF v_table IS NULL AND r.schema_name IS DISTINCT FROM 'part11' THEN
            CONTINUE;
        END IF;

        IF v_table IS NOT NULL AND EXISTS (SELECT 1 FROM pg_class WHERE oid = v_oid) THEN
            SELECT format('%I.%I', n.nspname, c.relname) INTO v_live
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.oid = v_oid;
            IF v_live <> v_table THEN
                RAISE EXCEPTION 'part11: regulated table % cannot be renamed or moved to another schema', v_table
                    USING ERRCODE = 'P1303';
            END IF;
            -- Prevention as well as detection: the change may not break the regulated-table
            -- rules (CORE-REC-005, CORE-SYS-010)
            SELECT string_agg(p, '; ') INTO v_problems FROM part11.table_problems(v_oid) AS p;
            IF v_problems IS NOT NULL THEN
                RAISE EXCEPTION 'part11: this change would break the rules for regulated table %: %', v_table, v_problems
                    USING ERRCODE = 'P1303';
            END IF;
        END IF;

        -- write_audit refuses an unattributed or unreasoned change, rolling back the DDL
        PERFORM part11.write_audit(
            coalesce(v_table, 'part11'),
            coalesce(r.object_identity, r.command_tag),
            'DDL', 0, 'null'::jsonb,
            jsonb_build_object('command_tag', r.command_tag, 'object_type', r.object_type,
                               'object_identity', r.object_identity)
            || CASE WHEN v_oid IS NOT NULL AND v_table IS NOT NULL
                         AND EXISTS (SELECT 1 FROM pg_class WHERE oid = v_oid)
                    THEN jsonb_build_object('structure', part11.table_structure(v_oid))
                    ELSE '{}'::jsonb END
        );
    END LOOP;
END
$$;
REVOKE ALL ON FUNCTION part11.ddl_change_control() FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 12. A dropped index is matched to its table by its exact quoted name at the start of each
--     audited index definition (a name containing " ON " can no longer confuse the match)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.ddl_drop_control() RETURNS event_trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET "TimeZone" = 'UTC'
SET "DateStyle" = 'ISO, YMD'
SET "IntervalStyle" = 'postgres'
SET extra_float_digits = 3
SET bytea_output = 'hex'
AS $$
DECLARE
    r       record;
    v_table text;
    v_oid   oid;
BEGIN
    FOR r IN SELECT * FROM pg_event_trigger_dropped_objects() LOOP
        v_oid := NULL;
        v_table := NULL;
        IF r.classid = 'pg_class'::regclass AND r.object_type = 'table' THEN
            v_oid := r.objid;
        ELSIF r.object_type IN ('trigger', 'rule', 'table constraint', 'default value', 'policy', 'table column')
              AND array_length(r.address_names, 1) >= 2 THEN
            v_oid := to_regclass(format('%I.%I', r.address_names[1], r.address_names[2]));
        END IF;
        IF v_oid IS NULL AND r.object_type = 'index' AND array_length(r.address_names, 1) >= 2 THEN
            SELECT rt.table_oid INTO v_oid
            FROM part11.regulated_table rt
            JOIN pg_class c ON c.oid = rt.table_oid
            WHERE c.relnamespace = to_regnamespace(quote_ident(r.address_names[1]))
              AND EXISTS (
                SELECT 1 FROM jsonb_array_elements_text(part11.audited_structure(rt.table_name) -> 'indexes') d
                WHERE starts_with(d, 'CREATE INDEX ' || quote_ident(r.address_names[2]) || ' ON ')
                   OR starts_with(d, 'CREATE UNIQUE INDEX ' || quote_ident(r.address_names[2]) || ' ON '))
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
            || CASE WHEN r.object_type <> 'table' AND v_oid IS NOT NULL AND v_table IS NOT NULL
                         AND EXISTS (SELECT 1 FROM pg_class WHERE oid = v_oid)
                    THEN jsonb_build_object('structure', part11.table_structure(v_oid))
                    ELSE '{}'::jsonb END
        );
    END LOOP;
END
$$;
REVOKE ALL ON FUNCTION part11.ddl_drop_control() FROM PUBLIC;

DO $$
BEGIN
    CREATE EVENT TRIGGER part11_ddl_start_control ON ddl_command_start
        EXECUTE FUNCTION part11.ddl_start_control();
    ALTER EVENT TRIGGER part11_ddl_start_control ENABLE ALWAYS;
EXCEPTION WHEN insufficient_privilege THEN
    -- Event triggers need a superuser. verify_controls reports the missing trigger until a
    -- superuser installs it (see README, deployment requirements).
    RAISE NOTICE 'part11: event trigger part11_ddl_start_control not installed (needs a superuser)';
END
$$;

-- ---------------------------------------------------------------------------
-- 13. Signing reads every configurable rule (meanings, re-authentication window, clock
--     allowance, separation-of-duties exclusions) only after taking the record and chain
--     locks, so a configuration change committed while it waited applies to it (CORE-SIG-003).
--     Signature fields are refused with a P1xxx code when too long or unsafe (CORE-SIG-012).
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.sign_record(
    p_table regclass, p_record_id text, p_expected_version integer, p_meaning text,
    p_signer_name text, p_signer_username text, p_auth_time timestamptz,
    p_comment text DEFAULT NULL
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET "TimeZone" = 'UTC'
SET "DateStyle" = 'ISO, YMD'
SET "IntervalStyle" = 'postgres'
SET extra_float_digits = 3
SET bytea_output = 'hex'
AS $$
DECLARE
    v_actor      text := part11.current_actor();
    v_now        timestamptz;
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
    IF nullif(btrim(p_signer_name), '') IS NULL OR char_length(btrim(p_signer_name)) > 256
       OR NOT part11.is_safe_text(p_signer_name) THEN
        RAISE EXCEPTION 'part11: a signature requires the signer''s printed name (1 to 256 characters with no unsafe characters)'
            USING ERRCODE = 'P1201';
    END IF;
    IF char_length(coalesce(p_signer_username, '')) > 256 OR NOT part11.is_safe_text(coalesce(p_signer_username, '')) THEN
        RAISE EXCEPTION 'part11: the signer''s username must be at most 256 characters with no unsafe characters'
            USING ERRCODE = 'P1213';
    END IF;
    IF char_length(coalesce(p_comment, '')) > 2000 OR NOT part11.is_safe_text(coalesce(p_comment, ''), true) THEN
        RAISE EXCEPTION 'part11: a signature comment must be at most 2000 characters with no unsafe characters (line breaks are allowed)'
            USING ERRCODE = 'P1213';
    END IF;
    -- Identity providers issue auth_time in whole seconds; anything finer is not a real
    -- authentication time and could be used to dodge the one-signature-per-login rule.
    IF p_auth_time IS NULL OR p_auth_time <> date_trunc('second', p_auth_time) THEN
        RAISE EXCEPTION 'part11: re-authentication is required to sign' USING ERRCODE = 'P1203';
    END IF;

    SELECT rt.table_oid, rt.table_name INTO v_oid, v_table
    FROM part11.regulated_table rt JOIN pg_class c ON c.oid = rt.table_oid
    WHERE rt.table_oid = p_table AND c.relkind = 'r' AND c.relpersistence <> 't';
    IF v_oid IS NULL THEN
        RAISE EXCEPTION 'part11: % is not a registered regulated table', p_table USING ERRCODE = 'P1204';
    END IF;

    -- FOR UPDATE serializes every signer of this record: the checks below then see each
    -- other's committed signatures, closing the separation-of-duties race. The record is found
    -- through its primary key (a cast of the text ID) but must match the exact canonical text.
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

    -- Take the chain position, which every configuration change also takes, and only then
    -- read the rules and fix the signing time
    PERFORM 1 FROM part11.chain_state WHERE singleton FOR UPDATE;
    v_now := clock_timestamp();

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

-- ---------------------------------------------------------------------------
-- 14. Audited JSON is compared as text, never with jsonb equality: jsonb treats 1.0 and 1.00
--     as equal, so a change of recorded precision would otherwise go unnoticed
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.record_signatures(p_table regclass, p_record_id text)
RETURNS TABLE(signature_id uuid, record_version integer, meaning text, meaning_display text,
              signer_actor text, signer_name text, signer_username text, comment text,
              signed_at timestamptz, applies_to_current boolean, verified boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET "TimeZone" = 'UTC'
SET "DateStyle" = 'ISO, YMD'
SET "IntervalStyle" = 'postgres'
SET extra_float_digits = 3
SET bytea_output = 'hex'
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
                 AND a.action = 'SIGN' AND a.new_data::text = to_jsonb(s)::text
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

CREATE OR REPLACE FUNCTION part11.rebaseline_table(p_table regclass) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET "TimeZone" = 'UTC'
SET "DateStyle" = 'ISO, YMD'
SET "IntervalStyle" = 'postgres'
SET extra_float_digits = 3
SET bytea_output = 'hex'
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
    -- No writes while the table is rebaselined
    EXECUTE format('LOCK TABLE %s IN SHARE MODE', v_oid::regclass);

    FOR r IN EXECUTE format($q$
        WITH latest AS (
            SELECT DISTINCT ON (a.record_id) a.record_id, a.new_data
            FROM part11.audit_log a
            WHERE a.table_name = $1 AND a.action IN ('INSERT', 'UPDATE', 'SOFT_DELETE', 'SCHEMA')
            ORDER BY a.record_id, a.id DESC
        )
        SELECT to_jsonb(t) ->> 'id' AS record_id, (to_jsonb(t) ->> 'version')::integer AS version,
               latest.new_data AS old_data, to_jsonb(t) AS new_data
        FROM ONLY %s t LEFT JOIN latest ON latest.record_id = to_jsonb(t) ->> 'id'
        WHERE latest.new_data::text IS DISTINCT FROM to_jsonb(t)::text
        ORDER BY 1
    $q$, v_oid::regclass) USING v_table
    LOOP
        -- Only a change in the set of columns may be rebaselined. A record with no audit entry,
        -- or one whose existing columns changed value, could be data edited behind the
        -- controls, so the whole rebaseline is refused (CORE-AUD-011).
        IF r.old_data IS NULL THEN
            RAISE EXCEPTION 'part11: rebaseline refused: record % has no audit entry', r.record_id
                USING ERRCODE = 'P1302';
        END IF;
        IF EXISTS (
            SELECT 1 FROM jsonb_each(r.old_data) o JOIN jsonb_each(r.new_data) n ON n.key = o.key
            WHERE o.value::text IS DISTINCT FROM n.value::text AND o.key <> 'version'
        ) THEN
            RAISE EXCEPTION 'part11: rebaseline refused: record % changed in existing columns (possible tampering)', r.record_id
                USING ERRCODE = 'P1302';
        END IF;
        PERFORM part11.write_audit(v_table, r.record_id, 'SCHEMA', r.version, r.old_data, r.new_data);
        v_count := v_count + 1;
    END LOOP;
    RETURN v_count;
END
$$;
REVOKE ALL ON FUNCTION part11.rebaseline_table(regclass) FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 15. Reconciliation runs only in READ COMMITTED, locks each table before reading it, and
--     reads it with a fresh snapshot, so an approved change that commits while verification
--     waits is seen whole rather than reported as tampering (CORE-AUD-011)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.verify_records()
RETURNS TABLE(table_name text, record_id text, problem text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET "TimeZone" = 'UTC'
SET "DateStyle" = 'ISO, YMD'
SET "IntervalStyle" = 'postgres'
SET extra_float_digits = 3
SET bytea_output = 'hex'
AS $$
#variable_conflict use_column
DECLARE
    r record;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'part11: verification must run in READ COMMITTED (for example in autocommit mode), so approved changes committed during verification are not misreported'
            USING ERRCODE = 'P1401';
    END IF;
    FOR r IN
        SELECT rt.table_oid, rt.table_name AS tname
        FROM part11.regulated_table rt JOIN pg_class c ON c.oid = rt.table_oid
        ORDER BY rt.table_name
    LOOP
        BEGIN
            EXECUTE format('LOCK TABLE %s IN ACCESS SHARE MODE', r.table_oid::regclass);
        EXCEPTION WHEN undefined_table THEN
            CONTINUE;   -- dropped meanwhile: reported by verify_controls
        END;
        -- no ONLY: rows of any inheriting table are included, and have no audit entry
        RETURN QUERY EXECUTE format($q$
            WITH latest AS (
                SELECT DISTINCT ON (a.record_id) a.record_id, a.new_data
                FROM part11.audit_log a
                WHERE a.table_name = $1 AND a.action IN ('INSERT', 'UPDATE', 'SOFT_DELETE', 'SCHEMA')
                ORDER BY a.record_id, a.id DESC
            ), live AS (
                SELECT to_jsonb(t) ->> 'id' AS record_id, to_jsonb(t) AS data FROM %s t
            )
            SELECT $1::text, coalesce(live.record_id, latest.record_id),
                   CASE WHEN live.record_id IS NULL THEN 'audited record is missing from the table'
                        WHEN latest.record_id IS NULL THEN 'record has no audit entry'
                        ELSE 'record differs from its last audited state' END
            FROM live FULL JOIN latest ON latest.record_id = live.record_id
            WHERE live.record_id IS NULL OR latest.record_id IS NULL
               OR live.data::text <> latest.new_data::text
        $q$, r.table_oid::regclass) USING r.tname;
    END LOOP;

    RETURN QUERY
        SELECT a.table_name, a.record_id, 'signature in the audit trail is missing from the signature table'::text
        FROM part11.audit_log a
        WHERE a.action = 'SIGN'
          AND NOT EXISTS (SELECT 1 FROM part11.signature s WHERE to_jsonb(s)::text = a.new_data::text);
    RETURN QUERY
        SELECT s.table_name, s.record_id, 'signature has no matching audit entry'::text
        FROM part11.signature s
        WHERE NOT EXISTS (SELECT 1 FROM part11.audit_log a
                          WHERE a.action = 'SIGN' AND a.new_data::text = to_jsonb(s)::text);
END
$$;
REVOKE ALL ON FUNCTION part11.verify_records() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION part11.verify_records() TO part11_app;

-- ---------------------------------------------------------------------------
-- 16. verify_controls: privileges are checked against an allowlist (table, column, function,
--     schema and default privileges, and the application role's attributes); every
--     regulated table is checked against the shared rules; names are compared in their
--     quoted form; the structural baseline comes from the chain; and each table is locked
--     and read with a fresh snapshot so approved changes are not misreported.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.verify_controls()
RETURNS TABLE(object_name text, problem text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET "TimeZone" = 'UTC'
SET "DateStyle" = 'ISO, YMD'
SET "IntervalStyle" = 'postgres'
SET extra_float_digits = 3
SET bytea_output = 'hex'
AS $$
DECLARE
    r        record;
    v_state  "char";
    v_int    integer;
    v_owner  oid := (SELECT nspowner FROM pg_namespace WHERE nspname = 'part11');
    v_app    oid := 'part11_app'::regrole;
    v_text   text;
    -- The only core functions the application role may execute
    v_app_functions oid[] := ARRAY[
        'part11.verify_audit_chain()'::regprocedure,
        'part11.audit_chain_head()'::regprocedure,
        'part11.sign_record(regclass, text, integer, text, text, text, timestamptz, text)'::regprocedure,
        'part11.record_signatures(regclass, text)'::regprocedure,
        'part11.verify_controls()'::regprocedure,
        'part11.verify_records()'::regprocedure,
        'part11.is_safe_text(text, boolean)'::regprocedure]::oid[];
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'part11: verification must run in READ COMMITTED (for example in autocommit mode), so approved changes committed during verification are not misreported'
            USING ERRCODE = 'P1401';
    END IF;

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

    -- Registered names match the live tables, compared in the quoted form they were
    -- registered in (renames are refused by change control, so a mismatch means a change
    -- made outside it)
    FOR r IN
        SELECT rt.table_name AS tbl_name, format('%I.%I', n.nspname, c.relname) AS live_name
        FROM part11.regulated_table rt
        JOIN pg_class c ON c.oid = rt.table_oid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE format('%I.%I', n.nspname, c.relname) <> rt.table_name
    LOOP
        object_name := r.tbl_name;
        problem := format('regulated table was renamed to %s after registration', r.live_name);
        RETURN NEXT;
    END LOOP;

    -- Every table with audited history (records, signatures or a registration) is still
    -- registered, and every registration in the registry is chained in the audit trail
    FOR r IN
        SELECT DISTINCT a.table_name AS tbl_name
        FROM part11.audit_log a
        WHERE (a.action IN ('INSERT', 'UPDATE', 'SOFT_DELETE', 'SIGN', 'SCHEMA')
               OR (a.action = 'CONFIG' AND a.new_data ? 'registered'))
          AND NOT EXISTS (SELECT 1 FROM part11.regulated_table rt WHERE rt.table_name = a.table_name)
    LOOP
        object_name := r.tbl_name;
        problem := 'table has audited history but is no longer registered';
        RETURN NEXT;
    END LOOP;
    FOR r IN
        SELECT rt.table_name AS tbl_name FROM part11.regulated_table rt
        WHERE NOT EXISTS (
            SELECT 1 FROM part11.audit_log a
            WHERE a.action = 'CONFIG' AND a.table_name = rt.table_name AND a.record_id = rt.table_name
              AND a.new_data ->> 'table_oid' = rt.table_oid::text)
    LOOP
        object_name := r.tbl_name;
        problem := 'registry entry does not match any audited registration';
        RETURN NEXT;
    END LOOP;

    -- No rewrite rules on core tables (regulated tables are covered by the table rules below)
    FOR r IN
        SELECT ru.rulename, 'part11.' || c.relname AS tbl_name
        FROM pg_rewrite ru JOIN pg_class c ON c.oid = ru.ev_class
        WHERE ru.rulename <> '_RETURN' AND c.relnamespace = 'part11'::regnamespace
    LOOP
        object_name := r.tbl_name;
        problem := format('rewrite rule %s could bypass the controls', r.rulename);
        RETURN NEXT;
    END LOOP;

    -- Core tables: nobody but the owner holds any privilege other than SELECT, at table or
    -- column level, and PUBLIC holds nothing
    FOR r IN
        SELECT 'part11.' || c.relname AS tbl_name, acl.col, a.privilege_type,
               CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END AS grantee
        FROM pg_class c
        CROSS JOIN LATERAL (
            SELECT NULL::name AS col, coalesce(c.relacl, acldefault('r', c.relowner)) AS acl
            UNION ALL
            SELECT at.attname, at.attacl FROM pg_attribute at
            WHERE at.attrelid = c.oid AND at.attnum > 0 AND at.attacl IS NOT NULL) acl
        CROSS JOIN LATERAL aclexplode(acl.acl) a
        WHERE c.relnamespace = 'part11'::regnamespace AND a.grantee <> c.relowner
          AND (a.grantee = 0 OR a.privilege_type <> 'SELECT')
    LOOP
        object_name := r.tbl_name;
        problem := format('%s holds %s on a core table%s', r.grantee, r.privilege_type,
                          CASE WHEN r.col IS NULL THEN '' ELSE format(' (column %I)', r.col) END);
        RETURN NEXT;
    END LOOP;

    -- Regulated tables: the application role holds only SELECT, INSERT and UPDATE; other
    -- roles hold only SELECT; PUBLIC holds nothing; at table and column level
    FOR r IN
        SELECT rt.table_name AS tbl_name, acl.col, a.privilege_type,
               CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END AS grantee
        FROM part11.regulated_table rt
        JOIN pg_class c ON c.oid = rt.table_oid
        CROSS JOIN LATERAL (
            SELECT NULL::name AS col, coalesce(c.relacl, acldefault('r', c.relowner)) AS acl
            UNION ALL
            SELECT at.attname, at.attacl FROM pg_attribute at
            WHERE at.attrelid = c.oid AND at.attnum > 0 AND at.attacl IS NOT NULL) acl
        CROSS JOIN LATERAL aclexplode(acl.acl) a
        WHERE a.grantee <> c.relowner
          AND (a.grantee = 0
               OR (a.grantee = v_app AND a.privilege_type NOT IN ('SELECT', 'INSERT', 'UPDATE'))
               OR (a.grantee <> v_app AND a.privilege_type <> 'SELECT'))
    LOOP
        object_name := r.tbl_name;
        problem := format('%s holds %s on a regulated table%s', r.grantee, r.privilege_type,
                          CASE WHEN r.col IS NULL THEN '' ELSE format(' (column %I)', r.col) END);
        RETURN NEXT;
    END LOOP;

    -- Core functions: only the owner may execute them, except the application role on its
    -- allowlist; privileged functions pin search_path
    FOR r IN
        SELECT p.oid::regprocedure::text AS fn,
               CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END AS grantee
        FROM pg_proc p
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
        WHERE p.pronamespace = 'part11'::regnamespace AND a.grantee <> p.proowner
          AND NOT (a.grantee = v_app AND p.oid = ANY (v_app_functions))
    LOOP
        object_name := r.fn;
        problem := CASE WHEN r.grantee = 'PUBLIC' THEN 'core function is executable by PUBLIC'
                        ELSE format('%s may execute a core function outside its allowlist', r.grantee) END;
        RETURN NEXT;
    END LOOP;
    FOR r IN
        SELECT p.oid::regprocedure::text AS fn, p.proconfig FROM pg_proc p
        WHERE p.pronamespace = 'part11'::regnamespace AND p.prosecdef
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM unnest(coalesce(r.proconfig, '{}'::text[])) cfg
            WHERE cfg LIKE 'search_path=%' AND replace(cfg, ' ', '') LIKE '%,pg_temp'
        ) THEN
            object_name := r.fn;
            problem := 'privileged function does not pin search_path with pg_temp last';
            RETURN NEXT;
        END IF;
    END LOOP;

    -- Core schema: nobody but the owner may create objects in it; no default privileges are
    -- set for the core owner (they would grant access to objects future migrations create)
    FOR r IN
        SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END AS grantee
        FROM pg_namespace n CROSS JOIN LATERAL aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a
        WHERE n.nspname = 'part11' AND a.grantee <> n.nspowner AND a.privilege_type = 'CREATE'
    LOOP
        object_name := 'part11';
        problem := format('%s may create objects in the core schema', r.grantee);
        RETURN NEXT;
    END LOOP;
    IF EXISTS (SELECT 1 FROM pg_default_acl d WHERE d.defaclrole = v_owner) THEN
        object_name := 'part11';
        problem := 'default privileges are set for the core schema owner';
        RETURN NEXT;
    END IF;

    -- The application role cannot create temporary objects (closes the class of attacks that
    -- plant temporary views or functions for privileged code to execute)
    IF has_database_privilege('part11_app', current_database(), 'TEMPORARY') THEN
        object_name := current_database();
        problem := 'part11_app (directly or through PUBLIC) may create temporary objects';
        RETURN NEXT;
    END IF;

    -- Neither the application role nor any role granted it is a superuser, can create
    -- roles, bypasses row security, or is a member of the core owner role
    FOR r IN
        WITH RECURSIVE members(roleid) AS (
            SELECT v_app
            UNION
            SELECT m.member FROM pg_auth_members m JOIN members ON m.roleid = members.roleid
        ), owner_members(roleid) AS (
            SELECT v_owner
            UNION
            SELECT m.member FROM pg_auth_members m JOIN owner_members ON m.roleid = owner_members.roleid
        )
        SELECT ro.rolname, ro.rolsuper, ro.rolcreaterole, ro.rolbypassrls,
               ro.oid IN (SELECT roleid FROM owner_members) AS owns_core
        FROM members JOIN pg_roles ro ON ro.oid = members.roleid
    LOOP
        IF r.rolsuper OR r.rolcreaterole OR r.rolbypassrls OR r.owns_core THEN
            object_name := r.rolname;
            problem := 'a role holding part11_app is a superuser, can create roles, bypasses row security, or holds the core owner role';
            RETURN NEXT;
        END IF;
    END LOOP;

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

    -- Core table triggers call the shipped functions on the shipped events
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
        FROM (VALUES ('part11_ddl_start_control', 'ddl_command_start', 'part11.ddl_start_control()'::regprocedure),
                     ('part11_ddl_change_control', 'ddl_command_end', 'part11.ddl_change_control()'::regprocedure),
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
        WHERE c.relnamespace = 'part11'::regnamespace AND c.relowner <> v_owner
        UNION ALL
        SELECT p.oid::regprocedure::text FROM pg_proc p
        WHERE p.pronamespace = 'part11'::regnamespace AND p.proowner <> v_owner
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

    -- Each regulated table, locked against change and read with a fresh snapshot: it meets
    -- the regulated-table rules, and its structure matches its newest chained structure,
    -- which catches structural changes made outside change control however they were made
    FOR r IN
        SELECT rt.table_name AS tbl_name, rt.table_oid FROM part11.regulated_table rt
        WHERE EXISTS (SELECT 1 FROM pg_class c WHERE c.oid = rt.table_oid)
        ORDER BY rt.table_name
    LOOP
        BEGIN
            EXECUTE format('LOCK TABLE %s IN ACCESS SHARE MODE', r.table_oid::regclass);
        EXCEPTION WHEN undefined_table THEN
            CONTINUE;   -- dropped meanwhile: reported on the next run
        END;
        FOR v_text IN SELECT p FROM part11.table_problems(r.table_oid) AS p LOOP
            object_name := r.tbl_name;
            problem := 'breaks the regulated-table rules: ' || v_text;
            RETURN NEXT;
        END LOOP;
        IF part11.audited_structure(r.tbl_name) IS DISTINCT FROM part11.table_structure(r.table_oid) THEN
            object_name := r.tbl_name;
            problem := 'table structure differs from its last audited state (change made outside change control)';
            RETURN NEXT;
        END IF;
    END LOOP;

    -- Configuration matches its newest audited state, compared as text (CORE-AUD-008)
    FOR r IN
        WITH live AS (
            SELECT 'part11.setting' AS t, s.key AS k, to_jsonb(s)::text AS v FROM part11.setting s
            UNION ALL
            SELECT 'part11.signature_meaning', m.code, to_jsonb(m)::text FROM part11.signature_meaning m
            UNION ALL
            SELECT 'part11.signature_exclusion', x.meaning || '/' || x.excluded_meaning, to_jsonb(x)::text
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
        FULL JOIN (SELECT t, k, v::text AS v FROM audited WHERE v <> 'null'::jsonb) au ON au.t = l.t AND au.k = l.k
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
-- 17. Table constraints back up the function checks (NOT VALID: they apply to every new row;
--     rows recorded before 0.8.0 keep the rules they were recorded under)
-- ---------------------------------------------------------------------------
ALTER TABLE part11.audit_log ADD CONSTRAINT audit_log_actor_safe
    CHECK (part11.is_safe_text(actor)) NOT VALID;
ALTER TABLE part11.audit_log ADD CONSTRAINT audit_log_reason_safe
    CHECK (reason IS NULL OR part11.is_safe_text(reason)) NOT VALID;
ALTER TABLE part11.audit_log ADD CONSTRAINT audit_log_record_id_safe
    CHECK (part11.is_safe_text(record_id)) NOT VALID;
ALTER TABLE part11.signature ADD CONSTRAINT signature_text_safe
    CHECK (part11.is_safe_text(signer_name) AND part11.is_safe_text(signer_username)
           AND (comment IS NULL OR part11.is_safe_text(comment, true))) NOT VALID;
