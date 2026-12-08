-- part11-core 0.10.0: red-team round 6 fixes
--
-- 1. The database must use UTF8, so the database and the library refuse the same characters
-- 2. The chain state can advance only by one, to an entry that exists and chains from it
-- 3. The built-in fingerprint uses SHA-256 and covers collations, operator negators and
--    commutators, and default operator classes; the upgrade refuses to re-baseline built-ins
--    that already differ from their audited baseline
-- 4. Verification-role grants refuse with a P1 code when the role is missing

-- ---------------------------------------------------------------------------
-- 1. UTF8 only. In another encoding (SQL_ASCII, LATIN1) the database refuses or reinterprets
--    text that the library accepts, so the unsafe-character rules would no longer agree.
-- ---------------------------------------------------------------------------
DO $$
BEGIN
    IF (SELECT pg_encoding_to_char(d.encoding) FROM pg_database d
        WHERE d.datname = current_database()) <> 'UTF8' THEN
        RAISE EXCEPTION 'part11: the database must use UTF8 encoding'
            USING ERRCODE = 'P1310';
    END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- 2. The chain state advances by exactly one, to the entry the same transaction has just
--    written, chained from the previous state. It can be neither rewound nor advanced past
--    the newest entry, even by the schema owner with the chain-writing marker set.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.chain_state_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
SET standard_conforming_strings = on
AS $$
BEGIN
    PERFORM part11.current_actor();
    IF TG_OP <> 'UPDATE'
       OR current_setting('part11.chain_writing', true) IS DISTINCT FROM txid_current()::text
       OR NEW.singleton IS DISTINCT FROM OLD.singleton
       OR NEW.last_id IS DISTINCT FROM OLD.last_id + 1
       OR NOT EXISTS (SELECT 1 FROM part11.audit_log a
                      WHERE a.id = NEW.last_id AND a.row_hash = NEW.last_hash
                        AND a.prev_hash = OLD.last_hash) THEN
        RAISE EXCEPTION 'part11: the chain state can be changed only by the audit trail'
            USING ERRCODE = 'P1112';
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION part11.chain_state_guard() FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 3. Built-in fingerprint: SHA-256, and collations included. Re-baselining here would hide a
--    change made before the upgrade, so the upgrade stops if the built-ins already differ.
-- ---------------------------------------------------------------------------
DO $$
DECLARE
    v_baseline text;
BEGIN
    SELECT a.new_data ->> 'fingerprint' INTO v_baseline FROM part11.audit_log a
    WHERE a.action = 'CONFIG' AND a.table_name = 'part11.builtins' AND a.record_id = 'fingerprint'
    ORDER BY a.id DESC LIMIT 1;
    IF v_baseline IS DISTINCT FROM part11.builtin_fingerprint() THEN
        RAISE EXCEPTION 'part11: built-in functions, operators, casts or types differ from their audited baseline; investigate, and if the change was approved record it with part11.rebaseline_builtins() before upgrading'
            USING ERRCODE = 'P1309';
    END IF;
END
$$;

CREATE OR REPLACE FUNCTION part11.builtin_fingerprint() RETURNS text
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
SET standard_conforming_strings = on
SET "TimeZone" = 'UTC'
SET "DateStyle" = 'ISO, YMD'
SET extra_float_digits = 3
AS $$
    SELECT encode(sha256(convert_to(string_agg(x, E'\n' ORDER BY x), 'UTF8')), 'hex') FROM (
        SELECT format('proc %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s', p.oid, p.proname, p.pronamespace,
                      p.prolang, encode(sha256(convert_to(p.prosrc, 'UTF8')), 'hex'), p.probin, p.provolatile,
                      p.proisstrict, p.prosecdef, p.proconfig, p.proretset, p.prorettype, p.proargtypes,
                      p.prokind, p.prosupport::oid,
                      encode(sha256(convert_to(coalesce(p.prosqlbody::text, ''), 'UTF8')), 'hex')) AS x
        FROM pg_proc p WHERE p.oid < 16384
        UNION ALL
        SELECT format('oper %s %s %s %s %s %s %s %s', o.oid, o.oprname, o.oprleft, o.oprright, o.oprresult,
                      o.oprcode::oid, o.oprnegate, o.oprcom)
        FROM pg_operator o WHERE o.oid < 16384
        UNION ALL
        SELECT format('cast %s %s %s %s %s %s', c.oid, c.castsource, c.casttarget, c.castfunc, c.castcontext, c.castmethod)
        FROM pg_cast c WHERE c.oid < 16384
        UNION ALL
        SELECT format('type %s %s %s %s %s %s %s %s %s %s %s', t.oid, t.typname, t.typinput::oid, t.typoutput::oid,
                      t.typreceive::oid, t.typsend::oid, t.typmodin::oid, t.typmodout::oid,
                      t.typsubscript::oid, t.typlen, t.typbyval)
        FROM pg_type t WHERE t.oid < 16384
        UNION ALL
        SELECT format('opclass %s %s %s %s %s %s', c.oid, c.opcname, c.opcmethod, c.opcfamily, c.opcintype, c.opcdefault)
        FROM pg_opclass c WHERE c.oid < 16384
        UNION ALL
        SELECT format('amop %s %s %s %s %s %s', a.oid, a.amopfamily, a.amoplefttype, a.amoprighttype, a.amopstrategy, a.amopopr)
        FROM pg_amop a WHERE a.oid < 16384
        UNION ALL
        SELECT format('amproc %s %s %s %s %s %s', a.oid, a.amprocfamily, a.amproclefttype, a.amprocrighttype, a.amprocnum, a.amproc::oid)
        FROM pg_amproc a WHERE a.oid < 16384
        UNION ALL
        SELECT format('am %s %s %s', a.oid, a.amname, a.amhandler::oid) FROM pg_am a WHERE a.oid < 16384
        UNION ALL
        SELECT format('lang %s %s %s %s', l.oid, l.lanplcallfoid, l.laninline, l.lanvalidator)
        FROM pg_language l WHERE l.oid < 16384
        UNION ALL
        -- The collation version (collversion) is left out: it changes with operating system
        -- library updates, which are managed separately
        SELECT format('coll %s %s %s %s %s %s %s %s %s', c.oid, c.collname, c.collnamespace, c.collprovider,
                      c.collisdeterministic, c.collencoding, c.collcollate, c.collctype, c.colliculocale)
        FROM pg_collation c WHERE c.oid < 16384
    ) s
$$;
REVOKE ALL ON FUNCTION part11.builtin_fingerprint() FROM PUBLIC;

SELECT part11.write_audit('part11.builtins', 'fingerprint', 'CONFIG', 0, 'null'::jsonb,
    jsonb_build_object('fingerprint', part11.builtin_fingerprint(),
                       'server_version', current_setting('server_version'),
                       'algorithm', 'sha256'));

-- ---------------------------------------------------------------------------
-- 4. Verification-role grants: a missing role is a P1 refusal like every other
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.grant_verification_role() RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
SET standard_conforming_strings = on
AS $$
DECLARE
    f text;
BEGIN
    IF to_regrole('part11_verify') IS NULL THEN
        RAISE EXCEPTION 'part11: role part11_verify does not exist; create it (CREATE ROLE part11_verify NOLOGIN) first'
            USING ERRCODE = 'P1308';
    END IF;
    GRANT USAGE ON SCHEMA part11 TO part11_verify;
    GRANT SELECT ON part11.audit_log, part11.chain_state, part11.regulated_table, part11.setting,
        part11.signature, part11.signature_exclusion, part11.signature_meaning,
        part11.schema_migration TO part11_verify;
    FOREACH f IN ARRAY ARRAY['part11.verify_audit_chain()', 'part11.audit_chain_head()',
                             'part11.verify_controls()', 'part11.verify_controls_global()',
                             'part11.verify_controls_table(oid)', 'part11.verify_records()',
                             'part11.verify_records_table(oid)', 'part11.verify_signatures()'] LOOP
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO part11_verify', f);
    END LOOP;
END
$$;
REVOKE ALL ON FUNCTION part11.grant_verification_role() FROM PUBLIC;


-- Whether the built-ins match their newest audited baseline. The rules check relies on
-- built-in operators and functions; while they differ, its result cannot be trusted (a
-- redefined integer addition could even keep it from finishing), so it is not run.
CREATE FUNCTION part11.builtins_match_baseline() RETURNS boolean
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
SET standard_conforming_strings = on
AS $$
    SELECT coalesce((SELECT a.new_data ->> 'fingerprint' FROM part11.audit_log a
                     WHERE a.action = 'CONFIG' AND a.table_name = 'part11.builtins' AND a.record_id = 'fingerprint'
                     ORDER BY a.id DESC LIMIT 1) = part11.builtin_fingerprint(), false)
$$;
REVOKE ALL ON FUNCTION part11.builtins_match_baseline() FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 5. Text conversions are judged by their own input and result types: a date, time, interval,
--    money or floating-point type (or an array of one) on either side depends on session
--    settings. Each CoerceViaIO node's input type is the result type of its argument node.
-- ---------------------------------------------------------------------------
CREATE FUNCTION part11.is_session_dependent_type(p_type oid) RETURNS boolean
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
SET standard_conforming_strings = on
AS $$
    SELECT p_type IN (1082, 1083, 1114, 1184, 1186, 1266, 700, 701, 790)
        OR EXISTS (SELECT 1 FROM pg_type t WHERE t.oid = p_type AND t.typcategory = 'A'
                   AND t.typelem IN (1082, 1083, 1114, 1184, 1186, 1266, 700, 701, 790))
$$;
REVOKE ALL ON FUNCTION part11.is_session_dependent_type(oid) FROM PUBLIC;

-- The result type of one node of a stored expression tree, read from its own top-level
-- fields; NULL for a node kind this does not recognize
CREATE FUNCTION part11.node_result_type(p_node text) RETURNS oid
LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog, pg_temp
SET standard_conforming_strings = on
AS $$
DECLARE
    v_top   text;
    v_prev  text;
    v_name  text;
    v_field text;
BEGIN
    -- Escaped characters cannot open or close a node; nested nodes are removed until only
    -- this node's own fields remain
    v_top := replace(replace(replace(substr(p_node, 2, char_length(p_node) - 2),
                                     E'\\\\', chr(1)), E'\\{', chr(1)), E'\\}', chr(1));
    LOOP
        v_prev := v_top;
        v_top := regexp_replace(v_top, '\{[^{}]*\}', '', 'g');
        EXIT WHEN v_top = v_prev;
    END LOOP;
    v_name := split_part(v_top, ' ', 1);
    IF v_name IN ('BOOLEXPR', 'NULLTEST', 'BOOLEANTEST', 'SCALARARRAYOPEXPR', 'JSONISPREDICATE') THEN
        RETURN 16;   -- boolean
    END IF;
    v_field := CASE v_name
        WHEN 'VAR' THEN 'vartype' WHEN 'CONST' THEN 'consttype' WHEN 'PARAM' THEN 'paramtype'
        WHEN 'FUNCEXPR' THEN 'funcresulttype' WHEN 'OPEXPR' THEN 'opresulttype'
        WHEN 'NULLIFEXPR' THEN 'opresulttype' WHEN 'DISTINCTEXPR' THEN 'opresulttype'
        WHEN 'RELABELTYPE' THEN 'resulttype' WHEN 'COERCEVIAIO' THEN 'resulttype'
        WHEN 'ARRAYCOERCEEXPR' THEN 'resulttype' WHEN 'CASE' THEN 'casetype'
        WHEN 'COALESCEEXPR' THEN 'coalescetype' WHEN 'MINMAXEXPR' THEN 'minmaxtype'
        WHEN 'ARRAYEXPR' THEN 'array_typeid' WHEN 'SUBSCRIPTINGREF' THEN 'refrestype'
        WHEN 'SQLVALUEFUNCTION' THEN 'type' END;
    IF v_field IS NULL THEN
        RETURN NULL;
    END IF;
    RETURN substring(v_top FROM ':' || v_field || ' (\d+)')::oid;
END
$$;
REVOKE ALL ON FUNCTION part11.node_result_type(text) FROM PUBLIC;

-- Every text conversion (CoerceViaIO) in a stored expression tree, with its input and result
-- types (input NULL when its argument's type cannot be determined)
CREATE FUNCTION part11.text_conversions(p_tree text)
RETURNS TABLE(input_type oid, result_type oid)
LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog, pg_temp
SET standard_conforming_strings = on
AS $$
DECLARE
    v_tree   text := replace(replace(replace(p_tree, E'\\\\', chr(1)), E'\\{', chr(1)), E'\\}', chr(1));
    v_from   integer := 1;
    v_at     integer;
    v_start  integer;
    v_i      integer;
    v_depth  integer;
    v_ch     text;
    v_marker constant text := '{COERCEVIAIO :arg ';
BEGIN
    LOOP
        v_at := strpos(substr(v_tree, v_from), v_marker);
        EXIT WHEN v_at = 0;
        v_start := v_from + v_at - 1 + char_length(v_marker);   -- the argument node's '{'
        v_i := v_start;
        v_depth := 0;
        LOOP                                                    -- find its closing '}'
            v_ch := substr(v_tree, v_i, 1);
            EXIT WHEN v_ch = '';
            IF v_ch = '{' THEN
                v_depth := v_depth + 1;
            ELSIF v_ch = '}' THEN
                v_depth := v_depth - 1;
                EXIT WHEN v_depth = 0;
            END IF;
            v_i := v_i + 1;
        END LOOP;
        IF substr(v_tree, v_start, 1) = '{' AND v_depth = 0 THEN
            input_type := part11.node_result_type(substr(v_tree, v_start, v_i - v_start + 1));
        ELSE
            input_type := NULL;
        END IF;
        result_type := substring(substr(v_tree, v_i + 1) FROM '^ :resulttype (\d+)')::oid;
        RETURN NEXT;
        v_from := v_start;
    END LOOP;
END
$$;
REVOKE ALL ON FUNCTION part11.text_conversions(text) FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- The number of calls to timezone() or three-argument date_trunc() in a stored expression
-- tree whose zone is not a constant fixed zone name. A zone abbreviation (EST, CET) depends
-- on the session's timezone_abbreviations, and a non-constant zone on the data; a full name
-- (America/New_York) or UTC, GMT or Z means the same in every session.
-- ---------------------------------------------------------------------------
CREATE FUNCTION part11.unfixed_zone_calls(p_tree text) RETURNS integer
LANGUAGE plpgsql STABLE
SET search_path = pg_catalog, pg_temp
SET standard_conforming_strings = on
AS $$
DECLARE
    v_tree  text := replace(replace(replace(p_tree, E'\\\\', chr(1)), E'\\{', chr(1)), E'\\}', chr(1));
    v_count integer := 0;
    v_from  integer := 1;
    v_at    integer;
    v_start integer;
    v_i     integer;
    v_depth integer;
    v_ch    text;
    v_idx   integer;
    v_items text[];
    v_item  text;
    v_bytes text;
    v_zone  text;
BEGIN
    LOOP
        v_at := strpos(substr(v_tree, v_from), '{FUNCEXPR :funcid ');
        EXIT WHEN v_at = 0;
        v_start := v_from + v_at - 1;
        v_from := v_start + 1;
        v_idx := CASE substring(substr(v_tree, v_start, 40) FROM '^\{FUNCEXPR :funcid (\d+)')::oid
            WHEN 'pg_catalog.timezone(text, timestamptz)'::regprocedure THEN 1
            WHEN 'pg_catalog.timezone(text, timestamp)'::regprocedure THEN 1
            WHEN 'pg_catalog.timezone(text, timetz)'::regprocedure THEN 1
            WHEN 'pg_catalog.date_trunc(text, timestamptz, text)'::regprocedure THEN 3 END;
        CONTINUE WHEN v_idx IS NULL;
        -- The argument list: top-level nodes between ":args (" and its ")"
        v_i := v_start + strpos(substr(v_tree, v_start), ':args (') - 1 + char_length(':args (');
        v_items := '{}';
        LOOP
            WHILE substr(v_tree, v_i, 1) = ' ' LOOP v_i := v_i + 1; END LOOP;
            EXIT WHEN substr(v_tree, v_i, 1) <> '{';
            v_depth := 0;
            v_at := v_i;
            LOOP
                v_ch := substr(v_tree, v_i, 1);
                EXIT WHEN v_ch = '';
                IF v_ch = '{' THEN v_depth := v_depth + 1;
                ELSIF v_ch = '}' THEN v_depth := v_depth - 1; EXIT WHEN v_depth = 0; END IF;
                v_i := v_i + 1;
            END LOOP;
            v_items := v_items || substr(v_tree, v_at, v_i - v_at + 1);
            v_i := v_i + 1;
        END LOOP;
        v_item := v_items[v_idx];
        v_zone := NULL;
        IF v_item ~ '^\{CONST :consttype 25 ' AND v_item !~ ':constisnull true' THEN
            -- A text constant's bytes, after its 4-byte length header
            v_bytes := substring(v_item FROM ':constvalue \d+ \[ ([-0-9 ]+)\]');
            SELECT convert_from(decode(string_agg(lpad(to_hex((u.b::int + 256) % 256), 2, '0'), '' ORDER BY u.n), 'hex'), 'UTF8')
            INTO v_zone
            FROM unnest(string_to_array(btrim(v_bytes), ' ')) WITH ORDINALITY u(b, n)
            WHERE u.n > 4;
        END IF;
        IF v_zone IS NULL OR NOT (upper(v_zone) IN ('UTC', 'GMT', 'Z', 'ETC/UTC', 'ETC/GMT')
                                  OR v_zone ~ '^[A-Za-z_]+(/[A-Za-z0-9_+-]+)+$') THEN
            v_count := v_count + 1;
        END IF;
    END LOOP;
    RETURN v_count;
END
$$;
REVOKE ALL ON FUNCTION part11.unfixed_zone_calls(text) FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 6. Regulated-table rules, version 3 (CORE-REC-005):
--    * Text conversions are judged by their own types (no false refusal of a numeric
--      conversion beside a timestamp; arrays of date and time types caught).
--    * Defaults may use allowlisted built-ins whatever their volatility and SQL value
--      functions (CURRENT_DATE, CURRENT_USER), because the value written is audited;
--      constraints, generated columns, index expressions and predicates, policies and trigger
--      conditions may not, may not use age on timestamptz, and may use timezone and
--      three-argument date_trunc only with a constant full zone name or UTC.
--    * Only true arrays are admitted through their element type.
--    * Every expression problem names the object it is in, so an accepted problem cannot
--      cover a new object with the same kind of problem.
--    * Internal triggers must be PostgreSQL's own, enabled foreign key triggers; no rewrite
--      rule of any name; unique indexes enforce immediately unless deferrable; no generated
--      id; no default operator class for a built-in type that is not built in.
--    * position and SIMILAR TO (similar_to_escape) are allowed like their equivalents.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.table_problems(p_oid oid) RETURNS SETOF text
LANGUAGE plpgsql STABLE
SET search_path = pg_catalog, part11, pg_temp
SET standard_conforming_strings = on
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
    v_types  oid[] := ARRAY['bool'::regtype, 'int2'::regtype, 'int4'::regtype, 'int8'::regtype,
                            'numeric'::regtype, 'text'::regtype, 'varchar'::regtype,
                            'date'::regtype, 'timestamp'::regtype, 'timestamptz'::regtype,
                            'uuid'::regtype, 'jsonb'::regtype]::oid[];
    -- Types an expression may use: the column types and a few more that carry no code
    v_expr_types oid[] := ARRAY['bool'::regtype, 'int2'::regtype, 'int4'::regtype, 'int8'::regtype,
                                'numeric'::regtype, 'float4'::regtype, 'float8'::regtype,
                                'text'::regtype, 'varchar'::regtype, 'bpchar'::regtype, '"char"'::regtype,
                                'name'::regtype, 'date'::regtype, 'timestamp'::regtype,
                                'timestamptz'::regtype, 'interval'::regtype, 'uuid'::regtype,
                                'jsonb'::regtype, 'jsonpath'::regtype]::oid[];
    -- Functions an expression may call by name (casts are functions named after their type)
    v_functions text[] := ARRAY[
        'bool', 'int2', 'int4', 'int8', 'numeric', 'float4', 'float8', 'text', 'varchar', 'bpchar',
        'date', 'timestamp', 'timestamptz', 'interval',
        'length', 'char_length', 'character_length', 'octet_length', 'lower', 'upper', 'initcap',
        'btrim', 'ltrim', 'rtrim', 'substr', 'substring', 'left', 'right', 'strpos', 'replace',
        'lpad', 'rpad', 'starts_with', 'split_part', 'md5', 'regexp_replace', 'regexp_like',
        'regexp_count', 'translate', 'ascii', 'chr', 'repeat', 'reverse', 'textcat',
        'position', 'similar_to_escape',
        'abs', 'round', 'trunc', 'ceil', 'ceiling', 'floor', 'mod', 'div', 'power', 'pow', 'sqrt',
        'sign', 'scale', 'trim_scale', 'num_nonnulls', 'num_nulls', 'width_bucket',
        'date_trunc', 'date_part', 'extract', 'make_date', 'make_timestamp', 'make_interval',
        'isfinite', 'justify_days', 'justify_hours', 'justify_interval', 'date_bin', 'timezone', 'age',
        'array_length', 'cardinality',
        'jsonb_typeof', 'jsonb_array_length', 'jsonb_extract_path', 'jsonb_extract_path_text',
        'jsonb_strip_nulls', 'jsonb_path_exists', 'jsonb_path_match',
        -- value generators (the only functions that need not be immutable)
        'now', 'statement_timestamp', 'transaction_timestamp', 'clock_timestamp', 'nextval',
        'gen_random_uuid', 'random', 'timeofday'];
    v_generators text[] := ARRAY['now', 'statement_timestamp', 'transaction_timestamp',
                                 'clock_timestamp', 'nextval', 'gen_random_uuid', 'random', 'timeofday'];
    -- Built-ins marked immutable whose results still depend on TimeZone or
    -- timezone_abbreviations: allowed in defaults (the value written is audited) only
    v_session_functions oid[] := ARRAY[
        'pg_catalog.age(timestamptz, timestamptz)'::regprocedure, 'pg_catalog.age(timestamptz)'::regprocedure,
        'pg_catalog.timezone(text, timestamptz)'::regprocedure, 'pg_catalog.timezone(text, timestamp)'::regprocedure,
        'pg_catalog.timezone(text, timetz)'::regprocedure,
        'pg_catalog.date_trunc(text, timestamptz, text)'::regprocedure]::oid[];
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
    IF EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = p_oid
               AND d.deptype = 'e') THEN
        RETURN NEXT 'is a member of an extension';
    END IF;
    RETURN QUERY SELECT part11.catalog_flag_problems(p_oid);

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
    IF EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = p_oid AND a.attname = 'id'
               AND NOT a.attisdropped AND a.attgenerated <> '') THEN
        RETURN NEXT 'id cannot be a generated column';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_index i
        JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
        WHERE i.indrelid = p_oid AND i.indisprimary AND i.indnkeyatts = 1 AND a.attname = 'id'
    ) THEN
        RETURN NEXT 'must have id as its single-column primary key';
    END IF;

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
    FOR r IN
        SELECT g.tgname, g.tgenabled, g.tgfoid, g.tgtype::int AS tgtype, p.proname, k.contype, k.conrelid, k.confrelid
        FROM pg_trigger g
        LEFT JOIN pg_proc p ON p.oid = g.tgfoid
        LEFT JOIN pg_constraint k ON k.oid = g.tgconstraint
        WHERE g.tgrelid = p_oid AND g.tgisinternal
    LOOP
        -- A foreign key trigger runs a built-in RI_FKey function AFTER each row: the check
        -- functions on the referencing table, the action functions on the referenced one
        IF r.tgfoid >= 16384 OR r.proname IS NULL OR r.proname NOT LIKE 'RI\_FKey\_%'
           OR r.contype IS DISTINCT FROM 'f' OR p_oid NOT IN (r.conrelid, r.confrelid)
           OR (r.tgtype & 1) = 0 OR (r.tgtype & 2) <> 0 OR (r.tgtype & 64) <> 0
           OR (r.proname LIKE 'RI\_FKey\_check\_%' AND p_oid <> r.conrelid)
           OR (r.proname NOT LIKE 'RI\_FKey\_check\_%' AND p_oid <> r.confrelid) THEN
            RETURN NEXT format('has internal trigger %s, which is not a foreign key trigger', r.tgname);
        ELSIF r.tgenabled = 'D' THEN
            RETURN NEXT format('has a disabled foreign key trigger (%s)', r.tgname);
        END IF;
    END LOOP;
    FOR r IN SELECT w.rulename FROM pg_rewrite w WHERE w.ev_class = p_oid LOOP
        RETURN NEXT format('has rewrite rule %I', r.rulename);
    END LOOP;

    FOR r IN
        SELECT i.indexrelid::regclass::text AS idx, i.indisvalid, i.indisready, i.indislive, ic.relam,
               i.indisunique, i.indimmediate,
               (SELECT k.condeferrable FROM pg_constraint k WHERE k.conindid = i.indexrelid
                  AND k.conrelid = i.indrelid AND k.contype IN ('p', 'u', 'x') LIMIT 1) AS deferrable,
               i.indclass::oid[] AS opclasses, i.indcollation::oid[] AS collations
        FROM pg_index i JOIN pg_class ic ON ic.oid = i.indexrelid
        WHERE i.indrelid = p_oid
    LOOP
        IF NOT (r.indisvalid AND r.indisready AND r.indislive) THEN
            RETURN NEXT format('index %s is not valid', r.idx);
        END IF;
        IF r.indisunique AND NOT r.indimmediate AND NOT coalesce(r.deferrable, false) THEN
            RETURN NEXT format('index %s does not enforce uniqueness immediately', r.idx);
        END IF;
        IF r.relam >= 16384
           OR EXISTS (SELECT 1 FROM unnest(r.opclasses) o WHERE o >= 16384)
           OR EXISTS (SELECT 1 FROM unnest(r.collations) o WHERE o >= 16384) THEN
            RETURN NEXT format('index %s uses an access method, operator class or collation that is not built in', r.idx);
        END IF;
    END LOOP;
    FOR r IN SELECT DISTINCT k.conname FROM pg_constraint k, unnest(k.conexclop) o
             JOIN pg_operator op ON op.oid = o JOIN pg_proc f ON f.oid = op.oprcode
             WHERE k.conrelid = p_oid AND (o >= 16384 OR f.provolatile <> 'i') ORDER BY 1 LOOP
        RETURN NEXT format('exclusion constraint %s uses an operator that is not built in and immutable', r.conname);
    END LOOP;
    IF EXISTS (SELECT 1 FROM pg_statistic_ext s WHERE s.stxrelid = p_oid AND s.stxexprs IS NOT NULL) THEN
        RETURN NEXT 'has a statistics object on expressions (statistics may cover plain columns only)';
    END IF;

    FOR r IN SELECT oc.opcname, oc.opcintype FROM pg_opclass oc
             WHERE oc.oid >= 16384 AND oc.opcdefault AND oc.opcintype < 16384 ORDER BY 1 LOOP
        RETURN NEXT format('the database has a default operator class that is not built in (%s for type %s)',
                           r.opcname, r.opcintype::regtype);
    END LOOP;

    -- Expressions, read from their parsed trees (PostgreSQL records no dependency on built-in
    -- objects): CHECK constraints, defaults, generated columns, index expressions and
    -- predicates, policies and trigger conditions
    FOR r IN
        WITH trees AS (
            -- ctx 'default': a column default, whose value is computed once and audited as
            -- written; ctx 'rule': everything that must give the same result in every session
            SELECT format('constraint %s', k.conname) AS src, 'rule' AS ctx, k.conbin::text AS t
            FROM pg_constraint k WHERE k.conrelid = p_oid AND k.conbin IS NOT NULL
            UNION ALL
            SELECT format('%s of column %s', CASE WHEN a.attgenerated <> '' THEN 'generated value' ELSE 'default' END, a.attname),
                   CASE WHEN a.attgenerated <> '' THEN 'rule' ELSE 'default' END, d.adbin::text
            FROM pg_attrdef d JOIN pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum
            WHERE d.adrelid = p_oid
            UNION ALL SELECT format('index %s', ic.relname), 'rule', i.indexprs::text
            FROM pg_index i JOIN pg_class ic ON ic.oid = i.indexrelid WHERE i.indrelid = p_oid AND i.indexprs IS NOT NULL
            UNION ALL SELECT format('index %s predicate', ic.relname), 'rule', i.indpred::text
            FROM pg_index i JOIN pg_class ic ON ic.oid = i.indexrelid WHERE i.indrelid = p_oid AND i.indpred IS NOT NULL
            UNION ALL SELECT format('policy %s', p.polname), 'rule', p.polqual::text FROM pg_policy p WHERE p.polrelid = p_oid AND p.polqual IS NOT NULL
            UNION ALL SELECT format('policy %s', p.polname), 'rule', p.polwithcheck::text FROM pg_policy p WHERE p.polrelid = p_oid AND p.polwithcheck IS NOT NULL
            UNION ALL SELECT format('trigger %s condition', g.tgname), 'rule', g.tgqual::text FROM pg_trigger g WHERE g.tgrelid = p_oid AND g.tgqual IS NOT NULL
        ), refs AS (
            SELECT trees.src, trees.ctx, 'function' AS kind, m[1]::oid AS ref,
                   CASE WHEN part11.unfixed_zone_calls(trees.t) > 0 THEN 'unfixed zone' END AS key FROM trees,
                   regexp_matches(trees.t, ':funcid (\d+)', 'g') m
            UNION
            SELECT trees.src, trees.ctx, 'aggregate', m[1]::oid, NULL FROM trees, regexp_matches(trees.t, ':(?:aggfnoid|winfnoid) (\d+)', 'g') m
            UNION
            SELECT trees.src, trees.ctx, 'operator', m[1]::oid, NULL FROM trees, regexp_matches(trees.t, ':opno (\d+)', 'g') m
            UNION
            SELECT trees.src, trees.ctx, 'operator function', m[1]::oid, NULL FROM trees, regexp_matches(trees.t, ':opfuncid (\d+)', 'g') m
            UNION
            SELECT trees.src, trees.ctx, 'type', m[2]::oid, m[1] FROM trees, regexp_matches(trees.t, ':([a-z_]*(?:type|typeid)) (\d+)', 'g') m
            UNION
            SELECT trees.src, trees.ctx, 'collation', m[1]::oid, NULL FROM trees, regexp_matches(trees.t, ':[a-zA-Z_]*coll(?:id|Oid) (\d+)', 'g') m
            UNION
            SELECT trees.src, trees.ctx, 'node', NULL, m[1] FROM trees, regexp_matches(trees.t, '\{(ROWCOMPAREEXPR|XMLEXPR|SUBLINK|SUBPLAN|NEXTVALUEEXPR|COERCETODOMAIN) ', 'g') m
            UNION
            -- CURRENT_DATE, LOCALTIMESTAMP, CURRENT_USER and similar depend on the session
            SELECT trees.src, trees.ctx, 'node', NULL, 'SQL value function' FROM trees
            WHERE trees.ctx = 'rule' AND trees.t ~ '\{SQLVALUEFUNCTION '
            UNION
            -- A text conversion (CoerceViaIO) from or to a date, time, interval, money or
            -- floating-point type, or an array of one, depends on DateStyle, TimeZone,
            -- IntervalStyle or extra_float_digits, in defaults too (the same value would be
            -- written differently). Each conversion's own types are read.
            SELECT trees.src, trees.ctx, 'node', NULL,
                   CASE WHEN ct.input_type IS NULL
                        THEN 'text conversion of a value whose type cannot be determined'
                        ELSE 'session-dependent text conversion of a date, time, interval or floating-point value' END
            FROM trees, part11.text_conversions(trees.t) ct
            WHERE ct.input_type IS NULL OR part11.is_session_dependent_type(ct.input_type)
               OR part11.is_session_dependent_type(ct.result_type)
        )
        SELECT refs.src, refs.ctx, refs.kind, refs.ref, refs.key, p.proname, p.provolatile, p.pronamespace,
               op.oprcode::oid AS oprcode, fo.provolatile AS opvolatile,
               t.typelem, t.typarray, t.typcategory
        FROM refs
        LEFT JOIN pg_proc p ON refs.kind IN ('function', 'operator function') AND p.oid = refs.ref
        LEFT JOIN pg_operator op ON refs.kind = 'operator' AND op.oid = refs.ref
        LEFT JOIN pg_proc fo ON fo.oid = op.oprcode
        LEFT JOIN pg_type t ON refs.kind = 'type' AND t.oid = refs.ref
        WHERE refs.ref IS DISTINCT FROM 0
        ORDER BY 1, 3, 4, 5
    LOOP
        IF r.kind = 'node' THEN
            RETURN NEXT format('an expression uses a construct that is not allowed (%s) (in %s)', lower(r.key), r.src);
        ELSIF r.kind = 'aggregate' THEN
            RETURN NEXT format('an expression uses an aggregate or window function (in %s)', r.src);
        ELSIF r.ref >= 16384 THEN
            RETURN NEXT format('an expression uses a %s that is not built in (%s) (in %s)', r.kind,
                CASE WHEN r.kind IN ('function', 'operator function') THEN r.ref::regprocedure::text
                     WHEN r.kind = 'operator' THEN r.ref::regoperator::text
                     WHEN r.kind = 'type' THEN r.ref::regtype::text
                     ELSE r.ref::text END, r.src);
        ELSIF r.kind = 'function' AND NOT (r.proname = ANY (v_functions)) THEN
            RETURN NEXT format('an expression uses the function %s, which is not on the allowlist for regulated tables (in %s)', r.proname, r.src);
        ELSIF r.ctx = 'rule' AND r.kind = 'function' AND r.ref = ANY (v_session_functions) AND r.proname = 'age' THEN
            RETURN NEXT format('an expression uses %s, whose result depends on the session time zone, so it is allowed only in defaults (in %s)',
                               r.ref::regprocedure, r.src);
        ELSIF r.ctx = 'rule' AND r.kind = 'function' AND r.ref = ANY (v_session_functions) AND r.key = 'unfixed zone' THEN
            RETURN NEXT format('an expression uses %s with a zone that is not a constant full zone name (such as ''UTC'' or ''America/New_York''), so its result depends on the session (in %s)',
                               r.ref::regprocedure, r.src);
        ELSIF r.ctx = 'rule' AND r.kind IN ('function', 'operator function') AND r.provolatile <> 'i'
              AND NOT (r.kind = 'function' AND r.proname = ANY (v_generators)) THEN
            RETURN NEXT format('an expression uses %s, which is not immutable, so its result could differ between sessions (in %s)', r.proname, r.src);
        ELSIF r.kind = 'operator' AND (r.oprcode >= 16384 OR (r.ctx = 'rule' AND r.opvolatile IS DISTINCT FROM 'i')) THEN
            RETURN NEXT format('an expression uses the operator %s, which is not built in and immutable (in %s)', r.ref::regoperator, r.src);
        ELSIF r.kind = 'type' AND NOT (r.ref = ANY (v_expr_types))
              AND NOT (r.typcategory = 'A' AND r.typelem = ANY (v_expr_types))
              AND NOT (r.key = 'consttype' AND r.ref = 'regclass'::regtype) THEN
            RETURN NEXT format('an expression uses the type %s, which is not on the allowlist for regulated tables (in %s)', r.ref::regtype, r.src);
        END IF;
    END LOOP;

    -- No recorded dependency on code that is not built in, other than the core's triggers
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
               OR (dep.classid = 'pg_statistic_ext'::regclass AND dep.objid IN (SELECT s.oid FROM pg_statistic_ext s WHERE s.stxrelid = p_oid))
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

-- Accepted problems recorded before 0.10.0 named no object. Each table's accepted set is
-- carried over: a current problem is accepted if its text without the object was accepted
-- before. A table without accepted problems gets none.
DO $$
DECLARE
    r     record;
    v_old text[];
    v_now text[];
BEGIN
    FOR r IN SELECT rt.table_oid, rt.table_name FROM part11.regulated_table rt
             WHERE EXISTS (SELECT 1 FROM pg_class c WHERE c.oid = rt.table_oid)
             ORDER BY rt.table_name LOOP
        SELECT array(SELECT jsonb_array_elements_text(a.new_data -> 'accepted_problems')) INTO v_old
        FROM part11.audit_log a
        WHERE a.table_name = r.table_name AND a.action IN ('DDL', 'CONFIG') AND a.new_data ? 'accepted_problems'
        ORDER BY a.id DESC LIMIT 1;
        CONTINUE WHEN v_old IS NULL OR cardinality(v_old) = 0;
        SELECT coalesce(array_agg(p ORDER BY p), '{}') INTO v_now FROM part11.table_problems(r.table_oid) AS p
        WHERE p = ANY (v_old) OR regexp_replace(p, ' \(in [^()]*\)$', '') = ANY (v_old);
        PERFORM part11.write_audit(r.table_name, r.table_name, 'CONFIG', 0, 'null'::jsonb,
            jsonb_build_object('accepted_problems', to_jsonb(v_now), 'baseline', '0.10.0'));
    END LOOP;
END
$$;

-- ---------------------------------------------------------------------------
-- 7. Table structure, version 3 (CORE-SYS-010): indexes in a stable order (CLUSTER and
--    REINDEX no longer raise false alarms), the owner by object ID (a role rename is not a
--    structure change) and every rewrite rule. PostgreSQL's internal foreign key triggers are
--    checked by the rules instead (a foreign key from another table adds them).
--    Tables whose structure matched its audited state are re-baselined in the new form;
--    one that did not keeps being reported until an attributed change records it.
-- ---------------------------------------------------------------------------
CREATE FUNCTION part11.table_structure_v3(p_oid oid) RETURNS jsonb
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
SET "TimeZone" = 'UTC'
SET "DateStyle" = 'ISO, YMD'
SET "IntervalStyle" = 'postgres'
SET extra_float_digits = 3
SET bytea_output = 'hex'
AS $$
    SELECT jsonb_build_object(
        'owner_oid', c.relowner::oid,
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
            SELECT jsonb_agg(pg_get_indexdef(i.indexrelid) ORDER BY pg_get_indexdef(i.indexrelid))
            FROM pg_index i WHERE i.indrelid = c.oid),
        'triggers', (
            SELECT jsonb_agg(jsonb_build_object('def', pg_get_triggerdef(g.oid), 'enabled', g.tgenabled) ORDER BY g.tgname)
            FROM pg_trigger g WHERE g.tgrelid = c.oid AND NOT g.tgisinternal),
        'rules', (
            SELECT jsonb_agg(pg_get_ruledef(w.oid) ORDER BY w.rulename)
            FROM pg_rewrite w WHERE w.ev_class = c.oid),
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
REVOKE ALL ON FUNCTION part11.table_structure_v3(oid) FROM PUBLIC;
DO $$
DECLARE
    r record;
BEGIN
    FOR r IN SELECT rt.table_oid, rt.table_name FROM part11.regulated_table rt
             WHERE EXISTS (SELECT 1 FROM pg_class c WHERE c.oid = rt.table_oid)
             ORDER BY rt.table_name LOOP
        IF part11.audited_structure(r.table_name) = part11.table_structure(r.table_oid) THEN
            PERFORM part11.write_audit(r.table_name, r.table_name, 'CONFIG', 0, 'null'::jsonb,
                jsonb_build_object('baseline', '0.10.0', 'structure', part11.table_structure_v3(r.table_oid)));
        ELSE
            PERFORM part11.write_audit(r.table_name, r.table_name, 'CONFIG', 0, 'null'::jsonb,
                jsonb_build_object('baseline', '0.10.0',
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
        'owner_oid', c.relowner::oid,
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
            SELECT jsonb_agg(pg_get_indexdef(i.indexrelid) ORDER BY pg_get_indexdef(i.indexrelid))
            FROM pg_index i WHERE i.indrelid = c.oid),
        'triggers', (
            SELECT jsonb_agg(jsonb_build_object('def', pg_get_triggerdef(g.oid), 'enabled', g.tgenabled) ORDER BY g.tgname)
            FROM pg_trigger g WHERE g.tgrelid = c.oid AND NOT g.tgisinternal),
        'rules', (
            SELECT jsonb_agg(pg_get_ruledef(w.oid) ORDER BY w.rulename)
            FROM pg_rewrite w WHERE w.ev_class = c.oid),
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
DROP FUNCTION part11.table_structure_v3(oid);
REVOKE ALL ON FUNCTION part11.table_structure(oid) FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 8. Value-change detection, version 2 (CORE-AUD-011): the version column is compared too,
--    and a row whose ID has no history (an ID rewritten by a USING clause, or a row written
--    behind the controls) counts as changed
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.first_changed_record(p_oid oid, p_table_name text) RETURNS text
LANGUAGE plpgsql STABLE
SET search_path = pg_catalog, part11, pg_temp
SET standard_conforming_strings = on
SET "TimeZone" = 'UTC'
SET "DateStyle" = 'ISO, YMD'
SET "IntervalStyle" = 'postgres'
SET extra_float_digits = 3
SET bytea_output = 'hex'
AS $$
DECLARE
    v_id text;
BEGIN
    EXECUTE format($q$
        WITH latest AS (
            SELECT DISTINCT ON (a.record_id) a.record_id, a.new_data
            FROM part11.audit_log a
            WHERE a.table_name = $1 AND a.action IN ('INSERT', 'UPDATE', 'SOFT_DELETE', 'SCHEMA')
            ORDER BY a.record_id, a.id DESC
        )
        SELECT coalesce(latest.record_id, to_jsonb(t) ->> 'id') FROM ONLY %s t
        LEFT JOIN latest ON latest.record_id = to_jsonb(t) ->> 'id'
        WHERE latest.record_id IS NULL   -- an ID with no history: rewritten, or written behind the controls
           OR EXISTS (
            SELECT 1 FROM jsonb_each(latest.new_data) o JOIN jsonb_each(to_jsonb(t)) n ON n.key = o.key
            WHERE o.value::text IS DISTINCT FROM n.value::text)
        ORDER BY 1 LIMIT 1
    $q$, p_oid::regclass) INTO v_id USING p_table_name;
    RETURN v_id;
END
$$;
REVOKE ALL ON FUNCTION part11.first_changed_record(oid, text) FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 9. Rebaseline, version 2: a valid reason is always required, the version column is
--    compared, and a record that both lost and gained columns (the shape of a rename) is refused
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.rebaseline_table(p_table regclass) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET standard_conforming_strings = on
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
    -- A rebaseline needs a valid reason even when it finds nothing to record (CORE-AUD-003)
    IF nullif(btrim(current_setting('part11.reason', true)), '') IS NULL THEN
        RAISE EXCEPTION 'part11: a reason for change is required for a rebaseline' USING ERRCODE = 'P1102';
    END IF;
    IF char_length(btrim(current_setting('part11.reason', true))) NOT BETWEEN 5 AND 2000
       OR NOT part11.is_safe_text(current_setting('part11.reason', true)) THEN
        RAISE EXCEPTION 'part11: a reason for change must be 5 to 2000 characters with no unsafe characters'
            USING ERRCODE = 'P1110';
    END IF;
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
            WHERE o.value::text IS DISTINCT FROM n.value::text
        ) THEN
            RAISE EXCEPTION 'part11: rebaseline refused: record % changed in existing columns (possible tampering)', r.record_id
                USING ERRCODE = 'P1302';
        END IF;
        -- Columns both removed and added for one record look like a rename, which would carry
        -- values across under a new name; rebaseline after each change instead
        IF EXISTS (SELECT 1 FROM jsonb_object_keys(r.old_data) k WHERE NOT r.new_data ? k)
           AND EXISTS (SELECT 1 FROM jsonb_object_keys(r.new_data) k WHERE NOT r.old_data ? k) THEN
            RAISE EXCEPTION 'part11: rebaseline refused: record % both lost and gained columns; rebaseline after removing columns and again after adding them', r.record_id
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
-- 10. A sequence that feeds a regulated table's default is change-controlled with that table,
--     whether or not the table owns it (ALTER SEQUENCE ... OWNED BY NONE, RESTART)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.ddl_target_table(p_classid oid, p_objid oid) RETURNS oid
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
SET standard_conforming_strings = on
AS $$
    SELECT CASE p_classid
        WHEN 'pg_class'::regclass THEN
            coalesce((SELECT indrelid FROM pg_index WHERE indexrelid = p_objid),
                     (SELECT d.refobjid FROM pg_depend d JOIN pg_class s ON s.oid = d.objid
                      WHERE d.classid = 'pg_class'::regclass AND d.objid = p_objid AND s.relkind = 'S'
                        AND d.refclassid = 'pg_class'::regclass AND d.deptype IN ('a', 'i') LIMIT 1),
                     (SELECT ad.adrelid FROM pg_depend d
                      JOIN pg_attrdef ad ON d.classid = 'pg_attrdef'::regclass AND ad.oid = d.objid
                      JOIN pg_class s ON s.oid = d.refobjid AND s.relkind = 'S'
                      JOIN part11.regulated_table rt ON rt.table_oid = ad.adrelid
                      WHERE d.refclassid = 'pg_class'::regclass AND d.refobjid = p_objid
                      ORDER BY rt.table_name LIMIT 1),
                     p_objid)
        WHEN 'pg_trigger'::regclass THEN (SELECT tgrelid FROM pg_trigger WHERE oid = p_objid)
        WHEN 'pg_rewrite'::regclass THEN (SELECT ev_class FROM pg_rewrite WHERE oid = p_objid)
        WHEN 'pg_constraint'::regclass THEN (SELECT conrelid FROM pg_constraint WHERE oid = p_objid)
        WHEN 'pg_policy'::regclass THEN (SELECT polrelid FROM pg_policy WHERE oid = p_objid)
        WHEN 'pg_attrdef'::regclass THEN (SELECT adrelid FROM pg_attrdef WHERE oid = p_objid)
        WHEN 'pg_statistic_ext'::regclass THEN (SELECT stxrelid FROM pg_statistic_ext WHERE oid = p_objid)
    END
$$;
REVOKE ALL ON FUNCTION part11.ddl_target_table(oid, oid) FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 11. Change control, version 4 (CORE-SYS-008): column renames refused; pg_catalog objects
--     of a regulated table held to its rules; the core schema object itself controlled; no
--     default operator class for a built-in type that is not built in
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.ddl_change_control() RETURNS event_trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET standard_conforming_strings = on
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
    v_new      text[];
    v_accepted text[];
    v_extra    text[];
    v_changed  text;
BEGIN
    FOR r IN SELECT * FROM pg_event_trigger_ddl_commands() LOOP

        IF r.classid = 'pg_namespace'::regclass AND EXISTS (
            SELECT 1 FROM part11.regulated_table rt JOIN pg_class c ON c.oid = rt.table_oid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.oid = r.objid AND format('%I.%I', n.nspname, c.relname) <> rt.table_name) THEN
            RAISE EXCEPTION 'part11: a schema holding regulated tables cannot be renamed'
                USING ERRCODE = 'P1303';
        END IF;

        v_table := NULL;
        v_oid := NULL;
        SELECT rt.table_name, rt.table_oid INTO v_table, v_oid
        FROM part11.regulated_table rt
        WHERE rt.table_oid = part11.ddl_target_table(r.classid, r.objid);
        -- pg_catalog objects (only a superuser can create them) are audited; one that belongs
        -- to a regulated table, such as a statistics object, is also held to its rules
        IF r.schema_name = 'pg_catalog' AND v_table IS NULL THEN
            PERFORM part11.write_audit('part11', coalesce(r.object_identity, r.command_tag), 'DDL', 0, 'null'::jsonb,
                jsonb_build_object('command_tag', r.command_tag, 'object_type', r.object_type,
                                   'object_identity', r.object_identity, 'pg_catalog', true));
            CONTINUE;
        END IF;
        -- The core schema itself (owner, comment, privileges set by ALTER) is change-controlled
        IF v_table IS NULL AND r.schema_name IS DISTINCT FROM 'part11'
           AND NOT coalesce(r.classid = 'pg_namespace'::regclass AND r.objid = 'part11'::regnamespace, false) THEN
            CONTINUE;
        END IF;

        v_new := NULL;
        IF v_table IS NOT NULL AND EXISTS (SELECT 1 FROM pg_class WHERE oid = v_oid) THEN
            EXECUTE format('LOCK TABLE %s IN ACCESS EXCLUSIVE MODE', v_oid::regclass);
            IF NOT part11.builtins_match_baseline() THEN
                RAISE EXCEPTION 'part11: schema changes to regulated tables are refused while built-in functions, operators, casts or types differ from their audited baseline'
                    USING ERRCODE = 'P1309';
            END IF;
            SELECT format('%I.%I', n.nspname, c.relname) INTO v_live
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.oid = v_oid;
            IF v_live <> v_table THEN
                RAISE EXCEPTION 'part11: regulated table % cannot be renamed or moved to another schema', v_table
                    USING ERRCODE = 'P1303';
            END IF;
            -- A column rename would carry recorded values across to a new name; add a column,
            -- copy the values with audited updates and drop the old one instead
            IF r.command_tag = 'ALTER TABLE' AND r.object_type = 'table column' THEN
                RAISE EXCEPTION 'part11: columns of regulated table % cannot be renamed; add a new column, copy the values with audited updates and drop the old one', v_table
                    USING ERRCODE = 'P1303';
            END IF;
            IF EXISTS (
                SELECT 1 FROM unnest(ARRAY['part11_before_write', 'part11_no_delete',
                                           'part11_no_truncate', 'part11_after_write']) AS g(tg)
                WHERE NOT EXISTS (SELECT 1 FROM pg_trigger t WHERE t.tgrelid = v_oid
                                  AND t.tgname = g.tg AND t.tgenabled = 'A')) THEN
                RAISE EXCEPTION 'part11: the core control triggers on regulated table % cannot be dropped or disabled', v_table
                    USING ERRCODE = 'P1303';
            END IF;
            SELECT coalesce(array_agg(p ORDER BY p), '{}') INTO v_new FROM part11.table_problems(v_oid) AS p;
            SELECT coalesce(array(SELECT jsonb_array_elements_text(a.new_data -> 'accepted_problems')), '{}')
            INTO v_accepted
            FROM part11.audit_log a
            WHERE a.table_name = v_table AND a.action IN ('DDL', 'CONFIG') AND a.new_data ? 'accepted_problems'
            ORDER BY a.id DESC LIMIT 1;
            v_extra := array(SELECT unnest(v_new) EXCEPT SELECT unnest(coalesce(v_accepted, '{}')));
            IF cardinality(v_extra) > 0 THEN
                RAISE EXCEPTION 'part11: this change would break the rules for regulated table %: %', v_table,
                    array_to_string(v_extra, '; ') USING ERRCODE = 'P1303';
            END IF;
            IF r.command_tag = 'ALTER TABLE' THEN
                v_changed := part11.first_changed_record(v_oid, v_table);
                IF v_changed IS NOT NULL THEN
                    RAISE EXCEPTION 'part11: this change would alter recorded values in regulated table % (record %). Add a new column and copy values with audited updates instead.', v_table, v_changed
                        USING ERRCODE = 'P1307';
                END IF;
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
                    THEN jsonb_build_object('structure', part11.table_structure(v_oid),
                                            'accepted_problems', to_jsonb(coalesce(v_new, '{}')))
                    ELSE '{}'::jsonb END
        );
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM part11.regulated_table rt
        WHERE EXISTS (SELECT 1 FROM pg_inherits i WHERE i.inhrelid = rt.table_oid OR i.inhparent = rt.table_oid)
           OR EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass
                      AND d.objid = rt.table_oid AND d.deptype = 'e')) THEN
        RAISE EXCEPTION 'part11: a regulated table cannot take part in inheritance or partitioning or belong to an extension'
            USING ERRCODE = 'P1303';
    END IF;
    -- Comparisons such as GREATEST and LEAST use a type's default operator class without
    -- naming it, so none may be added for a built-in type while regulated tables exist
    IF EXISTS (SELECT 1 FROM part11.regulated_table)
       AND EXISTS (SELECT 1 FROM pg_opclass oc WHERE oc.oid >= 16384 AND oc.opcdefault AND oc.opcintype < 16384) THEN
        RAISE EXCEPTION 'part11: a default operator class for a built-in type must be built in while regulated tables exist'
            USING ERRCODE = 'P1303';
    END IF;
END
$$;
REVOKE ALL ON FUNCTION part11.ddl_change_control() FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 12. Drop control, version 4: statistics drops audited; a drop on a regulated table may not
--     add a problem and records the accepted problems that remain
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.ddl_drop_control() RETURNS event_trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET standard_conforming_strings = on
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
    v_new      text[];
    v_accepted text[];
    v_extra    text[];
BEGIN
    FOR r IN SELECT * FROM pg_event_trigger_dropped_objects() LOOP
        IF r.schema_name = 'pg_catalog' THEN
            PERFORM part11.write_audit('part11', coalesce(r.object_identity, r.object_type), 'DDL', 0, 'null'::jsonb,
                jsonb_build_object('command_tag', tg_tag, 'object_type', r.object_type,
                                   'object_identity', r.object_identity, 'dropped', true, 'pg_catalog', true));
            CONTINUE;
        END IF;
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
        -- A dropped statistics object no longer names its table; in a database that holds
        -- regulated tables every statistics drop is attributed and audited
        IF v_table IS NULL AND r.object_type = 'statistics object'
           AND EXISTS (SELECT 1 FROM part11.regulated_table) THEN
            PERFORM part11.write_audit('part11', coalesce(r.object_identity, r.object_type), 'DDL', 0, 'null'::jsonb,
                jsonb_build_object('command_tag', tg_tag, 'object_type', r.object_type,
                                   'object_identity', r.object_identity, 'dropped', true));
            CONTINUE;
        END IF;
        IF v_table IS NULL AND r.schema_name IS DISTINCT FROM 'part11' THEN
            CONTINUE;
        END IF;
        IF v_table IS NOT NULL AND r.object_type = 'table' THEN
            RAISE EXCEPTION 'part11: regulated table % cannot be dropped; its records must be retained', v_table
                USING ERRCODE = 'P1303';
        END IF;
        IF v_table IS NOT NULL AND r.object_type = 'trigger' AND array_length(r.address_names, 1) >= 3
           AND r.address_names[3] IN ('part11_before_write', 'part11_no_delete', 'part11_no_truncate', 'part11_after_write') THEN
            RAISE EXCEPTION 'part11: the core control triggers on regulated table % cannot be dropped', v_table
                USING ERRCODE = 'P1303';
        END IF;
        -- A drop may not add a rule problem either, and the accepted problems recorded with
        -- it are only those still present, so a remediated problem cannot come back
        v_new := NULL;
        IF v_table IS NOT NULL AND r.object_type <> 'table' AND EXISTS (SELECT 1 FROM pg_class WHERE oid = v_oid) THEN
            IF NOT part11.builtins_match_baseline() THEN
                RAISE EXCEPTION 'part11: schema changes to regulated tables are refused while built-in functions, operators, casts or types differ from their audited baseline'
                    USING ERRCODE = 'P1309';
            END IF;
            SELECT coalesce(array_agg(p ORDER BY p), '{}') INTO v_new FROM part11.table_problems(v_oid) AS p;
            SELECT coalesce(array(SELECT jsonb_array_elements_text(a.new_data -> 'accepted_problems')), '{}')
            INTO v_accepted
            FROM part11.audit_log a
            WHERE a.table_name = v_table AND a.action IN ('DDL', 'CONFIG') AND a.new_data ? 'accepted_problems'
            ORDER BY a.id DESC LIMIT 1;
            v_extra := array(SELECT unnest(v_new) EXCEPT SELECT unnest(coalesce(v_accepted, '{}')));
            IF cardinality(v_extra) > 0 THEN
                RAISE EXCEPTION 'part11: this change would break the rules for regulated table %: %', v_table,
                    array_to_string(v_extra, '; ') USING ERRCODE = 'P1303';
            END IF;
        END IF;
        PERFORM part11.write_audit(
            coalesce(v_table, 'part11'),
            coalesce(r.object_identity, r.object_type),
            'DDL', 0, 'null'::jsonb,
            jsonb_build_object('command_tag', tg_tag, 'object_type', r.object_type,
                               'object_identity', r.object_identity, 'dropped', true)
            || CASE WHEN v_new IS NOT NULL
                    THEN jsonb_build_object('structure', part11.table_structure(v_oid),
                                            'accepted_problems', to_jsonb(v_new))
                    ELSE '{}'::jsonb END
        );
    END LOOP;
END
$$;
REVOKE ALL ON FUNCTION part11.ddl_drop_control() FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 13. The CONCURRENTLY scanner accepts dollar-quote tags with non-ASCII letters, as
--     PostgreSQL does
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.sql_without_comments_or_literals(p_sql text) RETURNS text
LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog, pg_temp
SET standard_conforming_strings = on
AS $$
DECLARE
    n      integer := char_length(p_sql);
    i      integer := 1;
    j      integer;
    ch     text;
    nxt    text;
    tag    text;
    depth  integer;
    out    text := '';
BEGIN
    WHILE i <= n LOOP
        ch := substr(p_sql, i, 1);
        nxt := substr(p_sql, i + 1, 1);
        IF ch = '-' AND nxt = '-' THEN                       -- line comment
            j := strpos(substr(p_sql, i), E'\n');
            i := CASE WHEN j = 0 THEN n + 1 ELSE i + j END;
            out := out || ' ';
        ELSIF ch = '/' AND nxt = '*' THEN                    -- block comment (nests)
            depth := 1;
            i := i + 2;
            WHILE i <= n AND depth > 0 LOOP
                IF substr(p_sql, i, 2) = '/*' THEN depth := depth + 1; i := i + 2;
                ELSIF substr(p_sql, i, 2) = '*/' THEN depth := depth - 1; i := i + 2;
                ELSE i := i + 1; END IF;
            END LOOP;
            out := out || ' ';
        ELSIF ch = '''' OR (lower(ch) = 'e' AND nxt = '''' AND (i = 1 OR substr(p_sql, i - 1, 1) !~ '[A-Za-z0-9_]')) THEN
            -- string literal ('' escapes; backslash escapes in E'...')
            IF ch <> '''' THEN i := i + 1; END IF;
            i := i + 1;
            WHILE i <= n LOOP
                IF substr(p_sql, i, 1) = '\' AND lower(ch) = 'e' THEN i := i + 2;
                ELSIF substr(p_sql, i, 2) = '''''' THEN i := i + 2;
                ELSIF substr(p_sql, i, 1) = '''' THEN i := i + 1; EXIT;
                ELSE i := i + 1; END IF;
            END LOOP;
            out := out || ' ';
        ELSIF ch = '"' THEN                                   -- quoted identifier
            i := i + 1;
            WHILE i <= n LOOP
                IF substr(p_sql, i, 2) = '""' THEN i := i + 2;
                ELSIF substr(p_sql, i, 1) = '"' THEN i := i + 1; EXIT;
                ELSE i := i + 1; END IF;
            END LOOP;
            out := out || ' ';
        ELSIF ch = '$' AND substr(p_sql, i) ~ '^\$([A-Za-z_\u0080-\uFFFF\U00010000-\U0010FFFF][A-Za-z0-9_\u0080-\uFFFF\U00010000-\U0010FFFF]*)?\$'
              AND (i = 1 OR substr(p_sql, i - 1, 1) !~ '[A-Za-z0-9_\u0080-\uFFFF\U00010000-\U0010FFFF]') THEN
            tag := substring(substr(p_sql, i) FROM '^(\$(?:[A-Za-z_\u0080-\uFFFF\U00010000-\U0010FFFF][A-Za-z0-9_\u0080-\uFFFF\U00010000-\U0010FFFF]*)?\$)');
            j := strpos(substr(p_sql, i + char_length(tag)), tag);
            i := CASE WHEN j = 0 THEN n + 1 ELSE i + char_length(tag) + j - 1 + char_length(tag) END;
            out := out || ' ';
        ELSE
            out := out || ch;
            i := i + 1;
        END IF;
    END LOOP;
    RETURN out;
END
$$;
REVOKE ALL ON FUNCTION part11.sql_without_comments_or_literals(text) FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 14. A signature whose meaning is no longer configured is still listed (it was hidden)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.record_signatures(p_table regclass, p_record_id text)
RETURNS TABLE(signature_id uuid, record_version integer, meaning text, meaning_display text,
              signer_actor text, signer_name text, signer_username text, comment text,
              signed_at timestamptz, applies_to_current boolean, verified boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET standard_conforming_strings = on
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
        EXECUTE format('SELECT to_jsonb(t) FROM ONLY %s t WHERE t.id = CAST($1 AS %s) AND t.id::text = $1 ',
                       v_oid::regclass, v_idtype)
            INTO v_current USING p_record_id;
    EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range OR string_data_right_truncation THEN
        v_current := NULL;
    END;

    RETURN QUERY
    SELECT s.id, s.record_version, s.meaning, coalesce(m.display, s.meaning || ' (meaning no longer configured)'),
           s.signer_actor, s.signer_name,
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
    LEFT JOIN part11.signature_meaning m ON m.code = s.meaning
    WHERE s.table_name = v_table AND s.record_id = p_record_id
    ORDER BY s.signed_at, s.id;
END
$$;
REVOKE ALL ON FUNCTION part11.record_signatures(regclass, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION part11.record_signatures(regclass, text) TO part11_app;

-- ---------------------------------------------------------------------------
-- 15. Control check per table: validated foreign keys are checked for dangling references
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.verify_controls_table(p_oid oid)
RETURNS TABLE(object_name text, problem text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET standard_conforming_strings = on
SET "TimeZone" = 'UTC'
SET "DateStyle" = 'ISO, YMD'
SET "IntervalStyle" = 'postgres'
SET extra_float_digits = 3
SET bytea_output = 'hex'
AS $$
DECLARE
    v_name   text;
    v_qname  text;
    v_text   text;
    r        record;
    v_orphan boolean;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'part11: verification must run in READ COMMITTED (for example in autocommit mode), so approved changes committed during verification are not misreported'
            USING ERRCODE = 'P1401';
    END IF;
    SELECT rt.table_name, format('%I.%I', n.nspname, c.relname) INTO v_name, v_qname
    FROM part11.regulated_table rt JOIN pg_class c ON c.oid = rt.table_oid
    JOIN pg_namespace n ON n.oid = c.relnamespace WHERE rt.table_oid = p_oid;
    IF v_qname IS NULL THEN
        RETURN;   -- not registered, or no longer exists (reported by verify_controls_global)
    END IF;
    BEGIN
        EXECUTE format('LOCK TABLE %s IN ACCESS SHARE MODE', v_qname);
    EXCEPTION WHEN undefined_table OR invalid_schema_name THEN
        RETURN;
    END;
    -- Fresh statements after the lock: a change committed while this waited is seen whole.
    -- The rules check runs only while the built-ins it relies on match their baseline.
    IF part11.builtins_match_baseline() THEN
        FOR v_text IN SELECT p FROM part11.table_problems(p_oid) AS p LOOP
            object_name := v_name;
            problem := 'breaks the regulated-table rules: ' || v_text;
            RETURN NEXT;
        END LOOP;
    ELSE
        object_name := v_name;
        problem := 'regulated-table rules not checked: built-in functions, operators, casts or types differ from their audited baseline';
        RETURN NEXT;
    END IF;
    IF part11.audited_structure(v_name) IS DISTINCT FROM part11.table_structure(p_oid) THEN
        object_name := v_name;
        problem := 'table structure differs from its last audited state (change made outside change control)';
        RETURN NEXT;
    END IF;
    -- Every validated foreign key holds: its triggers do not fire in replication mode, so a
    -- reference left dangling there is found here
    FOR r IN
        SELECT k.conname, k.confrelid,
               (SELECT string_agg(format('c.%I IS NOT NULL', a.attname), ' AND ' ORDER BY x.n)
                FROM unnest(k.conkey) WITH ORDINALITY x(attnum, n)
                JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = x.attnum) AS present,
               (SELECT string_agg(format('p.%I = c.%I', pa.attname, ca.attname), ' AND ' ORDER BY x.n)
                FROM unnest(k.conkey, k.confkey) WITH ORDINALITY x(cnum, pnum, n)
                JOIN pg_attribute ca ON ca.attrelid = k.conrelid AND ca.attnum = x.cnum
                JOIN pg_attribute pa ON pa.attrelid = k.confrelid AND pa.attnum = x.pnum) AS matches
        FROM pg_constraint k
        WHERE k.conrelid = p_oid AND k.contype = 'f' AND k.convalidated
        ORDER BY k.conname
    LOOP
        EXECUTE format('SELECT EXISTS (SELECT 1 FROM ONLY %s c WHERE %s AND NOT EXISTS (SELECT 1 FROM ONLY %s p WHERE %s))',
                       v_qname, r.present, r.confrelid::regclass, r.matches) INTO v_orphan;
        IF v_orphan THEN
            object_name := v_name;
            problem := format('foreign key %s has rows that reference no existing row', r.conname);
            RETURN NEXT;
        END IF;
    END LOOP;
END
$$;
REVOKE ALL ON FUNCTION part11.verify_controls_table(oid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION part11.verify_controls_table(oid) TO part11_app;

-- ---------------------------------------------------------------------------
-- 16. Database-wide control check: without a part11_verify role no EXECUTE grant is exempted;
--     replication-mode defaults, signatures with an unconfigured meaning and non-built-in
--     default operator classes for built-in types are reported
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.verify_controls_global()
RETURNS TABLE(object_name text, problem text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, part11, pg_temp
SET standard_conforming_strings = on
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
        'part11.verify_controls_global()'::regprocedure,
        'part11.verify_controls_table(oid)'::regprocedure,
        'part11.verify_records()'::regprocedure,
        'part11.verify_records_table(oid)'::regprocedure,
        'part11.verify_signatures()'::regprocedure,
        'part11.is_safe_text(text, boolean)'::regprocedure,
        'part11.lock_chain()'::regprocedure]::oid[];
    -- The read-only verification role: verification only
    v_verify oid := to_regrole('part11_verify');
    v_verify_functions oid[] := ARRAY[
        'part11.verify_audit_chain()'::regprocedure,
        'part11.audit_chain_head()'::regprocedure,
        'part11.verify_controls()'::regprocedure,
        'part11.verify_controls_global()'::regprocedure,
        'part11.verify_controls_table(oid)'::regprocedure,
        'part11.verify_records()'::regprocedure,
        'part11.verify_records_table(oid)'::regprocedure,
        'part11.verify_signatures()'::regprocedure]::oid[];
    v_baseline text;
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
                ('schema_migration', 'schema_migration_no_truncate'),
                ('schema_migration', 'schema_migration_insert_guard'),
                ('chain_state', 'chain_state_guard'),
                ('chain_state', 'chain_state_no_truncate')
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
          AND NOT (v_verify IS NOT NULL AND a.grantee = v_verify AND p.oid = ANY (v_verify_functions))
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
                               'part11.signature_insert_guard()'::regprocedure,
                               'part11.chain_state_guard()'::regprocedure,
                               'part11.schema_migration_guard()'::regprocedure)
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

    -- Cached catalog flags on core tables match the catalog (a cleared relhastriggers flag
    -- would silently stop the append-only triggers)
    FOR r IN SELECT 'part11.' || c.relname AS obj, c.oid FROM pg_class c
             WHERE c.relnamespace = 'part11'::regnamespace AND c.relkind = 'r' LOOP
        FOR v_text IN SELECT p FROM part11.catalog_flag_problems(r.oid) AS p LOOP
            object_name := r.obj;
            problem := v_text;
            RETURN NEXT;
        END LOOP;
    END LOOP;

    -- Replication mode switches off foreign key enforcement; no database or role default may
    -- set it, and new sessions must start in origin mode
    FOR r IN
        SELECT coalesce(d.datname, 'every database') AS db, coalesce(ro.rolname, 'every role') AS who
        FROM pg_db_role_setting s
        LEFT JOIN pg_database d ON d.oid = s.setdatabase
        LEFT JOIN pg_roles ro ON ro.oid = s.setrole
        CROSS JOIN LATERAL unnest(s.setconfig) AS cfg
        WHERE (s.setdatabase = 0 OR d.datname = current_database())
          AND lower(cfg) LIKE 'session\_replication\_role=%' AND lower(cfg) <> 'session_replication_role=origin'
        ORDER BY 1, 2
    LOOP
        object_name := format('%s, %s', r.db, r.who);
        problem := 'a default setting puts sessions in replication mode, which switches off foreign key enforcement';
        RETURN NEXT;
    END LOOP;
    IF (SELECT ps.reset_val FROM pg_settings ps WHERE ps.name = 'session_replication_role') <> 'origin' THEN
        object_name := 'session_replication_role';
        problem := 'sessions start in replication mode, which switches off foreign key enforcement';
        RETURN NEXT;
    END IF;
    -- Every signature's meaning is configured
    FOR r IN SELECT DISTINCT s.meaning FROM part11.signature s
             WHERE NOT EXISTS (SELECT 1 FROM part11.signature_meaning m WHERE m.code = s.meaning) ORDER BY 1 LOOP
        object_name := 'part11.signature';
        problem := format('signatures use the meaning %s, which is no longer configured', r.meaning);
        RETURN NEXT;
    END LOOP;
    -- No default operator class for a built-in type that is not built in
    FOR r IN SELECT oc.opcname, oc.opcintype FROM pg_opclass oc
             WHERE oc.oid >= 16384 AND oc.opcdefault AND oc.opcintype < 16384 ORDER BY 1 LOOP
        object_name := r.opcname;
        problem := format('a default operator class for built-in type %s is not built in', r.opcintype::regtype);
        RETURN NEXT;
    END LOOP;

    -- Built-in functions, operators, casts and types match their audited baseline
    SELECT a.new_data ->> 'fingerprint' INTO v_baseline FROM part11.audit_log a
    WHERE a.action = 'CONFIG' AND a.table_name = 'part11.builtins' AND a.record_id = 'fingerprint'
    ORDER BY a.id DESC LIMIT 1;
    IF v_baseline IS DISTINCT FROM part11.builtin_fingerprint() THEN
        object_name := 'pg_catalog';
        problem := 'built-in functions, operators, casts or types differ from their audited baseline';
        RETURN NEXT;
    END IF;

    -- Every core function pins standard_conforming_strings, so session settings cannot change
    -- how its string literals are read
    FOR r IN SELECT p.oid::regprocedure::text AS fn FROM pg_proc p
             WHERE p.pronamespace = 'part11'::regnamespace
               AND NOT ('standard_conforming_strings=on' = ANY (coalesce(p.proconfig, '{}'))) LOOP
        object_name := r.fn;
        problem := 'core function does not pin standard_conforming_strings';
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
REVOKE ALL ON FUNCTION part11.verify_controls_global() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION part11.verify_controls_global() TO part11_app;

-- ---------------------------------------------------------------------------
-- 17. The audit-trail lock is taken only in an attributed transaction
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION part11.lock_chain() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET standard_conforming_strings = on
AS $$
BEGIN
    PERFORM part11.current_actor();
    PERFORM 1 FROM part11.chain_state FOR UPDATE;
END
$$;
REVOKE ALL ON FUNCTION part11.lock_chain() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION part11.lock_chain() TO part11_app;

-- Grants for the verification role, if it exists (the role may now exist without them)
DO $$
BEGIN
    IF to_regrole('part11_verify') IS NOT NULL THEN
        PERFORM part11.grant_verification_role();
    END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- 18. Every core function pins standard_conforming_strings (a function replaced above from an
--     earlier definition may not have set it)
-- ---------------------------------------------------------------------------
DO $$
DECLARE
    f record;
BEGIN
    FOR f IN SELECT p.oid::regprocedure AS fn FROM pg_proc p
             WHERE p.pronamespace = 'part11'::regnamespace
               AND NOT ('standard_conforming_strings=on' = ANY (coalesce(p.proconfig, '{}'))) LOOP
        EXECUTE format('ALTER FUNCTION %s SET standard_conforming_strings = on', f.fn);
    END LOOP;
END
$$;
