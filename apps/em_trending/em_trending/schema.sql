-- EM trending: environmental monitoring results for a cell and gene therapy cleanroom suite.
--
-- Every table is registered with the Part 11 core, so every write is attributed to a user
-- with a reason for change, hash-chained into the audit trail, and reconciled by
-- verification. Records are never hard-deleted: is_deleted marks a withdrawn record.

-- Where samples are taken. Grade and sample type decide which limits apply.
CREATE TABLE public.em_location (
    id          text PRIMARY KEY CHECK (id ~ '^[A-Z0-9][A-Z0-9-]{1,31}$'),
    room        text NOT NULL CHECK (length(btrim(room)) > 0),
    grade       text NOT NULL CHECK (grade IN ('A', 'B', 'C', 'D')),
    sample_type text NOT NULL CHECK (sample_type IN ('Active air', 'Settle plate', 'Contact plate', 'Glove print')),
    description text NOT NULL DEFAULT '',
    version     integer NOT NULL DEFAULT 1,
    is_deleted  boolean NOT NULL DEFAULT false
);

-- Alert levels and action limits per grade and sample type, in CFU (per m3, per plate or
-- per glove). A result above the action limit is an action excursion; above the alert level
-- but not the action limit, an alert excursion.
CREATE TABLE public.em_limit (
    id          text PRIMARY KEY CHECK (id ~ '^[A-D]-[A-Z-]+$'),
    grade       text NOT NULL CHECK (grade IN ('A', 'B', 'C', 'D')),
    sample_type text NOT NULL CHECK (sample_type IN ('Active air', 'Settle plate', 'Contact plate', 'Glove print')),
    alert_level integer NOT NULL CHECK (alert_level >= 0),
    action_limit integer NOT NULL CHECK (action_limit >= alert_level),
    basis       text NOT NULL DEFAULT '',
    version     integer NOT NULL DEFAULT 1,
    is_deleted  boolean NOT NULL DEFAULT false,
    UNIQUE (grade, sample_type)
);

-- One plate or sample read: who took it, when, how many colonies, and what grew.
CREATE TABLE public.em_result (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    location_id text NOT NULL REFERENCES public.em_location (id),
    sampled_at  timestamptz NOT NULL,
    sampled_by  text NOT NULL CHECK (length(btrim(sampled_by)) > 0),
    cfu         integer NOT NULL CHECK (cfu BETWEEN 0 AND 10000),
    organism    text CHECK (organism IS NULL OR length(btrim(organism)) > 0),
    note        text NOT NULL DEFAULT '',
    version     integer NOT NULL DEFAULT 1,
    is_deleted  boolean NOT NULL DEFAULT false
);
CREATE INDEX em_result_location_time ON public.em_result (location_id, sampled_at);

-- The monthly trend review that QA signs. The summary is a snapshot of what the reviewer
-- was shown, so the signature binds to exactly that content.
CREATE TABLE public.em_review (
    id          text PRIMARY KEY CHECK (id ~ '^EMR-[0-9]{4}-[0-9]{2}$'),
    period_start date NOT NULL,
    period_end  date NOT NULL CHECK (period_end >= period_start),
    summary     jsonb NOT NULL CHECK (jsonb_typeof(summary) = 'object'),
    conclusion  text NOT NULL CHECK (length(btrim(conclusion)) > 0),
    version     integer NOT NULL DEFAULT 1,
    is_deleted  boolean NOT NULL DEFAULT false
);
