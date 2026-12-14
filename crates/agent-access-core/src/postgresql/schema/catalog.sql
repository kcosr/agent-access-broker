-- Structural fingerprint of this installation, made while the DDL owner has
-- exclusive access. Exclude OIDs, physical storage, grants to named roles,
-- planner statistics, generated FK trigger names and sequence positions so a
-- dump and restore can reproduce it. Always use the driver's fixed search path.
WITH namespace AS (
    SELECT oid, nspowner, nspacl FROM pg_catalog.pg_namespace WHERE nspname = 'main'
), relations AS (
    SELECT c.* FROM pg_catalog.pg_class c JOIN namespace n ON c.relnamespace = n.oid
), privileges(acl) AS (
    -- Named defaults on an otherwise empty schema are how the DDL owner
    -- pre-authorizes the runtime role. Explicit defaults for PUBLIC would
    -- expose the next object installed in this schema.
    SELECT d.defaclacl FROM pg_default_acl d JOIN namespace n
        ON d.defaclrole = n.nspowner AND d.defaclnamespace IN (0, n.oid)
    WHERE d.defaclobjtype IN ('r','S','f','n')
    UNION ALL
    SELECT c.relacl FROM relations c
    UNION ALL
    SELECT a.attacl FROM pg_attribute a JOIN relations c ON a.attrelid = c.oid
    UNION ALL
    SELECT coalesce(p.proacl, acldefault('f', p.proowner))
    FROM pg_proc p JOIN namespace n ON p.pronamespace = n.oid
), items(item) AS (
    SELECT jsonb_build_array('relation', c.relname, c.relkind, c.relpersistence,
        c.relrowsecurity, c.relforcerowsecurity, c.relispartition, c.relowner = n.nspowner)
    FROM relations c CROSS JOIN namespace n
    UNION ALL
    SELECT jsonb_build_array('column', c.relname, a.attnum, a.attname, format_type(a.atttypid, a.atttypmod),
        a.attnotnull, a.attidentity, a.attgenerated, col.collname, ns.nspname,
        pg_get_expr(d.adbin, d.adrelid))
    FROM relations c JOIN pg_attribute a ON a.attrelid = c.oid
    LEFT JOIN pg_collation col ON col.oid = a.attcollation
    LEFT JOIN pg_namespace ns ON ns.oid = col.collnamespace
    LEFT JOIN pg_attrdef d ON d.adrelid = c.oid AND d.adnum = a.attnum
    WHERE c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped
    UNION ALL
    SELECT jsonb_build_array('constraint', c.relname, k.conname, k.contype,
        k.convalidated, k.condeferrable, k.condeferred, pg_get_constraintdef(k.oid))
    FROM relations c JOIN pg_constraint k ON k.conrelid = c.oid WHERE k.contype <> 'n'
    UNION ALL
    SELECT jsonb_build_array('index', c.relname, i.indisvalid, i.indisready, i.indislive,
        i.indisunique, i.indnullsnotdistinct, pg_get_indexdef(c.oid))
    FROM relations c JOIN pg_index i ON i.indexrelid = c.oid
    UNION ALL
    SELECT jsonb_build_array('sequence', c.relname, format_type(s.seqtypid, NULL),
        s.seqincrement, s.seqmin, s.seqmax, s.seqcache, s.seqstart, s.seqcycle,
        p.relname, d.refobjsubid, d.deptype)
    FROM relations c JOIN pg_sequence s ON s.seqrelid = c.oid
    LEFT JOIN pg_depend d ON d.objid = c.oid AND d.classid = 'pg_class'::regclass
        AND d.refclassid = 'pg_class'::regclass AND d.deptype IN ('a','i')
    LEFT JOIN relations p ON p.oid = d.refobjid
    UNION ALL
    SELECT jsonb_build_array('trigger', c.relname, t.tgenabled, t.tgisinternal,
        CASE WHEN t.tgisinternal THEN f.proname::text ELSE pg_get_triggerdef(t.oid) END)
    FROM relations c JOIN pg_trigger t ON t.tgrelid = c.oid JOIN pg_proc f ON f.oid = t.tgfoid
    UNION ALL
    SELECT jsonb_build_array('function', f.proname, f.prokind, f.proowner = n.nspowner,
        CASE WHEN f.prokind <> 'a' THEN pg_get_functiondef(f.oid) END)
    FROM pg_proc f JOIN namespace n ON n.oid = f.pronamespace
    UNION ALL
    SELECT jsonb_build_array('rule', c.relname, r.rulename, r.ev_enabled, pg_get_ruledef(r.oid))
    FROM relations c JOIN pg_rewrite r ON r.ev_class = c.oid
    UNION ALL
    SELECT jsonb_build_array('policy', c.relname, p.polname)
    FROM relations c JOIN pg_policy p ON p.polrelid = c.oid
    UNION ALL
    SELECT jsonb_build_array('type', t.typname, t.typtype)
    FROM pg_type t JOIN namespace n ON t.typnamespace = n.oid
)
SELECT sha256(convert_to(string_agg(item::text, E'\n' ORDER BY item::text COLLATE "C"), 'UTF8')),
       NOT EXISTS (
            SELECT FROM namespace n, aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a
            WHERE a.grantee = 0 OR (a.privilege_type = 'CREATE' AND a.grantee <> n.nspowner)
       ) AND NOT EXISTS (
            SELECT FROM privileges p, aclexplode(p.acl) a WHERE a.grantee = 0
       )
FROM items
