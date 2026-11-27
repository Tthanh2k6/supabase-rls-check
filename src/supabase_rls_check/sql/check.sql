-- PostgreSQL 15+, Supabase SQL Editor. Read-only, one exportable result set.
-- Export ALL rows as CSV or JSON. Only catalog metadata, never customer rows.
-- Customize this sensitive-table heuristic for your application.
WITH policy_expressions AS (
  -- Keep USING and WITH CHECK separate so each expression is checked independently.
  SELECT p.schemaname, p.tablename, p.policyname, c.relrowsecurity, e.expression
  FROM pg_catalog.pg_policies p
  JOIN pg_catalog.pg_namespace n ON n.nspname = p.schemaname
  JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = p.tablename
  CROSS JOIN LATERAL (VALUES (p.qual), (p.with_check)) e(expression)
  WHERE p.schemaname = 'public' AND e.expression IS NOT NULL
), realtime_policies AS (
  SELECT * FROM pg_catalog.pg_policies
  WHERE schemaname = 'realtime' AND tablename = 'messages'
), findings AS (
  SELECT 'rls_disabled'::text AS rule, n.nspname::text AS schema_name,
         c.relname::text AS object_name, ''::text AS policy_name,
         -- Tables that belong to an extension (pg_depend deptype 'e') cannot be altered by the
         -- project owner on Supabase, so flag the extension instead of suggesting ENABLE RLS.
         coalesce('owned by extension ' || ext.extname, '')::text AS basis
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  LEFT JOIN LATERAL (
    SELECT e.extname
    FROM pg_catalog.pg_depend d
    JOIN pg_catalog.pg_extension e ON e.oid = d.refobjid
    WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass
      AND d.objid = c.oid AND d.objsubid = 0
      AND d.refclassid = 'pg_catalog.pg_extension'::pg_catalog.regclass
      AND d.deptype = 'e'
    ORDER BY e.extname
    LIMIT 1
  ) ext ON true
  WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND NOT c.relrowsecurity
  UNION ALL
  SELECT 'policy_true', schemaname::text, tablename::text, policyname::text, ''::text
  FROM pg_catalog.pg_policies
  WHERE schemaname = 'public' AND (
    regexp_replace(coalesce(qual, ''), '[()[:space:]]', '', 'g') = 'true'
    OR regexp_replace(coalesce(with_check, ''), '[()[:space:]]', '', 'g') = 'true')
  UNION ALL
  SELECT 'sensitive_anon_policy', p.schemaname::text, p.tablename::text, p.policyname::text,
         CASE
           WHEN pg_catalog.obj_description(c.oid, 'pg_class') ~* '\mpii\M'
             THEN 'table comment tag ''pii'''
           ELSE 'table name matches pattern '''
             || substring(lower(p.tablename) FROM '(user|profile|order|payment|invoice|customer|patient|secret|token|document)')
             || ''''
         END
  FROM pg_catalog.pg_policies p
  JOIN pg_catalog.pg_namespace n ON n.nspname = p.schemaname
  JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = p.tablename
  WHERE p.schemaname = 'public'
    AND p.roles && ARRAY['anon', 'public']::name[]
    AND (
      p.tablename ~* '(user|profile|order|payment|invoice|customer|patient|secret|token|document)'
      OR pg_catalog.obj_description(c.oid, 'pg_class') ~* '\mpii\M'
    )
  UNION ALL
  SELECT 'definer_search_path', n.nspname::text,
         p.proname || '(' || pg_catalog.pg_get_function_identity_arguments(p.oid) || ')', '', ''::text
  FROM pg_catalog.pg_proc p
  JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname = 'public' AND p.prosecdef AND p.prokind = 'f'
    AND NOT EXISTS (SELECT 1 FROM unnest(p.proconfig) cfg WHERE cfg LIKE 'search_path=%')
  UNION ALL
  -- Definer functions the anon role can EXECUTE via /rest/v1/rpc (trigger functions excluded).
  SELECT 'definer_anon_exec', n.nspname::text,
         p.proname || '(' || pg_catalog.pg_get_function_identity_arguments(p.oid) || ')', '', ''::text
  FROM pg_catalog.pg_proc p
  JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname = 'public' AND p.prosecdef AND p.prokind = 'f'
    AND p.prorettype <> 'pg_catalog.trigger'::pg_catalog.regtype
    AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = 'anon')
    AND pg_catalog.has_function_privilege('anon', p.oid, 'EXECUTE')
  UNION ALL
  SELECT 'view_not_invoker', n.nspname::text, c.relname::text, '', ''::text
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public' AND c.relkind = 'v'
    AND NOT EXISTS (SELECT 1 FROM unnest(c.reloptions) opt
                    WHERE opt IN ('security_invoker=true', 'security_invoker=on', 'security_invoker=1'))
  UNION ALL
  SELECT 'public_bucket', 'storage', name, '', ''::text FROM storage.buckets WHERE public = true
  UNION ALL
  SELECT 'public_extension', n.nspname::text, e.extname::text, '', ''::text
  FROM pg_catalog.pg_extension e
  JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace
  WHERE n.nspname = 'public'
  UNION ALL
  SELECT DISTINCT 'policy_user_metadata', schemaname::text, tablename::text, policyname::text, ''::text
  FROM policy_expressions
  -- Allow deparsed casts, parentheses and SELECT aliases between the JWT and its key.
  -- Do not confuse a separate user_metadata literal with a key read from the JWT.
  WHERE expression ~* $re$\m(auth[.]jwt[[:space:]]*\([[:space:]]*\)|(?:pg_catalog[.])?current_setting[[:space:]]*\([[:space:]]*'request[.]jwt[.]claims'[^)]*\))([[:space:]()]|::[[:space:]]*(jsonb?|text)|AS[[:space:]]+[[:alnum:]_]+)*(->>?|#>>?)[[:space:]]*'(user_metadata|\{user_metadata(,[^']*)?\})'$re$
  UNION ALL
  SELECT DISTINCT 'policy_auth_per_row', schemaname::text, tablename::text, policyname::text, ''::text
  FROM policy_expressions
  WHERE relrowsecurity
    -- Ignore strings, then remove each directly SELECT-wrapped call's prefix.
    -- Check what remains: one wrapped call must not hide another unwrapped call.
    AND regexp_replace(
          regexp_replace(expression, $re$'(?:[^']|'')*'$re$, '', 'g'),
          $re$\([[:space:]]*SELECT[[:space:]]+\(*[[:space:]]*(auth[.](uid|jwt|role)|(?:pg_catalog[.])?current_setting)[[:space:]]*\($re$,
          '', 'gi'
        ) ~* $re$\m(auth[.](uid|jwt|role)|(?:pg_catalog[.])?current_setting)[[:space:]]*\($re$
  UNION ALL
  SELECT 'auth_users_exposed', n.nspname::text, c.relname::text, '', ''::text
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public' AND c.relkind IN ('v', 'm')
    AND (c.relkind = 'm' OR NOT EXISTS (
      SELECT 1 FROM unnest(c.reloptions) opt
      WHERE opt IN ('security_invoker=true', 'security_invoker=on', 'security_invoker=1')
    ))
    AND EXISTS (
      SELECT 1 FROM pg_catalog.pg_roles r
      WHERE r.rolname IN ('anon', 'authenticated')
        AND pg_catalog.has_table_privilege(r.oid, c.oid, 'SELECT')
    )
    AND EXISTS (
      -- Resolve auth.users through catalogs: no failing regclass cast if auth is absent.
      -- EXISTS also avoids duplicate findings for dependencies on multiple columns.
      SELECT 1
      FROM pg_catalog.pg_rewrite rw
      JOIN pg_catalog.pg_depend d
        ON d.classid = 'pg_catalog.pg_rewrite'::pg_catalog.regclass AND d.objid = rw.oid
      JOIN pg_catalog.pg_class base
        ON d.refclassid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.refobjid = base.oid
      JOIN pg_catalog.pg_namespace bn ON bn.oid = base.relnamespace
      WHERE rw.ev_class = c.oid AND bn.nspname = 'auth' AND base.relname = 'users'
    )
  UNION ALL
  SELECT 'matview_api_exposed', n.nspname::text, c.relname::text, '', ''::text
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public' AND c.relkind IN ('m', 'f')
    AND EXISTS (
      SELECT 1 FROM pg_catalog.pg_roles r
      WHERE r.rolname IN ('anon', 'authenticated')
        AND pg_catalog.has_table_privilege(r.oid, c.oid, 'SELECT')
    )
  UNION ALL
  SELECT DISTINCT 'public_bucket_listable', 'storage', b.name, p.policyname::text, ''::text
  FROM storage.buckets b
  JOIN pg_catalog.pg_policies p
    ON p.schemaname = 'storage'
   AND p.tablename = 'objects'
   AND p.cmd IN ('SELECT', 'ALL')
   AND p.roles && ARRAY['anon', 'public']::name[]
   AND (
     position('''' || b.id || '''' in coalesce(p.qual, '')) > 0
     OR regexp_replace(coalesce(p.qual, ''), '[()[:space:]]', '', 'g') = 'true'
   )
  WHERE b.public = true
  UNION ALL
  SELECT DISTINCT 'policy_any_authenticated', schemaname::text, tablename::text, policyname::text, ''::text
  FROM policy_expressions
  WHERE lower(
          regexp_replace(
            regexp_replace(
              regexp_replace(
                regexp_replace(expression, '::[[:space:]]*text\M', '', 'gi'),
                '\mSELECT[[:space:]]+',
                '',
                'gi'
              ),
              '[[:space:]]+AS[[:space:]]+[[:alnum:]_]+\M',
              '',
              'gi'
            ),
            '[()[:space:]]',
            '',
            'g'
          )
        -- Parentheses are stripped above, so auth.role() becomes auth.role here.
        ) IN ('auth.role=''authenticated''', 'auth.uidisnotnull')
  UNION ALL
  SELECT DISTINCT 'policy_true_writable', p.schemaname::text, p.tablename::text, p.policyname::text, ''::text
  FROM pg_catalog.pg_policies p
  JOIN pg_catalog.pg_namespace n ON n.nspname = p.schemaname
  JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = p.tablename
  WHERE p.schemaname = 'public'
    AND p.permissive = 'PERMISSIVE'
    AND p.cmd IN ('UPDATE', 'DELETE', 'ALL')
    AND regexp_replace(coalesce(p.qual, ''), '[()[:space:]]', '', 'g') = 'true'
    AND p.roles && ARRAY['anon', 'authenticated', 'public']::name[]
    AND EXISTS (
      SELECT 1 FROM pg_catalog.pg_roles r
      WHERE r.rolname IN ('anon', 'authenticated')
        AND (
          pg_catalog.has_table_privilege(r.oid, c.oid, 'UPDATE')
          OR pg_catalog.has_table_privilege(r.oid, c.oid, 'DELETE')
        )
    )
  UNION ALL
  SELECT 'secret_column_exposed', n.nspname::text, c.relname::text, '', a.attname::text
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid
  WHERE n.nspname = 'public'
    AND c.relkind IN ('r', 'p')
    AND a.attnum > 0
    AND NOT a.attisdropped
    AND a.attname ~* '(^|_)(api_key|apikey|secret|client_secret|access_token|refresh_token|private_key|password)$'
    AND EXISTS (
      SELECT 1 FROM pg_catalog.pg_roles r
      WHERE r.rolname IN ('anon', 'authenticated')
        AND (
          pg_catalog.has_table_privilege(r.oid, c.oid, 'SELECT')
          OR pg_catalog.has_column_privilege(r.oid, c.oid, a.attnum, 'SELECT')
        )
    )
  UNION ALL
  SELECT 'definer_trusts_id_arg', n.nspname::text,
         p.proname || '(' || pg_catalog.pg_get_function_identity_arguments(p.oid) || ')', '',
         args.basis
  FROM pg_catalog.pg_proc p
  JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
  CROSS JOIN LATERAL (
    SELECT string_agg(arg.argname, ', ' ORDER BY arg.idx) AS basis
    FROM unnest(coalesce(p.proargnames, ARRAY[]::text[])) WITH ORDINALITY AS arg(argname, idx)
    WHERE (p.proargmodes IS NULL OR p.proargmodes[arg.idx] IN ('i', 'b', 'v'))
      AND arg.argname ~* '(_id$|^uid$|^user$|^org$|^tenant$)'
  ) args
  WHERE n.nspname = 'public' AND p.prosecdef AND p.prokind = 'f'
    AND p.prorettype <> 'pg_catalog.trigger'::pg_catalog.regtype
    AND args.basis IS NOT NULL
    AND p.prosrc !~* '\mauth[[:space:]]*\.[[:space:]]*(uid|jwt)[[:space:]]*\([[:space:]]*\)'
    AND EXISTS (
      SELECT 1 FROM pg_catalog.pg_roles r
      WHERE r.rolname IN ('anon', 'authenticated')
        AND pg_catalog.has_function_privilege(r.oid, p.oid, 'EXECUTE')
    )
  UNION ALL
  SELECT 'realtime_messages_no_policy', n.nspname::text, c.relname::text, '',
         'no policy on realtime.messages'
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'realtime' AND c.relname = 'messages'
    AND c.relkind IN ('r', 'p') AND c.relrowsecurity
    AND NOT EXISTS (
      SELECT 1 FROM realtime_policies p
      WHERE p.roles && ARRAY['authenticated', 'public']::name[]
    )
  UNION ALL
  SELECT 'realtime_messages_policy_true', schemaname::text, tablename::text, policyname::text,
         policyname::text || ' (' || cmd || ')'
  FROM realtime_policies
  WHERE roles && ARRAY['anon', 'authenticated', 'public']::name[]
    AND (
      regexp_replace(coalesce(qual, ''), '[()[:space:]]', '', 'g') = 'true'
      OR regexp_replace(coalesce(with_check, ''), '[()[:space:]]', '', 'g') = 'true'
    )
  UNION ALL
  SELECT 'mfa_table_without_aal2', n.nspname::text, c.relname::text, '',
         CASE
           WHEN pg_catalog.obj_description(c.oid, 'pg_class') ~* '\mmfa\M'
             THEN 'table comment tag ''mfa'''
           WHEN c.relname ~* '^mfa_'
             THEN 'table name matches pattern ''mfa_*'''
           ELSE 'table name matches pattern ''*_mfa'''
         END
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
    AND (c.relname ~* '(^mfa_|_mfa$)'
         OR pg_catalog.obj_description(c.oid, 'pg_class') ~* '\mmfa\M')
    AND NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_policies p
      CROSS JOIN LATERAL (VALUES (p.qual), (p.with_check)) e(expression)
      WHERE p.schemaname = n.nspname AND p.tablename = c.relname
        AND p.permissive = 'RESTRICTIVE'
        AND e.expression ~* '\mauth[[:space:]]*\.[[:space:]]*jwt[[:space:]]*\([[:space:]]*\)'
        AND e.expression ~* '\maal2\M'
    )
  UNION ALL
  SELECT 'column_update_escalation', p.schemaname::text, p.tablename::text, p.policyname::text,
         cols.basis
  FROM pg_catalog.pg_policies p
  JOIN pg_catalog.pg_namespace n ON n.nspname = p.schemaname
  JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = p.tablename
  CROSS JOIN LATERAL (
    SELECT string_agg(a.attname::text, ', ' ORDER BY a.attname) AS basis
    FROM pg_catalog.pg_attribute a
    WHERE a.attrelid = c.oid
      AND a.attnum > 0
      AND NOT a.attisdropped
      AND a.attname ~* '^(role|is_admin|plan|tier|credits|balance|subscription_status|org_id)$'
      AND coalesce(p.with_check, '') !~* ('\m' || a.attname || '\M')
      AND EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles r
        WHERE r.rolname IN ('anon', 'authenticated')
          AND p.roles && ARRAY[r.rolname, 'public'::name]
          AND (
            pg_catalog.has_table_privilege(r.oid, c.oid, 'UPDATE')
            OR pg_catalog.has_column_privilege(r.oid, c.oid, a.attnum, 'UPDATE')
          )
      )
  ) cols
  WHERE p.schemaname = 'public'
    AND c.relkind IN ('r', 'p')
    AND p.permissive = 'PERMISSIVE'
    AND p.cmd IN ('UPDATE', 'ALL')
    AND p.roles && ARRAY['anon', 'authenticated', 'public']::name[]
    AND cols.basis IS NOT NULL
)
SELECT rule, schema_name, object_name, policy_name, basis FROM findings
ORDER BY rule, schema_name, object_name, policy_name, basis;
