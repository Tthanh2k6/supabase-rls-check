"""Unit tests for column_update_escalation, view_not_invoker static SQL checks, and scan-bundle."""
from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

import supabase_rls_check as audit
from supabase_rls_check import envscan, mcp_server


def _build_jwt(role: str) -> str:
    header = base64.urlsafe_b64encode(json.dumps({'alg': 'HS256', 'typ': 'JWT'}).encode()).decode().rstrip('=')
    payload = base64.urlsafe_b64encode(json.dumps({'role': role, 'iss': 'supabase'}).encode()).decode().rstrip('=')
    return f'{header}.{payload}.sig_vibe_test_1234'


def test_static_sql_column_update_escalation_detects_all_sensitive_columns():
    sql = """
    CREATE TABLE public.profiles (
        id uuid PRIMARY KEY,
        user_id uuid NOT NULL,
        display_name text,
        role text DEFAULT 'user',
        is_admin boolean DEFAULT false,
        plan text DEFAULT 'free',
        tier text DEFAULT 'basic',
        credits integer DEFAULT 0,
        balance numeric(10, 2) DEFAULT 0.00,
        subscription_status text DEFAULT 'inactive',
        org_id uuid
    );
    ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
    CREATE POLICY "users_update_own_profile" ON public.profiles
        FOR UPDATE TO authenticated
        USING ((SELECT auth.uid()) = user_id)
        WITH CHECK ((SELECT auth.uid()) = user_id);
    """
    result = audit.scan_sql(sql)
    escalations = [f for f in result['findings'] if f['rule'] == 'column_update_escalation']
    assert len(escalations) == 1
    item = escalations[0]
    assert item['schema_name'] == 'public'
    assert item['object_name'] == 'profiles'
    assert item['policy_name'] == 'users_update_own_profile'
    assert item['basis'] == 'balance, credits, is_admin, org_id, plan, role, subscription_status, tier'


@pytest.mark.parametrize('table_name', ['profiles', 'users', 'accounts', 'members'])
def test_static_sql_column_update_escalation_on_user_owned_tables_without_create_table(table_name):
    sql = f"""
    CREATE POLICY update_self ON public.{table_name}
        FOR UPDATE TO authenticated
        USING (auth.uid() = id);
    """
    result = audit.scan_sql(sql)
    escalations = [f for f in result['findings'] if f['rule'] == 'column_update_escalation']
    assert len(escalations) == 1
    assert escalations[0]['object_name'] == table_name
    assert escalations[0]['policy_name'] == 'update_self'
    for col in audit.SENSITIVE_UPDATE_COLUMNS:
        assert col in escalations[0]['basis']


def test_static_sql_column_update_escalation_remediated_by_revoke_and_column_grant():
    sql = """
    CREATE TABLE public.users (
        id uuid PRIMARY KEY,
        display_name text,
        role text DEFAULT 'user',
        is_admin boolean DEFAULT false,
        credits integer DEFAULT 0
    );
    ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
    REVOKE UPDATE ON public.users FROM PUBLIC, anon, authenticated;
    GRANT UPDATE (display_name) ON public.users TO authenticated;
    CREATE POLICY "users_update_display_name" ON public.users
        FOR UPDATE TO authenticated
        USING ((SELECT auth.uid()) = id)
        WITH CHECK ((SELECT auth.uid()) = id);
    """
    result = audit.scan_sql(sql)
    assert [f for f in result['findings'] if f['rule'] == 'column_update_escalation'] == []


def test_static_sql_column_update_escalation_remediated_by_column_revoke_or_with_check():
    sql = """
    CREATE TABLE public.accounts (
        id uuid PRIMARY KEY,
        user_id uuid NOT NULL,
        display_name text,
        role text DEFAULT 'member',
        balance numeric DEFAULT 0
    );
    ALTER TABLE public.accounts ENABLE ROW LEVEL SECURITY;
    REVOKE UPDATE (balance) ON public.accounts FROM authenticated, anon;
    CREATE POLICY accounts_update_guarded ON public.accounts
        FOR UPDATE TO authenticated
        USING ((SELECT auth.uid()) = user_id)
        WITH CHECK ((SELECT auth.uid()) = user_id AND role = 'member');

    -- Non-UPDATE policy (FOR SELECT) and RESTRICTIVE policy must not be flagged
    CREATE TABLE public.members (
        id uuid PRIMARY KEY,
        user_id uuid NOT NULL,
        role text DEFAULT 'member',
        org_id uuid
    );
    CREATE POLICY members_select ON public.members
        FOR SELECT TO authenticated
        USING ((SELECT auth.uid()) = user_id);
    CREATE POLICY members_restrictive ON public.members
        AS RESTRICTIVE FOR UPDATE TO authenticated
        USING ((SELECT auth.uid()) = user_id);
    """
    result = audit.scan_sql(sql)
    assert [f for f in result['findings'] if f['rule'] == 'column_update_escalation'] == []


def test_static_sql_view_not_invoker_detects_create_and_replace_views(tmp_path):
    sql = """
    -- Vulnerable views in public schema omitting security_invoker = true
    CREATE VIEW public.user_directory AS
        SELECT id, email FROM auth.users;

    CREATE OR REPLACE VIEW unqualified_summary AS
        SELECT id, display_name FROM public.profiles;

    CREATE VIEW public.explicit_false_view WITH (security_invoker = false) AS
        SELECT id FROM public.profiles;

    -- Safe views with security_invoker = true / on / 1 or altered afterwards
    CREATE VIEW public.safe_invoker_true WITH (security_invoker = true) AS
        SELECT id FROM public.profiles;

    CREATE OR REPLACE VIEW public.safe_invoker_on WITH (security_invoker = on) AS
        SELECT id FROM public.profiles;

    CREATE VIEW public.safe_invoker_one WITH (security_invoker = 1) AS
        SELECT id FROM public.profiles;

    CREATE VIEW public.altered_to_safe AS
        SELECT id FROM public.profiles;
    ALTER VIEW public.altered_to_safe SET (security_invoker = true);

    -- Materialized view and non-public view must not trigger view_not_invoker
    CREATE MATERIALIZED VIEW public.mat_summary AS
        SELECT id FROM public.profiles;

    CREATE VIEW private.internal_view AS
        SELECT id FROM public.profiles;
    """
    sql_file = tmp_path / 'migrations' / '001_views.sql'
    sql_file.parent.mkdir(parents=True)
    sql_file.write_text(sql, encoding='utf-8')

    for target in (sql, sql_file, sql_file.parent):
        result = audit.scan_sql(target)
        views = [f['object_name'] for f in result['findings'] if f['rule'] == 'view_not_invoker']
        assert views == ['user_directory', 'unqualified_summary', 'explicit_false_view']


@pytest.mark.parametrize('lang', ['en', 'vi'])
def test_column_update_escalation_explain_and_report(tmp_path, capsys, lang):
    assert audit.main(['explain', 'column_update_escalation', '--lang', lang]) == 0
    out = capsys.readouterr().out
    title, remedy = audit.RULES['column_update_escalation'][3:5] if lang == 'vi' else audit.RULES['column_update_escalation'][1:3]
    assert title in out
    assert remedy in out
    assert 'GRANT UPDATE' in out

    item = audit.finding('column_update_escalation', 'public', 'profiles', 'update_own_profile', 'is_admin, role')
    audit.report([{'findings': [item], 'notes': [], 'observations': []}], tmp_path, lang=lang)
    for name in ('report.md', 'report.html', 'fix.sql'):
        text = (tmp_path / name).read_text(encoding='utf-8')
        assert 'column_update_escalation' in text
        assert 'is_admin, role' in text


def test_scan_bundle_detects_service_role_jwt_sb_secret_and_postgres_url_across_all_targets(tmp_path, capsys):
    sr_jwt = _build_jwt('service_role')
    anon_jwt = _build_jwt('anon')
    sb_secret = 'sb_secret_live_vibe_compromised_9876543210'
    sb_pub = 'sb_publishable_safe_client_key_123456'
    db_pass = 'SuperSecretPgPass2026!'
    pg_url = f'postgresql://postgres:{db_pass}@db.xyzproject.supabase.co:5432/postgres'
    pg_url_short = f'postgres://admin:{db_pass}@aws-0-us-east-1.pooler.supabase.com:6543/postgres'

    # 1. Built JS bundle inside dist/ (which scan-env skips, but scan-bundle MUST scan)
    dist_js = tmp_path / 'dist' / 'assets' / 'index-9f8e7d.js'
    dist_js.parent.mkdir(parents=True)
    dist_js.write_text(
        f'const SUPABASE_KEY="{sr_jwt}",ANON="{anon_jwt}",PUB="{sb_pub}";\n',
        encoding='utf-8',
    )

    # 2. ES module .mjs in build/
    build_mjs = tmp_path / 'build' / 'chunk.mjs'
    build_mjs.parent.mkdir(parents=True)
    build_mjs.write_text(
        f'export const adminSecret = "{sb_secret}";\n',
        encoding='utf-8',
    )

    # 3. TypeScript .ts and .tsx source files
    ts_file = tmp_path / 'src' / 'lib' / 'db.ts'
    ts_file.parent.mkdir(parents=True)
    ts_file.write_text(
        f'export const DIRECT_DB_URL = "{pg_url}";\n'
        'export const SAFE_PLACEHOLDER = "postgresql://postgres:${DB_PASSWORD}@localhost:5432/postgres";\n',
        encoding='utf-8',
    )

    tsx_file = tmp_path / 'src' / 'components' / 'AdminPanel.tsx'
    tsx_file.parent.mkdir(parents=True)
    tsx_file.write_text(
        f'const client = createClient("https://xyz.supabase.co", "{sr_jwt}");\n',
        encoding='utf-8',
    )

    # 4. Static HTML file with inline script
    html_file = tmp_path / 'public' / 'index.html'
    html_file.parent.mkdir(parents=True)
    html_file.write_text(
        '<!doctype html><html><body><script>\n'
        f'window.__ENV__ = {{ secret: "{sb_secret}", db: "{pg_url_short}" }};\n'
        '</script></body></html>\n',
        encoding='utf-8',
    )

    # 5. .env.example with leaked credentials (both public and non-public var names)
    env_example = tmp_path / '.env.example'
    env_example.write_text(
        f'NEXT_PUBLIC_SUPABASE_ANON_KEY={anon_jwt}\n'
        f'SUPABASE_SERVICE_ROLE_KEY={sr_jwt}\n'
        f'DATABASE_URL={pg_url}\n',
        encoding='utf-8',
    )

    # Directory scan via Python API
    result = envscan.scan_bundle(tmp_path)
    assert len(result['findings']) == 8

    by_file = {}
    for f in result['findings']:
        by_file.setdefault(f['file'], []).append(f['rule'])

    assert by_file['dist/assets/index-9f8e7d.js'] == ['service_role_in_client_code']
    assert by_file['build/chunk.mjs'] == ['service_role_in_client_code']
    assert by_file['src/lib/db.ts'] == ['db_url_in_client_code']
    assert by_file['src/components/AdminPanel.tsx'] == ['service_role_in_client_code']
    assert sorted(by_file['public/index.html']) == ['db_url_in_client_code', 'service_role_in_client_code']
    assert sorted(by_file['.env.example']) == ['db_url_in_client_code', 'service_role_in_client_code']

    # Single-file scan mode
    single_res = envscan.scan_bundle(dist_js)
    assert len(single_res['findings']) == 1
    assert single_res['findings'][0]['file'] == 'index-9f8e7d.js'

    # CLI scan-bundle execution & output redaction check
    out_json = tmp_path / 'bundlescan.json'
    assert audit.main(['scan-bundle', str(tmp_path), '--out', str(out_json)]) == 0
    cli_stdout = capsys.readouterr().out
    saved_json = out_json.read_text(encoding='utf-8')

    # MCP scan_bundle helper execution & redaction check
    mcp_summary = mcp_server.scan_bundle(str(tmp_path))
    assert mcp_summary['total_findings'] == 8
    assert mcp_summary['counts']['Critical'] == 8
    assert mcp_server.scan_frontend_bundle(str(dist_js))['total_findings'] == 1

    # CRITICAL SECURITY INVARIANT: No raw secret or password may appear in any output
    for payload in (json.dumps(result), cli_stdout, saved_json, json.dumps(mcp_summary)):
        assert sr_jwt not in payload
        assert sb_secret not in payload
        assert db_pass not in payload
        assert pg_url not in payload
        assert pg_url_short not in payload
        assert anon_jwt not in payload


def test_scan_bundle_errors_on_missing_or_empty_path(tmp_path):
    missing = tmp_path / 'does_not_exist'
    with pytest.raises(ValueError):
        envscan.scan_bundle(missing)
    with pytest.raises(ValueError):
        mcp_server.scan_bundle('')
    with pytest.raises(ValueError):
        mcp_server.scan_bundle(str(missing))
    assert audit.main(['scan-bundle', str(missing)]) == 1
