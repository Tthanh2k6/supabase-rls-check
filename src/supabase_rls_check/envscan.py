"""Local, read-only scanner for secrets in public environment variables and client source code."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
from typing import Any

from .probe import jwt_role
from .rules import JWT, RULES, finding

MAX_FILE_BYTES = 2 * 1024 * 1024

SKIP_DIRS: frozenset[str] = frozenset(
    {
        'node_modules',
        '.git',
        '.venv',
        'venv',
        'dist',
        'build',
        '.next',
        '.expo',
        '.gradle',
        '.turbo',
        'coverage',
        'web-build',
    }
)
SKIP_REL_DIRS: tuple[str, ...] = (
    'ios/Pods',
    'ios/build',
    'android/build',
    'android/app/build',
)

SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    {'.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.vue', '.svelte'}
)

BUNDLE_SKIP_DIRS: frozenset[str] = frozenset(
    {
        'node_modules',
        '.git',
        '.venv',
        'venv',
        '__pycache__',
        '.pytest_cache',
        '.gradle',
        '.turbo',
        'coverage',
    }
)

BUNDLE_EXTENSIONS: frozenset[str] = frozenset(
    {'.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.html', '.htm', '.vue', '.svelte'}
)

PUBLIC_PREFIXES: tuple[str, ...] = (
    'EXPO_PUBLIC_',
    'NEXT_PUBLIC_',
    'VITE_',
    'REACT_APP_',
    'PUBLIC_',
    'NUXT_PUBLIC_',
)

SECRET_VALUE_PREFIXES: tuple[str, ...] = (
    'sk_live_',
    'rk_live_',
    'sk-proj-',
    'sk-ant-',
)

SECRET_NAME_TOKENS: tuple[str, ...] = (
    'SERVICE_ROLE',
    'SECRET',
    'PRIVATE_KEY',
)

SERVER_PATH_PREFIXES: tuple[str, ...] = (
    'supabase/functions/',
    'server/',
    'api/',
    'scripts/',
    'backend/',
)

AGENT_CONFIG_SUFFIXES: tuple[str, ...] = (
    '.claude/settings.json',
    '.claude/settings.local.json',
    '.cursor/mcp.json',
    '.mcp.json',
    '.vscode/mcp.json',
)

ENV_LINE_RE = re.compile(r'^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$')
PUBLIC_VAR_IN_CODE_RE = re.compile(
    r'''["']?\b((?:EXPO_PUBLIC_|NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_|NUXT_PUBLIC_)[A-Za-z0-9_]*)\b["']?\s*[:=]\s*["'`]([^"'`\r\n]+)["'`]'''
)
SB_SECRET_RE = re.compile(r'\bsb_secret_[A-Za-z0-9_-]+')
POSTGRES_URL_RE = re.compile(r'\bpostgres(?:ql)?://[^:/@\s"\'`<>]+:([^@\s"\'`<>]+)@[^\s"\'`<>);,]+', re.IGNORECASE)
# Optional closing quote after the name so JSON-style keys ("supabaseKey": "...") are inferred too.
CLIENT_VAR_ASSIGN_RE = re.compile(r'\b([A-Za-z_$][A-Za-z0-9_$]*)["\']?\s*[:=]\s*["\'`]')
POSTGRES_REASON = 'Postgres connection string'
# Passwords that are really placeholders or env references, not literal credentials.
PLACEHOLDER_PASSWORD_RE = re.compile(r'^(?:\$|\{|<|%|\[|\*+$)')


def mask_secret(value: str) -> str:
    """Mask a secret value as first 6 chars + … + last 4, never returning the full value."""
    raw = value.strip()
    if len(raw) >= 20 and '…' not in raw:
        return f'{raw[:6]}…{raw[-4:]}'
    if len(raw) >= 7 and '…' not in raw:
        # Short values: 6 + 4 visible characters could reveal most or all of the value.
        return f'{raw[:2]}…{raw[-2:]}'
    if len(raw) > 2 and '…' not in raw:
        return f'{raw[:1]}…{raw[-1:]}'
    return '…'


def _is_env_file(name: str) -> bool:
    return name == '.env' or name.startswith('.env.')


def _is_config_file(name: str) -> bool:
    return name in ('app.json', 'eas.json') or name.startswith('app.config.')


def _is_source_file(name: str) -> bool:
    return Path(name).suffix.lower() in SOURCE_EXTENSIONS


def _is_agent_config_file(rel_posix_path: str) -> bool:
    # Drop only a literal leading './'; str.lstrip('./') would also eat the dot in '.claude/'.
    norm = rel_posix_path[2:] if rel_posix_path.startswith('./') else rel_posix_path
    return any(norm == suffix or norm.endswith('/' + suffix) for suffix in AGENT_CONFIG_SUFFIXES)


def _is_client_path(rel_posix_path: str) -> bool:
    norm = rel_posix_path.lstrip('./')
    return not norm.startswith(SERVER_PATH_PREFIXES)


def _parse_env_rhs(rhs: str) -> str:
    rhs = rhs.strip()
    if not rhs:
        return ''
    if len(rhs) >= 2 and rhs[0] == rhs[-1] and rhs[0] in ('"', "'", '`'):
        return rhs[1:-1]
    if rhs[0] in ('"', "'", '`'):
        quote_char = rhs[0]
        end = rhs.find(quote_char, 1)
        if end != -1:
            return rhs[1:end]
        return rhs[1:].strip()
    return re.sub(r'\s+#.*$', '', rhs).strip()


def _is_service_role_value(value: str) -> bool:
    if value.startswith('sb_secret_'):
        return True
    if jwt_role(value) == 'service_role':
        return True
    return any(jwt_role(m.group()) == 'service_role' for m in JWT.finditer(value))


def _classify_public_var(var_name: str, value: str) -> tuple[str, str] | None:
    """Return (rule_id, reason) if a public-prefixed variable exposes a secret."""
    if not var_name.startswith(PUBLIC_PREFIXES) or not value:
        return None
    if _is_service_role_value(value):
        reason = 'sb_secret_ key' if value.startswith('sb_secret_') else 'service_role JWT'
        return ('public_env_service_role', reason)
    if value.startswith(SECRET_VALUE_PREFIXES):
        return ('public_env_secret_key', 'secret key prefix')
    upper_name = var_name.upper()
    if any(token in upper_name for token in SECRET_NAME_TOKENS):
        return ('public_env_secret_key', 'name suggests a secret')
    return None


def _build_env_finding(
    rule: str,
    rel_path: str,
    line_no: int,
    variable: str,
    raw_value: str,
    reason: str = '',
) -> dict[str, Any]:
    masked = mask_secret(raw_value)
    if variable and reason == 'name suggests a secret':
        detail = f'{variable} = {masked} (name suggests a secret)'
    elif variable:
        detail = f'{variable} = {masked}'
    else:
        detail = masked
    return finding(
        rule,
        schema_name='',
        object_name=f'{rel_path}:{line_no}',
        policy_name=detail,
        file=rel_path,
        line=line_no,
        variable=variable,
        masked_value=masked,
        reason=reason or None,
    )


def _walk_json_strings(node: Any, prefix: str = '') -> list[tuple[str, str]]:
    """Collect (json_key_path, string_value) pairs from parsed JSON data."""
    items: list[tuple[str, str]] = []
    if isinstance(node, dict):
        for k, v in node.items():
            key_str = str(k)
            child_prefix = f'{prefix}.{key_str}' if prefix else key_str
            items.extend(_walk_json_strings(v, child_prefix))
    elif isinstance(node, list):
        for idx, v in enumerate(node):
            child_prefix = f'{prefix}[{idx}]' if prefix else f'[{idx}]'
            items.extend(_walk_json_strings(v, child_prefix))
    elif isinstance(node, str):
        items.append((prefix, node))
    return items


def _extract_agent_secrets(text_value: str) -> list[tuple[str, str]]:
    """Return (secret_token, reason) pairs found in an agent config string or line."""
    matches: list[tuple[str, str]] = []
    seen: set[str] = set()
    for jwt_match in JWT.finditer(text_value):
        tok = jwt_match.group()
        if tok not in seen and jwt_role(tok) == 'service_role':
            seen.add(tok)
            matches.append((tok, 'service_role JWT'))
    for sb_match in SB_SECRET_RE.finditer(text_value):
        tok = sb_match.group()
        if tok not in seen:
            seen.add(tok)
            matches.append((tok, 'sb_secret_ key'))
    for pg_match in POSTGRES_URL_RE.finditer(text_value):
        tok = pg_match.group()
        pw = pg_match.group(1)
        if PLACEHOLDER_PASSWORD_RE.match(pw):
            continue
        if tok not in seen:
            seen.add(tok)
            secret_val = pw if pw in mask_secret(tok) else tok
            matches.append((secret_val, POSTGRES_REASON))
    return matches


def _find_token_line(lines: list[str], token: str) -> int:
    for line_no, line in enumerate(lines, start=1):
        if token in line:
            return line_no
    return 1


def _scan_agent_config(rel_path: str, text: str) -> list[dict[str, Any]]:
    """Parse an agent/MCP JSON config file (falling back to text search on invalid JSON)."""
    lines = text.splitlines()
    results: list[dict[str, Any]] = []
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        for line_no, line in enumerate(lines, start=1):
            for tok, reason in _extract_agent_secrets(line):
                results.append(
                    _build_env_finding('agent_config_secret', rel_path, line_no, '', tok, reason)
                )
        return results

    for key_path, str_val in _walk_json_strings(parsed):
        for tok, reason in _extract_agent_secrets(str_val):
            line_no = _find_token_line(lines, tok)
            results.append(
                _build_env_finding('agent_config_secret', rel_path, line_no, key_path, tok, reason)
            )
    return results


def scan_env(path: str | Path) -> dict[str, Any]:
    """Walk a local project directory and scan public env variables and client files for secrets."""
    root = Path(path)
    if not root.exists() or not root.is_dir():
        raise ValueError('Provide an existing local project directory path.')

    findings: list[dict[str, Any]] = []
    for dirpath, dirs, files in os.walk(root, topdown=True, followlinks=False):
        kept_dirs: list[str] = []
        for d in sorted(dirs):
            if d in SKIP_DIRS:
                continue
            rel_dir = (Path(dirpath) / d).relative_to(root).as_posix()
            if any(rel_dir == skip or rel_dir.endswith('/' + skip) for skip in SKIP_REL_DIRS):
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs

        for filename in sorted(files):
            file_path = Path(dirpath) / filename
            rel_path = file_path.relative_to(root).as_posix()
            is_agent_cfg = _is_agent_config_file(rel_path)
            is_env = _is_env_file(filename)
            is_cfg = _is_config_file(filename)
            is_src = _is_source_file(filename)
            # Client-bundled files: React Native / Expo JS and TS sources (src/, app/, components/ ...)
            # and app.json / app.config.* / eas.json, which Expo embeds or reads at build time.
            is_client_file = (is_src or is_cfg) and not is_env and _is_client_path(rel_path)
            if not (is_agent_cfg or is_env or is_cfg or is_src):
                continue

            try:
                if file_path.is_symlink() or file_path.stat().st_size > MAX_FILE_BYTES:
                    continue
                raw = file_path.read_bytes()
            except OSError:
                continue

            if len(raw) > MAX_FILE_BYTES or b'\x00' in raw:
                continue

            text = raw.decode('utf-8', errors='replace')
            del raw

            if is_agent_cfg:
                findings.extend(_scan_agent_config(rel_path, text))
                continue

            for line_no, line in enumerate(text.splitlines(), start=1):
                matched_tokens_on_line: set[str] = set()

                if is_env:
                    stripped = line.strip()
                    if not stripped or stripped.startswith('#'):
                        continue
                    env_match = ENV_LINE_RE.match(line)
                    if env_match:
                        var_name, rhs = env_match.group(1), env_match.group(2)
                        val = _parse_env_rhs(rhs)
                        classified = _classify_public_var(var_name, val)
                        if classified is not None:
                            rule_id, reason = classified
                            findings.append(
                                _build_env_finding(rule_id, rel_path, line_no, var_name, val, reason)
                            )
                            matched_tokens_on_line.add(val)
                else:
                    for var_match in PUBLIC_VAR_IN_CODE_RE.finditer(line):
                        var_name, val = var_match.group(1), var_match.group(2).strip()
                        classified = _classify_public_var(var_name, val)
                        if classified is not None:
                            rule_id, reason = classified
                            findings.append(
                                _build_env_finding(rule_id, rel_path, line_no, var_name, val, reason)
                            )
                            matched_tokens_on_line.add(val)

                if is_client_file:
                    var_match = CLIENT_VAR_ASSIGN_RE.search(line)
                    inferred_var = var_match.group(1) if var_match else ''
                    if inferred_var.startswith(PUBLIC_PREFIXES):
                        inferred_var = ''

                    # Same detectors as agent config scanning: service_role JWTs (anon/publishable
                    # keys are never matched), sb_secret_ keys and Postgres URLs with a password.
                    for tok, reason in _extract_agent_secrets(line):
                        if tok in matched_tokens_on_line:
                            continue
                        matched_tokens_on_line.add(tok)
                        rule_id = 'db_url_in_client_code' if reason == POSTGRES_REASON else 'service_role_in_client_code'
                        findings.append(
                            _build_env_finding(rule_id, rel_path, line_no, inferred_var, tok, reason)
                        )

    return {'findings': findings, 'notes': [], 'observations': []}


def _is_bundle_candidate(filename: str) -> bool:
    lower = filename.lower()
    if lower == '.env' or lower.startswith('.env.'):
        return True
    if _is_config_file(filename):
        return True
    return Path(lower).suffix in BUNDLE_EXTENSIONS


def _scan_bundle_file(file_path: Path, rel_path: str) -> list[dict[str, Any]]:
    """Scan a single frontend bundle, source, HTML, or .env.example file for leaked secrets."""
    bundle_max_bytes = 5 * 1024 * 1024
    try:
        if file_path.is_symlink() or file_path.stat().st_size > bundle_max_bytes:
            return []
        raw = file_path.read_bytes()
    except OSError:
        return []

    if len(raw) > bundle_max_bytes or b'\x00' in raw:
        return []

    text = raw.decode('utf-8', errors='replace')
    del raw

    filename = file_path.name
    is_env = _is_env_file(filename)
    file_findings: list[dict[str, Any]] = []

    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        if is_env and stripped.startswith('#'):
            continue

        matched_tokens_on_line: set[str] = set()
        env_var_name = ''
        if is_env:
            env_match = ENV_LINE_RE.match(line)
            if env_match:
                env_var_name = env_match.group(1)
                val = _parse_env_rhs(env_match.group(2))
                classified = _classify_public_var(env_var_name, val)
                if classified is not None:
                    rule_id, reason = classified
                    file_findings.append(
                        _build_env_finding(rule_id, rel_path, line_no, env_var_name, val, reason)
                    )
                    matched_tokens_on_line.add(val)

        for tok, reason in _extract_agent_secrets(line):
            if tok in matched_tokens_on_line:
                continue
            matched_tokens_on_line.add(tok)

            inferred_var = env_var_name
            if not inferred_var:
                pos = line.find(tok)
                prefix = line[:pos] if pos != -1 else line
                var_matches = list(CLIENT_VAR_ASSIGN_RE.finditer(prefix))
                if var_matches:
                    candidate_var = var_matches[-1].group(1)
                    if tok not in candidate_var:
                        inferred_var = candidate_var

            if reason == POSTGRES_REASON:
                rule_id = 'db_url_in_client_code'
            elif is_env and inferred_var.startswith(PUBLIC_PREFIXES):
                rule_id = 'public_env_service_role'
            else:
                rule_id = 'service_role_in_client_code'

            file_findings.append(
                _build_env_finding(rule_id, rel_path, line_no, inferred_var, tok, reason)
            )

    return file_findings


def scan_bundle(path: str | Path) -> dict[str, Any]:
    """Scan a local frontend build/source directory or single file (offline, read-only) for leaked secrets."""
    root = Path(path)
    if not root.exists():
        raise ValueError('Provide an existing local file or directory path.')

    if root.is_file():
        return {
            'findings': _scan_bundle_file(root, root.name),
            'notes': [],
            'observations': [],
        }

    if not root.is_dir():
        raise ValueError('Provide an existing local file or directory path.')

    findings: list[dict[str, Any]] = []
    for dirpath, dirs, files in os.walk(root, topdown=True, followlinks=False):
        kept_dirs: list[str] = []
        for d in sorted(dirs):
            if d in BUNDLE_SKIP_DIRS:
                continue
            rel_dir = (Path(dirpath) / d).relative_to(root).as_posix()
            if any(rel_dir == skip or rel_dir.endswith('/' + skip) for skip in SKIP_REL_DIRS):
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs

        for filename in sorted(files):
            if not _is_bundle_candidate(filename):
                continue
            file_path = Path(dirpath) / filename
            rel_path = file_path.relative_to(root).as_posix()
            findings.extend(_scan_bundle_file(file_path, rel_path))

    return {'findings': findings, 'notes': [], 'observations': []}


def format_envscan_table(result: dict[str, Any]) -> str:
    """Format scan-env findings as a concise plain-text table with masked values only."""
    findings = result.get('findings', [])
    if not findings:
        return (
            'Severity  Rule                         Location  Variable  Masked\n'
            '--------  ---------------------------  --------  --------  ------\n'
            'No public-env or client-code secret findings (local files only).'
        )

    rows: list[tuple[str, str, str, str, str]] = []
    for item in findings:
        rule_id = item['rule']
        severity = item.get('severity') or RULES[rule_id][0]
        location = f"{item.get('file', '')}:{item.get('line', '')}".strip(':') or item.get('object_name', '')
        variable = item.get('variable') or '-'
        masked = item.get('masked_value', '')
        if item.get('reason') == 'name suggests a secret':
            masked = f'{masked} (name suggests a secret)'
        rows.append((severity, rule_id, location, variable, masked))

    headers = ('Severity', 'Rule', 'Location', 'Variable', 'Masked')
    widths = [
        max(len(headers[i]), *(len(r[i]) for r in rows))
        for i in range(len(headers))
    ]
    header_line = '  '.join(headers[i].ljust(widths[i]) for i in range(len(headers))).rstrip()
    sep_line = '  '.join('-' * widths[i] for i in range(len(headers))).rstrip()
    body_lines = [
        '  '.join(r[i].ljust(widths[i]) for i in range(len(headers))).rstrip()
        for r in rows
    ]
    return '\n'.join([header_line, sep_line, *body_lines])
