from typing import Dict, List, Set

from sql_query_tagger.engines.base import EngineProfile


class PostgreSQLProfile(EngineProfile):
    """RDS PostgreSQL engine profile."""

    name = "postgresql"
    dialect_name = "postgres"
    supported_versions = ["11", "12", "13", "14", "15", "16", "17"]

    injection_patterns: Dict[str, List[str]] = {
        'union_based': [
            r'\bunion\s+select\b',
            r'\bunion\s+all\s+select\b',
            r'\bunion\s+distinct\s+select\b',
        ],
        'boolean_based': [
            r"\bor\s+1\s*=\s*1\b",
            r"\band\s+1\s*=\s*1\b",
            r"\bor\s+'1'\s*=\s*'1'\b",
            r"\band\s+'1'\s*=\s*'1'\b",
            r'\bor\s+true\b',
            r'\band\s+false\b',
            r"\bor\s+'t'\s*=\s*'t'\b",
            r"\band\s+'f'\s*=\s*'f'\b",
        ],
        'time_based': [
            r'\bpg_sleep\s*\(',
            r'\bselect\s+pg_sleep\s*\(',
            r'\bperform\s+pg_sleep\s*\(',
            r'\bselect\s+now\s*\(\s*\)\s*-\s*now\s*\(\s*\)',
        ],
        'postgres_functions': [
            r'\bcurrent_user\b',
            r'\bsession_user\b',
            r'\bversion\s*\(\s*\)',
            r'\binet_server_addr\s*\(\s*\)',
            r'\binet_server_port\s*\(\s*\)',
            r'\bpg_read_file\s*\(',
            r'\bpg_ls_dir\s*\(',
            r'\bpg_stat_file\s*\(',
            r'\blo_import\s*\(',
            r'\blo_export\s*\(',
            r'\bcopy\s+.*\bfrom\s+program\b',
            r'\bcopy\s+.*\bto\s+program\b',
        ],
        'postgres_catalog_access': [
            r'\bpg_catalog\.',
            r'\binformation_schema\.',
            r'\bpg_user\b',
            r'\bpg_shadow\b',
            r'\bpg_roles\b',
            r'\bpg_authid\b',
        ],
        'postgres_extensions': [
            r'\bdblink\s*\(',
            r'\bdblink_exec\s*\(',
            r'\bplpython\w*\b',
            r'\bplperl\w*\b',
        ],
        'postgres_dollar_quoting': [
            r'\$\w*\$.*\$\w*\$',
        ],
    }

    risk_weights = {
        'union_based': 0.8,
        'boolean_based': 0.6,
        'time_based': 0.9,
        'postgres_functions': 0.8,
        'postgres_catalog_access': 0.7,
        'postgres_extensions': 0.9,
        'postgres_dollar_quoting': 0.6,
        'stacked_queries': 0.9,
        'destructive_ddl': 0.9,
        'generic_injection': 0.6,
        'engine_specific_threat': 0.8,
    }

    dangerous_functions: Set[str] = {
        'pg_read_file', 'pg_ls_dir', 'pg_stat_file', 'lo_import', 'lo_export',
        'pg_terminate_backend', 'pg_cancel_backend', 'dblink', 'dblink_exec',
    }

    sensitive_catalogs: Set[str] = {
        'pg_user', 'pg_shadow', 'pg_authid', 'pg_roles', 'pg_group',
        'pg_database', 'pg_tablespace', 'pg_class', 'pg_attribute',
    }

    utility_commands = {
        'vacuum': 'UTILITY', 'analyze': 'UTILITY', 'cluster': 'UTILITY',
        'reindex': 'UTILITY', 'explain': 'UTILITY', 'prepare': 'UTILITY',
        'execute': 'UTILITY', 'deallocate': 'UTILITY', 'discard': 'UTILITY',
        'set': 'UTILITY', 'show': 'UTILITY', 'copy': 'UTILITY',
        'listen': 'UTILITY', 'notify': 'UTILITY', 'truncate': 'DDL',
    }
    admin_commands = {'checkpoint': 'ADMIN', 'alter system': 'ADMIN'}
    procedural_commands = {'do': 'PROCEDURAL', 'call': 'PROCEDURAL'}
    tcl_commands = {
        'begin': 'TCL', 'start transaction': 'TCL', 'commit': 'TCL',
        'rollback': 'TCL', 'savepoint': 'TCL', 'end': 'TCL',
    }
    dcl_commands = {'grant': 'DCL', 'revoke': 'DCL', 'reassign owned': 'DCL', 'drop owned': 'DCL'}
