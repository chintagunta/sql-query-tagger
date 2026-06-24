from typing import Dict, List, Set

from sql_query_tagger.engines.base import EngineProfile


class OracleProfile(EngineProfile):
    """RDS Oracle engine profile."""

    name = "oracle"
    dialect_name = "oracle"
    supported_versions = ["19c", "21c", "23ai"]

    injection_patterns: Dict[str, List[str]] = {
        'union_based': [
            r'\bunion\s+select\b',
            r'\bunion\s+all\s+select\b',
        ],
        'boolean_based': [
            r"\bor\s+1\s*=\s*1\b",
            r"\band\s+1\s*=\s*1\b",
        ],
        'time_based': [
            r'\bdbms_lock\.sleep\s*\(',
            r'\bdbms_session\.sleep\s*\(',
        ],
        'oracle_functions': [
            r'\butl_http\.',
            r'\butl_file\.',
            r'\butl_smtp\.',
            r'\bdbms_scheduler\.',
        ],
        'oracle_catalog_access': [
            r'\ball_tables\b',
            r'\ball_users\b',
            r'\bdba_users\b',
            r'\bdba_tables\b',
            r'\buser_tab_columns\b',
        ],
        'oracle_concat_injection': [
            r"'\s*\|\|\s*'",
        ],
    }

    risk_weights = {
        'union_based': 0.8,
        'boolean_based': 0.6,
        'time_based': 0.9,
        'oracle_functions': 0.9,
        'oracle_catalog_access': 0.7,
        'oracle_concat_injection': 0.5,
        'stacked_queries': 0.9,
        'destructive_ddl': 0.9,
        'generic_injection': 0.6,
        'engine_specific_threat': 0.8,
    }

    dangerous_functions: Set[str] = {'utl_http', 'utl_file', 'utl_smtp', 'dbms_scheduler', 'dbms_lob'}
    sensitive_catalogs: Set[str] = {'all_users', 'dba_users', 'all_tables', 'dba_tables'}

    utility_commands = {
        'explain plan': 'UTILITY', 'analyze': 'UTILITY', 'set': 'UTILITY',
    }
    admin_commands = {'alter system': 'ADMIN', 'shutdown': 'ADMIN'}
    procedural_commands = {'begin': 'PROCEDURAL', 'declare': 'PROCEDURAL', 'call': 'PROCEDURAL'}
    tcl_commands = {'commit': 'TCL', 'rollback': 'TCL', 'savepoint': 'TCL'}
    dcl_commands = {'grant': 'DCL', 'revoke': 'DCL'}
