from typing import Dict, List, Set

from sql_query_tagger.engines.base import EngineProfile


class MySQLProfile(EngineProfile):
    """RDS MySQL engine profile."""

    name = "mysql"
    dialect_name = "mysql"
    supported_versions = ["5.7", "8.0"]

    injection_patterns: Dict[str, List[str]] = {
        'union_based': [
            r'\bunion\s+select\b',
            r'\bunion\s+all\s+select\b',
        ],
        'boolean_based': [
            r"\bor\s+1\s*=\s*1\b",
            r"\band\s+1\s*=\s*1\b",
            r"\bor\s+'1'\s*=\s*'1'\b",
        ],
        'time_based': [
            r'\bsleep\s*\(',
            r'\bbenchmark\s*\(',
        ],
        'mysql_functions': [
            r'\bload_file\s*\(',
            r'\binto\s+outfile\b',
            r'\binto\s+dumpfile\b',
            r'\bcurrent_user\s*\(\s*\)',
            r'\b@@version\b',
        ],
        'mysql_catalog_access': [
            r'\binformation_schema\.',
            r'\bmysql\.user\b',
            r'\bmysql\.db\b',
            r'\bperformance_schema\.',
        ],
    }

    risk_weights = {
        'union_based': 0.8,
        'boolean_based': 0.6,
        'time_based': 0.9,
        'mysql_functions': 0.8,
        'mysql_catalog_access': 0.7,
        'stacked_queries': 0.9,
        'destructive_ddl': 0.9,
        'generic_injection': 0.6,
        'engine_specific_threat': 0.8,
    }

    dangerous_functions: Set[str] = {'load_file', 'sleep', 'benchmark'}
    sensitive_catalogs: Set[str] = {'mysql.user', 'mysql.db', 'mysql.proc'}

    utility_commands = {
        'explain': 'UTILITY', 'analyze table': 'UTILITY', 'optimize table': 'UTILITY',
        'show': 'UTILITY', 'set': 'UTILITY', 'truncate': 'DDL',
    }
    admin_commands = {'flush': 'ADMIN', 'kill': 'ADMIN'}
    procedural_commands = {'call': 'PROCEDURAL'}
    tcl_commands = {
        'begin': 'TCL', 'start transaction': 'TCL', 'commit': 'TCL',
        'rollback': 'TCL', 'savepoint': 'TCL',
    }
    dcl_commands = {'grant': 'DCL', 'revoke': 'DCL'}

    def version_overrides(self, version: str) -> dict:
        if version.startswith("8"):
            return {
                'injection_patterns': {
                    'mysql8_functions': [r'\bjson_table\s*\(', r'\bjson_overlaps\s*\('],
                },
                'risk_weights': {'mysql8_functions': 0.5},
            }
        return {}
