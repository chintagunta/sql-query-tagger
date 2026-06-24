from typing import Dict, List, Set

from sql_query_tagger.engines.base import EngineProfile


class SQLServerProfile(EngineProfile):
    """RDS SQL Server engine profile."""

    name = "sqlserver"
    dialect_name = "tsql"
    supported_versions = ["2017", "2019", "2022"]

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
            r'\bwaitfor\s+delay\b',
        ],
        'sqlserver_functions': [
            r'\bxp_cmdshell\b',
            r'\bsp_executesql\b',
            r'\bopenrowset\s*\(',
            r'\bopendatasource\s*\(',
            r'\bopenquery\s*\(',
        ],
        'sqlserver_catalog_access': [
            r'\bsys\.databases\b',
            r'\bsys\.tables\b',
            r'\bsys\.columns\b',
            r'\binformation_schema\.',
        ],
    }

    risk_weights = {
        'union_based': 0.8,
        'boolean_based': 0.6,
        'time_based': 0.9,
        'sqlserver_functions': 1.0,
        'sqlserver_catalog_access': 0.7,
        'stacked_queries': 0.9,
        'destructive_ddl': 0.9,
        'generic_injection': 0.6,
        'engine_specific_threat': 0.8,
    }

    dangerous_functions: Set[str] = {'xp_cmdshell', 'sp_executesql', 'openrowset', 'opendatasource'}
    sensitive_catalogs: Set[str] = {'sys.databases', 'sys.tables', 'sys.columns', 'sys.sysusers'}

    utility_commands = {'set': 'UTILITY', 'dbcc': 'UTILITY'}
    admin_commands = {'shutdown': 'ADMIN', 'kill': 'ADMIN'}
    procedural_commands = {'exec': 'PROCEDURAL', 'execute': 'PROCEDURAL'}
    tcl_commands = {
        'begin transaction': 'TCL', 'commit': 'TCL', 'rollback': 'TCL', 'save transaction': 'TCL',
    }
    dcl_commands = {'grant': 'DCL', 'revoke': 'DCL', 'deny': 'DCL'}
