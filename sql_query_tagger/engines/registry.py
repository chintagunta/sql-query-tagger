import logging
from typing import Type

from sql_query_tagger.engines.base import EngineProfile
from sql_query_tagger.engines.postgresql import PostgreSQLProfile
from sql_query_tagger.engines.aurora_postgresql import AuroraPostgreSQLProfile
from sql_query_tagger.engines.mysql import MySQLProfile
from sql_query_tagger.engines.aurora_mysql import AuroraMySQLProfile
from sql_query_tagger.engines.mariadb import MariaDBProfile
from sql_query_tagger.engines.oracle import OracleProfile
from sql_query_tagger.engines.sqlserver import SQLServerProfile
from sql_query_tagger.exceptions import UnsupportedEngineError

logger = logging.getLogger(__name__)

_ALIASES = {
    "postgres": "postgresql",
    "postgresql": "postgresql",
    "aurora-postgresql": "aurora-postgresql",
    "aurora postgresql": "aurora-postgresql",
    "mysql": "mysql",
    "aurora-mysql": "aurora-mysql",
    "aurora mysql": "aurora-mysql",
    "mariadb": "mariadb",
    "oracle": "oracle",
    "sqlserver": "sqlserver",
    "sql server": "sqlserver",
    "mssql": "sqlserver",
}

_PROFILES: dict = {
    "postgresql": PostgreSQLProfile,
    "aurora-postgresql": AuroraPostgreSQLProfile,
    "mysql": MySQLProfile,
    "aurora-mysql": AuroraMySQLProfile,
    "mariadb": MariaDBProfile,
    "oracle": OracleProfile,
    "sqlserver": SQLServerProfile,
}


def get_profile(engine: str, version: str) -> EngineProfile:
    """Resolve an RDS engine name + version to an EngineProfile instance.

    Raises UnsupportedEngineError if the engine name is unknown. An unknown
    *version* for a known engine is not an error - RDS adds versions faster
    than this package can track them, so it warns and falls back to the
    engine's base patterns with no version-specific overrides.
    """
    if not engine or not isinstance(engine, str):
        raise UnsupportedEngineError(f"Engine must be a non-empty string, got: {engine!r}")

    normalized = _ALIASES.get(engine.strip().lower())
    if normalized is None:
        raise UnsupportedEngineError(
            f"Unknown RDS engine: {engine!r}. Supported: {sorted(set(_ALIASES.values()))}"
        )

    profile_cls: Type[EngineProfile] = _PROFILES[normalized]
    profile = profile_cls(version)

    if version not in profile.supported_versions:
        logger.warning(
            "Engine %s version %s not in known supported_versions %s; "
            "using base patterns with no version-specific overrides.",
            normalized, version, profile.supported_versions,
        )

    return profile
