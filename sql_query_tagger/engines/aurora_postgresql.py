from sql_query_tagger.engines.postgresql import PostgreSQLProfile


class AuroraPostgreSQLProfile(PostgreSQLProfile):
    """RDS Aurora PostgreSQL-Compatible engine profile.

    Inherits all PostgreSQL patterns and adds Aurora-specific extensions.
    """

    name = "aurora-postgresql"
    supported_versions = ["11", "12", "13", "14", "15", "16"]

    injection_patterns = {
        **PostgreSQLProfile.injection_patterns,
        'aurora_extensions': [
            r'\baurora_stat_utils\b',
            r'\baurora_volume_status\s*\(',
        ],
    }
    risk_weights = {**PostgreSQLProfile.risk_weights, 'aurora_extensions': 0.7}
