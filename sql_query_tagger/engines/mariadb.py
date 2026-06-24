from sql_query_tagger.engines.mysql import MySQLProfile


class MariaDBProfile(MySQLProfile):
    """RDS MariaDB engine profile.

    sqlglot has no dedicated "mariadb" dialect; MySQL's dialect parses
    MariaDB's wire-compatible syntax, so dialect_name stays "mysql".
    """

    name = "mariadb"
    supported_versions = ["10.6", "10.11", "11.4"]

    injection_patterns = {
        **MySQLProfile.injection_patterns,
        'mariadb_functions': [r'\bsleep\s*\(', r'\bversion\s*\(\s*\)'],
    }
    risk_weights = {**MySQLProfile.risk_weights, 'mariadb_functions': 0.8}

    def version_overrides(self, version: str) -> dict:
        # MariaDB versions never start with "8" (MySQLProfile's 8.x override
        # is MySQL-specific), so MariaDB has no version-specific overrides yet.
        return {}
