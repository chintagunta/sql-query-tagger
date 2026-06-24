from sql_query_tagger.engines.mysql import MySQLProfile


class AuroraMySQLProfile(MySQLProfile):
    """RDS Aurora MySQL-Compatible engine profile.

    Inherits all MySQL patterns and adds Aurora-specific additions.
    """

    name = "aurora-mysql"
    supported_versions = ["5.7", "8.0"]

    injection_patterns = {
        **MySQLProfile.injection_patterns,
        'aurora_functions': [r'\baurora_version\s*\(\s*\)'],
    }
    risk_weights = {**MySQLProfile.risk_weights, 'aurora_functions': 0.5}
