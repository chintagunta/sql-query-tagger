from sql_query_tagger.engines.aurora_postgresql import AuroraPostgreSQLProfile
from sql_query_tagger.engines.postgresql import PostgreSQLProfile


def test_profile_identity():
    profile = AuroraPostgreSQLProfile("15")
    assert profile.name == "aurora-postgresql"
    assert profile.dialect_name == "postgres"


def test_inherits_base_postgres_patterns():
    profile = AuroraPostgreSQLProfile("15")
    assert profile.injection_patterns["time_based"] == PostgreSQLProfile.injection_patterns["time_based"]


def test_adds_aurora_specific_pattern_category():
    profile = AuroraPostgreSQLProfile("15")
    assert "aurora_extensions" in profile.injection_patterns
    assert "aurora_extensions" not in PostgreSQLProfile.injection_patterns
