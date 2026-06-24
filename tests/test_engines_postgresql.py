import re

from sql_query_tagger.engines.postgresql import PostgreSQLProfile


def test_profile_identity():
    profile = PostgreSQLProfile("16")
    assert profile.name == "postgresql"
    assert profile.dialect_name == "postgres"
    assert "16" in profile.supported_versions


def test_time_based_injection_pattern_matches_pg_sleep():
    profile = PostgreSQLProfile("16")
    patterns = profile.injection_patterns["time_based"]
    assert any(re.search(p, "select pg_sleep(5)", re.IGNORECASE) for p in patterns)


def test_dangerous_functions_include_pg_read_file():
    profile = PostgreSQLProfile("16")
    assert "pg_read_file" in profile.dangerous_functions


def test_sensitive_catalogs_include_pg_shadow():
    profile = PostgreSQLProfile("16")
    assert "pg_shadow" in profile.sensitive_catalogs


def test_command_table_classifies_vacuum_as_utility():
    profile = PostgreSQLProfile("16")
    assert profile.command_tables()["vacuum"] == "UTILITY"


def test_command_table_classifies_truncate_as_ddl():
    profile = PostgreSQLProfile("16")
    assert profile.command_tables()["truncate"] == "DDL"
