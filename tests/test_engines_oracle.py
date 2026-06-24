import re

from sql_query_tagger.engines.oracle import OracleProfile


def test_profile_identity():
    profile = OracleProfile("19c")
    assert profile.name == "oracle"
    assert profile.dialect_name == "oracle"


def test_oracle_functions_pattern_matches_utl_http():
    profile = OracleProfile("19c")
    patterns = profile.injection_patterns["oracle_functions"]
    assert any(re.search(p, "select utl_http.request('http://x')", re.IGNORECASE) for p in patterns)


def test_time_based_pattern_matches_dbms_lock_sleep():
    profile = OracleProfile("19c")
    patterns = profile.injection_patterns["time_based"]
    assert any(re.search(p, "begin dbms_lock.sleep(5); end;", re.IGNORECASE) for p in patterns)


def test_dangerous_functions_include_utl_file():
    profile = OracleProfile("19c")
    assert "utl_file" in profile.dangerous_functions


def test_command_table_classifies_begin_as_procedural():
    profile = OracleProfile("19c")
    assert profile.command_tables()["begin"] == "PROCEDURAL"
