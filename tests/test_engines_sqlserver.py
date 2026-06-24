import re

from sql_query_tagger.engines.sqlserver import SQLServerProfile


def test_profile_identity():
    profile = SQLServerProfile("2022")
    assert profile.name == "sqlserver"
    assert profile.dialect_name == "tsql"


def test_sqlserver_functions_pattern_matches_xp_cmdshell():
    profile = SQLServerProfile("2022")
    patterns = profile.injection_patterns["sqlserver_functions"]
    assert any(re.search(p, "exec xp_cmdshell 'dir'", re.IGNORECASE) for p in patterns)


def test_time_based_pattern_matches_waitfor_delay():
    profile = SQLServerProfile("2022")
    patterns = profile.injection_patterns["time_based"]
    assert any(re.search(p, "waitfor delay '0:0:5'", re.IGNORECASE) for p in patterns)


def test_dangerous_functions_include_openrowset():
    profile = SQLServerProfile("2022")
    assert "openrowset" in profile.dangerous_functions


def test_command_table_classifies_exec_as_procedural():
    profile = SQLServerProfile("2022")
    assert profile.command_tables()["exec"] == "PROCEDURAL"
