import re

from sql_query_tagger.engines.mysql import MySQLProfile


def test_profile_identity():
    profile = MySQLProfile("8.0")
    assert profile.name == "mysql"
    assert profile.dialect_name == "mysql"


def test_time_based_pattern_matches_sleep_and_benchmark():
    profile = MySQLProfile("8.0")
    patterns = profile.injection_patterns["time_based"]
    assert any(re.search(p, "select sleep(5)", re.IGNORECASE) for p in patterns)
    assert any(re.search(p, "select benchmark(1000000, md5('x'))", re.IGNORECASE) for p in patterns)


def test_mysql_functions_pattern_matches_load_file_and_outfile():
    profile = MySQLProfile("8.0")
    patterns = profile.injection_patterns["mysql_functions"]
    assert any(re.search(p, "select load_file('/etc/passwd')", re.IGNORECASE) for p in patterns)
    assert any(re.search(p, "select * into outfile '/tmp/x'", re.IGNORECASE) for p in patterns)


def test_dangerous_functions_include_load_file():
    profile = MySQLProfile("8.0")
    assert "load_file" in profile.dangerous_functions


def test_version_8_adds_json_table_pattern():
    profile = MySQLProfile("8.0")
    assert "mysql8_functions" in profile.injection_patterns


def test_version_5_7_has_no_json_table_pattern():
    profile = MySQLProfile("5.7")
    assert "mysql8_functions" not in profile.injection_patterns
