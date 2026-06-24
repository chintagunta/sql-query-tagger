from sql_query_tagger.engines.aurora_mysql import AuroraMySQLProfile
from sql_query_tagger.engines.mysql import MySQLProfile


def test_profile_identity():
    profile = AuroraMySQLProfile("8.0")
    assert profile.name == "aurora-mysql"
    assert profile.dialect_name == "mysql"


def test_inherits_base_mysql_patterns():
    profile = AuroraMySQLProfile("8.0")
    assert profile.injection_patterns["time_based"] == MySQLProfile.injection_patterns["time_based"]


def test_adds_aurora_specific_pattern_category():
    profile = AuroraMySQLProfile("8.0")
    assert "aurora_functions" in profile.injection_patterns
    assert "aurora_functions" not in MySQLProfile.injection_patterns
