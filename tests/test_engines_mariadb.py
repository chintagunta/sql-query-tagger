from sql_query_tagger.engines.mariadb import MariaDBProfile
from sql_query_tagger.engines.mysql import MySQLProfile


def test_profile_identity():
    profile = MariaDBProfile("10.11")
    assert profile.name == "mariadb"
    assert profile.dialect_name == "mysql"
    assert "10.11" in profile.supported_versions


def test_inherits_base_mysql_patterns():
    profile = MariaDBProfile("10.11")
    assert profile.injection_patterns["mysql_functions"] == MySQLProfile.injection_patterns["mysql_functions"]


def test_no_mysql8_override_applied_for_mariadb_versions():
    profile = MariaDBProfile("10.11")
    assert "mysql8_functions" not in profile.injection_patterns


def test_every_injection_category_has_a_risk_weight():
    profile = MariaDBProfile("10.11")
    for category in profile.injection_patterns:
        assert category in profile.risk_weights, f"missing risk_weight for {category}"
