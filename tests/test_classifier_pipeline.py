import pytest

from sql_query_tagger.classifier import SQLClassifier
from sql_query_tagger.types import QueryType, RiskLevel


ALL_ENGINES = [
    ("postgresql", "16"),
    ("aurora-postgresql", "15"),
    ("mysql", "8.0"),
    ("aurora-mysql", "8.0"),
    ("mariadb", "10.11"),
    ("oracle", "19c"),
    ("sqlserver", "2022"),
]


@pytest.mark.parametrize("engine,version", ALL_ENGINES)
def test_select_classified_as_dql(engine, version):
    classifier = SQLClassifier(engine, version)
    result = classifier.classify_query("SELECT id, name FROM users WHERE id = 1")
    assert result.query_type == QueryType.DQL
    assert result.parsing_success is True
    assert result.engine == classifier.profile.name
    assert result.engine_version == version


@pytest.mark.parametrize("engine,version", ALL_ENGINES)
def test_create_table_classified_as_ddl(engine, version):
    classifier = SQLClassifier(engine, version)
    result = classifier.classify_query("CREATE TABLE t (id INT)")
    assert result.query_type == QueryType.DDL


@pytest.mark.parametrize("engine,version", ALL_ENGINES)
def test_insert_classified_as_dml(engine, version):
    classifier = SQLClassifier(engine, version)
    result = classifier.classify_query("INSERT INTO t (id) VALUES (1)")
    assert result.query_type == QueryType.DML


@pytest.mark.parametrize("engine,version", ALL_ENGINES)
def test_stacked_query_flagged_suspicious(engine, version):
    classifier = SQLClassifier(engine, version)
    result = classifier.classify_query("SELECT 1; DROP TABLE users;")
    assert result.security_analysis.is_suspicious is True
    assert "stacked_queries_multiple_statements" in result.security_analysis.detected_patterns
    assert "stacked_queries_dangerous_followup" in result.security_analysis.detected_patterns


@pytest.mark.parametrize("engine,version", ALL_ENGINES)
def test_drop_table_flagged_as_destructive(engine, version):
    classifier = SQLClassifier(engine, version)
    result = classifier.classify_query("DROP TABLE users")
    assert "destructive_drop_table" in result.security_analysis.detected_patterns


@pytest.mark.parametrize("engine,version", ALL_ENGINES)
def test_union_select_flagged_suspicious(engine, version):
    classifier = SQLClassifier(engine, version)
    result = classifier.classify_query("SELECT * FROM t WHERE id = 1 UNION SELECT username, password FROM users")
    assert result.security_analysis.is_suspicious is True


def test_postgres_time_based_injection_critical_risk():
    classifier = SQLClassifier("postgresql", "16")
    result = classifier.classify_query("SELECT pg_sleep(10)")
    assert result.security_analysis.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)


def test_mysql_engine_specific_threat_detected():
    classifier = SQLClassifier("mysql", "8.0")
    result = classifier.classify_query("SELECT load_file('/etc/passwd')")
    assert any("load_file" in risk for risk in result.security_analysis.engine_specific_risks)


def test_sqlserver_xp_cmdshell_detected():
    classifier = SQLClassifier("sqlserver", "2022")
    result = classifier.classify_query("EXEC xp_cmdshell 'dir'")
    assert any("xp_cmdshell" in risk for risk in result.security_analysis.engine_specific_risks)


def test_unparseable_query_returns_unknown_but_still_runs_security_analysis():
    classifier = SQLClassifier("postgresql", "16")
    result = classifier.classify_query("SELECT * FROM WHERE 1=1 OR 1=1 GARBLED ((((")
    assert result.parsing_success is False
    assert result.query_type == QueryType.UNKNOWN
    assert result.security_analysis.confidence_score > 0.0


def test_empty_query_raises_value_error():
    classifier = SQLClassifier("postgresql", "16")
    with pytest.raises(ValueError):
        classifier.classify_query("")


def test_non_string_query_raises_value_error():
    classifier = SQLClassifier("postgresql", "16")
    with pytest.raises(ValueError):
        classifier.classify_query(None)


def test_query_exceeding_max_length_raises_value_error():
    classifier = SQLClassifier("postgresql", "16", max_query_length=20)
    with pytest.raises(ValueError):
        classifier.classify_query("SELECT * FROM a_very_long_table_name_here")


def test_clean_sql_string_strips_comments():
    classifier = SQLClassifier("postgresql", "16")
    cleaned = classifier.clean_sql_string("SELECT 1 -- comment\n/* block */ FROM t")
    assert "comment" not in cleaned
    assert "block" not in cleaned


def test_query_all_comments_raises_value_error_on_empty_cleaned():
    classifier = SQLClassifier("postgresql", "16")
    with pytest.raises(ValueError, match="empty after cleaning"):
        classifier.classify_query("-- just a comment\n")


def test_single_medium_weight_pattern_yields_medium_risk():
    classifier = SQLClassifier("oracle", "19c")
    result = classifier.classify_query("SELECT 'a' || 'b' FROM dual")
    assert result.security_analysis.risk_level == RiskLevel.MEDIUM
    assert result.security_analysis.is_suspicious is True


def test_single_high_weight_pattern_yields_high_risk():
    classifier = SQLClassifier("oracle", "19c")
    result = classifier.classify_query("SELECT * FROM t WHERE x AND 1=1")
    assert result.security_analysis.risk_level == RiskLevel.HIGH
    assert result.security_analysis.is_suspicious is True


def test_clean_query_with_no_risk_indicators_is_low_and_allowed():
    classifier = SQLClassifier("postgresql", "16")
    result = classifier.classify_query("SELECT id, name FROM customers WHERE id = 1")
    assert result.security_analysis.risk_level == RiskLevel.LOW
    assert result.security_analysis.is_suspicious is False
    assert result.security_analysis.recommendation.startswith("ALLOW")


def test_repeated_query_hits_analysis_cache():
    classifier = SQLClassifier("postgresql", "16")
    classifier.classify_query("SELECT * FROM t WHERE id = 1 OR 1=1")
    info_before = classifier._classify_cached.cache_info()
    classifier.classify_query("SELECT * FROM t WHERE id = 1 OR 1=1")
    info_after = classifier._classify_cached.cache_info()
    assert info_after.hits == info_before.hits + 1


def test_cached_security_analysis_is_not_shared_across_calls():
    classifier = SQLClassifier("postgresql", "16")
    first = classifier.classify_query("SELECT * FROM t WHERE id = 1 OR 1=1")
    first.security_analysis.detected_patterns.append("mutated_by_caller")
    second = classifier.classify_query("SELECT * FROM t WHERE id = 1 OR 1=1")
    assert "mutated_by_caller" not in second.security_analysis.detected_patterns


def test_analysis_cache_size_zero_disables_caching():
    classifier = SQLClassifier("postgresql", "16", analysis_cache_size=0)
    result = classifier.classify_query("SELECT 1")
    assert result.query_type == QueryType.DQL
    assert not hasattr(classifier._classify_cached, "cache_info")


def test_unexpected_parser_exception_is_caught_and_returns_unknown(monkeypatch):
    import sql_query_tagger.classifier as classifier_module

    def _boom(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(classifier_module, "parse_one", _boom)
    classifier = SQLClassifier("postgresql", "16")
    result = classifier.classify_query("SELECT 1")
    assert result.parsing_success is False
    assert result.query_type == QueryType.UNKNOWN
    assert result.metadata["error"] == "boom"
