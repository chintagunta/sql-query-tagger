from sql_query_tagger.types import ClassificationResult, QueryType, RiskLevel, SecurityAnalysis
from sql_query_tagger.exceptions import UnsupportedEngineError


def test_query_type_values():
    assert QueryType.DDL.value == "DDL"
    assert QueryType.DML.value == "DML"
    assert QueryType.DQL.value == "DQL"
    assert QueryType.UNKNOWN.value == "UNKNOWN"


def test_risk_level_values():
    assert RiskLevel.LOW.value == "LOW"
    assert RiskLevel.CRITICAL.value == "CRITICAL"


def test_security_analysis_defaults():
    analysis = SecurityAnalysis()
    assert analysis.is_suspicious is False
    assert analysis.risk_level == RiskLevel.LOW
    assert analysis.confidence_score == 0.0
    assert analysis.detected_patterns == []
    assert analysis.engine_specific_risks == []


def test_classification_result_construction():
    analysis = SecurityAnalysis()
    result = ClassificationResult(
        query_type=QueryType.DQL,
        security_analysis=analysis,
        cleaned_query="select 1",
        parsing_success=True,
        processing_time_ms=1.23,
        engine="postgresql",
        engine_version="16",
    )
    assert result.engine == "postgresql"
    assert result.engine_version == "16"
    assert result.metadata == {}


def test_unsupported_engine_error_is_value_error():
    assert issubclass(UnsupportedEngineError, ValueError)
