import sql_query_tagger


def test_package_is_importable():
    assert sql_query_tagger is not None


def test_public_api_exports():
    classifier = sql_query_tagger.SQLClassifier(engine="postgresql", version="16")
    result = classifier.classify_query("SELECT 1")
    assert isinstance(result, sql_query_tagger.ClassificationResult)
    assert result.query_type == sql_query_tagger.QueryType.DQL
    assert isinstance(result.security_analysis, sql_query_tagger.SecurityAnalysis)


def test_unsupported_engine_error_is_exported():
    with __import__("pytest").raises(sql_query_tagger.UnsupportedEngineError):
        sql_query_tagger.SQLClassifier(engine="not-a-real-engine", version="1")
