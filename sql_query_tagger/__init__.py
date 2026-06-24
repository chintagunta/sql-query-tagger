"""sql-query-tagger: static SQL query classifier and injection-risk analyzer for Amazon RDS engines."""

from sql_query_tagger.classifier import SQLClassifier
from sql_query_tagger.exceptions import UnsupportedEngineError
from sql_query_tagger.types import ClassificationResult, QueryType, RiskLevel, SecurityAnalysis

__all__ = [
    "SQLClassifier",
    "ClassificationResult",
    "QueryType",
    "RiskLevel",
    "SecurityAnalysis",
    "UnsupportedEngineError",
]
