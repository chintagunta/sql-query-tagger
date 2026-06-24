from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Union


class QueryType(Enum):
    """SQL query classification categories."""
    DDL = "DDL"
    DML = "DML"
    DQL = "DQL"
    DCL = "DCL"
    TCL = "TCL"
    UTILITY = "UTILITY"
    PROCEDURAL = "PROCEDURAL"
    ADMIN = "ADMIN"
    UNKNOWN = "UNKNOWN"


class RiskLevel(Enum):
    """Security risk levels."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class SecurityAnalysis:
    """Security analysis results for a single query."""
    is_suspicious: bool = False
    risk_level: RiskLevel = RiskLevel.LOW
    confidence_score: float = 0.0
    detected_patterns: List[str] = field(default_factory=list)
    anomaly_indicators: List[str] = field(default_factory=list)
    engine_specific_risks: List[str] = field(default_factory=list)
    recommendation: str = ""


@dataclass
class ClassificationResult:
    """Complete classification result for a single query."""
    query_type: QueryType
    security_analysis: SecurityAnalysis
    cleaned_query: str
    parsing_success: bool
    processing_time_ms: float
    engine: str
    engine_version: str
    metadata: Dict[str, Union[str, int, float]] = field(default_factory=dict)
