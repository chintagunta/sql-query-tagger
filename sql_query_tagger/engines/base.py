from abc import ABC
from typing import Dict, List, Set


class EngineProfile(ABC):
    """Base class for RDS engine-specific classification data.

    Subclasses set class-level attributes for the engine's base pattern set,
    then optionally override `version_overrides` to layer in version-specific
    differences (e.g. functions/catalogs added in a later major version).
    """

    name: str = ""
    dialect_name: str = ""
    supported_versions: List[str] = []

    injection_patterns: Dict[str, List[str]] = {}
    risk_weights: Dict[str, float] = {}
    dangerous_functions: Set[str] = set()
    sensitive_catalogs: Set[str] = set()

    utility_commands: Dict[str, str] = {}
    admin_commands: Dict[str, str] = {}
    procedural_commands: Dict[str, str] = {}
    tcl_commands: Dict[str, str] = {}
    dcl_commands: Dict[str, str] = {}

    def __init__(self, version: str):
        self.version = version
        overrides = self.version_overrides(version)

        self.injection_patterns = {
            **type(self).injection_patterns,
            **overrides.get("injection_patterns", {}),
        }
        self.risk_weights = {
            **type(self).risk_weights,
            **overrides.get("risk_weights", {}),
        }
        self.dangerous_functions = type(self).dangerous_functions | overrides.get(
            "dangerous_functions", set()
        )
        self.sensitive_catalogs = type(self).sensitive_catalogs | overrides.get(
            "sensitive_catalogs", set()
        )

    def version_overrides(self, version: str) -> dict:
        """Return version-specific overrides to merge over base class attributes.

        Default: no overrides. Subclasses override this for engines/versions
        where syntax, functions, or catalogs differ meaningfully by version.
        """
        return {}

    def command_tables(self) -> Dict[str, str]:
        """Merge all keyword->QueryType heuristic tables into one lookup."""
        merged: Dict[str, str] = {}
        merged.update(self.utility_commands)
        merged.update(self.admin_commands)
        merged.update(self.procedural_commands)
        merged.update(self.tcl_commands)
        merged.update(self.dcl_commands)
        return merged
