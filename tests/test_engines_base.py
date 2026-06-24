from sql_query_tagger.engines.base import EngineProfile


class _DummyProfile(EngineProfile):
    name = "dummy"
    dialect_name = "dummy_dialect"
    supported_versions = ["1", "2"]
    injection_patterns = {"base_cat": [r"\bfoo\b"]}
    risk_weights = {"base_cat": 0.5}
    dangerous_functions = {"foo_func"}
    sensitive_catalogs = {"foo_catalog"}
    utility_commands = {"vacuum": "UTILITY"}
    admin_commands = {"checkpoint": "ADMIN"}
    procedural_commands = {"call": "PROCEDURAL"}
    tcl_commands = {"begin": "TCL"}
    dcl_commands = {"grant": "DCL"}

    def version_overrides(self, version: str) -> dict:
        if version == "2":
            return {
                "injection_patterns": {"v2_cat": [r"\bbar\b"]},
                "risk_weights": {"v2_cat": 0.3},
                "dangerous_functions": {"bar_func"},
                "sensitive_catalogs": {"bar_catalog"},
            }
        return {}


def test_profile_without_overrides():
    profile = _DummyProfile("1")
    assert profile.version == "1"
    assert profile.injection_patterns == {"base_cat": [r"\bfoo\b"]}
    assert profile.dangerous_functions == {"foo_func"}


def test_profile_with_version_overrides_merge():
    profile = _DummyProfile("2")
    assert profile.injection_patterns == {"base_cat": [r"\bfoo\b"], "v2_cat": [r"\bbar\b"]}
    assert profile.risk_weights == {"base_cat": 0.5, "v2_cat": 0.3}
    assert profile.dangerous_functions == {"foo_func", "bar_func"}
    assert profile.sensitive_catalogs == {"foo_catalog", "bar_catalog"}


def test_command_tables_merges_all_keyword_tables():
    profile = _DummyProfile("1")
    tables = profile.command_tables()
    assert tables == {
        "vacuum": "UTILITY",
        "checkpoint": "ADMIN",
        "call": "PROCEDURAL",
        "begin": "TCL",
        "grant": "DCL",
    }
