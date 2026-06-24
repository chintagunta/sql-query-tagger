import logging

import pytest

from sql_query_tagger.engines.registry import get_profile
from sql_query_tagger.engines.postgresql import PostgreSQLProfile
from sql_query_tagger.engines.aurora_postgresql import AuroraPostgreSQLProfile
from sql_query_tagger.engines.mysql import MySQLProfile
from sql_query_tagger.engines.aurora_mysql import AuroraMySQLProfile
from sql_query_tagger.engines.mariadb import MariaDBProfile
from sql_query_tagger.engines.oracle import OracleProfile
from sql_query_tagger.engines.sqlserver import SQLServerProfile
from sql_query_tagger.exceptions import UnsupportedEngineError


@pytest.mark.parametrize(
    "engine_name,version,expected_cls",
    [
        ("postgresql", "16", PostgreSQLProfile),
        ("postgres", "16", PostgreSQLProfile),
        ("aurora-postgresql", "15", AuroraPostgreSQLProfile),
        ("mysql", "8.0", MySQLProfile),
        ("aurora-mysql", "8.0", AuroraMySQLProfile),
        ("mariadb", "10.11", MariaDBProfile),
        ("oracle", "19c", OracleProfile),
        ("sqlserver", "2022", SQLServerProfile),
        ("mssql", "2022", SQLServerProfile),
        ("SQL Server", "2022", SQLServerProfile),
    ],
)
def test_get_profile_resolves_correct_class(engine_name, version, expected_cls):
    profile = get_profile(engine_name, version)
    assert isinstance(profile, expected_cls)
    assert profile.version == version


def test_get_profile_unknown_engine_raises():
    with pytest.raises(UnsupportedEngineError):
        get_profile("db2", "11.5")


def test_get_profile_empty_engine_raises():
    with pytest.raises(UnsupportedEngineError):
        get_profile("", "16")


def test_get_profile_unknown_version_warns_but_does_not_raise(caplog):
    with caplog.at_level(logging.WARNING):
        profile = get_profile("postgresql", "999")
    assert isinstance(profile, PostgreSQLProfile)
    assert "999" in caplog.text
