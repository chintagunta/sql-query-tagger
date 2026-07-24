Architecture
============

Package layout
--------------

.. code-block:: text

   sql_query_tagger/
       __init__.py       # public exports: SQLClassifier, ClassificationResult, ...
       classifier.py      # SQLClassifier - orchestrates cleaning, sqlglot parse,
                           #   query-type classification, security analysis, caching
       types.py            # QueryType, RiskLevel, SecurityAnalysis, ClassificationResult
       exceptions.py        # UnsupportedEngineError
       engines/
           base.py            # EngineProfile - abstract base for an engine's pattern set
           registry.py         # get_profile(engine, version) -> EngineProfile
           postgresql.py, mysql.py, oracle.py, sqlserver.py, mariadb.py,
           aurora_mysql.py, aurora_postgresql.py   # one EngineProfile subclass each

Classification flow
--------------------

1. :meth:`SQLClassifier.classify_query` cleans the input query text.
2. The cleaned query is looked up in the instance's analysis cache
   (keyed by cleaned text); a hit skips straight to step 5.
3. ``sqlglot`` parses the query using the engine's ``dialect_name``.
4. Query type is derived from the parsed AST, falling back to keyword
   tables (``EngineProfile.command_tables()``) for statements sqlglot
   doesn't model as a distinct type (e.g. ``UTILITY``/``ADMIN`` commands).
5. Security analysis runs the engine's compiled injection patterns, the
   generic injection/stacked-query/destructive-DDL pattern sets, and the
   engine's dangerous-function/sensitive-catalog checks, then combines
   them into a ``RiskLevel`` and recommendation.
6. Result is cached (if caching is enabled) and returned as a
   :class:`~sql_query_tagger.ClassificationResult`.

Engine profiles
----------------

Each supported engine is an :class:`~sql_query_tagger.engines.base.EngineProfile`
subclass declaring:

* ``dialect_name`` — the ``sqlglot`` dialect to parse with.
* ``supported_versions`` — versions with tuned pattern sets; other versions fall
  back to the base set with a logged warning.
* ``injection_patterns``, ``risk_weights``, ``dangerous_functions``,
  ``sensitive_catalogs`` — the engine's static pattern/weight data.
* ``version_overrides(version)`` — optional per-version deltas merged over the
  class-level attributes in ``__init__``.

New engines register in ``engines/registry.py``'s ``_PROFILES`` dict (with
name aliases in ``_ALIASES``); :func:`~sql_query_tagger.engines.registry.get_profile`
is the only entry point ``SQLClassifier`` uses to resolve one.
