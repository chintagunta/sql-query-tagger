Contributing
============

Setup
-----

.. code-block:: bash

   git clone https://github.com/chintagunta/sql-query-tagger
   cd sql-query-tagger
   pip install -e ".[dev]"

Running tests
--------------

.. code-block:: bash

   pytest --cov=sql_query_tagger --cov-report=term-missing

114 tests cover the classifier pipeline, every engine profile, the registry, and the
public package API, at 99% statement coverage. Add tests alongside any behavior change
— see :doc:`architecture` for where new pattern/engine logic belongs.

Running the benchmark
------------------------

.. code-block:: bash

   python benchmarks/bench_classify.py

Run this before/after any change to ``classify_query``, the regex pattern sets, or the
caching layer, to catch throughput regressions.

Building the docs locally
----------------------------

.. code-block:: bash

   pip install -e ".[docs]"
   sphinx-build -b html docs/source docs/build

Open ``docs/build/index.html`` in a browser.

Adding a new RDS engine
--------------------------

1. Add a new ``engines/<engine>.py`` module with an ``EngineProfile`` subclass
   (see :doc:`architecture` for the attributes to set).
2. Register it in ``engines/registry.py``'s ``_PROFILES`` dict, and add any
   name aliases to ``_ALIASES``.
3. Add it to the table in :doc:`supported_engines`.
4. Add tests under ``tests/`` mirroring the existing engine test modules.

Adding a new detection pattern
----------------------------------

* Engine-specific patterns go in that engine's ``injection_patterns`` /
  ``dangerous_functions`` / ``sensitive_catalogs`` class attributes.
* Patterns that apply across all engines go in the generic pattern sets in
  ``classifier.py`` (``_GENERIC_INJECTION_PATTERNS``, ``_DESTRUCTIVE_DDL_PATTERNS``).
* Always add a regression test with both a triggering query and a similar
  benign query that should *not* trigger it, to guard against false positives.

Style
-----

* Keep ``EngineProfile`` subclasses declarative — class-level dicts/sets, no
  logic beyond ``version_overrides``.
* Public API changes go through ``sql_query_tagger/__init__.py``'s ``__all__``
  and must be documented in :doc:`api`.

Pull requests
--------------

* Keep changes focused; unrelated cleanup belongs in a separate PR.
* Update ``CHANGELOG`` / :doc:`changelog` and the relevant docs page for any
  user-visible change.
* Ensure ``pytest`` passes and coverage doesn't regress before requesting review.
