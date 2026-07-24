Supported Engines
==================

.. list-table::
   :header-rows: 1

   * - Engine
     - Versions
     - sqlglot dialect
   * - PostgreSQL
     - 11-17
     - ``postgres``
   * - Aurora PostgreSQL
     - 11-16
     - ``postgres``
   * - MySQL
     - 5.7, 8.0
     - ``mysql``
   * - Aurora MySQL
     - 5.7, 8.0
     - ``mysql``
   * - MariaDB
     - 10.6, 10.11, 11.4
     - ``mysql``
   * - Oracle
     - 19c, 21c, 23ai
     - ``oracle``
   * - SQL Server
     - 2017, 2019, 2022
     - ``tsql``

Listed versions are the ones with version-specific pattern tuning. Other versions of a
supported engine still work — they fall back to the engine's base pattern set with a
warning logged.

Adding a new engine
--------------------

Engine profiles live in :mod:`sql_query_tagger.engines` — each engine is an
``EngineProfile`` (see ``engines/base.py``) registered in ``engines/registry.py``.
See :doc:`contributing` for the steps to add or extend one.
