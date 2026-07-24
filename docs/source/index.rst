sql-query-tagger
=================

Static SQL query classifier and injection-risk analyzer for RDS database engines.
Parses a SQL query string with `sqlglot <https://github.com/tobymao/sqlglot>`_ and
tells you its query type (DDL/DML/DQL/...) and its security risk level, with the
specific patterns that triggered that risk — no database connection required.

.. toctree::
   :maxdepth: 2
   :caption: User Guide

   installation
   quickstart
   usage
   supported_engines
   api

.. toctree::
   :maxdepth: 2
   :caption: Contributor Guide

   contributing
   architecture
   changelog

Indices and tables
-------------------

* :ref:`genindex`
* :ref:`modindex`
* :ref:`search`
