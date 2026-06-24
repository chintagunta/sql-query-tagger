"""Throughput benchmark for SQLClassifier.classify_query.

Run with:
    python benchmarks/bench_classify.py

Measures two traffic shapes:
  - repeated: a small set of templated queries repeated many times (the
    common case for app/ORM traffic, where parameter values are typically
    normalized out before reaching the classifier) - exercises the
    per-instance analysis cache.
  - unique: every query is distinct text, so the cache never hits - the
    worst case, dominated by sqlglot parsing.
"""
import time

from sql_query_tagger import SQLClassifier

TEMPLATES = [
    "SELECT * FROM users WHERE id = 1",
    "SELECT * FROM t WHERE id = 1 OR 1=1",
    "INSERT INTO t (id) VALUES (1)",
    "DROP TABLE users",
    "SELECT pg_sleep(10)",
]


def bench(label: str, classifier: SQLClassifier, queries: list) -> None:
    start = time.perf_counter()
    for query in queries:
        classifier.classify_query(query)
    elapsed = time.perf_counter() - start
    print(
        f"{label:9s}: {len(queries)} queries in {elapsed:.3f}s "
        f"-> {len(queries) / elapsed:,.0f} q/s, {elapsed / len(queries) * 1000:.4f} ms/query"
    )


def main() -> None:
    n = 10_000

    repeated_classifier = SQLClassifier("postgresql", "16")
    bench("repeated", repeated_classifier, TEMPLATES * (n // len(TEMPLATES)))

    unique_classifier = SQLClassifier("postgresql", "16")
    unique_queries = [f"SELECT * FROM users WHERE id = {i}" for i in range(n)]
    bench("unique", unique_classifier, unique_queries)


if __name__ == "__main__":
    main()
