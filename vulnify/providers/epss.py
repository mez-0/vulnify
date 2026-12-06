"""EPSS (FIRST.org) scores from the daily bulk CSV."""

from __future__ import annotations

import csv
import gzip
from pathlib import Path

from loguru import logger

from vulnify.db.sqlite_store import SqliteCveStore
from vulnify.http import fetch_cached
from vulnify.settings import get_cache_dir

# FIRST's published daily file: every scored CVE, ~3 MB. Replaced ~4,400
# batched API calls (~50 min) that FIRST answered with 502/504 bursts.
EPSS_CSV_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"


def epss_scores(path: Path) -> list[tuple[str, float, float]]:
    """``(cve_id, score, percentile)`` rows from FIRST's gzipped daily CSV.

    A row without a parseable score is skipped, so its column stays NULL. A
    default of ``0.0`` would invent a negligible score.
    """
    out: list[tuple[str, float, float]] = []
    with gzip.open(path, "rt", encoding="utf-8", newline="") as fh:
        # Line 1 is ``#model_version:…,score_date:…``, then ``cve,epss,percentile``.
        for row in csv.DictReader(line for line in fh if not line.startswith("#")):
            try:
                out.append(
                    (row["cve"].strip(), float(row["epss"]), float(row["percentile"]))
                )
            except (AttributeError, KeyError, TypeError, ValueError):
                continue
    return out


async def enrich_all_epss(store) -> int:
    """
    Upsert the current EPSS score of every CVE in the database.

    EPSS re-scores daily, so every run refreshes the whole corpus. CVEs FIRST
    does not score are left alone, and a CSV that cannot be fetched or read
    writes nothing, so existing scores survive it.

    :param store: The SQLite store to upsert the EPSS scores into.
    :type store: SqliteCveStore
    :return: The number of CVE rows updated.
    :rtype: int
    """
    if not isinstance(store, SqliteCveStore):
        return 0
    path = await fetch_cached(EPSS_CSV_URL, get_cache_dir() / "epss_scores-current.csv.gz")
    if path is None:
        logger.warning("EPSS: CSV download failed; existing scores kept")
        return 0
    try:
        scores = epss_scores(path)
    except (OSError, EOFError) as exc:
        logger.warning(f"EPSS: {path} unreadable ({exc}); existing scores kept")
        return 0
    if not scores:
        logger.warning(f"EPSS: no scores parsed from {path}; existing scores kept")
        return 0

    conn = store.connection
    known = {str(r[0]) for r in conn.execute("SELECT cve_id FROM cve")}
    rows = [s for s in scores if s[0] in known]
    try:
        conn.execute("BEGIN")
        conn.executemany(
            """
            INSERT INTO intel (cve_id, epss_score, epss_percentile)
            VALUES (?, ?, ?)
            ON CONFLICT(cve_id) DO UPDATE SET
                epss_score = excluded.epss_score,
                epss_percentile = excluded.epss_percentile
            """,
            rows,
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    logger.info(f"EPSS enrichment updated {len(rows)} CVE rows")
    return len(rows)


__all__ = ["EPSS_CSV_URL", "enrich_all_epss", "epss_scores"]
