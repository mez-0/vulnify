"""EPSS from FIRST's daily CSV: scores land, unscored stays NULL, a bad file is
never destructive and never silent.

Hermetic: the CSV is pre-seeded into ``VULNIFY_CACHE_DIR`` with a fresh mtime,
so ``fetch_cached`` reuses it and never touches the network.
"""

from __future__ import annotations

import asyncio
import gzip
import os
import tempfile
import unittest
from pathlib import Path

from loguru import logger

from vulnify.db.sqlite_store import SqliteCveStore
from vulnify.models.cve import CVE
from vulnify.providers import epss

CSV = (
    "#model_version:v2026.06.15,score_date:2026-12-06T12:03:03Z\n"
    "cve,epss,percentile\n"
    "CVE-2026-0001,0.30000,0.95000\n"
    "CVE-2026-0002,,\n"
    "CVE-2026-9999,0.10000,0.50000\n"
)


class EpssCsvTests(unittest.TestCase):
    def setUp(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        os.environ["VULNIFY_SCHEMA_SQL_PATH"] = str(
            repo_root / "vulnify" / "db" / "schema.sql"
        )
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["VULNIFY_CACHE_DIR"] = self.tmp.name
        self.csv = Path(self.tmp.name) / "epss_scores-current.csv.gz"
        self.db_path = Path(self.tmp.name) / "epss.db"
        self.warnings: list[str] = []
        self._sink = logger.add(
            lambda m: self.warnings.append(str(m)), level="WARNING"
        )

    def tearDown(self) -> None:
        logger.remove(self._sink)
        os.environ.pop("VULNIFY_CACHE_DIR", None)
        self.tmp.cleanup()

    def _intel(self, store: SqliteCveStore, cve_id: str):
        row = store.connection.execute(
            "SELECT epss_score, epss_percentile FROM intel WHERE cve_id = ?", (cve_id,)
        ).fetchone()
        return None if row is None else tuple(row)

    def test_scores_land_and_an_unscored_row_stays_null(self) -> None:
        self.csv.write_bytes(gzip.compress(CSV.encode()))
        with SqliteCveStore(self.db_path) as store:
            for cid in ("CVE-2026-0001", "CVE-2026-0002"):
                store.upsert_cve(CVE(cve_id=cid))
            self.assertEqual(asyncio.run(epss.enrich_all_epss(store)), 1)
            self.assertEqual(self._intel(store, "CVE-2026-0001"), (0.3, 0.95))
            self.assertEqual(self._intel(store, "CVE-2026-0002"), (None, None))
            self.assertIsNone(self._intel(store, "CVE-2026-9999"), "not in cve")

    def test_an_unreadable_csv_keeps_old_scores_and_says_so(self) -> None:
        self.csv.write_bytes(b"<html>not a gzip</html>")
        with SqliteCveStore(self.db_path) as store:
            store.upsert_cve(CVE(cve_id="CVE-2026-0003"))
            store.connection.execute(
                "UPDATE intel SET epss_score = 0.42, epss_percentile = 0.9 "
                "WHERE cve_id = 'CVE-2026-0003'"
            )
            store.connection.commit()
            self.assertEqual(asyncio.run(epss.enrich_all_epss(store)), 0)
            self.assertEqual(self._intel(store, "CVE-2026-0003"), (0.42, 0.9))
        self.assertTrue(any("existing scores kept" in w for w in self.warnings))


if __name__ == "__main__":
    unittest.main()
