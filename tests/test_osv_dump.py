"""OSV from its ecosystem dumps: CVE-id records only, and never a partial "checked".

Hermetic: the dump zips are pre-seeded into ``VULNIFY_CACHE_DIR`` with a fresh
mtime, so ``fetch_cached`` reuses them and never touches the network.
"""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path

from loguru import logger

from vulnify.db.sqlite_store import SqliteCveStore
from vulnify.models.cve import CVE
from vulnify.providers import osv
from vulnify.providers.enrichment_resume import cve_ids_pending_osv


def _pkg(eco: str, name: str) -> dict:
    return {"package": {"ecosystem": eco, "name": name}}


LINUX = {
    "CVE-2026-0001.json": {"id": "CVE-2026-0001", "affected": [_pkg("Linux", "Kernel")]},
}
DEBIAN = {
    # The same CVE record in a second ecosystem's dump: packages merge.
    "CVE-2026-0001.json": {"id": "CVE-2026-0001", "affected": [_pkg("Debian:12", "linux")]},
    # Aliases a CVE but isn't the CVE's own record; the per-CVE API never returned it.
    "DEBIAN-CVE-2026-0002.json": {
        "id": "DEBIAN-CVE-2026-0002",
        "aliases": ["CVE-2026-0002"],
        "affected": [_pkg("Debian:12", "openssl")],
    },
}


class OsvDumpTests(unittest.TestCase):
    def setUp(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        os.environ["VULNIFY_SCHEMA_SQL_PATH"] = str(
            repo_root / "vulnify" / "db" / "schema.sql"
        )
        self.tmp = tempfile.TemporaryDirectory()
        self.cache = Path(self.tmp.name)
        os.environ["VULNIFY_CACHE_DIR"] = self.tmp.name
        self.db_path = self.cache / "osv.db"
        self.warnings: list[str] = []
        self._sink = logger.add(
            lambda m: self.warnings.append(str(m)), level="WARNING"
        )

    def tearDown(self) -> None:
        logger.remove(self._sink)
        os.environ.pop("VULNIFY_CACHE_DIR", None)
        self.tmp.cleanup()

    def _dump(self, eco: str, records: dict[str, dict]) -> None:
        with zipfile.ZipFile(self.cache / f"osv-{eco}.zip", "w") as zf:
            for name, doc in records.items():
                zf.writestr(name, json.dumps(doc))

    def _rows(self, store: SqliteCveStore, cve_id: str) -> list[tuple[str, str]]:
        return [
            tuple(r)
            for r in store.connection.execute(
                "SELECT kind, value FROM intel_string_list WHERE cve_id = ? "
                "ORDER BY kind, value",
                (cve_id,),
            )
        ]

    def _seed(self, store: SqliteCveStore) -> None:
        for cid in ("CVE-2026-0001", "CVE-2026-0002"):
            store.upsert_cve(CVE(cve_id=cid))

    def test_cve_records_map_and_every_pending_cve_is_marked(self) -> None:
        self._dump("Linux", LINUX)
        self._dump("Debian", DEBIAN)
        with SqliteCveStore(self.db_path) as store:
            self._seed(store)
            self.assertEqual(asyncio.run(osv.enrich_all_osv(store)), 1)
            self.assertEqual(
                self._rows(store, "CVE-2026-0001"),
                [("osv_checked", "1"), ("osv_package", "Debian:12:linux"),
                 ("osv_package", "Linux:Kernel")],
            )
            self.assertEqual(self._rows(store, "CVE-2026-0002"), [("osv_checked", "1")])
            self.assertEqual(cve_ids_pending_osv(store.connection), ([], 2))

    def test_an_unreadable_dump_writes_nothing_and_says_so(self) -> None:
        self._dump("Linux", LINUX)
        (self.cache / "osv-Debian.zip").write_bytes(b"<html>not a zip</html>")
        with SqliteCveStore(self.db_path) as store:
            self._seed(store)
            self.assertEqual(asyncio.run(osv.enrich_all_osv(store)), 0)
            self.assertEqual(self._rows(store, "CVE-2026-0001"), [])
            self.assertEqual(len(cve_ids_pending_osv(store.connection)[0]), 2)
        self.assertTrue(any("left pending" in w for w in self.warnings))


if __name__ == "__main__":
    unittest.main()
