"""OSV (Open Source Vulnerabilities) package context per CVE."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any

from loguru import logger

from vulnify.db.sqlite_store import SqliteCveStore
from vulnify.http import fetch_cached
from vulnify.providers.enrichment_resume import cve_ids_pending_osv
from vulnify.settings import get_cache_dir

OSV_DUMP_URL = "https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip"

# Only records whose id *is* a CVE id are read, as the per-CVE API did. In OSV's
# index (2026-12-06) every such record with packages is Linux or Debian (GIT and
# ecosystem-less ones carry none), so ~155 MB replaces 439k GETs.
OSV_ECOSYSTEMS = ("Linux", "Debian")


def _packages_from_osv(doc: dict[str, Any]) -> list[str]:
    """
    Get the packages from the OSV document.

    :param doc: The OSV document.
    :type doc: dict[str, Any]
    :return: The packages from the OSV document.
    :rtype: list[str]
    """
    out: list[str] = []
    for aff in doc.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package")
        if not isinstance(pkg, dict):
            continue
        eco = str(pkg.get("ecosystem", "") or "").strip()
        name = str(pkg.get("name", "") or "").strip()
        if eco and name:
            out.append(f"{eco}:{name}")
    return sorted(set(out))


def osv_packages_by_cve(zip_paths: list[Path]) -> dict[str, set[str]]:
    """``CVE id -> {"ecosystem:package"}`` from OSV ecosystem dumps.

    Reads only ``CVE-*.json`` entries; ``DEBIAN-CVE-…``, ``DSA-…`` and the like
    are other records that merely alias a CVE. Raises on an unreadable zip or
    record: a partial map must never be written as "checked, nothing found".
    """
    out: dict[str, set[str]] = {}
    for path in zip_paths:
        with zipfile.ZipFile(path) as zf:
            for name in zf.namelist():
                if not name.startswith("CVE-"):
                    continue
                packages = _packages_from_osv(json.loads(zf.read(name)))
                if packages:
                    out.setdefault(name.removesuffix(".json"), set()).update(packages)
    return out


def _persist_osv_result(cur, cve_id: str, packages: list[str]) -> bool:
    """Write OSV packages plus an ``osv_checked`` marker for one CVE.

    The marker records that the CVE was checked so that the ~95% of CVEs with
    no OSV entry aren't re-checked on every run. Does not commit — the caller
    owns the transaction.

    :return: True if at least one new OSV package row was inserted.
    :rtype: bool
    """
    new_pkg = False
    if packages:
        cur.executemany(
            """
            INSERT OR IGNORE INTO intel_string_list (cve_id, kind, value)
            VALUES (?, 'osv_package', ?)
            """,
            [(cve_id, p) for p in packages],
        )
        new_pkg = cur.rowcount > 0
    cur.execute(
        """
        INSERT OR IGNORE INTO intel_string_list (cve_id, kind, value)
        VALUES (?, 'osv_checked', '1')
        """,
        (cve_id,),
    )
    return new_pkg


async def enrich_all_osv(store) -> int:
    """OSV enrichment for every CVE not yet checked, from OSV's ecosystem dumps.

    Every pending CVE gets its packages (if any) and an ``osv_checked`` marker,
    so later runs only check genuinely new CVEs. A dump that cannot be fetched
    or read writes nothing: the CVEs stay pending for the next run.

    :param store: The SQLite store to upsert the OSV packages into.
    :type store: SqliteCveStore
    :return: The number of CVE rows updated with package data.
    :rtype: int
    """
    if not isinstance(store, SqliteCveStore):
        return 0
    ids, cve_total = cve_ids_pending_osv(store.connection)
    skipped = cve_total - len(ids)
    if skipped:
        logger.info(
            "OSV: skipping {skipped} already-checked CVE rows ({pending} pending)",
            skipped=skipped,
            pending=len(ids),
        )
    if not ids:
        logger.info("OSV: nothing pending")
        return 0

    paths = [
        await fetch_cached(
            OSV_DUMP_URL.format(ecosystem=eco), get_cache_dir() / f"osv-{eco}.zip"
        )
        for eco in OSV_ECOSYSTEMS
    ]
    if None in paths:
        logger.warning(f"OSV: dump download failed; {len(ids)} CVEs left pending")
        return 0
    try:
        by_cve = osv_packages_by_cve(paths)
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        logger.warning(f"OSV: dump unreadable ({exc}); {len(ids)} CVEs left pending")
        return 0

    conn = store.connection
    cur = conn.cursor()
    n = 0
    try:
        cur.execute("BEGIN")
        for cid in ids:
            if _persist_osv_result(cur, cid, sorted(by_cve.get(cid, ()))):
                n += 1
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    logger.info(f"OSV enrichment touched {n} CVE rows with package data")
    return n


__all__ = ["OSV_DUMP_URL", "enrich_all_osv", "osv_packages_by_cve"]
