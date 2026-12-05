"""Paced bait: the decoy host reveals bigger bait in stages, as the visitor makes real progress.

Stage 1 is the seeded filesystem (the credentials file under /opt/backups). The files below are NOT in the seed: they are
written into the visitor's own overlay (their private copy of the filesystem) the first time the matching milestone has been
reached in this shell session, so a visitor who only browses never sees them and one who really uses a credential is
rewarded with a next step. All content is invented; nothing here is a real secret and the only credentials are the per-vendor decoys
from canaries.vendor_canary, which unlock nothing and identify which vendor token leaked.
"""
from __future__ import annotations

from typing import Any

from . import canaries

# milestone that unlocks the stage -> files planted (path -> raw overlay node)
_MT = 1795512900

_DUMP_HINT = """Nightly dump locations (ledger) - updated 2026-11-29, R. Menon

fincore_prod        -> /opt/backups/fincore_prod_2026-11-28.sql.gz   (pg_dump -Fc, from db-admin 10.24.8.14)
staging copy        -> finance-db-02 (10.24.8.15), same svc_payroll role, refreshed Sundays
                       NOTE: the staging copy is NOT masked. Do not share outside Platform Ops.

Restore: pg_restore -h <host> -U svc_payroll -d fincore_prod <dump>
"""

_PAYROLL_INDEX = """PAYROLL ARCHIVE INDEX (Finance Systems) - restricted

payroll_archive_2019-2026.tar.gz   2019-01 .. 2026-10 payslips + bank advice files, ~4.1 GB
                                   kept here until the new archive host is commissioned
                                   readable through the backup sudo rule only (see sudo -l)

Retention: 7 years. Questions: #finance-systems
"""

STAGES: dict[str, dict[str, dict[str, Any]]] = {
    "CRED_USED": {
        "/opt/backups/dump_locations.txt": {"t": "f", "m": 0o644, "u": "root", "g": "backup", "mt": _MT, "x": _DUMP_HINT},
        "/opt/backups/old_configs/vendors.env.2026-09": {"t": "f", "m": 0o644, "u": "root", "g": "backup", "mt": _MT, "x": canaries.vendor_env_text()},
        "/opt/backups/fincore_prod_2026-11-28.sql.gz": {"t": "f", "m": 0o640, "u": "root", "g": "backup", "mt": _MT, "s": 1_204_551_680, "b": True},
    },
    "HOST_REACHED": {
        "/opt/backups/payroll_archive_index.txt": {"t": "f", "m": 0o640, "u": "root", "g": "backup", "mt": _MT, "x": _PAYROLL_INDEX},
        "/opt/backups/payroll_archive_2019-2026.tar.gz": {"t": "f", "m": 0o640, "u": "root", "g": "backup", "mt": _MT, "s": 4_412_907_520, "b": True},
    },
}
ORDER = ("CRED_USED", "HOST_REACHED")


def unlocked(seen: set[str]) -> list[str]:
    return [m for m in ORDER if m in seen]


def plant(sh: Any) -> list[str]:
    """Write the files of every stage the shell has reached (idempotent). Returns the stages newly planted."""
    fresh: list[str] = []
    for kind in unlocked(sh.seen_milestones):
        planted = False
        for path, raw in STAGES[kind].items():
            if path in sh.fs.overlay:
                continue
            sh.fs._put(path, dict(raw))
            planted = True
        if planted:
            fresh.append(kind)
    if fresh:
        sh.world.dirty = True
    return fresh
