"""Unit tests for the reality self-test (middleware/reality.py) and the paced-bait staging. No Docker needed."""
import asyncio
import os
import random
import sys
import tempfile
import types

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
BACKEND = os.path.join(ROOT, "backend") if os.path.isdir(os.path.join(ROOT, "backend")) else "/app"
sys.path.insert(0, BACKEND)
for cand in (os.path.join(ROOT, "decoy-container"),):
    if os.path.isdir(cand):
        sys.path.insert(0, cand)

try:
    import asyncpg  # noqa: F401
except ImportError:
    stub = types.ModuleType("asyncpg")
    stub.Pool = object
    stub.Record = dict
    stub.PostgresError = Exception
    stub.InterfaceError = Exception
    sys.modules["asyncpg"] = stub

from middleware import reality, sysinfo  # noqa: E402
from middleware import dungeon_master as dmmod  # noqa: E402
from middleware.vfs import Seed  # noqa: E402

passed = failed = 0


def check(cond, msg, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {msg}")
    else:
        failed += 1
        print(f"  FAIL  {msg}  {str(detail)[:300]}")


async def main():
    tmp = tempfile.mkdtemp()
    os.environ["GHOST_DIR"] = tmp
    import ghost_admin
    ghost_admin.GhostWorld(ghost_dir=tmp, seed=7).step()
    seed = Seed.load(os.path.join(BACKEND, "data", "fs_seed.json"))
    ghost = sysinfo.GhostData(tmp)

    print("== reality self-test")
    reality.reset_cache()
    res = await reality.report(seed, ghost, now=1000.0)
    check(set(res) == {"score", "checks", "note"}, "response has exactly score, checks, note", list(res))
    check(isinstance(res["score"], int) and 0 <= res["score"] <= 100, "score is an int 0-100", res["score"])
    check(res["note"] == "Self-test of our own simulation, not a measure against real attackers", "honest note")
    check(len(res["checks"]) >= 10 and all(set(c) == {"name", "passed", "detail"} for c in res["checks"]), "each check has name, passed, detail")
    failing = [c for c in res["checks"] if not c["passed"]]
    check(not failing and res["score"] == 100, "the simulation passes its own self-test", failing)
    again = await reality.report(seed, ghost, now=1030.0)
    check(again is res, "result is cached for 60 s")
    later = await reality.report(seed, ghost, now=1061.0)
    check(later is not res and later["score"] == res["score"], "cache expires after 60 s")

    print("== paced bait")
    dm = dmmod.DungeonMaster(pool=None, seed=seed, ghost=ghost, router=None, tarpit_enabled=False, rng=random.Random(2))
    dm.store = reality._MemoryStore()
    dm.pool = reality._OfflinePool()
    sh, _ = await dm.open_shell({"id": "00000000-0000-0000-0000-0000000000aa", "depth": 0, "ip": "203.0.113.9"}, "ab" * 16, ip="203.0.113.9")

    async def run(line):
        r = await dm.run_line(sh, line)
        return r.output

    o = await run("ls -a /opt/backups")
    check("dump_locations.txt" not in o and "payroll_archive" not in o, "stage 1: later bait is absent", o[:200])
    o = await run("sudo cat /opt/backups/.env.bak")
    check("DB_PASS=" in o and "AWS_ACCESS_KEY_ID=" not in o, "stage 1: only the first credentials file is readable", o[:120])
    o = await run("ls -a /opt/backups")
    check("dump_locations.txt" not in o, "reading the credentials is not yet using them")
    o = await run("psql -h 10.24.8.14 -U svc_payroll -d fincore_prod -c 'select 1;'")
    sh.pending = None
    sh.vars["PGPASSWORD"] = "FinC0re_Pr0d#2025"
    o = await run("psql -h 10.24.8.14 -U svc_payroll -d fincore_prod -c 'select 1;'")
    check("CRED_USED" in sh.seen_milestones and "HOST_REACHED" in sh.seen_milestones, "using the credential reaches the database host", sorted(sh.seen_milestones))
    o = await run("ls -a /opt/backups")
    check("dump_locations.txt" in o and "payroll_archive_index.txt" in o, "stage 2 and 3 bait appear after CRED_USED and HOST_REACHED", o[:300])
    o = await run("cat /opt/backups/dump_locations.txt")
    check("10.24.8.15" in o, "stage 2 note readable and points deeper", o[:100])
    o = await run("cat /opt/backups/payroll_archive_index.txt")
    check("Permission denied" in o, "stage 3 index is protected from a plain read (locked-door pattern)", o[:100])
    o = await run("sudo cat /opt/backups/payroll_archive_index.txt")
    check("PAYROLL ARCHIVE INDEX" in o, "stage 3 follows the existing sudo bait chain", o[:100])

    print("== separate shell reaching only stage 2")
    sh2, _ = await dm.open_shell({"id": "00000000-0000-0000-0000-0000000000bb", "depth": 0, "ip": "203.0.113.10"}, "cd" * 16, ip="203.0.113.10")
    sh2.seen_milestones.add("CRED_USED")
    await dm.run_line(sh2, "whoami")
    r = await dm.run_line(sh2, "ls /opt/backups")
    check("dump_locations.txt" in r.output and "payroll_archive" not in r.output, "CRED_USED alone does not unlock the deepest bait", r.output[:200])

    print("== per-vendor canaries")
    from middleware import canaries
    secrets = {v: canaries.vendor_canary(v)["secret"] for v in canaries.VENDORS}
    check(len(set(secrets.values())) == len(secrets) >= 3, "each vendor has a distinct decoy credential", secrets)
    check(secrets["aws"].startswith("AKIA") and secrets["stripe"].startswith("sk_live_") and secrets["github"].startswith("ghp_"), "decoys look like their vendor's format")
    check(all(canaries.vendor_for_secret(s) == v for v, s in secrets.items()) and canaries.vendor_for_secret("nope") is None, "a hit identifies which vendor token leaked")
    check(canaries.vendor_canary("aws")["secret"] == secrets["aws"], "decoys are stable across calls and restarts")
    check(all(s in canaries.vendor_env_text() for s in secrets.values()), "the planted file carries every vendor decoy")
    o = await run("cat /opt/backups/old_configs/vendors.env.2026-09")
    check(secrets["stripe"] in o, "the staged shell bait carries the vendor decoys", o[:100])

    print(f"\nREALITY UNIT RESULT: {passed} passed, {failed} failed")
    return failed


sys.exit(1 if asyncio.run(main()) else 0)
