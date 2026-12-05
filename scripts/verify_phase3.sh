#!/usr/bin/env bash
# Phase 3 verification (docs/FINAL_PLAN.md): unit tests in a throwaway container, then live tests against the stack.
#   bash scripts/verify_phase3.sh
# Needs the stack up (docker compose up -d --build) and, for the primary LLM checks, the model pulled by ollama-init.
set -u
cd "$(dirname "$0")/.."
rc=0

run_unit() { # run_unit "title" script   (uses the backend image: has httpx/asyncpg; repo mounted read-only)
    echo "== $1"
    docker run --rm -v "$PWD:/work:ro" -w /work --entrypoint python beartrap-backend:local "$2" || rc=1
}

run_unit "Ghost Admin (Module 3) unit tests"        scripts/tests/phase3_ghost_unit.py
run_unit "Filesystem seed checks"                   scripts/tests/phase3_fs_seed_check.py
run_unit "LLM adapter unit tests (mock transport)"  scripts/tests/phase3_llm_unit.py
run_unit "Shell / tarpit / persistence unit tests"  scripts/tests/phase3_shell_unit.py
run_unit "Model guards: red team, scrubber, output guard, budget"  scripts/tests/llm_guard_unit.py
run_unit "Seeded SQL engine: data consistency, queries, errors"  scripts/tests/sqlengine_unit.py
run_unit "Auto-vaccination: guardrails, apply, expire, pause"  scripts/tests/autovax_unit.py
run_unit "Defence bundle: Nginx, Sigma, watchlist, checklist"  scripts/tests/defense_bundle_unit.py
run_unit "Reality self-test and paced bait"  scripts/tests/reality_unit.py
run_unit "Intent, honeytoken decode, fingerprint, provenance"  scripts/tests/intent_unit.py

echo "== Live tests (real terminal, real DB, real Gemini + Ollama)"
docker compose exec -T backend python - < scripts/verify_phase3_live.py || rc=1
echo
[ "$rc" = 0 ] && echo "PHASE 3: ALL SUITES PASSED" || echo "PHASE 3: FAILURES (see above)"
exit "$rc"
