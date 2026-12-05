#!/usr/bin/env bash
# Decoy web surface: real 404s for unknown paths, believable decoy files, the portal's own pages untouched.
# Needs the stack running (docker compose up -d). Usage: bash scripts/verify_decoys.sh [base-url]
set -u
BASE="${1:-http://localhost:8080}"
pass=0; fail=0
check() { # check "label" expected_code path [grep-pattern]
    local label="$1" want="$2" path="$3" pat="${4:-}"
    local code body
    body="$(curl -s -o - -w '\n%{http_code}' "$BASE$path")"
    code="${body##*$'\n'}"; body="${body%$'\n'*}"
    if [ "$code" = "$want" ] && { [ -z "$pat" ] || printf '%s' "$body" | grep -qE "$pat"; }; then
        pass=$((pass+1)); echo "  PASS  $label ($code)"
    else
        fail=$((fail+1)); echo "  FAIL  $label (got $code, wanted $want, pattern '$pat')"
    fi
}

echo "== portal pages still work"
check "/ serves the portal"      200 /          'id="root"'
check "/admin serves the portal" 200 /admin     'id="root"'
check "/login serves the portal" 200 /login     'id="root"'

echo "== real 404s"
check "unknown path is a 404"    404 /nothing-here  '404 Not Found'
check "framework paths are 404"  404 /wp-admin/setup.php '404 Not Found'
check "no SPA fallback"          404 /some/deep/page '404 Not Found'
check "/api/ other than /api/v1" 404 /api/sessions  'Not Found'
check "engine route not exposed" 404 /__probe       '404 Not Found'
check "/healthz not exposed"     404 /healthz       '404 Not Found'

echo "== decoy files"
check ".env has the bait credential" 200 /.env 'DB_PASS=FinC0re'
check ".env has a tracking beacon" 200 /.env 'AUDIT_CALLBACK_URL=.*/s/'
check ".git/config has a remote"           200 /.git/config   'ledger-api.git'
check "robots.txt lists lures"             200 /robots.txt    'Disallow: /backup.zip'
check "server-status is nginx style"       200 /server-status 'Active connections'
check "swagger.json is the real API"       200 /swagger.json  '/api/v1/auth/login'
check "wp-login.php has a login form"      200 /wp-login.php  'name="log"'
check "phpmyadmin has a login form"        200 /phpmyadmin/   'pma_username'
code="$(curl -s -o /tmp/beartrap_backup.zip -w '%{http_code}' "$BASE/backup.zip")"
if [ "$code" = "200" ] && head -c 2 /tmp/beartrap_backup.zip | grep -q PK; then pass=$((pass+1)); echo "  PASS  backup.zip is a zip (200)"; else fail=$((fail+1)); echo "  FAIL  backup.zip ($code)"; fi
rm -f /tmp/beartrap_backup.zip

echo "== login decoy logs the attempt"
body="$(curl -s -X POST -d 'log=admin&pwd=Winter2026' "$BASE/wp-login.php")"
if printf '%s' "$body" | grep -q 'login_error'; then pass=$((pass+1)); echo "  PASS  wrong password is rejected like WordPress"; else fail=$((fail+1)); echo "  FAIL  login decoy"; fi

echo
echo "RESULT: $pass passed, $fail failed"
[ "$fail" = 0 ]
