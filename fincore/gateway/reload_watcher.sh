#!/bin/sh
# fincore-reloader sidecar (a sibling of nginx/reload_watcher.sh, same safety model).
#
# The engine never gets the Docker socket or any control over the gateway. It hands the hostile-address list over
# through a shared volume and this sidecar (same image as the gateway, shares its PID namespace, no network,
# no capabilities):
#   1. takes the candidate atomically (rename),
#   2. rejects anything that is not on a strict whitelist grammar (config-injection guard),
#   3. refuses private, loopback, link-local, multicast and reserved addresses even if the engine sent them,
#   4. installs it as the live fincore_hostile.conf, validates the whole config with `nginx -t`,
#   5. on success sends SIGHUP to the gateway master; on failure restores the previous file,
#   6. writes fincore_result.json (echoing the request id) for the engine.
#
# CONTRACT for the writer (backend/middleware/fincore_router.py):
#   - write /exchange/fincore_hostile.conf.tmp, then rename it to /exchange/fincore_hostile.conf.new (os.replace);
#   - the FIRST line must be:   # id: <1-64 chars of A-Z a-z 0-9 ->
#   - every other non-blank line is either   # any comment   or   <ipv4 or ipv6 address> 1;
set -u

EXCHANGE=/exchange
CANDIDATE="$EXCHANGE/fincore_hostile.conf.new"
WORK="$EXCHANGE/.fincore_processing"
RESULT="$EXCHANGE/fincore_result.json"
LIVE=/etc/nginx/fincore/fincore_hostile.conf
GOOD=/etc/nginx/fincore/.good           # known-good copy (not matched by the *.conf include)
BACKUP=/tmp/fincore_hostile.conf.bak
ALIVE=/tmp/watcher.alive
DEFAULT_RULES='# managed by the BearTrap fincore router'
MAX_BYTES=65536

V4='([0-9]{1,3}\.){3}[0-9]{1,3}'
V6='[0-9a-fA-F]{0,4}(:[0-9a-fA-F]{0,4}){2,7}'
GRAMMAR='^(#.*|('"$V4"'|'"$V6"') 1;)$'
# Never routable as "hostile": this-network, RFC1918, CGNAT, loopback, link-local, multicast/reserved (v4);
# loopback/unspecified, IPv4-mapped, link-local, unique-local, multicast (v6).
PRIVATE='^(0\.|10\.|127\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|22[4-9]\.|2[3-5][0-9]\.|::|[fF][eE][89abAB]|[fF][cdCD]|[fF][fF])'

write_result() {
    msg=$(printf '%s' "$3" | tr '\n\r\t' '   ' | tr -cd ' -~' | tr -d '"\\' | cut -c1-400)
    printf '{"id":"%s","status":"%s","message":"%s","ts":%s}\n' "$1" "$2" "$msg" "$(date +%s)" > "$RESULT.tmp" \
        && mv -f "$RESULT.tmp" "$RESULT"
}

restore_live() {
    if [ -s "$BACKUP" ] || [ -e "$BACKUP" ]; then cat "$BACKUP" > "$LIVE" 2>/dev/null; fi
}

apply_candidate() {
    if ! mv -f "$CANDIDATE" "$WORK" 2>/dev/null; then return; fi
    rm -f "$RESULT"

    id=$(sed -n '1s/^# id: \([A-Za-z0-9-]\{1,64\}\)$/\1/p' "$WORK")
    if [ -z "$id" ]; then
        write_result unknown failed "first line must be '# id: <token>'"
        rm -f "$WORK"; return
    fi
    if [ "$(wc -c < "$WORK")" -gt "$MAX_BYTES" ]; then
        write_result "$id" failed "candidate too large"
        rm -f "$WORK"; return
    fi
    bad=$(grep -v '^[[:space:]]*$' "$WORK" | grep -vE "$GRAMMAR" | head -n 1)
    if [ -n "$bad" ]; then
        write_result "$id" failed "line not allowed by hostile-list grammar: $bad"
        rm -f "$WORK"; return
    fi
    priv=$(grep -v '^[[:space:]]*#' "$WORK" | grep -E "$PRIVATE" | head -n 1)
    if [ -n "$priv" ]; then
        write_result "$id" failed "private, loopback or reserved address refused: $priv"
        rm -f "$WORK"; return
    fi

    if [ -f "$LIVE" ]; then cp -f "$LIVE" "$BACKUP"; else : > "$BACKUP"; fi
    if ! cat "$WORK" > "$LIVE"; then
        restore_live
        write_result "$id" failed "could not write live hostile list"
        rm -f "$WORK"; return
    fi

    if out=$(nginx -t 2>&1); then
        if [ "$(cat /proc/1/comm 2>/dev/null)" != "nginx" ]; then
            restore_live
            write_result "$id" failed "PID 1 is not the nginx master; refusing to signal"
        elif kill -HUP 1 2>/dev/null; then
            sleep 1
            cp -f "$LIVE" "$GOOD"
            write_result "$id" applied "config valid, gateway reloaded"
        else
            restore_live
            write_result "$id" failed "could not signal nginx master"
        fi
    else
        restore_live
        write_result "$id" failed "nginx -t rejected the list: $out"
    fi
    rm -f "$WORK"
}

# Self-heal: if the live list ever makes the config invalid, restore the last known-good copy.
self_heal() {
    if nginx -t >/dev/null 2>&1; then
        [ -f "$GOOD" ] || cp -f "$LIVE" "$GOOD" 2>/dev/null
        return
    fi
    echo "live hostile list invalid, restoring last known-good copy"
    if [ -f "$GOOD" ]; then cat "$GOOD" > "$LIVE"; else printf '%s\n' "$DEFAULT_RULES" > "$LIVE"; fi
}

echo "fincore reload watcher started"
rm -f "$WORK"
self_heal
tick=0
while true; do
    touch "$ALIVE"
    if [ -f "$CANDIDATE" ]; then
        echo "candidate found, applying"
        apply_candidate
    fi
    tick=$((tick + 1))
    if [ "$tick" -ge 15 ]; then tick=0; self_heal; fi
    sleep 1
done
