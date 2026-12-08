#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$tmp/home" "$tmp/logs"
: > "$tmp/logs/shop.access.log"
: > "$tmp/logs/api.access.log"
export HOME="$tmp/home"
export MILOG_LOG_DIR="$tmp/logs"
export MILOG_APPS="shop api"
export MILOG_CONFIG="$tmp/home/.config/milog/config.sh"

. "$ROOT/milog.sh" help >/dev/null
ALERT_STATE_DIR="$tmp/state"
ALERT_COOLDOWN=300
ALERT_DEDUP_WINDOW=300

failures=0
fail() { printf 'FAIL: %s\n' "$*" >&2; failures=$(( failures + 1 )); }

# A hit suppressed by the fingerprint must not start the rule's cooldown.
alert_should_fire "probe:api" "api:192.0.2.1:/x" || fail "first probe hit should fire"
if alert_should_fire "exploit:api:xss" "api:192.0.2.1:/x"; then fail "same line fired twice across rules"; fi
grep -q '^exploit:api:xss' "$ALERT_STATE_DIR/alerts.state" && fail "deduped hit stamped the exploit cooldown"
alert_should_fire "exploit:api:xss" "api:192.0.2.9:/y" || fail "new attacker blocked by a cooldown it never earned"

# A hit inside the cooldown must not burn its fingerprint either.
if alert_should_fire "exploit:api:xss" "api:192.0.2.7:/z"; then fail "cooldown did not hold"; fi
grep -q '192.0.2.7' "$ALERT_STATE_DIR/alerts.fingerprints" && fail "cooldown-suppressed hit stamped its fingerprint"

# Same request on two apps is two alerts.
alert_should_fire "exploit:shop:xss" "shop:192.0.2.9:/y" || fail "same ip:path on another app was deduped"

# Concurrent callers on one key: exactly one wins.
if command -v flock >/dev/null 2>&1; then
    for _ in 1 2 3 4 5 6 7 8; do
        ( alert_should_fire "race:key" && echo won >> "$tmp/race" ) &
    done
    wait
    [[ "$(wc -l < "$tmp/race" | tr -d ' ')" == 1 ]] || fail "race: $(wc -l < "$tmp/race") callers fired"
fi

# config set on an audit watchlist appends to the array instead of clobbering element 0.
mkdir -p "$(dirname "$MILOG_CONFIG")"
printf 'AUDIT_FIM_PATHS="/old/a /old/b"\n' > "$MILOG_CONFIG"
config_set AUDIT_FIM_PATHS "/etc/nginx/nginx.conf /etc/nginx/sites-enabled/*" >/dev/null
grep -q '^AUDIT_FIM_PATHS="' "$MILOG_CONFIG" && fail "old string-form line was kept"
paths=$(bash -c '. "$1"; AUDIT_FIM_PATHS=(/etc/passwd); . "$2"; printf "%s\n" "${AUDIT_FIM_PATHS[@]}"' _ /dev/null "$MILOG_CONFIG")
[[ "$paths" == $'/etc/passwd\n/etc/nginx/nginx.conf\n/etc/nginx/sites-enabled/*' ]] \
    || fail "watchlist after set: $(tr '\n' ' ' <<< "$paths")"
config_set AUDIT_FIM_PATHS "/srv/app.conf" >/dev/null
(( $(grep -c '^AUDIT_FIM_PATHS' "$MILOG_CONFIG") == 1 )) || fail "second set added a duplicate line"
printf 'AUDIT_PERSISTENCE_PATHS="/x/*"\n' >> "$MILOG_CONFIG"
config_validate > "$tmp/validate.out" 2>&1 || true
grep -q 'AUDIT_PERSISTENCE_PATHS is a list' "$tmp/validate.out" || fail "validate missed a string-form watchlist"

# milog attacker decodes %XX before classifying.
cat > "$tmp/logs/api.access.log" <<'EOF'
198.51.100.66 - - [08/Dec/2026:08:00:00 +0000] "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 400 10 "-" "curl/8.5.0" 0.002
198.51.100.66 - - [08/Dec/2026:08:00:01 +0000] "GET /products?id=1%27%20OR%201=1-- HTTP/1.1" 400 10 "-" "curl/8.5.0" 0.002
EOF
mode_attacker 198.51.100.66 2>&1 | sed 's/\x1b\[[0-9;]*m//g' > "$tmp/attacker.out"
grep -qE '^ +1 +xss' "$tmp/attacker.out" || fail "encoded xss not classified"
grep -qE '^ +1 +sqli' "$tmp/attacker.out" || fail "encoded sqli not classified"
grep -qE 'normal' "$tmp/attacker.out" && fail "encoded attack still labelled normal"

if (( failures )); then
    printf 'smoke_alert_gate: %d failure(s)\n' "$failures" >&2
    exit 1
fi
printf 'smoke_alert_gate: ok\n'
