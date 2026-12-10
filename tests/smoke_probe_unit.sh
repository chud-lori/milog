#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"
rootcfg=""

cleanup() {
    rm -rf "$tmp"
    [[ -z "$rootcfg" ]] || rm -rf "$rootcfg"
}
trap cleanup EXIT

mkdir -p "$tmp/home/.config/milog" "$tmp/logs"
: > "$tmp/logs/app.access.log"
export HOME="$tmp/home"
export MILOG_LOG_DIR="$tmp/logs"
export MILOG_APPS="app"
export MILOG_CONFIG="$tmp/home/.config/milog/config.sh"
: > "$MILOG_CONFIG"

fail() { printf 'smoke_probe_unit: %s\n' "$1" >&2; exit 1; }

bash -c '
    . "$1" help >/dev/null
    _probe_unit /usr/local/bin/milog-probe alice /home/alice /home/alice/.config/milog/config.sh "sshd,cron" "CAP_BPF CAP_PERFMON" "127.0.0.0/8,:53"
' _ "$ROOT/milog.sh" > "$tmp/unit"

for want in \
    "ExecStart=/usr/local/bin/milog-probe" \
    "Environment=MILOG_PROBE_ALERT_USER=alice" \
    "Environment=MILOG_CONFIG=/home/alice/.config/milog/config.sh" \
    "Environment=MILOG_PROBE_NET_ALLOWLIST=127.0.0.0/8,:53" \
    "CapabilityBoundingSet=CAP_BPF CAP_PERFMON" \
    "NoNewPrivileges=yes" \
    "ProtectSystem=full" \
    "PrivateTmp=yes" \
    "EnvironmentFile=-/etc/milog/probe.env"; do
    grep -qxF "$want" "$tmp/unit" || fail "unit is missing: $want"
done
grep -qx '# milog-probe unit template [0-9]*' "$tmp/unit" || fail "unit has no template stamp"

# Usage: ensure_env <case-dir> [VAR=value...]; runs _probe_env_ensure on <case-dir>/old.service and etc/probe.env.
ensure_env() {
    local dir="$1"; shift
    env "$@" bash -c '
        . "$1" help >/dev/null
        _PROBE_SYSTEMD_UNIT=$2/old.service _PROBE_ENV_FILE=$2/etc/probe.env
        _probe_env_ensure
    ' _ "$ROOT/milog.sh" "$dir"
}
defaults() { bash -c '. "$1" help >/dev/null; printf %s "${!2}"' _ "$ROOT/milog.sh" "$1"; }
file_def=$(defaults _PROBE_DEFAULT_FILE_ALLOWLIST)
net_def=$(defaults _PROBE_DEFAULT_NET_ALLOWLIST)

mkdir "$tmp/migrate"
cat > "$tmp/migrate/old.service" <<EOF
Environment=MILOG_PROBE_FILE_ALLOWLIST=${file_def},milog,YDService,YDLive
Environment=MILOG_PROBE_NET_ALLOWLIST=${net_def},162.159.0.0/16
Environment=MILOG_PROBE_ALERT_USER=alice
Environment=MILOG_PROBE_FILE_SENSITIVE=/etc/shadow
EOF
ensure_env "$tmp/migrate" >/dev/null
for want in \
    "MILOG_PROBE_FILE_ALLOWLIST_EXTRA=YDService,YDLive" \
    "MILOG_PROBE_NET_ALLOWLIST_EXTRA=162.159.0.0/16" \
    "MILOG_PROBE_FILE_SENSITIVE=/etc/shadow"; do
    grep -qxF "$want" "$tmp/migrate/etc/probe.env" || fail "migrated probe.env is missing: $want"
done
grep -q 'ALERT_USER' "$tmp/migrate/etc/probe.env" && fail "migration copied the template's ALERT_USER"

printf '# hand edit\n' >> "$tmp/migrate/etc/probe.env"
ensure_env "$tmp/migrate" MILOG_PROBE_FILE_ALLOWLIST_EXTRA=other 2>"$tmp/err"
grep -qx '# hand edit' "$tmp/migrate/etc/probe.env" || fail "an existing probe.env was rewritten"
grep -q 'were ignored' "$tmp/err" || fail "no note that passed vars were ignored"

mkdir "$tmp/override"
printf 'Environment=MILOG_PROBE_NET_ALLOWLIST=:53,203.0.113.0/24\n' > "$tmp/override/old.service"
ensure_env "$tmp/override" >/dev/null
grep -qxF "MILOG_PROBE_NET_ALLOWLIST=:53,203.0.113.0/24" "$tmp/override/etc/probe.env" \
    || fail "a list that dropped defaults was not kept as a full override"

mkdir "$tmp/fresh"
ensure_env "$tmp/fresh" MILOG_PROBE_NET_ALLOWLIST_EXTRA=198.51.100.0/24 >/dev/null
grep -qxF "MILOG_PROBE_NET_ALLOWLIST_EXTRA=198.51.100.0/24" "$tmp/fresh/etc/probe.env" \
    || fail "vars passed to a first install were not written"

: > "$tmp/user-owned"
bash -c '. "$1" help >/dev/null; _root_trusted_path "$2"' _ "$ROOT/milog.sh" "$tmp/user-owned" \
    && [[ $EUID -ne 0 ]] && fail "user-owned file treated as root-trusted"
bash -c '. "$1" help >/dev/null; _root_trusted_path /usr/bin/env' _ "$ROOT/milog.sh" \
    || fail "/usr/bin/env not treated as root-trusted"
ln -s /usr/bin/env "$tmp/env-link"
bash -c '. "$1" help >/dev/null; _root_trusted_path "$2"' _ "$ROOT/milog.sh" "$tmp/env-link" \
    && [[ $EUID -ne 0 ]] && fail "symlink in a user-owned directory treated as root-trusted"

if [[ $EUID -eq 0 ]]; then
    printf ': > %q\n' "$tmp/sourced" > "$MILOG_CONFIG"
    chown nobody "$MILOG_CONFIG"
    "$ROOT/milog.sh" config path >/dev/null 2>"$tmp/err" || true
    [[ -e "$tmp/sourced" ]] && fail "root sourced a non-root-owned config"
    grep -q "refusing to source" "$tmp/err" || fail "no warning for an untrusted config"

    # Every directory above a config root sources must be root-owned, which rules out /tmp.
    rootcfg=$(mktemp -d /var/lib/milog-rootcfg.XXXXXX)
    chmod 0755 "$rootcfg"
    printf ': > %q\n' "$tmp/sourced" > "$rootcfg/config.sh"
    chmod 0644 "$rootcfg/config.sh"
    MILOG_CONFIG="$rootcfg/config.sh" "$ROOT/milog.sh" config path >/dev/null
    [[ -e "$tmp/sourced" ]] || fail "root did not source a root-owned config"

    rm -f "$tmp/sourced"
    ln -s "$rootcfg/config.sh" "$tmp/cfg-link"
    MILOG_CONFIG="$tmp/cfg-link" "$ROOT/milog.sh" config path >/dev/null
    [[ -e "$tmp/sourced" ]] || fail "root did not source a root-owned config through a symlink"

    rm -f "$tmp/sourced"
    printf ': > %q\n' "$tmp/sourced" > "$tmp/user-cfg.sh"
    chown nobody "$tmp/user-cfg.sh"
    ln -sfn "$tmp/user-cfg.sh" "$tmp/cfg-link"
    MILOG_CONFIG="$tmp/cfg-link" "$ROOT/milog.sh" config path >/dev/null 2>&1 || true
    [[ -e "$tmp/sourced" ]] && fail "root sourced a non-root-owned config through a symlink"
fi

printf 'smoke_probe_unit: ok\n'
