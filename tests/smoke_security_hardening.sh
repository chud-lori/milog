#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MILOG="$ROOT/milog.sh"
tmp="$(mktemp -d)"
base=""

cleanup() {
    rm -rf "$tmp"
    [[ -z "$base" ]] || rm -rf "$base"
}
trap cleanup EXIT

fail() {
    printf 'smoke_security_hardening: %s\n' "$1" >&2
    exit 1
}

mkdir -p "$tmp/home"
export HOME="$tmp/home"
export MILOG_CONFIG="$tmp/home/.config/milog/config.sh"
export MILOG_LOG_DIR="$tmp"
export MILOG_APPS="app"
state="$tmp/home/.cache/milog"

# Root config: a user-writable directory anywhere above the file makes it untrusted.
if (( EUID == 0 )); then
    base=$(mktemp -d /var/lib/milog-sec.XXXXXX)
    chmod 755 "$base"
    mkdir -p "$base/ok/app" "$base/gp/app"
    chown nobody "$base/gp"
    for d in ok gp; do
        printf ': > %q\n' "$tmp/sourced-$d" > "$base/$d/app/config.sh"
        chmod 644 "$base/$d/app/config.sh"
    done
    bash -c '. "$1" help >/dev/null; _root_trusted_path "$2"' _ "$MILOG" "$base/ok/app/config.sh" \
        || fail "a fully root-owned path was not trusted"
    if bash -c '. "$1" help >/dev/null; _root_trusted_path "$2"' _ "$MILOG" "$base/gp/app/config.sh"; then
        fail "a path under a user-owned grandparent was trusted"
    fi
    MILOG_CONFIG="$base/ok/app/config.sh" "$MILOG" config path >/dev/null 2>&1 || true
    [[ -e "$tmp/sourced-ok" ]] || fail "root did not source a trusted config"
    MILOG_CONFIG="$base/gp/app/config.sh" "$MILOG" config path >/dev/null 2>"$tmp/err" || true
    [[ ! -e "$tmp/sourced-gp" ]] || fail "root sourced a config under a user-owned grandparent"
    grep -q "every directory from / down to it" "$tmp/err" || fail "no refusal message for an untrusted config"
    : > "$tmp/user-file"
    chown nobody "$tmp/user-file"
    if bash -c '. "$1" help >/dev/null; exec {fd}<"$2"; _root_trusted_fd "$fd" "$2"' _ "$MILOG" "$tmp/user-file"; then
        fail "a user-owned descriptor was trusted"
    fi
else
    echo "smoke_security_hardening: not root, skipping root config checks"
fi

# config add/rm read LOGS from the file text without executing it.
mkdir -p "$tmp/cfg"
{
    printf 'touch %q\n' "$tmp/pwned"
    printf 'LOGS=(old)\n'
    printf 'LOGS=(\n    api   # first\n    "journal:sshd"\n)\n'
} > "$tmp/cfg/multi.sh"
out=$(bash -c '. "$1" help >/dev/null; MILOG_CONFIG="$2"; _cfg_read_logs' _ "$MILOG" "$tmp/cfg/multi.sh")
[[ ! -e "$tmp/pwned" ]] || fail "_cfg_read_logs executed the config"
[[ "$out" == $'api\njournal:sshd' ]] || fail "multi-line LOGS parsed as: $out"
printf 'touch %q\nLOGS=(api web)\n' "$tmp/pwned" > "$tmp/cfg/one.sh"
bash -c '. "$1" help >/dev/null; MILOG_CONFIG="$2"; config_add admin' _ "$MILOG" "$tmp/cfg/one.sh" >/dev/null
[[ ! -e "$tmp/pwned" ]] || fail "config add executed the config"
grep -qx 'LOGS=(api web admin)' "$tmp/cfg/one.sh" || fail "config add wrote: $(cat "$tmp/cfg/one.sh")"

# Control characters in a probe rule key or title can't forge alert state rows.
MILOG_ALERTS_ENABLED=1 "$MILOG" _internal_alert $'process:exec_from_tmp:x\ncpu\t1' $'Exec\nfrom\ttmp' body >/dev/null 2>&1
[[ $(wc -l < "$state/alerts.state") -eq 1 ]] || fail "alerts.state has extra rows: $(cat -A "$state/alerts.state")"
awk -F'\t' 'NF != 2 || $1 != "process:exec_from_tmp:x_cpu_1" { exit 1 }' "$state/alerts.state" \
    || fail "malformed alerts.state row: $(cat -A "$state/alerts.state")"
[[ $(wc -l < "$state/alerts.log") -eq 1 ]] || fail "alerts.log has extra rows: $(cat -A "$state/alerts.log")"
awk -F'\t' 'NF != 5 || $2 != "process:exec_from_tmp:x_cpu_1" || $4 != "Exec_from_tmp" { exit 1 }' "$state/alerts.log" \
    || fail "malformed alerts.log row: $(cat -A "$state/alerts.log")"

# The web token is written to a private temp file in the same directory and renamed into place.
for op in _web_token_ensure _web_rotate_token; do
    rm -f "$tmp/mv.log"
    bash -c '
        . "$1" help >/dev/null
        umask 022
        WEB_TOKEN_FILE="$2" log="$3"
        mv() {
            printf "%s %s %s\n" "$(stat -c %a "$2" 2>/dev/null || stat -f %Lp "$2")" "$(dirname "$2")" "$3" >> "$log"
            command mv "$@"
        }
        '"$op"' >/dev/null
    ' _ "$MILOG" "$tmp/web/web.token" "$tmp/mv.log"
    read -r mode dir dst < "$tmp/mv.log" || fail "$op did not rename a temp file into place"
    [[ "$mode" == 600 && "$dir" == "$tmp/web" && "$dst" == "$tmp/web/web.token" ]] \
        || fail "$op wrote the token via mode=$mode dir=$dir dst=$dst"
    actual=$(stat -c %a "$tmp/web/web.token" 2>/dev/null || stat -f %Lp "$tmp/web/web.token")
    [[ "$actual" == 600 ]] || fail "$op left the token at mode $actual"
    [[ -z "$(find "$tmp/web" -name '.web.token.*')" ]] || fail "$op left a temp token file behind"
done

# The installer takes milog.sh from the checksummed release archive and never falls back to main for a pinned tag.
sed '/^main "\$@"$/d' "$ROOT/install.sh" > "$tmp/install_lib.sh"
mkdir -p "$tmp/pkg" "$tmp/release"
printf '#!/usr/bin/env bash\n# MILOG_VERSION=v9.9.9\n' > "$tmp/pkg/milog.sh"
run_fetch() {
    MILOG_RELEASE_TAG="$1" bash -c '
        rel="$2"
        . "$1"
        curl() {
            local out="" url
            while (( $# )); do
                case "$1" in
                    -o) out="$2"; shift 2 ;;
                    -*) shift ;;
                    *)  url="$1"; shift ;;
                esac
            done
            [[ "$url" == *raw.githubusercontent.com* ]] && { echo MAIN; return 22; }
            [[ -f "$rel/${url##*/}" ]] || return 22
            cp "$rel/${url##*/}" "$out"
        }
        _release_fetch_script && head -2 "$SCRIPT_SRC" | tail -1
    ' _ "$tmp/install_lib.sh" "$tmp/release"
}
archive=$(bash -c '. "$1"; printf "milog_9.9.9_%s_%s.tar.gz" "$(_release_os_slug)" "$(_release_arch_slug)"' _ "$tmp/install_lib.sh")
tar -czf "$tmp/release/$archive" -C "$tmp/pkg" milog.sh
sum=$(sha256sum "$tmp/release/$archive" 2>/dev/null || shasum -a 256 "$tmp/release/$archive")
printf '%s  %s\n' "${sum%% *}" "$archive" > "$tmp/release/checksums.txt"
out=$(run_fetch v9.9.9 2>&1) || fail "installer could not fetch milog.sh from the release: $out"
[[ "$out" == *"# MILOG_VERSION=v9.9.9"* ]] || fail "installer did not install the release milog.sh: $out"
printf 'x' >> "$tmp/release/$archive"
if out=$(run_fetch v9.9.9 2>&1); then fail "installer accepted a tampered release archive"; fi
[[ "$out" == *"checksum mismatch"* ]] || fail "unexpected tampered-archive error: $out"
rm "$tmp/release/$archive"
if out=$(run_fetch v9.9.9 2>&1); then fail "pinned tag without an archive did not fail closed"; fi
[[ "$out" == *"refusing to install an unverified milog.sh"* ]] || fail "unexpected pinned-tag error: $out"

echo "security hardening smoke ok"
