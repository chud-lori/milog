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
printf 'LOGS=(\n    api   # first\n    "journal:sshd"\n)\nREFRESH=5\n' > "$tmp/cfg/block.sh"
bash -c '. "$1" help >/dev/null; MILOG_CONFIG="$2"; config_add admin' _ "$MILOG" "$tmp/cfg/block.sh" >/dev/null
[[ "$(cat "$tmp/cfg/block.sh")" == $'LOGS=(api journal:sshd admin)\nREFRESH=5' ]] \
    || fail "config add left a broken multi-line LOGS block: $(cat "$tmp/cfg/block.sh")"
printf 'SLOW_EXCLUDE_PATHS="x"\n' > "$tmp/cfg/esc.sh"
bash -c '. "$1" help >/dev/null; MILOG_CONFIG="$2"; config_set SLOW_EXCLUDE_PATHS "a\\tb"' _ "$MILOG" "$tmp/cfg/esc.sh" >/dev/null
grep -qxF 'SLOW_EXCLUDE_PATHS="a\tb"' "$tmp/cfg/esc.sh" || fail "config set rewrote a backslash: $(cat -A "$tmp/cfg/esc.sh")"

# config set only accepts a shell identifier as KEY, so it can neither inject code nor act as a regex.
printf 'REFRESH=5\n' > "$tmp/cfg/key.sh"
for key in '.*' "\$(touch $tmp/pwned)" 'A B' '1X' 'X;Y' 'X+'; do
    if bash -c '. "$1" help >/dev/null; MILOG_CONFIG="$2"; config_set "$3" 1' _ "$MILOG" "$tmp/cfg/key.sh" "$key" >/dev/null 2>&1; then
        fail "config set accepted key: $key"
    fi
done
[[ "$(cat "$tmp/cfg/key.sh")" == 'REFRESH=5' ]] || fail "config set wrote an invalid key: $(cat "$tmp/cfg/key.sh")"

# Rewrites find `export KEY=` lines, as _cfg_read_logs does, and keep the export.
printf 'export LOGS=(\n    api\n)\nexport REFRESH=5\n' > "$tmp/cfg/export.sh"
bash -c '. "$1" help >/dev/null; MILOG_CONFIG="$2"; config_add admin && config_set REFRESH 3' _ "$MILOG" "$tmp/cfg/export.sh" >/dev/null
[[ "$(cat "$tmp/cfg/export.sh")" == $'export LOGS=(api admin)\nexport REFRESH=3' ]] \
    || fail "export lines were not rewritten in place: $(cat "$tmp/cfg/export.sh")"

# Control characters in a probe rule key or title can't forge alert state rows.
MILOG_ALERTS_ENABLED=1 "$MILOG" _internal_alert $'process:exec_from_tmp:x\ncpu\t1' $'Exec\nfrom\ttmp' body >/dev/null 2>&1
[[ $(wc -l < "$state/alerts.state") -eq 1 ]] || fail "alerts.state has extra rows: $(cat -A "$state/alerts.state")"
awk -F'\t' 'NF != 2 || $1 != "process:exec_from_tmp:x_cpu_1" { exit 1 }' "$state/alerts.state" \
    || fail "malformed alerts.state row: $(cat -A "$state/alerts.state")"
[[ $(wc -l < "$state/alerts.log") -eq 1 ]] || fail "alerts.log has extra rows: $(cat -A "$state/alerts.log")"
awk -F'\t' 'NF != 5 || $2 != "process:exec_from_tmp:x_cpu_1" || $4 != "Exec_from_tmp" { exit 1 }' "$state/alerts.log" \
    || fail "malformed alerts.log row: $(cat -A "$state/alerts.log")"

# A backslash-escaped alert key is its own key, not the one awk would decode it to.
printf 'cpu\t%s\n' "$(date +%s)" > "$state/alerts.state"
bash -c '. "$1" help >/dev/null; _alert_gate "\\143pu" ""' _ "$MILOG" \
    || fail "an escaped key hit cpu's cooldown"
grep -q '^cpu'$'\t' "$state/alerts.state" || fail "an escaped key deleted cpu's cooldown row"
bash -c '. "$1" help >/dev/null; alert_silence_add cpu 600 >/dev/null
    if alert_silence_remove "\\143pu"; then exit 1; fi' _ "$MILOG" \
    || fail "an escaped key removed cpu's silence"
grep -q '^cpu'$'\t' "$state/alerts.silences" || fail "cpu's silence row is gone"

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

# With MILOG_RELEASE_TAG=latest only a clean "no release" answer falls back to main; a failed lookup fails closed.
run_latest() {
    FAKE="$1" MILOG_RELEASE_TAG=latest bash -c '
        . "$1"
        curl() {
            case "$FAKE" in
                offline) return 6 ;;
                5xx)     printf "503 https://github.com/x/y/releases/latest" ;;
                none)    printf "200 https://github.com/x/y/releases" ;;
            esac
        }
        _release_fetch_script
    ' _ "$tmp/install_lib.sh"
}
for mode in offline 5xx; do
    if out=$(run_latest "$mode" 2>&1); then fail "latest lookup ($mode) did not fail"; fi
    [[ "$out" == *"refusing to fall back"* ]] || fail "latest lookup ($mode) fell back to main: $out"
done
if out=$(run_latest none 2>&1); then fail "no-release answer did not report a fallback"; fi
[[ "$out" == *"falling back to milog.sh from the main branch"* ]] || fail "unexpected no-release output: $out"

echo "security hardening smoke ok"
