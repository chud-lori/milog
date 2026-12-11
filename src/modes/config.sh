# milog config: edit the user config file from the CLI.

_cfg_ensure_dir() {
    local d; d=$(dirname "$MILOG_CONFIG")
    mkdir -p "$d" 2>/dev/null || {
        echo -e "${R}Cannot create config directory: $d${NC}" >&2; return 1; }
}

# LOGS as written in the config file, ignoring script defaults; one app per line.
_cfg_read_logs() {
    [[ -f "$MILOG_CONFIG" ]] || return 0
    # Parsed, never sourced: under sudo this runs as root on a user-writable file.
    awk '
        !on && /^[[:space:]]*(export[[:space:]]+)?LOGS=\(/ { sub(/^[^(]*\(/, ""); on = 1; n = 0 }
        on {
            for (i = 1; i <= NF; i++) {
                t = $i
                if (t ~ /^#/) break
                if ((j = index(t, ")"))) { t = substr(t, 1, j - 1); on = 0 }
                gsub(/["\047]/, "", t)
                if (t != "") v[++n] = t
                if (!on) break
            }
        }
        END { for (i = 1; i <= n; i++) print v[i] }' "$MILOG_CONFIG" 2>/dev/null || true
}

# awk: does line s assign ENVIRON["MILOG_K"], with or without `export `? Compared literally, never as a regex.
_CFG_AWK_IS_KEY='function is_key(s) { sub(/^[[:space:]]*(export[[:space:]]+)?/, "", s); return index(s, ENVIRON["MILOG_K"] "=") == 1 }'

_cfg_write_line() {
    local line="$1" key="${1%%=*}"
    _cfg_ensure_dir || return 1
    [[ -e "$MILOG_CONFIG" ]] || : > "$MILOG_CONFIG"
    if MILOG_K="$key" awk "$_CFG_AWK_IS_KEY"' is_key($0) { f = 1; exit } END { exit !f }' "$MILOG_CONFIG" 2>/dev/null; then
        local tmp; tmp=$(mktemp)
        # A multi-line KEY=( ... ) block is dropped up to the line that closes it, as _cfg_read_logs reads it.
        MILOG_K="$key" MILOG_REPL="$line" awk "$_CFG_AWK_IS_KEY"'
            function closes(s,   i, n, t) {
                n = split(s, t)
                for (i = 1; i <= n; i++) { if (t[i] ~ /^#/) return 0; if (index(t[i], ")")) return 1 }
                return 0
            }
            skip { if (closes($0)) skip = 0; next }
            is_key($0) && !done {
                print ($0 ~ /^[[:space:]]*export[[:space:]]/ ? "export " : "") ENVIRON["MILOG_REPL"]; done = 1
                rest = substr($0, index($0, "=") + 1)
                if (rest ~ /^\(/) skip = !closes(substr(rest, 2))
                next
            }
            { print }
        ' "$MILOG_CONFIG" > "$tmp" && mv "$tmp" "$MILOG_CONFIG"
    else
        printf '%s\n' "$line" >> "$MILOG_CONFIG"
    fi
}

config_show() {
    echo -e "${W}Config path:${NC} $MILOG_CONFIG"
    if [[ -f "$MILOG_CONFIG" ]]; then
        echo -e "${D}  (exists)${NC}"
    else
        echo -e "${D}  (not created yet — run 'milog config init')${NC}"
    fi
    echo
    echo -e "${W}Resolved values:${NC}"
    printf "  %-22s %s\n" "LOG_DIR"          "$LOG_DIR"
    printf "  %-22s (%s)\n" "LOGS"           "${LOGS[*]}"
    printf "  %-22s %s\n" "REFRESH"          "$REFRESH"
    printf "  %-22s %s\n" "SPARK_LEN"        "$SPARK_LEN"
    printf "  %-22s warn=%s crit=%s\n" "req/min"  "$THRESH_REQ_WARN"  "$THRESH_REQ_CRIT"
    printf "  %-22s warn=%s crit=%s\n" "cpu"      "$THRESH_CPU_WARN"  "$THRESH_CPU_CRIT"
    printf "  %-22s warn=%s crit=%s\n" "mem"      "$THRESH_MEM_WARN"  "$THRESH_MEM_CRIT"
    printf "  %-22s warn=%s crit=%s\n" "disk"     "$THRESH_DISK_WARN" "$THRESH_DISK_CRIT"
    printf "  %-22s 4xx=%s 5xx=%s\n"   "status thresholds" "$THRESH_4XX_WARN" "$THRESH_5XX_WARN"
    printf "  %-22s %s/min\n" "AI crawler alert" "$THRESH_AICRAWL_WARN"
    printf "  %-22s warn=%sms crit=%sms\n" "p95 response time" "$P95_WARN_MS" "$P95_CRIT_MS"
    printf "  %-22s %s\n" "SLOW_WINDOW"   "$SLOW_WINDOW"
    printf "  %-22s enabled=%s mmdb=%s\n" "geoip" "$GEOIP_ENABLED" \
        "$([[ -f "$MMDB_PATH" ]] && echo "$MMDB_PATH" || echo "MISSING:$MMDB_PATH")"
    printf "  %-22s enabled=%s db=%s retain=%sd\n" "history" \
        "$HISTORY_ENABLED" "$HISTORY_DB" "$HISTORY_RETAIN_DAYS"
    printf "  %-22s enabled=%s cooldown=%ss dedup=%ss reminder=%ss\n" "alerts" \
        "$ALERTS_ENABLED" "$ALERT_COOLDOWN" "${ALERT_DEDUP_WINDOW:-300}" "${ALERT_REMINDER_INTERVAL:-86400}"
    # Process env view; `milog alert status` reads a target user's config under sudo.
    _alert_destinations_status \
        "${DISCORD_WEBHOOK:-}" \
        "${SLACK_WEBHOOK:-}" \
        "${TELEGRAM_BOT_TOKEN:-}" "${TELEGRAM_CHAT_ID:-}" \
        "${MATRIX_HOMESERVER:-}" "${MATRIX_TOKEN:-}" "${MATRIX_ROOM:-}" \
        "${WEBHOOK_URL:-}"
}

config_init() {
    if [[ -e "$MILOG_CONFIG" ]]; then
        echo -e "${Y}Config already exists:${NC} $MILOG_CONFIG"
        echo "Use 'milog config edit' to modify, or delete the file first."
        return 1
    fi
    _cfg_ensure_dir || return 1
    cat > "$MILOG_CONFIG" <<'EOF'
# MiLog config — sourced as bash. Overrides defaults from milog.sh.
# Uncomment a line to activate it.

# Directory containing nginx access logs
# LOG_DIR="/var/log/nginx"

# Apps to monitor (basenames of <name>.access.log).
# Leave empty () to auto-discover all *.access.log in LOG_DIR.
# LOGS=(api web admin)

# Dashboard refresh interval (seconds) and sparkline history depth
# REFRESH=5
# SPARK_LEN=30

# Thresholds
# THRESH_REQ_WARN=15
# THRESH_REQ_CRIT=40
# THRESH_CPU_WARN=70
# THRESH_CPU_CRIT=90
# THRESH_MEM_WARN=80
# THRESH_MEM_CRIT=95
# THRESH_DISK_WARN=80
# THRESH_DISK_CRIT=95
# THRESH_4XX_WARN=20
# THRESH_5XX_WARN=5
# THRESH_AICRAWL_WARN=30   # AI-crawler requests/min per app before an aicrawl alert
# P95_WARN_MS=500
# P95_CRIT_MS=1500
# SLOW_WINDOW=1000      # lines scanned per app by `milog slow`

# GeoIP — requires mmdblookup + a MaxMind GeoLite2-Country.mmdb. See README.
# GEOIP_ENABLED=0
# MMDB_PATH="/var/lib/GeoIP/GeoLite2-Country.mmdb"

# CrowdSec CTI reputation in attacker, suspects and exploit/probe alerts. Free key at app.crowdsec.net.
# CROWDSEC_CTI_KEY=""

# Historical metrics — requires sqlite3; writes from `milog daemon` only.
# HISTORY_ENABLED=0
# HISTORY_DB="$HOME/.local/share/milog/metrics.db"
# HISTORY_RETAIN_DAYS=30
# HISTORY_TOP_IP_N=50

# Discord alerts — requires curl. Leave DISCORD_WEBHOOK empty to disable.
# DISCORD_WEBHOOK="https://discord.com/api/webhooks/ID/TOKEN"
# ALERTS_ENABLED=0
# ALERT_COOLDOWN=300
# ALERT_REMINDER_INTERVAL=86400
# ALERT_STATE_DIR="$HOME/.cache/milog"
EOF
    echo -e "${G}Created${NC} $MILOG_CONFIG"
    echo "Edit with 'milog config edit' or set values with 'milog config set <KEY> <VALUE>'."
}

config_edit() {
    _cfg_ensure_dir || return 1
    [[ -e "$MILOG_CONFIG" ]] || config_init >/dev/null
    "${EDITOR:-vi}" "$MILOG_CONFIG"
}

config_path() {
    echo "$MILOG_CONFIG"
}

# Audit watchlists are bash arrays; `set` appends to the defaults instead of overwriting element 0 with a string.
_CFG_ARRAY_KEYS=" AUDIT_FIM_PATHS AUDIT_PERSISTENCE_PATHS AUDIT_ACCOUNTS_PATHS AUDIT_YARA_PATHS "

_cfg_set_array() {
    local key="$1" val="$2" w line
    local -a words
    read -r -a words <<< "$val"
    line="${key}+=("
    for w in "${words[@]}"; do
        printf -v w '%q' "$w"
        line+="$w "
    done
    line="${line% })"
    # A plain KEY="..." line from older versions only replaced element 0; drop it.
    if [[ -f "$MILOG_CONFIG" ]] && grep -qE "^[[:space:]]*(export[[:space:]]+)?${key}=[^(]" "$MILOG_CONFIG"; then
        local tmp; tmp=$(mktemp)
        awk -v re="^[[:space:]]*(export[[:space:]]+)?${key}=[^(]" '$0 !~ re' "$MILOG_CONFIG" > "$tmp" && mv "$tmp" "$MILOG_CONFIG"
        echo -e "${Y}Removed${NC} old string-form ${key}= line (it never worked as a list)"
    fi
    _cfg_write_line "$line"
    echo -e "${G}Set${NC} ${line} in $MILOG_CONFIG (added to the built-in defaults)"
}

config_set() {
    local key="$1" val="$2"
    if [[ -z "$key" || $# -lt 2 ]]; then
        echo -e "${R}Usage:${NC} milog config set <KEY> <VALUE>"
        return 1
    fi
    if [[ ! "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
        echo -e "${R}Invalid key:${NC} '$key' (letters, digits and _ only, not starting with a digit)" >&2
        return 1
    fi
    if [[ "$_CFG_ARRAY_KEYS" == *" $key "* ]]; then
        _cfg_set_array "$key" "$val"
        return
    fi
    # Integers stay bare; everything else is double-quoted.
    local quoted
    if [[ "$val" =~ ^-?[0-9]+$ ]]; then
        quoted="$val"
    else
        quoted="\"${val//\"/\\\"}\""
    fi
    _cfg_write_line "${key}=${quoted}"
    echo -e "${G}Set${NC} ${key}=${quoted} in $MILOG_CONFIG"
}

config_add() {
    local name="$1"
    [[ -z "$name" ]] && { echo -e "${R}Usage:${NC} milog config add <app>"; return 1; }
    local -a cur=()
    local l
    while IFS= read -r l; do [[ -n "$l" ]] && cur+=("$l"); done < <(_cfg_read_logs)
    if (( ${#cur[@]} > 0 )); then
        for l in "${cur[@]}"; do
            [[ "$l" == "$name" ]] && { echo -e "${Y}Already present:${NC} $name"; return 0; }
        done
    fi
    cur+=("$name")
    _cfg_write_line "LOGS=(${cur[*]})"
    echo -e "${G}Added${NC} '$name' → LOGS=(${cur[*]})"
    # Only file-backed sources can be checked cheaply here.
    local _type; _type=$(_log_type_for "$name")
    case "$_type" in
        nginx|text)
            local f; f=$(_log_path_for "$name")
            [[ -f "$f" ]] || echo -e "${D}  note: $f does not exist yet${NC}"
            ;;
        journal)
            command -v journalctl >/dev/null 2>&1 \
                || echo -e "${D}  note: journalctl not on PATH — journal sources need Linux + systemd${NC}"
            ;;
        docker)
            command -v docker >/dev/null 2>&1 \
                || echo -e "${D}  note: docker CLI not on PATH — will fall back to scanning \$MILOG_DOCKER_ROOT${NC}"
            ;;
    esac
}

config_rm() {
    local name="$1"
    [[ -z "$name" ]] && { echo -e "${R}Usage:${NC} milog config rm <app>"; return 1; }
    local -a cur=() new=()
    local l found=0
    while IFS= read -r l; do [[ -n "$l" ]] && cur+=("$l"); done < <(_cfg_read_logs)
    if (( ${#cur[@]} > 0 )); then
        for l in "${cur[@]}"; do
            if [[ "$l" == "$name" ]]; then found=1; else new+=("$l"); fi
        done
    fi
    if (( ! found )); then
        echo -e "${Y}Not present in config LOGS:${NC} $name"
        echo -e "${D}  current: (${cur[*]})${NC}"
        return 1
    fi
    _cfg_write_line "LOGS=(${new[*]})"
    echo -e "${G}Removed${NC} '$name' → LOGS=(${new[*]})"
}

config_dir() {
    local dir="$1"
    [[ -z "$dir" ]] && { echo -e "${R}Usage:${NC} milog config dir <path>"; return 1; }
    config_set LOG_DIR "$dir"
}

config_help() {
    echo -e "
${W}milog config${NC} — edit the user config without opening a text editor

${W}USAGE${NC}
  ${C}milog config${NC}                         show resolved values + config path
  ${C}milog config path${NC}                    print config file path
  ${C}milog config init${NC}                    write a commented template
  ${C}milog config edit${NC}                    open in \$EDITOR  ${D}(escape hatch)${NC}
  ${C}milog config add <app>${NC}               append to LOGS
  ${C}milog config rm  <app>${NC}               remove from LOGS
  ${C}milog config dir <path>${NC}              set LOG_DIR
  ${C}milog config set <KEY> <VALUE>${NC}       set any variable ${D}(REFRESH, THRESH_*, …)${NC}

${W}EXAMPLES${NC}
  milog config add api
  milog config dir /var/log/nginx
  milog config set REFRESH 3
  milog config set THRESH_REQ_CRIT 60
"
}

mode_config() {
    local sub="${1:-show}"; shift 2>/dev/null || true
    case "$sub" in
        ""|show)        config_show ;;
        path)           config_path ;;
        init)           config_init ;;
        edit)           config_edit ;;
        add)            config_add "${1:-}" ;;
        rm|remove|del)  config_rm  "${1:-}" ;;
        dir)            config_dir "${1:-}" ;;
        set)            config_set "${1:-}" "${2:-}" ;;
        validate|check) config_validate ;;
        -h|--help|help) config_help ;;
        *) echo -e "${R}Unknown config subcommand:${NC} $sub"; config_help; exit 1 ;;
    esac
}

# Validates the resolved config (file plus env). Returns 0 clean, 2 warnings only, 1 errors.
config_validate() {
    local errors=0 warnings=0

    local known_exact=(
        LOG_DIR LOGS REFRESH SPARK_LEN
        DISCORD_WEBHOOK SLACK_WEBHOOK
        TELEGRAM_BOT_TOKEN TELEGRAM_CHAT_ID
        MATRIX_HOMESERVER MATRIX_TOKEN MATRIX_ROOM
        WEBHOOK_URL WEBHOOK_TEMPLATE WEBHOOK_CONTENT_TYPE
        ALERTS_ENABLED ALERT_COOLDOWN ALERT_DEDUP_WINDOW ALERT_REMINDER_INTERVAL ALERT_STATE_DIR
        ALERT_LOG_MAX_BYTES ALERT_ROUTES
        HOOKS_DIR ALERT_HOOK_TIMEOUT RULES_FILE RULES_MAX_AGE_DAYS
        P95_WARN_MS P95_CRIT_MS SLOW_WINDOW SLOW_EXCLUDE_PATHS
        GEOIP_ENABLED MMDB_PATH CROWDSEC_CTI_KEY
        HISTORY_ENABLED HISTORY_DB HISTORY_RETAIN_DAYS HISTORY_TOP_IP_N
        WEB_PORT WEB_BIND WEB_STATE_DIR WEB_TOKEN_FILE
        THRESH_REQ_WARN THRESH_REQ_CRIT
        THRESH_CPU_WARN THRESH_CPU_CRIT
        THRESH_MEM_WARN THRESH_MEM_CRIT
        THRESH_DISK_WARN THRESH_DISK_CRIT
        THRESH_4XX_WARN THRESH_5XX_WARN
        THRESH_AICRAWL_WARN
    )
    # Prefixes for per-app overrides like THRESH_REQ_CRIT_finance.
    local known_prefix=( THRESH_ P95_WARN_MS_ P95_CRIT_MS_ AUDIT_ )

    echo -e "\n${W}── MiLog: Config validate ──${NC}\n"
    echo -e "  ${D}config: $MILOG_CONFIG${NC}"

    # Unknown keys, read from the config file itself rather than the environment.
    if [[ -r "$MILOG_CONFIG" ]]; then
        local line key known fam
        while IFS= read -r line; do
            line="${line%%#*}"; line="${line# }"; line="${line%$'\r'}"
            [[ -z "$line" ]] && continue
            [[ "$line" =~ ^[[:space:]]*([A-Za-z_][A-Za-z0-9_]*)= ]] || continue
            key="${BASH_REMATCH[1]}"
            known=0
            local kk
            for kk in "${known_exact[@]}"; do
                [[ "$kk" == "$key" ]] && { known=1; break; }
            done
            if (( ! known )); then
                for fam in "${known_prefix[@]}"; do
                    [[ "$key" == "$fam"* ]] && { known=1; break; }
                done
            fi
            if (( ! known )); then
                echo -e "  ${Y}warn${NC}  unknown key: ${key}"
                warnings=$((warnings+1))
            fi
        done < "$MILOG_CONFIG"
        local ak
        for ak in $_CFG_ARRAY_KEYS; do
            if grep -qE "^[[:space:]]*${ak}=[^(]" "$MILOG_CONFIG"; then
                echo -e "  ${R}err${NC}   $ak is a list but is set as a string; re-run: milog config set $ak \"<paths>\""
                errors=$((errors+1))
            fi
        done
    fi

    local v
    _check_int() {
        local name="$1" min="${2:-}" max="${3:-}" val
        val="${!name:-}"
        if [[ -n "$val" && ! "$val" =~ ^[0-9]+$ ]]; then
            echo -e "  ${R}err${NC}   $name must be a non-negative integer, got: $val"
            errors=$((errors+1)); return
        fi
        [[ -z "$val" ]] && return
        if [[ -n "$min" ]] && (( val < min )); then
            echo -e "  ${R}err${NC}   $name < $min: $val"; errors=$((errors+1))
        fi
        if [[ -n "$max" ]] && (( val > max )); then
            echo -e "  ${Y}warn${NC}  $name > $max: $val (unusually high)"; warnings=$((warnings+1))
        fi
    }
    _check_int REFRESH 1 60
    _check_int ALERT_COOLDOWN 1 3600
    _check_int ALERT_DEDUP_WINDOW 0 3600
    _check_int ALERT_REMINDER_INTERVAL 0
    # Cooldown-gated checks run every REFRESH, so a shorter cooldown re-alerts on every tick.
    if [[ "${ALERT_COOLDOWN:-}" =~ ^[0-9]+$ && "${REFRESH:-}" =~ ^[0-9]+$ ]] && (( ALERT_COOLDOWN < REFRESH )); then
        echo -e "  ${Y}warn${NC}  ALERT_COOLDOWN (${ALERT_COOLDOWN}s) < REFRESH (${REFRESH}s): a sustained CPU, memory, disk or 4xx/5xx condition alerts on every tick"
        warnings=$((warnings+1))
    fi
    _check_int WEB_PORT 1 65535
    _check_int THRESH_CPU_WARN  0 100
    _check_int THRESH_CPU_CRIT  0 100
    _check_int THRESH_MEM_WARN  0 100
    _check_int THRESH_MEM_CRIT  0 100
    _check_int THRESH_DISK_WARN 0 100
    _check_int THRESH_DISK_CRIT 0 100
    _check_int THRESH_AICRAWL_WARN 0
    _check_int P95_WARN_MS 0
    _check_int P95_CRIT_MS 0
    _check_int SLOW_WINDOW 1

    if [[ ! -d "$LOG_DIR" ]]; then
        echo -e "  ${R}err${NC}   LOG_DIR does not exist: $LOG_DIR"
        errors=$((errors+1))
    elif [[ ! -r "$LOG_DIR" ]]; then
        echo -e "  ${R}err${NC}   LOG_DIR not readable: $LOG_DIR (add user to 'adm' group)"
        errors=$((errors+1))
    fi

    # Syntax only; nothing touches the network.
    if [[ -n "${DISCORD_WEBHOOK:-}" && ! "$DISCORD_WEBHOOK" =~ ^https:// ]]; then
        echo -e "  ${Y}warn${NC}  DISCORD_WEBHOOK should start with https://"
        warnings=$((warnings+1))
    fi
    if [[ -n "${SLACK_WEBHOOK:-}" && ! "$SLACK_WEBHOOK" =~ ^https:// ]]; then
        echo -e "  ${Y}warn${NC}  SLACK_WEBHOOK should start with https://"
        warnings=$((warnings+1))
    fi
    if [[ -n "${WEBHOOK_URL:-}" && ! "$WEBHOOK_URL" =~ ^https?:// ]]; then
        echo -e "  ${Y}warn${NC}  WEBHOOK_URL should be http(s)://"
        warnings=$((warnings+1))
    fi
    if [[ -n "${MATRIX_HOMESERVER:-}" && ! "$MATRIX_HOMESERVER" =~ ^https:// ]]; then
        echo -e "  ${Y}warn${NC}  MATRIX_HOMESERVER should start with https://"
        warnings=$((warnings+1))
    fi
    # A partial Telegram or Matrix config can never send, so it's an error.
    if [[ -n "${TELEGRAM_BOT_TOKEN:-}$TELEGRAM_CHAT_ID" ]]; then
        if [[ -z "${TELEGRAM_BOT_TOKEN:-}" || -z "${TELEGRAM_CHAT_ID:-}" ]]; then
            echo -e "  ${R}err${NC}   Telegram partial config — need both BOT_TOKEN and CHAT_ID"
            errors=$((errors+1))
        fi
    fi
    local mx="${MATRIX_HOMESERVER:-}${MATRIX_TOKEN:-}${MATRIX_ROOM:-}"
    if [[ -n "$mx" ]]; then
        if [[ -z "${MATRIX_HOMESERVER:-}" || -z "${MATRIX_TOKEN:-}" || -z "${MATRIX_ROOM:-}" ]]; then
            echo -e "  ${R}err${NC}   Matrix partial config — need HOMESERVER + TOKEN + ROOM"
            errors=$((errors+1))
        fi
    fi

    echo
    if (( errors == 0 && warnings == 0 )); then
        echo -e "  ${G}✓ config is clean${NC}\n"
        return 0
    fi
    printf "  %s errors, %s warnings\n\n" "$errors" "$warnings"
    if (( errors > 0 )); then return 1; fi
    return 2
}

# Default `milog` view: the last 10 lines of every file source merged by timestamp, then live tails of every source.
color_prefix() {
    local pids=()
    local colors=("$B" "$C" "$G" "$M" "$Y" "$R")
    local -a F_files=() F_fcols=() F_flabels=()
    local -a S_cmds=()  S_cols=()  S_labels=()
    local i=0
    local entry
    for entry in "${LOGS[@]}"; do
        local name;  name=$(_log_name_for "$entry")
        local type;  type=$(_log_type_for "$entry")
        local col="${colors[$(( i % ${#colors[@]} ))]}"
        local label; label=$(printf "%-10s" "$name")

        local cmd
        cmd=$(_log_reader_cmd "$entry") || { (( i++ )) || true; continue; }
        [[ -z "$cmd" ]] && { (( i++ )) || true; continue; }
        S_cmds+=("$cmd")
        S_cols+=("$col")
        S_labels+=("$label")

        if [[ "$type" == "nginx" || "$type" == "text" ]]; then
            local file; file=$(_log_path_for "$entry")
            if [[ -f "$file" ]]; then
                F_files+=("$file")
                F_fcols+=("$col")
                F_flabels+=("$label")
            fi
        fi
        (( i++ )) || true
    done

    # journal and docker sources have no cheap "last N lines", so they only stream live.
    if (( ${#F_files[@]} > 0 )); then
        {
            local idx
            for idx in "${!F_files[@]}"; do
                tail -n 10 "${F_files[$idx]}" 2>/dev/null | _tty_safe | \
                    awk -v col="${F_fcols[$idx]}" -v lbl="${F_flabels[$idx]}" -v nc="$NC" '
                    {
                        if (match($0, /\[[0-9]{2}\/[A-Za-z]+\/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2}/)) {
                            d     = substr($0, RSTART+1,  2)
                            mname = substr($0, RSTART+4,  3)
                            y     = substr($0, RSTART+8,  4)
                            hms   = substr($0, RSTART+13, 8)
                            mi = index("JanFebMarAprMayJunJulAugSepOctNovDec", mname)
                            mo = int((mi + 2) / 3)
                            key = sprintf("%s%02d%s%s", y, mo, d, hms)
                        } else {
                            key = "00000000000000000"
                        }
                        printf "%s\t%s[%s]%s %s\n", key, col, lbl, nc, $0
                    }'
            done
        } | sort -k1,1 | cut -f2-
    fi

    local idx
    for idx in "${!S_cmds[@]}"; do
        bash -c "${S_cmds[$idx]}" 2>/dev/null | _tty_safe | \
            awk -v col="${S_cols[$idx]}" -v lbl="${S_labels[$idx]}" -v nc="$NC" \
                '{print col"["lbl"]"nc" "$0; fflush()}' &
        pids+=($!)
    done
    trap 'kill "${pids[@]}" 2>/dev/null; exit' INT TERM
    wait
}

