# Alert delivery, silences, routing, cooldown and dedup.

# Output includes the surrounding double quotes.
json_escape() {
    local s="${1-}"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"
    s="${s//$'\r'/\\r}"
    s="${s//$'\t'/\\t}"
    s="${s//$'\b'/\\b}"
    s="${s//$'\f'/\\f}"
    # Remaining C0 controls as \u00XX; NUL can't occur in a bash string.
    if [[ "$s" == *[[:cntrl:]]* ]]; then
        local i h c u
        for (( i=1; i<32; i++ )); do
            printf -v h '%02x' "$i"
            printf -v c "\\x$h"
            printf -v u '\\u00%s' "$h"
            s="${s//"$c"/"$u"}"
        done
    fi
    printf '"%s"' "$s"
}

# Code-fence text; backticks become ' so a log line can't close the fence.
_alert_fence() {
    local s="${1-}"
    printf '```%s```' "${s//\`/\'}"
}

# No surrounding quotes. Keeps log text from injecting tags into Telegram/Matrix HTML.
html_escape() {
    local s="${1-}"
    s="${s//&/&amp;}"
    s="${s//</&lt;}"
    s="${s//>/&gt;}"
    printf '%s' "$s"
}

# Matrix room IDs contain `!` and `:`, which must be encoded in the PUT path.
_url_encode() {
    local s="${1-}" out="" i c
    for (( i=0; i<${#s}; i++ )); do
        c="${s:$i:1}"
        case "$c" in
            [a-zA-Z0-9._~-]) out+="$c" ;;
            *)               out+=$(printf '%%%02X' "'$c") ;;
        esac
    done
    printf '%s' "$out"
}

# Truncates to about the newest half of ALERT_LOG_MAX_BYTES; never fails the alert path.
_alert_rotate_if_big() {
    local f="$1"
    local max="${ALERT_LOG_MAX_BYTES:-10485760}"
    [[ "$max" =~ ^[0-9]+$ ]] && (( max > 0 )) || return 0
    [[ -f "$f" ]] || return 0
    local sz
    # GNU stat (-c) vs BSD stat (-f). Both harmless-fail on missing file.
    sz=$(stat -c '%s' "$f" 2>/dev/null || stat -f '%z' "$f" 2>/dev/null) || return 0
    [[ "$sz" =~ ^[0-9]+$ ]] || return 0
    (( sz > max )) || return 0
    local half=$(( max / 2 )) tmp
    tmp=$(mktemp "${f}.rot.XXXXXX" 2>/dev/null) || return 0
    # tail -c lands mid-line, so drop the first partial record.
    tail -c "$half" "$f" 2>/dev/null | tail -n +2 > "$tmp" 2>/dev/null
    mv "$tmp" "$f" 2>/dev/null || rm -f "$tmp"
}

# alerts.log is TSV: epoch, rule_key, color, title, body (tabs/newlines flattened, 300 chars max).
_alert_record() {
    local log_file="$ALERT_STATE_DIR/alerts.log"
    mkdir -p "$ALERT_STATE_DIR" 2>/dev/null || return 0
    local now; now=$(date +%s)
    local body="${3:-}"
    body="${body//$'\t'/ }"
    body="${body//$'\r'/ }"
    body="${body//$'\n'/ }"
    body="${body:0:300}"
    local key="${1:-unknown}" title="${2:-?}"
    printf '%s\t%s\t%s\t%s\t%s\n' "$now" "${key//[[:cntrl:]]/_}" "${4:-0}" "${title//[[:cntrl:]]/_}" "$body" \
        >> "$log_file" 2>/dev/null || true
    _alert_rotate_if_big "$log_file"
}

# Log a failed delivery (network or HTTP >= 400) for `milog doctor`; status 000 means no HTTP response.
# Rows are epoch, dest, status, plus the rule key as a fourth column when one is known.
_alert_send_failed() {
    local log_file="$ALERT_STATE_DIR/send_failures.log" rule="${3:-}"
    mkdir -p "$ALERT_STATE_DIR" 2>/dev/null || return 0
    rule="${rule//[$'\t\r\n']/ }"
    printf '%s\t%s\t%s%s\n' "$(date +%s)" "${1:-unknown}" "${2:-000}" "${rule:+$'\t'$rule}" >> "$log_file" 2>/dev/null || true
    _alert_rotate_if_big "$log_file"
}

# Prints the raw Retry-After or retry_after value from an HTTP response on stdin.
_alert_retry_after() {
    sed -n -E \
        -e '/"retry_after": *[0-9]/{s/.*"retry_after": *([0-9][0-9.]*).*/\1/p;q;}' \
        -e '/^[Rr]etry-[Aa]fter: *[0-9]/{s/^[^:]*: *([0-9][0-9.]*).*/\1/p;q;}'
}

# Seconds to hold a destination after a 429: the server's wait rounded up, 30 when absent, at most 300.
_alert_backoff_secs() {
    local raw="${1:-}" s=30
    if [[ "$raw" =~ ^0*([0-9]{1,6})(\.[0-9]*)?$ ]]; then
        s=$(( 10#${BASH_REMATCH[1]} + 1 ))
    elif [[ "$raw" =~ ^[0-9] ]]; then
        s=300
    fi
    (( s > 300 )) && s=300
    printf '%s' "$s"
}

# _alert_post <dest> <curl args...>. A 429 is retried once when the server asks to wait 5s or less.
# With _ALERT_HOLD_429=1 the caller logs failures: a final 429 sets backoff.<dest> and returns 2, any other failure returns 1.
_alert_post() {
    local dest="$1"; shift
    local out code wait try
    for try in 1 2; do
        out=$(curl -sS -m 5 -i -w '\n%{http_code}' "$@" 2>/dev/null) || :
        code="${out##*$'\n'}"
        [[ "$code" == 429 && "$try" == 1 ]] || break
        wait=$(printf '%s\n' "$out" | _alert_retry_after) || :
        # A string match, since arithmetic on a server-supplied number can overflow.
        [[ "$wait" =~ ^([0-4](\.[0-9]+)?|5(\.0+)?)$ ]] || break
        sleep "$wait" || break
    done
    _ALERT_LAST_CODE="$code"
    if [[ "${_ALERT_HOLD_429:-0}" == 1 ]]; then
        if [[ "$code" == 429 ]]; then
            wait=$(printf '%s\n' "$out" | _alert_retry_after) || :
            _alert_state_write "$ALERT_STATE_DIR/backoff.$dest" \
                "$(( $(date +%s) + $(_alert_backoff_secs "$wait") ))" || :
            return 2
        fi
        [[ "$code" =~ ^[1-3][0-9][0-9]$ ]] && return 0
        return 1
    fi
    [[ "$code" =~ ^[1-3][0-9][0-9]$ ]] || _alert_send_failed "$dest" "$code"
    return 0
}

# Replaces a small state file through a rename so readers never see it half-written.
_alert_state_write() {
    local f="$1" tmp
    mkdir -p "${f%/*}" 2>/dev/null || return 1
    tmp=$(mktemp "$f.tmp.XXXXXX" 2>/dev/null) || return 1
    printf '%s\n' "$2" > "$tmp" && mv "$tmp" "$f" 2>/dev/null && return 0
    rm -f "$tmp"
    return 1
}

# Queue rows: epoch, color, rule_key, title. Past 1000 held alerts the rest count as lost.
_alert_enqueue() {
    local dest="$1" title="$2" color="${4:-15158332}" rule_key="${5:-}"
    local q="$ALERT_STATE_DIR/queue.$dest" n=0
    [[ -f "$q" ]] && n=$(wc -l < "$q" | tr -d ' ')
    if (( n >= 1000 )); then
        _alert_send_failed "$dest" 429 "$rule_key"
        return 0
    fi
    title="${title//[$'\t\r\n']/ }"
    title="${title:0:200}"
    rule_key="${rule_key//[$'\t\r\n']/ }"
    # One invalid UTF-8 title would get the whole coalesced summary rejected.
    if command -v iconv >/dev/null 2>&1; then
        title=$(printf '%s' "$title" | iconv -c -f UTF-8 -t UTF-8 2>/dev/null) || :
    else
        title=$(printf '%s' "$title" | LC_ALL=C tr -cd '\40-\176') || :
    fi
    printf '%s\t%s\t%s\t%s\n' "$(date +%s)" "$color" "$rule_key" "$title" >> "$q" 2>/dev/null \
        || _alert_send_failed "$dest" 429 "$rule_key"
}

# Logs one failure per queue row on stdin, keeping each row's rule key.
_alert_fail_rows() {
    local dest="$1" code="$2" rule
    awk -F'\t' '{print $3}' | while IFS= read -r rule; do
        _alert_send_failed "$dest" "$code" "$rule"
    done
}

# Sends everything queued for $1 as one summary once its backoff ends; one flusher per destination.
_alert_flush() {
    local dest="$1"
    local q="$ALERT_STATE_DIR/queue.$dest" lock="$ALERT_STATE_DIR/queue.$dest.lock"
    local bo="$ALERT_STATE_DIR/backoff.$dest"
    local tries retried hold now batch rc n color lines _ALERT_LAST_CODE=000
    # A flusher killed mid-wait leaves its lock; the longest legitimate hold is 5 x 300s.
    find "$lock" -maxdepth 0 -mmin +30 -exec rmdir {} \; 2>/dev/null || :
    while [[ -s "$q" ]] && mkdir "$lock" 2>/dev/null; do
        tries=0 retried=0
        while [[ -s "$q" ]] && (( tries < 5 )); do
            hold=$(cat "$bo" 2>/dev/null) || hold=0
            [[ "$hold" =~ ^[0-9]{1,12}$ ]] || hold=0
            now=$(date +%s)
            (( hold > now + 300 )) && hold=$(( now + 300 ))
            (( hold > now )) && sleep $(( hold - now ))
            batch=$(mktemp "$q.send.XXXXXX" 2>/dev/null) || break
            mv "$q" "$batch" 2>/dev/null || { rm -f "$batch"; break; }
            n=$(wc -l < "$batch" | tr -d ' ')
            color=$(awk -F'\t' '$2 == 15158332 || $2 == 16711680 {c = 1} END {print c ? 15158332 : 16753920}' "$batch")
            lines=$(awk -F'\t' '{print $4}' "$batch" | sort | uniq -c | sort -rn \
                | awk 'NR <= 15 {n = $1; sub(/^ *[0-9]+ /, ""); printf "%s x%d\n", $0, n} NR > 15 {more++} END {if (more) printf "and %d more distinct alerts\n", more}')
            rc=0
            _ALERT_HOLD_429=1 "_alert_send_$dest" "Rate limited: $n alerts held" \
                "$(_alert_fence "$lines")" "$color" "milog:coalesced" || rc=$?
            case "$rc" in
                0)  rm -f "$bo" ;;
                2)  cat "$batch" >> "$q"; (( tries++ )) || true ;;
                *)  if (( retried )); then
                        _alert_fail_rows "$dest" "$_ALERT_LAST_CODE" < "$batch"
                    else
                        retried=1
                        cat "$batch" >> "$q"
                    fi ;;
            esac
            rm -f "$batch"
        done
        # Renamed first so alerts queued during the dump are not deleted with it.
        if [[ -s "$q" ]] && (( tries >= 5 )) && mv "$q" "$q.drop" 2>/dev/null; then
            _alert_fail_rows "$dest" 429 < "$q.drop"
            rm -f "$q.drop"
        fi
        rmdir "$lock" 2>/dev/null || :
    done
    return 0
}

# Per-destination send from alert_fire: while the destination is backing off, alerts queue for one summary.
_alert_deliver() {
    local dest="$1"; shift
    local hold=0 rc=0 now _ALERT_LAST_CODE=000
    now=$(date +%s)
    hold=$(cat "$ALERT_STATE_DIR/backoff.$dest" 2>/dev/null) || hold=0
    [[ "$hold" =~ ^[0-9]{1,12}$ ]] || hold=0
    (( hold > now + 300 )) && hold=$(( now + 300 ))
    if (( hold > now )); then
        _alert_enqueue "$dest" "$@"
    else
        _ALERT_HOLD_429=1 "_alert_send_$dest" "$@" || rc=$?
        case "$rc" in
            2) _alert_enqueue "$dest" "$@" ;;
            1) _alert_send_failed "$dest" "$_ALERT_LAST_CODE" "${4:-}" ;;
        esac
    fi
    [[ -s "$ALERT_STATE_DIR/queue.$dest" ]] && _alert_flush "$dest"
    return 0
}

# Senders return 0 when unconfigured and post through _alert_post, which records failures.
# The body carries attacker-controlled log text, so each sender escapes it and disables mentions where the API allows.

# allowed_mentions.parse=[] stops @everyone / role pings.
_alert_send_discord() {
    [[ -z "${DISCORD_WEBHOOK:-}" ]] && return 0
    local title="$1" body="$2" color="${3:-15158332}"
    local payload
    payload=$(printf '{"embeds":[{"title":%s,"description":%s,"color":%d}],"allowed_mentions":{"parse":[]}}' \
        "$(json_escape "$title")" "$(json_escape "$body")" "$color")
    _alert_post discord -H "Content-Type: application/json" \
         -d "$payload" "$DISCORD_WEBHOOK"
}

# link_names=0 keeps `<@channel>` literal; the body goes in a code block with backticks swapped for single quotes.
_alert_send_slack() {
    [[ -z "${SLACK_WEBHOOK:-}" ]] && return 0
    local title="$1" body="$2"
    local text
    text="*$(json_escape "$title" | sed 's/^"//; s/"$//')*\n\`\`\`$(printf '%s' "$body" | sed 's/`/'\''/g')\`\`\`"
    local payload
    payload=$(printf '{"text":%s,"mrkdwn":true,"link_names":0}' \
        "$(json_escape "$text")")
    _alert_post slack -H "Content-Type: application/json" \
         -d "$payload" "$SLACK_WEBHOOK"
}

# parse_mode=HTML, so every value goes through html_escape.
_alert_send_telegram() {
    [[ -z "${TELEGRAM_BOT_TOKEN:-}" || -z "${TELEGRAM_CHAT_ID:-}" ]] && return 0
    local title="$1" body="$2"
    local safe_title safe_body
    safe_title=$(html_escape "$title")
    safe_body=$(html_escape "$body")
    local text="<b>${safe_title}</b>
<pre>${safe_body}</pre>"
    local payload
    payload=$(printf '{"chat_id":%s,"text":%s,"parse_mode":"HTML","disable_web_page_preview":true,"disable_notification":false}' \
        "$(json_escape "$TELEGRAM_CHAT_ID")" "$(json_escape "$text")")
    _alert_post telegram -H "Content-Type: application/json" \
         -d "$payload" "https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage"
}

# Free-form POST driven by WEBHOOK_TEMPLATE; the color-to-severity mapping matches alerts.log.
_alert_send_webhook() {
    [[ -z "${WEBHOOK_URL:-}" ]] && return 0
    local title="$1" body="$2" color="${3:-15158332}" rule_key="${4:-}"
    local sev
    case "$color" in
        15158332|16711680)  sev=crit ;;
        16753920|15844367)  sev=warn ;;
        *)                  sev=info ;;
    esac
    # Single pass, so a placeholder inside a substituted value stays literal.
    local rest="${WEBHOOK_TEMPLATE:-\"%TITLE%\"}" payload=""
    while [[ "$rest" == *%* ]]; do
        payload+="${rest%%\%*}"
        rest="${rest#*\%}"
        case "$rest" in
            TITLE%*) payload+=$(json_escape "$title");    rest="${rest#TITLE%}" ;;
            BODY%*)  payload+=$(json_escape "$body");     rest="${rest#BODY%}" ;;
            SEV%*)   payload+=$(json_escape "$sev");      rest="${rest#SEV%}" ;;
            RULE%*)  payload+=$(json_escape "$rule_key"); rest="${rest#RULE%}" ;;
            *)       payload+='%' ;;
        esac
    done
    payload+="$rest"
    local ctype="${WEBHOOK_CONTENT_TYPE:-application/json}"
    _alert_post webhook -H "Content-Type: ${ctype}" \
         -d "$payload" "$WEBHOOK_URL"
}

# Room IDs are percent-encoded; the txn id only needs to be unique within the server's dedup window.
_alert_send_matrix() {
    [[ -z "${MATRIX_HOMESERVER:-}" || -z "${MATRIX_TOKEN:-}" || -z "${MATRIX_ROOM:-}" ]] && return 0
    local title="$1" body="$2"
    local safe_title safe_body
    safe_title=$(html_escape "$title")
    safe_body=$(html_escape "$body")
    local formatted="<b>${safe_title}</b><br/><pre>${safe_body}</pre>"
    local plain="${title}

${body}"
    local payload
    payload=$(printf '{"msgtype":"m.text","body":%s,"format":"org.matrix.custom.html","formatted_body":%s}' \
        "$(json_escape "$plain")" "$(json_escape "$formatted")")
    local room_enc txn_id
    room_enc=$(_url_encode "$MATRIX_ROOM")
    txn_id="milog-$(date +%s)-$RANDOM"
    local hs="${MATRIX_HOMESERVER%/}"
    _alert_post matrix -X PUT \
         -H "Authorization: Bearer ${MATRIX_TOKEN}" \
         -H "Content-Type: application/json" \
         -d "$payload" \
         "${hs}/_matrix/client/v3/rooms/${room_enc}/send/m.room.message/${txn_id}"
}

# Silences: explicit mutes that outrank cooldown and dedup.
# alerts.silences rows: key-or-glob, until, added, added_by, message. Expired rows are pruned lazily.

# 30s / 5m / 2h / 1d (or bare seconds) -> seconds, up to 3650d; returns 1 on bad input.
alert_silence_parse_duration() {
    local s="${1:-}" n unit=1
    # `${unit,,}` is bash 4+ only.
    case "$s" in
        *[sS]) n="${s%?}" ;;
        *[mM]) n="${s%?}" unit=60 ;;
        *[hH]) n="${s%?}" unit=3600 ;;
        *[dD]) n="${s%?}" unit=86400 ;;
        *)     n="$s" ;;
    esac
    # At most nine significant digits, so the multiply can't overflow.
    [[ "$n" =~ ^0*([0-9]{1,9})$ ]] || return 1
    n=$(( 10#${BASH_REMATCH[1]} * unit ))
    (( n <= 3650 * 86400 )) || return 1
    printf '%s' "$n"
}

# Prints the matching row; `[[ == $key ]]` is a glob match, so `exploit:*` covers every exploit rule.
alert_is_silenced() {
    local rule="${1:-}"
    [[ -n "$rule" ]] || return 1
    local f="$ALERT_STATE_DIR/alerts.silences"
    [[ -f "$f" ]] || return 1
    local now; now=$(date +%s)
    local key until_epoch added_epoch added_by message
    while IFS=$'\t' read -r key until_epoch added_epoch added_by message; do
        [[ -z "$key" ]] && continue
        [[ "$until_epoch" =~ ^[0-9]+$ ]] || continue
        (( until_epoch > now )) || continue
        # shellcheck disable=SC2053
        if [[ "$rule" == "$key" || "$rule" == $key ]]; then
            printf '%s\t%s\t%s\t%s\t%s\n' \
                "$key" "$until_epoch" "$added_epoch" "$added_by" "$message"
            return 0
        fi
    done < "$f"
    return 1
}

# Replaces any row for the same key, so re-silencing extends instead of stacking.
alert_silence_add() {
    local key="$1" duration_seconds="$2" message="${3:-}"
    local f="$ALERT_STATE_DIR/alerts.silences"
    mkdir -p "$ALERT_STATE_DIR" 2>/dev/null || return 1
    local now until_epoch who
    now=$(date +%s)
    until_epoch=$(( now + duration_seconds ))
    who="${USER:-$(id -un 2>/dev/null || echo unknown)}"
    message="${message//$'\t'/ }"
    message="${message//$'\r'/ }"
    message="${message//$'\n'/ }"
    message="${message:0:200}"
    local tmp
    tmp=$(mktemp "$f.add.XXXXXX" 2>/dev/null) || return 1
    {
        # Also drops expired rows so the file doesn't grow.
        MILOG_K="$key" awk -F'\t' -v now="$now" 'BEGIN{OFS="\t"} $1 != ENVIRON["MILOG_K"] && $2+0 > now' \
            "$f" 2>/dev/null
        printf '%s\t%s\t%s\t%s\t%s\n' "$key" "$until_epoch" "$now" "$who" "$message"
    } > "$tmp" && mv "$tmp" "$f" 2>/dev/null
    [[ -f "$tmp" ]] && rm -f "$tmp"
    printf '%s' "$until_epoch"
}

# Returns 1 when no row matched.
alert_silence_remove() {
    local key="$1"
    local f="$ALERT_STATE_DIR/alerts.silences"
    [[ -f "$f" ]] || return 1
    # awk field compare instead of grep with a literal tab, which BSD grep handles differently.
    MILOG_K="$key" awk -F'\t' 'BEGIN{found=1} $1==ENVIRON["MILOG_K"] {found=0; exit} END{exit found}' \
        "$f" 2>/dev/null \
        || return 1
    local tmp
    tmp=$(mktemp "$f.rm.XXXXXX" 2>/dev/null) || return 1
    MILOG_K="$key" awk -F'\t' 'BEGIN{OFS="\t"} $1 != ENVIRON["MILOG_K"]' "$f" 2>/dev/null > "$tmp" \
        && mv "$tmp" "$f" 2>/dev/null
    [[ -f "$tmp" ]] && rm -f "$tmp"
    return 0
}

# Raw TSV, newest first.
alert_silence_list_active() {
    local f="$ALERT_STATE_DIR/alerts.silences"
    [[ -f "$f" ]] || return 0
    local now; now=$(date +%s)
    awk -F'\t' -v now="$now" 'BEGIN{OFS="\t"} $2+0 > now' "$f" 2>/dev/null \
        | sort -t $'\t' -k3,3 -rn
}

# Destinations for a rule from ALERT_ROUTES: exact key, then prefix before `:`, then `default`.
# Empty output means fan out to every configured destination.
_alert_route_for() {
    local rule_key="${1:-}"
    local routes="${ALERT_ROUTES:-}"
    [[ -z "$routes" ]] && return 0     # unset → empty → fan-out path

    local prefix="${rule_key%%:*}"
    local default_val="" exact_val="" prefix_val=""
    local line key val

    # The first occurrence of each key wins.
    while IFS= read -r line; do
        line="${line%%#*}"
        # trim whitespace both sides
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        [[ -z "$line" ]] && continue
        # Split on the first ": " so keys like `disk:/` keep their colon.
        if [[ "$line" == *": "* ]]; then
            key="${line%%: *}"
            val="${line#*: }"
        else
            # Tolerate `key:value` without space too.
            key="${line%%:*}"
            val="${line#*:}"
            val="${val# }"
        fi
        # trim both sides (value can still have trailing whitespace)
        key="${key#"${key%%[![:space:]]*}"}"
        key="${key%"${key##*[![:space:]]}"}"
        val="${val#"${val%%[![:space:]]*}"}"
        val="${val%"${val##*[![:space:]]}"}"

        if   [[ "$key" == "default" ]]; then
            [[ -z "$default_val" ]] && default_val="$val"
        elif [[ "$key" == "$rule_key" ]]; then
            [[ -z "$exact_val"   ]] && exact_val="$val"
        elif [[ "$key" == "$prefix" ]]; then
            [[ -z "$prefix_val"  ]] && prefix_val="$val"
        fi
    done <<< "$routes"

    if   [[ -n "$exact_val"   ]]; then printf '%s' "$exact_val"
    elif [[ -n "$prefix_val"  ]]; then printf '%s' "$prefix_val"
    elif [[ -n "$default_val" ]]; then printf '%s' "$default_val"
    fi
}

# Runs every executable in HOOKS_DIR/on_alert.d/ in the background with MILOG_RULE_KEY, MILOG_TITLE, MILOG_BODY,
# MILOG_SEV, MILOG_COLOR, MILOG_TS and MILOG_IP set. Non-zero exits are logged to hooks.log, never propagated.
_alert_run_hooks() {
    local hook_dir="${HOOKS_DIR:-$HOME/.config/milog/hooks}/on_alert.d"
    [[ -d "$hook_dir" ]] || return 0

    local title="$1" body="$2" color="${3:-15158332}" rule_key="${4:-}" ip="${5:-}"
    local sev
    case "$color" in
        15158332|16711680)  sev=crit ;;
        16753920|15844367)  sev=warn ;;
        *)                  sev=info ;;
    esac

    local hook_log="${ALERT_STATE_DIR:-$HOME/.cache/milog}/hooks.log"
    mkdir -p "$(dirname "$hook_log")" 2>/dev/null || true
    local ts; ts=$(date +%s)
    local timeout_s="${ALERT_HOOK_TIMEOUT:-10}"
    local have_timeout=0
    command -v timeout >/dev/null 2>&1 && have_timeout=1

    local hook
    # Glob order lets users prefix names with numbers to order hooks.
    for hook in "$hook_dir"/*; do
        [[ -x "$hook" && -f "$hook" ]] || continue
        (
            local rc out
            if (( have_timeout )); then
                out=$(MILOG_RULE_KEY="$rule_key" \
                      MILOG_TITLE="$title"       \
                      MILOG_BODY="$body"         \
                      MILOG_SEV="$sev"           \
                      MILOG_COLOR="$color"       \
                      MILOG_TS="$ts"             \
                      MILOG_IP="$ip"             \
                      timeout "$timeout_s" "$hook" 2>&1)
                rc=$?
            else
                out=$(MILOG_RULE_KEY="$rule_key" \
                      MILOG_TITLE="$title"       \
                      MILOG_BODY="$body"         \
                      MILOG_SEV="$sev"           \
                      MILOG_COLOR="$color"       \
                      MILOG_TS="$ts"             \
                      MILOG_IP="$ip"             \
                      "$hook" 2>&1)
                rc=$?
            fi
            if (( rc != 0 )); then
                # TSV row: epoch \t hook-basename \t exit-code \t output-first-line
                local base; base=$(basename "$hook")
                local first; first=$(printf '%s' "$out" | head -1 | tr -d '\t\r')
                printf '%s\t%s\t%d\t%s\n' "$ts" "$base" "$rc" "${first:0:200}" \
                    >> "$hook_log" 2>/dev/null || true
            fi
        ) &
    done
}

# alert_fire <title> <body> [color] [rule_key] [ip]. Each destination is sent in the background; ip only reaches hooks.
alert_fire() {
    [[ "${ALERTS_ENABLED:-0}" != "1" ]] && return 0
    local title="$1" body="$2" color="${3:-15158332}" rule_key="${4:-}" ip="${5:-}"
    # Silenced fires are not recorded either; the silence row is the audit trail.
    if [[ -n "$rule_key" ]] && alert_is_silenced "$rule_key" >/dev/null; then
        return 0
    fi
    # Record first so the log has the fire even if delivery fails.
    _alert_record "$rule_key" "$title" "$body" "$color"

    # Hooks run before the curl check; they don't need it.
    _alert_run_hooks "$title" "$body" "$color" "$rule_key" "$ip"

    command -v curl >/dev/null 2>&1 || return 0

    local route
    route=$(_alert_route_for "$rule_key")

    if [[ -z "$route" ]]; then
        _alert_deliver discord  "$title" "$body" "$color" "$rule_key" &
        _alert_deliver slack    "$title" "$body" "$color" "$rule_key" &
        _alert_deliver telegram "$title" "$body" "$color" "$rule_key" &
        _alert_deliver matrix   "$title" "$body" "$color" "$rule_key" &
        _alert_deliver webhook  "$title" "$body" "$color" "$rule_key" &
        return 0
    fi

    # Unknown destination names are ignored; `skip` still records to alerts.log but sends nothing.
    local dest
    for dest in $route; do
        case "$dest" in
            discord)   _alert_deliver discord  "$title" "$body" "$color" "$rule_key" & ;;
            slack)     _alert_deliver slack    "$title" "$body" "$color" "$rule_key" & ;;
            telegram)  _alert_deliver telegram "$title" "$body" "$color" "$rule_key" & ;;
            matrix)    _alert_deliver matrix   "$title" "$body" "$color" "$rule_key" & ;;
            webhook)   _alert_deliver webhook  "$title" "$body" "$color" "$rule_key" & ;;
            skip|none) : ;;
            *)         : ;;   # unknown type — silently drop (forward-compat)
        esac
    done
}

# Old name for alert_fire.
alert_discord() { alert_fire "$@"; }

# Redacted previews for `alert status` and `config`: enough to identify the target, never the secret.

_alert_redact_discord() {
    local w="${1:-}"
    [[ -z "$w" ]] && return 0
    if [[ "$w" =~ ^(https?://[^/]+/api/webhooks/[0-9]+/).* ]]; then
        printf '%s****' "${BASH_REMATCH[1]}"
    else
        printf '%.40s…' "$w"
    fi
}

_alert_redact_slack() {
    local w="${1:-}"
    [[ -z "$w" ]] && return 0
    # Slack: https://hooks.slack.com/services/T<workspace>/B<webhook>/<secret>
    if [[ "$w" =~ ^(https?://hooks\.slack\.com/services/[A-Z0-9]+/[A-Z0-9]+/).* ]]; then
        printf '%s****' "${BASH_REMATCH[1]}"
    else
        printf '%.40s…' "$w"
    fi
}

_alert_redact_telegram() {
    local token="${1:-}" chat="${2:-}"
    [[ -z "$token" || -z "$chat" ]] && return 0
    # The bot id is visible to anyone who messages the bot; only the secret is masked.
    local bot_id="${token%%:*}"
    printf 'bot%s:**** chat=%s' "$bot_id" "$chat"
}

_alert_redact_matrix() {
    local hs="${1:-}" token="${2:-}" room="${3:-}"
    [[ -z "$hs" || -z "$token" || -z "$room" ]] && return 0
    printf '%s  room=%s  token=****' "${hs%/}" "$room"
}

# The secret's position is unknown, so keep only scheme, host and first path segment.
_alert_redact_webhook() {
    local w="${1:-}"
    [[ -z "$w" ]] && return 0
    if [[ "$w" =~ ^(https?://[^/]+/[^/?]+) ]]; then
        printf '%s/****' "${BASH_REMATCH[1]}"
    else
        printf '%.40s…' "$w"
    fi
}

# Succeeds when at least one destination has every setting it needs; same args as _alert_destinations_status.
_alert_any_destination() {
    local d="${1:-}" s="${2:-}" tt="${3:-}" tc="${4:-}" mh="${5:-}" mt="${6:-}" mr="${7:-}" wh="${8:-}"
    [[ -n "$d$s$wh" ]] || [[ -n "$tt" && -n "$tc" ]] || [[ -n "$mh" && -n "$mt" && -n "$mr" ]]
}

# Takes values as args so `alert status` can pass ones read from another user's config file.
# Args: discord_url slack_url tg_token tg_chat matrix_hs matrix_token matrix_room webhook_url
_alert_destinations_status() {
    local d="${1:-}" s="${2:-}" tt="${3:-}" tc="${4:-}" mh="${5:-}" mt="${6:-}" mr="${7:-}" wh="${8:-}"
    local preview

    if [[ -n "$d" ]]; then
        preview=$(_alert_redact_discord "$d")
        printf "    %-10s ${G}✓ set${NC}   %s\n" "discord" "$preview"
    else
        printf "    %-10s ${D}—${NC}\n" "discord"
    fi

    if [[ -n "$s" ]]; then
        preview=$(_alert_redact_slack "$s")
        printf "    %-10s ${G}✓ set${NC}   %s\n" "slack" "$preview"
    else
        printf "    %-10s ${D}—${NC}\n" "slack"
    fi

    if [[ -n "$tt" && -n "$tc" ]]; then
        preview=$(_alert_redact_telegram "$tt" "$tc")
        printf "    %-10s ${G}✓ set${NC}   %s\n" "telegram" "$preview"
    elif [[ -n "$tt" || -n "$tc" ]]; then
        printf "    %-10s ${Y}partial${NC} need both TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID\n" "telegram"
    else
        printf "    %-10s ${D}—${NC}\n" "telegram"
    fi

    if [[ -n "$mh" && -n "$mt" && -n "$mr" ]]; then
        preview=$(_alert_redact_matrix "$mh" "$mt" "$mr")
        printf "    %-10s ${G}✓ set${NC}   %s\n" "matrix" "$preview"
    elif [[ -n "$mh" || -n "$mt" || -n "$mr" ]]; then
        printf "    %-10s ${Y}partial${NC} need MATRIX_HOMESERVER + MATRIX_TOKEN + MATRIX_ROOM\n" "matrix"
    else
        printf "    %-10s ${D}—${NC}\n" "matrix"
    fi

    if [[ -n "$wh" ]]; then
        preview=$(_alert_redact_webhook "$wh")
        printf "    %-10s ${G}✓ set${NC}   %s\n" "webhook" "$preview"
    else
        printf "    %-10s ${D}—${NC}\n" "webhook"
    fi
}

# Returns 0 and stamps alerts.state when $1 hasn't fired within ALERT_COOLDOWN, else 1.
# With a fingerprint in $2, both gates must pass before either is stamped, so a deduped hit doesn't start the cooldown.
alert_should_fire() {
    local key="${1//[[:cntrl:]]/_}" fp="${2:-}" lockfd rc
    mkdir -p "$ALERT_STATE_DIR" 2>/dev/null || return 1
    # The daemon and an interactive mode can race the read-check-write; serialise it when flock exists.
    if command -v flock >/dev/null 2>&1 \
       && { exec {lockfd}>>"$ALERT_STATE_DIR/alerts.lock"; } 2>/dev/null; then
        flock -w 5 "$lockfd" 2>/dev/null
        _alert_gate "$key" "$fp"; rc=$?
        exec {lockfd}>&-
        return "$rc"
    fi
    _alert_gate "$key" "$fp"
}

_alert_gate() {
    local key="$1" fp="$2"
    local state_file="$ALERT_STATE_DIR/alerts.state"
    local now last
    now=$(date +%s)
    # ENVIRON, not -v: -v would turn a key like \143pu into cpu.
    last=$(MILOG_K="$key" awk -F'\t' '$1==ENVIRON["MILOG_K"] {print $2; exit}' "$state_file" 2>/dev/null)
    if [[ -n "$last" ]] && (( now - last < ALERT_COOLDOWN )); then
        return 1
    fi
    alert_fingerprint_fresh "$fp" || return 1
    _alert_stamp_key "$key" "$now"
    return 0
}

_alert_stamp_key() {
    local key="${1//[[:cntrl:]]/_}" now="$2" state_file="$ALERT_STATE_DIR/alerts.state" tmp
    # mktemp, not $$: daemon watchers are subshells that share the parent's $$.
    tmp=$(mktemp "$ALERT_STATE_DIR/alerts.state.tmp.XXXXXX" 2>/dev/null) || return 1
    {
        MILOG_K="$key" awk -F'\t' 'BEGIN{OFS="\t"} $1!=ENVIRON["MILOG_K"]' "$state_file" 2>/dev/null
        printf '%s\t%s\n' "$key" "$now"
    } > "$tmp" && mv "$tmp" "$state_file" 2>/dev/null
    [[ -f "$tmp" ]] && rm -f "$tmp"
    return 0
}

# Cross-rule dedup: one log line can match both exploits and probes, so the fingerprint gets one alert per ALERT_DEDUP_WINDOW.
# Pass it as alert_should_fire's second argument rather than calling this after it.
alert_fingerprint_fresh() {
    local fp="$1"
    [[ -n "$fp" ]] || return 0   # no fingerprint → pass through, dedup opt-in
    local state_file="$ALERT_STATE_DIR/alerts.fingerprints"
    local now last tmp
    mkdir -p "$ALERT_STATE_DIR" 2>/dev/null || return 0
    now=$(date +%s)
    # ENVIRON, not -v: -v would expand the \xHH escapes nginx writes for quotes.
    last=$(MILOG_FP="$fp" awk -F'\t' '$1==ENVIRON["MILOG_FP"] {print $2; exit}' "$state_file" 2>/dev/null)
    if [[ -n "$last" ]] && (( now - last < ALERT_DEDUP_WINDOW )); then
        return 1
    fi
    tmp=$(mktemp "$ALERT_STATE_DIR/alerts.fingerprints.tmp.XXXXXX" 2>/dev/null) || return 0
    {
        # Also drop entries older than 2x the window so the file stays bounded.
        MILOG_FP="$fp" awk -v cutoff=$(( now - ALERT_DEDUP_WINDOW * 2 )) \
            -F'\t' 'BEGIN{OFS="\t"} $1!=ENVIRON["MILOG_FP"] && $2>cutoff' "$state_file" 2>/dev/null
        printf '%s\t%s\n' "$fp" "$now"
    } > "$tmp" && mv "$tmp" "$state_file" 2>/dev/null
    [[ -f "$tmp" ]] && rm -f "$tmp"
    return 0
}

# Periodic checks re-detect the same state every tick, so they track it as a condition instead of a cooldown.
# alerts.conditions rows: key, opened, notified, seen, fingerprint ("-" when none), color, title.

# Drops the row for $1 and, given more args, writes them back as its new row.
_alert_cond_put() {
    local key="$1"; shift
    local f="$ALERT_STATE_DIR/alerts.conditions" tmp
    mkdir -p "$ALERT_STATE_DIR" 2>/dev/null || return 1
    tmp=$(mktemp "$f.tmp.XXXXXX" 2>/dev/null) || return 1
    {
        MILOG_K="$key" awk -F'\t' 'BEGIN{OFS="\t"} $1 != ENVIRON["MILOG_K"]' "$f" 2>/dev/null
        if (( $# )); then
            local IFS=$'\t'
            printf '%s\t%s\n' "$key" "$*"
        fi
    } > "$tmp" && mv "$tmp" "$f" 2>/dev/null && return 0
    rm -f "$tmp"
    return 1
}

# alert_condition_open <key> <title> <body> [color] [fingerprint]: fires on open or fingerprint change, else once per ALERT_REMINDER_INTERVAL.
alert_condition_open() {
    [[ "${ALERTS_ENABLED:-0}" == "1" ]] || return 0
    # No row while silenced, so the condition still alerts once the silence ends.
    if alert_is_silenced "${1:-}" >/dev/null; then return 0; fi
    local key="${1//[$'\t\r\n']/ }" title="$2" body="$3" color="${4:-15158332}" fp="${5:-}"
    local f="$ALERT_STATE_DIR/alerts.conditions" now row opened notified seen old_fp
    local reminder="${ALERT_REMINDER_INTERVAL:-86400}"
    [[ "$reminder" =~ ^[0-9]{1,9}$ ]] || reminder=86400
    now=$(date +%s)
    if [[ -n "$fp" ]]; then fp=$(printf '%s' "$fp" | cksum | awk '{print $1}'); else fp="-"; fi
    row=$(MILOG_K="$key" awk -F'\t' '$1 == ENVIRON["MILOG_K"] {print; exit}' "$f" 2>/dev/null) || row=""
    if [[ -z "$row" ]]; then
        opened=$now notified=$now
        alert_fire "$title" "$body" "$color" "$key" &
    else
        IFS=$'\t' read -r _ opened notified seen old_fp _ <<< "$row"
        [[ "$opened" =~ ^[0-9]+$ ]] || opened=$now
        [[ "$notified" =~ ^[0-9]+$ ]] || notified=$now
        if [[ "$fp" != "$old_fp" ]]; then
            notified=$now
            alert_fire "$title" "$body" "$color" "$key" &
        elif (( reminder > 0 && now - notified >= reminder )); then
            notified=$now
            alert_fire "Still open: $title" "$body
open for $(( (now - opened) / 3600 ))h" "$color" "$key" &
        fi
    fi
    _alert_cond_put "$key" "$opened" "$notified" "$now" "$fp" "$color" "${title//[$'\t\r\n']/ }" \
        || echo "milog: cannot write $f; $key will alert again next check" >&2
}

# alert_condition_sweep <prefix> <since>: conditions under prefix not seen since the tick began have cleared.
alert_condition_sweep() {
    local prefix="$1" since="$2" f="$ALERT_STATE_DIR/alerts.conditions"
    [[ -f "$f" ]] || return 0
    local key opened notified seen fp color title now
    now=$(date +%s)
    while IFS=$'\t' read -r key opened notified seen fp color title; do
        [[ -n "$key" ]] || continue
        _alert_cond_put "$key" || continue
        [[ "$opened" =~ ^[0-9]+$ ]] || opened=$now
        alert_fire "Resolved: $title" "condition cleared after $(( (now - opened) / 60 ))m" 3066993 "$key" &
    done < <(MILOG_P="$prefix" awk -F'\t' -v s="$since" 'index($1, ENVIRON["MILOG_P"]) == 1 && $4 + 0 < s + 0' "$f" 2>/dev/null)
}

# Forgets open conditions under prefix without alerting, for when the operator re-baselines.
alert_condition_close() {
    local f="$ALERT_STATE_DIR/alerts.conditions" tmp
    [[ -f "$f" ]] || return 0
    tmp=$(mktemp "$f.tmp.XXXXXX" 2>/dev/null) \
        && MILOG_P="$1" awk -F'\t' 'index($1, ENVIRON["MILOG_P"]) != 1' "$f" > "$tmp" 2>/dev/null \
        && mv "$tmp" "$f" 2>/dev/null && return 0
    [[ -n "${tmp:-}" ]] && rm -f "$tmp"
    echo "milog: cannot update $f; $1 conditions stay open until the next check clears them" >&2
}

# Logs and alerts when send_failures.log grew since the last call; send_failures.seen holds the line count.
# Also requeues batches a dead flusher left mid-send and restarts flushing for anything still held.
_alert_delivery_check() {
    local flog="$ALERT_STATE_DIR/send_failures.log" seen_f="$ALERT_STATE_DIR/send_failures.seen"
    local total=0 seen=0 new summary f dest
    for f in "$ALERT_STATE_DIR"/queue.*.send.*; do
        [[ -f "$f" && -n "$(find "$f" -mmin +5 2>/dev/null)" ]] || continue
        dest="${f##*/queue.}"; dest="${dest%%.send.*}"
        case "$dest" in discord|slack|telegram|matrix|webhook) ;; *) continue ;; esac
        cat "$f" >> "$ALERT_STATE_DIR/queue.$dest" && rm -f "$f"
    done
    for dest in discord slack telegram matrix webhook; do
        if [[ -s "$ALERT_STATE_DIR/queue.$dest" ]]; then _alert_flush "$dest" & fi
    done
    [[ -f "$flog" ]] && total=$(wc -l < "$flog" | tr -d ' ')
    seen=$(cat "$seen_f" 2>/dev/null) || seen=0
    [[ "$seen" =~ ^[0-9]+$ ]] || seen=0
    # Rotation shrinks the log below the saved count.
    (( total < seen )) && seen=0
    (( total > seen )) || return 0
    _alert_state_write "$seen_f" "$total" || return 0
    # The delivery alert's own failures don't count, or a dead destination would re-alert every hour.
    summary=$(tail -n "$(( total - seen ))" "$flog" | awk -F'\t' '$4 != "milog:delivery"')
    [[ -n "$summary" ]] || return 0
    new=$(printf '%s\n' "$summary" | wc -l | tr -d ' ')
    summary=$(printf '%s\n' "$summary" | awk -F'\t' '{c[$2 " HTTP " ($3 == "" ? "000" : $3)]++} END {for (k in c) printf "%s x%d\n", k, c[k]}' | sort)
    _dlog "WARNING: $new alert deliveries failed since the last check: ${summary//$'\n'/, }"
    alert_fire "MiLog: $new alert deliveries failed" "$(_alert_fence "$summary")" 16753920 "milog:delivery"
}

# `<ip>:<path>` with the query string stripped; empty when the line doesn't parse.
alert_fingerprint_from_line() {
    local line="$1"
    local ip path
    read -r ip path <<< "$(awk '{
        p = $7
        sub(/\?.*/, "", p)
        print $1, p
    }' <<< "$line")"
    [[ -n "$ip" && -n "$path" ]] || { printf ''; return; }
    printf '%s:%s' "$ip" "$path"
}

# Prints the `# version: N` from the first line of a rules file on stdin.
_rules_version() {
    sed -n '1s/^# version: \([0-9][0-9]*\)$/\1/p'
}

# Prints the version of a valid rules file; otherwise prints the reason to stderr and fails.
_rules_check() {
    local f="$1" version bad kind name re rc
    version=$(_rules_version < "$f")
    [[ -n "$version" ]] || { echo "$f: first line must be '# version: N'" >&2; return 1; }
    bad=$(awk -F'\t' '!/^#/ && NF && !(NF == 3 && $1 ~ /^(exploit|probe|category)$/ && $2 != "" && $3 != "") { print NR; exit }' "$f")
    [[ -z "$bad" ]] || { echo "$f:$bad: want <exploit|probe|category><TAB><name><TAB><regex>" >&2; return 1; }
    for kind in exploit probe; do
        grep -q "^$kind"$'\t' "$f" || { echo "$f: no $kind rules" >&2; return 1; }
    done
    while IFS=$'\t' read -r kind name re || [[ -n "$kind" ]]; do
        [[ -n "$kind" && "$kind" != \#* ]] || continue
        # Exit 2 is a bad regex; 0 means it matches an empty line and would flag every request.
        rc=0; grep -Eq -- "$re" <<< "" 2>/dev/null || rc=$?
        (( rc == 1 )) || { echo "$f: $kind/$name: regex does not compile or matches everything: $re" >&2; return 1; }
    done < "$f"
    printf '%s' "$version"
}

# RULES_FILE wins when it passes _rules_check; otherwise the rules baked in by build.sh apply.
_rules_load() {
    local text="" kind name re
    if [[ -f "$RULES_FILE" ]]; then
        if _rules_check "$RULES_FILE" >/dev/null; then
            text=$(cat "$RULES_FILE")
        else
            echo "milog: ignoring $RULES_FILE, using the built-in rules" >&2
        fi
    fi
    [[ -n "$text" ]] || text=$(_rules_default)
    RULES_EXPLOIT="" RULES_PROBE="" RULES_CATEGORY_NAMES=() RULES_CATEGORY_RES=()
    while IFS=$'\t' read -r kind name re; do
        case "$kind" in
            exploit)  RULES_EXPLOIT+="${RULES_EXPLOIT:+|}$re" ;;
            probe)    RULES_PROBE+="${RULES_PROBE:+|}$re" ;;
            category) RULES_CATEGORY_NAMES+=("$name"); RULES_CATEGORY_RES+=("$re") ;;
        esac
    done <<< "$text"
    # The AI crawler list is shared with health/top, so it is not duplicated in the rules file.
    RULES_PROBE+="|$AI_CRAWLER_UA_RE"
}

# First matching category row names the alert's rule key; needs _rules_load first.
_exploit_category() {
    local line="$1" cat="other" i
    shopt -s nocasematch
    for i in "${!RULES_CATEGORY_RES[@]}"; do
        if [[ "$line" =~ ${RULES_CATEGORY_RES[$i]} ]]; then
            cat="${RULES_CATEGORY_NAMES[$i]}"
            break
        fi
    done
    shopt -u nocasematch
    printf '%s' "$cat"
}

