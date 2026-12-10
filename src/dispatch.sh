show_help() {
    echo -e "
${W}MiLog${NC} — nginx + system monitor

${W}USAGE${NC}  $0 [command] [args]

${W}DASHBOARDS${NC}
  ${C}monitor${NC}            bash dashboard: nginx + CPU/MEM/DISK + workers
                     ${D}keys: q=quit  p=pause  r=refresh  +/-=rate${NC}
  ${C}tui${NC}                rich Charm TUI ${D}(needs milog-tui Go binary; build.sh builds it)${NC}
  ${C}rate${NC}               nginx-only req/min dashboard
  ${C}daemon${NC}             headless alerter — no TUI, fires every configured destination

${W}ANALYSIS${NC}
  ${C}health${NC}             2xx/3xx/4xx/5xx per app
  ${C}top [N]${NC}            top N source IPs  ${D}(default: 10)${NC}
  ${C}top-ip-by-app [N]${NC}  top N source IPs per app  ${D}(default: 5)${NC}
  ${C}top-paths [N]${NC}      top N URLs — req/4xx/5xx/p95 per path  ${D}(default: 20)${NC}
  ${C}attacker <IP>${NC}      forensic view: one IP's activity across all apps
  ${C}slow [N]${NC}           top N slow endpoints by p95  ${D}(requires \$request_time; excludes WS)${NC}
  ${C}ws [N]${NC}             WebSocket session metrics — count, duration, top paths
  ${C}stats <app>${NC}        hourly request histogram
  ${C}suspects [N] [W]${NC}   heuristic bot ranking ${D}(top N=20, window=2000 lines/app)${NC}
  ${C}trend [app] [H]${NC}    sparkline of req/min from history ${D}(default: all apps, 24h)${NC}
  ${C}diff${NC}               per-app req: now vs 1d ago vs 7d ago
  ${C}auto-tune [D]${NC}      suggest thresholds from history + alert noise  ${D}(default: 7 days)${NC}
  ${C}replay <file>${NC}      postmortem summary for one archived log file
  ${C}search <pat> ...${NC}   grep across all apps (flags: --since/--app/--path/--regex/--archives)

${W}ALERTING${NC}
  ${C}alert on [URL]${NC}     enable alerts + install systemd service
  ${C}alert off${NC}          disable alerts + stop service
  ${C}alert status${NC}       webhook / service / recent-fire state
  ${C}alert test${NC}         send a test alert to every destination
  ${C}alert stats [W]${NC}    fires per rule ${D}(default 7d)${NC}
  ${C}alerts [window]${NC}    local fire history ${D}(today / Nh / Nd / Nw / all)${NC}
  ${C}silence ...${NC}        mute a rule while on-call works the fix ${D}(milog silence --help)${NC}
  ${C}digest [window]${NC}     exec-summary (day / week / Nh / Nd)
  ${C}report [window]${NC}     static markdown / HTML report ${D}(default 7d; --html, -o FILE)${NC}

${W}DIAGNOSTICS${NC}
  ${C}doctor${NC}             checklist: tools, logs, log format, webhook, history, geoip, systemd
  ${C}bottleneck [--json]${NC} one-shot host-slowdown audit: saturated resource + culprit processes
  ${C}version${NC}            milog and companion binary versions
  ${C}update [--check]${NC}   install the latest GitHub release over this milog

${W}WEB UI${NC} ${D}(read-only, token-gated, loopback-only by default)${NC}
  ${C}web${NC}                start the local HTTP dashboard (foreground)
  ${C}web stop${NC}           kill the running dashboard (systemd or foreground)
  ${C}web status${NC}         is it running? on what port?
  ${C}web install-service${NC}   install + start systemd user unit (always-on)
  ${C}web uninstall-service${NC} remove the systemd user unit
  ${C}web rotate-token${NC}   regenerate the web token in place

${W}CONFIG${NC}
  ${C}config${NC}             show resolved config + path
  ${C}config validate${NC}    check for typos, bad ranges, unreachable paths
  ${C}config init${NC}        create template config file
  ${C}config add <app>${NC}   append app to LOGS
  ${C}config rm  <app>${NC}   remove app from LOGS
  ${C}config dir <path>${NC}  set LOG_DIR
  ${C}config set <K> <V>${NC} set any variable (REFRESH, THRESH_*, …)
  ${C}config edit${NC}        open in \$EDITOR

${W}TAILING${NC}
  ${C}(none) / logs${NC}      tail all logs, color prefixed  ${D}<- default${NC}
  ${C}errors${NC}             4xx/5xx + app-pattern live tail (or --since for summary)
  ${C}exploits${NC}           LFI / RCE / SQLi / XSS / infra-probe payloads
  ${C}probes${NC}             scanner/bot traffic
  ${C}patterns${NC}           app-error signatures (panics, OOM, stacktraces…)
  ${C}grep <app> <pat>${NC}   filter-tail one app
  ${C}<app>${NC}              raw tail for one app

${W}OPS${NC}
  ${C}install <feature>${NC}  add optional features: geoip / web / history
  ${C}update-rules${NC}       fetch newer exploit/probe rules from the latest release
  ${C}audit fim${NC}           file integrity monitor (baseline + drift)
  ${C}audit persistence${NC}   re-entry surface diff (new cron / systemd / rc.local)
  ${C}audit ports${NC}         listening-port baseline (new TCP/UDP listeners)
  ${C}audit yara${NC}          YARA scan over webroot (webshell + obfuscation rules)
  ${C}audit accounts${NC}      passwd / sudoers / SSH-key line-level diff
  ${C}audit rootkit${NC}       hidden-process / ld.so.preload / tmp-exec heuristics
  ${C}audit history${NC}       drift the daemon recorded over the last 7 days

${W}KERNEL OBSERVABILITY${NC} (Linux only — needs ${C}milog-probe${NC} sidecar)
  ${C}probe status${NC}              is the eBPF probe sidecar running?
  ${C}probe install-service${NC}     install + start systemd unit (needs sudo)
  ${C}probe uninstall-service${NC}   remove the systemd unit (needs sudo)
  ${C}bench [--full]${NC}     benchmark harness against synthetic fixtures
  ${C}completions <shell>${NC}  install / print bash|zsh|fish completions

${W}MORE HELP${NC}
  ${C}milog <cmd> --help${NC}    detailed help for any command
  ${C}milog config${NC}          current resolved config + destinations + apps
  ${C}milog doctor${NC}          diagnostic checklist

${D}docs → docs/   ·   source → src/   ·   plan → plan.md (gitignored)${NC}
"
}

# `milog <cmd> --help` details; show_help only lists commands.
_cmd_help() {
    local cmd="$1"
    case "$cmd" in
        monitor)
            echo -e "${W}milog monitor${NC} — bash dashboard (refresh-and-redraw)"
            echo -e "  ${D}Keys:${NC} q quit  p pause  r refresh  +/- change rate"
            echo -e "  ${D}Tunes:${NC} REFRESH, THRESH_* (see \`milog config\`)"
            echo -e "  ${D}Richer view:${NC} \`milog tui\` (Go Charm TUI, same data)"
            ;;
        tui)
            echo -e "${W}milog tui${NC} — Charm Bubble Tea TUI (Go binary)"
            echo -e "  ${D}Keys:${NC} q quit  p pause  r refresh  +/- rate  ? help"
            echo -e "        overview: ↑/k ↓/j select  enter/l drill  a alerts  P paths  e errors  t trend"
            echo -e "        focused:  ↑/k ↓/j scroll  f/pgdn page down  b/pgup page up  esc/h back"
            echo -e "  ${D}Tunes:${NC} MILOG_REFRESH env / REFRESH config key"
            echo -e "  ${D}Install:${NC} \`bash build.sh\` in a clone; distro packages land later."
            ;;
        rate)     echo -e "${W}milog rate${NC} — nginx-only req/min dashboard" ;;
        daemon)
            echo -e "${W}milog daemon${NC} — headless alerter; no TUI"
            echo -e "  Runs the rule evaluator on a loop, fires alerts via configured destinations."
            echo -e "  ${D}Refuses to start on config-validate errors; warnings allowed.${NC}"
            ;;
        health)   echo -e "${W}milog health${NC} — 2xx/3xx/4xx/5xx totals per app" ;;
        top)
            echo -e "${W}milog top [N]${NC} — top N source IPs across all apps (default 10)"
            echo -e "  ${D}+country column when GEOIP_ENABLED=1${NC}"
            ;;
        top-ip-by-app|top-by-app)
            echo -e "${W}milog top-ip-by-app [N]${NC} — top N source IPs per app (default 5)"
            echo -e "  ${D}Use when 'milog top' hides per-app scraper patterns${NC}"
            echo -e "  ${D}+country column when GEOIP_ENABLED=1${NC}"
            ;;
        top-paths)
            echo -e "${W}milog top-paths [N]${NC} — top N URLs by req / 4xx / 5xx / p95"
            echo -e "  ${D}Excludes SLOW_EXCLUDE_PATHS (WebSocket paths by default)${NC}"
            ;;
        attacker)
            echo -e "${W}milog attacker <IP>${NC} — forensic view of one IP across apps"
            echo -e "  Per-app requests, top paths, top UAs, classification, sample lines."
            ;;
        slow)
            echo -e "${W}milog slow [N]${NC} — top N slow endpoints by p95"
            echo -e "  ${D}Requires \$request_time in log_format; excludes WebSocket paths.${NC}"
            ;;
        ws)
            echo -e "${W}milog ws [N]${NC} — WebSocket session metrics"
            echo -e "  Duration distribution, longest, long-session flag, top paths per app."
            ;;
        stats)    echo -e "${W}milog stats <app>${NC} — hourly request histogram" ;;
        trend)    echo -e "${W}milog trend [app] [HOURS]${NC} — sparkline from history (HISTORY_ENABLED=1)" ;;
        diff)     echo -e "${W}milog diff${NC} — per-app: now vs 1d ago vs 7d ago" ;;
        auto-tune)echo -e "${W}milog auto-tune [DAYS]${NC} — suggest thresholds from history" ;;
        replay)   echo -e "${W}milog replay <file>${NC} — postmortem for one archived log" ;;
        search)
            echo -e "${W}milog search <pattern> [flags]${NC} — grep across current + archived"
            echo -e "  Flags: --since --app --path --regex --archives --limit"
            ;;
        errors)
            echo -e "${W}milog errors${NC} — live tail or summary report"
            echo -e "  Live:    nginx sources show 4xx/5xx, others show app-pattern matches"
            echo -e "  Summary: ${C}--since 1d${NC} ${C}--source <name>${NC} ${C}--pattern <name>${NC}"
            ;;
        exploits) echo -e "${W}milog exploits${NC} — LFI/RCE/SQLi/XSS/infra-probe live tail" ;;
        probes)   echo -e "${W}milog probes${NC} — scanner/bot traffic live tail" ;;
        patterns)
            echo -e "${W}milog patterns [list]${NC} — app-error pattern detector across all sources"
            echo -e "  Built-ins: Go panic, Python traceback, Java stacktrace, Node UPR, OOM, segfault, ERROR/FATAL/CRITICAL"
            echo -e "  Custom:    APP_PATTERN_<name>='regex' (empty value disables a built-in of the same name)"
            echo -e "  ${C}milog patterns list${NC}  show merged catalog (built-ins + overrides + custom)"
            ;;
        grep)     echo -e "${W}milog grep <app> <pattern>${NC} — filter-tail one app" ;;
        suspects) echo -e "${W}milog suspects [N] [WINDOW]${NC} — heuristic bot ranking" ;;
        config)
            echo -e "${W}milog config [sub]${NC} — show / edit / set / validate"
            echo -e "  Subs: show path init edit add rm dir set validate"
            echo -e "  ${C}milog config validate${NC}   check for typos, invalid ranges, unreachable paths"
            ;;
        alert)
            echo -e "${W}milog alert <sub>${NC} — toggle alerting + systemd service"
            echo -e "  Subs: on off status test stats"
            ;;
        alerts)   echo -e "${W}milog alerts [window]${NC} — fire history (today / Nh / Nd / Nw / all)" ;;
        silence)  echo -e "${W}milog silence <rule> <duration> [message]${NC} — mute a rule"; echo -e "  Also: ${C}milog silence list${NC} · ${C}milog silence clear <rule>${NC}" ;;
        digest)
            echo -e "${W}milog digest [window]${NC} — exec-summary for the period"
            echo -e "  Windows: day (default) / week / 12h / 7d / …"
            ;;
        report)
            echo -e "${W}milog report [window] [--html] [-o FILE]${NC} — static report for sharing"
            echo -e "  Traffic per app, top IPs by 4xx, alert fires per rule, anomalies, audit drift."
            echo -e "  Markdown by default; ${C}--html${NC} writes one self-contained page. Windows as digest (default 7d)."
            ;;
        doctor)   echo -e "${W}milog doctor${NC} — diagnostic checklist" ;;
        bottleneck) echo -e "${W}milog bottleneck${NC}: one-shot host-slowdown audit" ;;
        version|--version|-V) echo -e "${W}milog version${NC} — build stamp of milog and the version of each companion binary found" ;;
        update)
            echo -e "${W}milog update [--check]${NC} — replace milog and its installed companion binaries with the latest release"
            echo -e "  Verifies the tarball against the release's checksums.txt. Refuses package-managed installs."
            echo -e "  ${C}--check${NC}  report only; exit 0 when up to date, 10 when an update exists"
            echo -e "  ${D}Release repo: MILOG_RELEASE_REPO (default chud-lori/milog)${NC}"
            ;;
        web)
            echo -e "${W}milog web${NC} — read-only local HTTP dashboard"
            echo -e "  Subs: start stop status install-service uninstall-service rotate-token"
            ;;
        probe)
            echo -e "${W}milog probe${NC} — eBPF probe sidecar (Linux only)"
            echo -e "  Subs: status install-service uninstall-service"
            echo -e "  Covers: exec / tcp / file / ptrace / kmod / retrans / syscall-rate / bpf-load"
            ;;
        bench)    echo -e "${W}milog bench [--full] [--baseline FILE]${NC} — timing harness" ;;
        completions) echo -e "${W}milog completions <install|bash|zsh|fish>${NC} — install shell completion" ;;
        install)
            echo -e "${W}milog install <feature>${NC} — on-demand feature installer"
            echo -e "  Subs: list, <feature>, remove <feature>"
            echo -e "  Features: geoip / web / history"
            ;;
        update-rules)
            echo -e "${W}milog update-rules${NC}: fetch exploit/probe detection rules from the latest release"
            echo -e "  Checks the SHA-256 against the release's checksums.txt, then that every regex compiles."
            echo -e "  Refuses an older version than the active one; writes ${C}RULES_FILE${NC} atomically."
            echo -e "  ${D}checksums.txt is not a signature: it comes from the same release as the rules.${NC}"
            echo -e "  ${C}--check${NC}  print the active rules' version and age, offline; exits 1 past ${C}RULES_MAX_AGE_DAYS${NC}"
            ;;
        audit)
            echo -e "${W}milog audit <sub>${NC} — point-in-time host integrity scans"
            echo -e "  ${C}fim baseline | check | status${NC}          SHA256 drift on watched files"
            echo -e "  ${C}persistence baseline | check | status${NC}  new files in re-entry surface"
            echo -e "  ${C}ports baseline | check | status${NC}        new TCP/UDP listeners"
            echo -e "  ${C}yara init | scan | status${NC}              YARA scan over webroot"
            echo -e "  ${C}accounts baseline | check | status${NC}     line-level diff over passwd / sudoers / authorized_keys"
            echo -e "  ${C}rootkit check | status${NC}                 hidden-process / ld.so.preload / tmp-exec"
            echo -e "  ${C}history [days]${NC}                         drift the daemon recorded (default 7 days)"
            echo -e "  Watcher runs inside ${C}milog daemon${NC} when ${C}AUDIT_ENABLED=1${NC}"
            echo -e "  YARA additionally needs the system ${C}yara${NC} binary + ${C}AUDIT_YARA_PATHS${NC}"
            echo -e "  Rootkit scan is Linux-only (relies on /proc); silent no-op on macOS / BSD"
            ;;
        *)
            echo -e "${Y}No detailed help for '$cmd'.${NC} Try ${C}milog help${NC}."
            return 1
            ;;
    esac
}

# Dispatch.
if [[ "${2:-}" == "--help" || "${2:-}" == "-h" ]]; then
    _cmd_help "${1:-}"
    exit $?
fi

# Setup and host-level commands must work before any app is configured.
if [[ ${#LOGS[@]} -eq 0 ]]; then
    case "${1:-}" in
        -h|--help|help|config|doctor|bottleneck|version|--version|-V|update|completions|install|update-rules|audit|probe|alert|alerts|silence|bench|_internal_alert) ;;
        *)
            echo "MiLog: no apps configured and none found in $LOG_DIR" >&2
            echo "  Run 'milog config init', set MILOG_APPS=\"a b c\", edit $MILOG_CONFIG, or drop *.access.log into $LOG_DIR" >&2
            exit 1 ;;
    esac
fi

case "${1:-}" in
    monitor)  mode_monitor ;;
    tui)      shift; mode_tui "$@" ;;
    daemon)   mode_daemon ;;
    rate)     mode_rate ;;
    health)   mode_health ;;
    top)      mode_top "${2:-10}" ;;
    top-ip-by-app|top-by-app) mode_top_ip_by_app "${2:-5}" ;;
    top-paths|toppaths) mode_top_paths "${2:-20}" "${3:-}" ;;
    attacker) mode_attacker "${2:-}" ;;
    slow)     mode_slow "${2:-10}" ;;
    ws)       mode_ws "${2:-10}" ;;
    stats)    mode_stats "${2:-}" ;;
    trend)    mode_trend "${2:-}" "${3:-24}" ;;
    replay)   mode_replay "${2:-}" ;;
    search)   shift; mode_search "$@" ;;
    diff)     mode_diff ;;
    auto-tune|autotune|tune) mode_auto_tune "${2:-7}" ;;
    grep)     mode_grep "${2:-}" "${3:-.}" ;;
    errors)   shift; mode_errors "$@" ;;
    exploits) mode_exploits ;;
    probes)   mode_probes ;;
    patterns)
        case "${2:-}" in
            list) mode_patterns_list ;;
            *)    mode_patterns ;;
        esac ;;
    suspects) mode_suspects "${2:-20}" "${3:-2000}" ;;
    config)   shift; mode_config "$@" ;;
    alert)    shift; mode_alert  "$@" ;;
    alerts)   mode_alerts "${2:-today}" ;;
    silence)  shift; mode_silence "$@" ;;
    digest)   mode_digest "${2:-day}" ;;
    report)   shift; mode_report "$@" ;;
    completions) shift; mode_completions "$@" ;;
    bench)    shift; mode_bench "$@" ;;
    install)  shift; mode_install "$@" ;;
    update-rules) shift; mode_update_rules "$@" ;;
    audit)    shift; mode_audit   "$@" ;;
    doctor)   mode_doctor ;;
    bottleneck) mode_bottleneck "${@:2}" ;;
    version|--version|-V) mode_version ;;
    update)   shift; mode_update "$@" ;;
    web)      shift; mode_web "$@" ;;
    probe)    shift; mode_probe "$@" ;;
    # Hidden: milog-probe calls this per rule hit with <rule_key> <title> <body> [color] so the full alert path applies.
    _internal_alert)
        shift
        if (( $# < 3 )); then
            echo -e "${R}_internal_alert: needs <rule_key> <title> <body> [color]${NC}" >&2
            exit 1
        fi
        # Process names are attacker-chosen; a tab or newline would forge rows in alerts.state and alerts.log.
        set -- "${1//[[:cntrl:]]/_}" "${2//[[:cntrl:]]/_}" "${@:3}"
        # milog-probe doesn't filter bursts, so the cooldown gate stops exec floods from spamming.
        if alert_should_fire "$1"; then
            alert_fire "$2" "$3" "${4:-15158332}" "$1"
            # Wait for the backgrounded sends, or systemd cgroup teardown can kill them.
            wait
        fi
        ;;
    -h|--help|help) show_help ;;
    ""|logs)  color_prefix ;;
    *)
        _matching_entry=$(_log_entry_by_name "$1" 2>/dev/null) || _matching_entry=""
        if [[ -n "$_matching_entry" ]]; then
            _reader_cmd=$(_log_reader_cmd "$_matching_entry") || _reader_cmd=""
            if [[ -n "$_reader_cmd" ]]; then
                bash -c "$_reader_cmd"
            else
                echo -e "${R}cannot stream $_matching_entry${NC}"; exit 1
            fi
        else
            echo -e "${R}Unknown command: '$1'${NC}"; show_help; exit 1
        fi ;;
esac
