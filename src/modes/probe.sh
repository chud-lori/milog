# ==============================================================================
# MODE: probe — manage the eBPF probe sidecar (milog-probe) via systemd
#
# Counterpart to `milog web install-service`. The probe is Linux-only and
# privileged (eBPF needs root or CAP_BPF + CAP_PERFMON), so its unit lives
# in /etc/systemd/system/ rather than the user-mode location web uses.
#
# Subcommands:
#   milog probe status                run state + journal pointer
#   sudo milog probe install-service  write + enable + start the unit
#   sudo milog probe uninstall-service stop + disable + remove the unit
#
# Why HOME is baked into the unit:
#   The probe shells out to `milog _internal_alert` for every rule hit.
#   Since the probe runs as root, milog inherits root's $HOME and resolves
#   ALERT_STATE_DIR to /root/.cache/milog — invisible to the regular user
#   running `milog alerts` from their shell. Capturing the invoking user's
#   $HOME at install time and pinning it via Environment= keeps alerts +
#   silences in the user's cache where they belong. The alert child runs
#   as that user too (MILOG_PROBE_ALERT_USER), never as root.
# ==============================================================================

_PROBE_SYSTEMD_UNIT="/etc/systemd/system/milog-probe.service"
# Host settings live here so a unit refresh never resets them.
_PROBE_ENV_FILE="/etc/milog/probe.env"
# Bump when _probe_unit changes so `milog update` knows to suggest a refresh.
_PROBE_UNIT_TEMPLATE=2
# Dropped from any migrated allowlist: a process name is easy to fake.
_PROBE_RETIRED_COMMS="milog,milog-probe"

# File-probe comm allowlist written into the unit; override with MILOG_PROBE_FILE_ALLOWLIST at install time.
_PROBE_DEFAULT_FILE_ALLOWLIST="sshd,sshd-session,sshd-socket-gen,sudo,su,login,getty,agetty,cron,crond,anacron,systemd,systemd-logind,systemd-userdb,systemd-tmpfile,systemd-resolve,systemd-udevd,auditd,audisp-syslog,adduser,useradd,usermod,userdel,chpasswd,passwd,chage,visudo,pam_unix,nscd,nslcd,sssd,ps,runc,runc:[2:INIT],watchtower,whoami"

# Net-probe destination allowlist (CIDR / :port / cidr:port) written into the unit; override with MILOG_PROBE_NET_ALLOWLIST at install time.
# The env value replaces this default wholesale (it mirrors the probe binary's built-in), so re-list these entries when overriding.
_PROBE_DEFAULT_NET_ALLOWLIST="127.0.0.0/8,::1/128,:53,:123,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,fc00::/7,fe80::/10"

# MILOG_KERNEL_RELEASE and MILOG_BTF_PATH stand in for uname -r and /sys/kernel/btf/vmlinux in tests.
_probe_kernel_release() { printf '%s' "${MILOG_KERNEL_RELEASE:-$(uname -r 2>/dev/null)}"; }

_probe_kernel_summary() {
    local state=absent
    [[ -e "${MILOG_BTF_PATH:-/sys/kernel/btf/vmlinux}" ]] && state=present
    printf 'kernel %s, BTF %s' "$(_probe_kernel_release)" "$state"
}

# True below 5.8, where mainline has neither CAP_BPF nor BPF ring buffers.
_probe_kernel_before_5_8() {
    local kver kmaj kmin
    kver=$(_probe_kernel_release)
    kmaj="${kver%%.*}"; kmin="${kver#*.}"; kmin="${kmin%%[!0-9]*}"
    [[ "$kmaj" =~ ^[0-9]+$ && "$kmin" =~ ^[0-9]+$ ]] && (( kmaj < 5 || (kmaj == 5 && kmin < 8) ))
}

_probe_service_active() {
    command -v systemctl >/dev/null 2>&1 || return 1
    systemctl is-active --quiet milog-probe.service 2>/dev/null
}

_probe_status() {
    if _probe_service_active; then
        local main_pid; main_pid=$(systemctl show --value -p MainPID milog-probe.service 2>/dev/null)
        echo -e "${G}running${NC}  (systemd)  pid=${main_pid:-?}"
        echo -e "${D}  unit:    ${_PROBE_SYSTEMD_UNIT}${NC}"
        echo -e "${D}  logs:    sudo journalctl -u milog-probe.service -f${NC}"
        echo -e "${D}  recent:  milog alerts 1h${NC}"
    else
        echo -e "${D}not running${NC}"
        if [[ -f "$_PROBE_SYSTEMD_UNIT" ]]; then
            echo -e "${D}  unit installed but inactive — try:${NC}"
            echo -e "${D}    sudo systemctl start milog-probe.service${NC}"
            echo -e "${D}    sudo journalctl -u milog-probe.service -b   # last-boot logs${NC}"
        fi
    fi
}

# Same lookup order as _web_go_binary.
_probe_binary() {
    if [[ -n "${MILOG_PROBE_BIN:-}" && -x "$MILOG_PROBE_BIN" ]]; then
        printf '%s' "$MILOG_PROBE_BIN"; return 0
    fi
    local candidate
    for candidate in \
        /usr/local/libexec/milog/milog-probe \
        /usr/local/bin/milog-probe \
        /usr/bin/milog-probe; do
        [[ -x "$candidate" ]] && { printf '%s' "$candidate"; return 0; }
    done
    local self="${BASH_SOURCE[0]}"
    [[ "$self" != /* ]] && self="$(cd "$(dirname "$self")" && pwd)/$(basename "$self")"
    local self_dir; self_dir=$(cd "$(dirname "$self")" && pwd)
    for candidate in "$self_dir/go/bin/milog-probe" "$self_dir/../go/bin/milog-probe"; do
        [[ -x "$candidate" ]] && { printf '%s' "$candidate"; return 0; }
    done
    return 1
}

_probe_no_binary_error() {
    printf '%b' "
${R}milog-probe binary not found.${NC}

The eBPF probe is a small Go binary (Linux only, ~5 MB). It must be on
disk for the systemd unit to start. Pick one:

  ${W}1. Run install.sh (recommended)${NC}
     ${D}curl -fsSL https://raw.githubusercontent.com/chud-lori/milog/main/install.sh | sudo bash${NC}
     ${D}install.sh fetches milog-probe from the latest GitHub release${NC}
     ${D}as part of the Linux install path.${NC}

  ${W}2. Override the path${NC}
     ${D}MILOG_PROBE_BIN=/path/to/milog-probe sudo -E milog probe install-service${NC}

" >&2
}

# Args: probe_bin target_user target_home target_config file_allowlist caps net_allowlist
_probe_unit() {
    cat <<EOF
# milog-probe unit template ${_PROBE_UNIT_TEMPLATE}
[Unit]
Description=MiLog eBPF probe (exec / file / net / ptrace / kmod / retrans / syscall-rate / bpf-load)
Documentation=https://github.com/chud-lori/milog
After=network.target
Wants=network.target

[Service]
Type=simple
ExecStart=${1}
Restart=on-failure
RestartSec=5s
# HOME + MILOG_CONFIG point at the invoking user's home so probe-fired
# alerts route through that user's bash config (DISCORD_WEBHOOK, silences,
# alerts.log) rather than root's. Edit + daemon-reload + restart to retune.
Environment=HOME=${3}
Environment=MILOG_CONFIG=${4}
Environment=MILOG_PROBE_FILE_ALLOWLIST=${5}
Environment=MILOG_PROBE_NET_ALLOWLIST=${7}
# Host-specific allowlists; overrides the defaults above and survives reinstalls.
EnvironmentFile=-${_PROBE_ENV_FILE}
# Alerts run as this user so their config and hooks never execute as root.
Environment=MILOG_PROBE_ALERT_USER=${2}

# ProtectHome / ProtectSystem=strict stay off: the alert child writes the user's ~/.cache/milog.
CapabilityBoundingSet=${6}
NoNewPrivileges=yes
ProtectSystem=full
PrivateTmp=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
EOF
}

# Prints the entries of list $1 that are not in list $2, comma-separated, skipping $3.
_probe_list_minus() {
    local -A drop=()
    local e out=""
    local -a items
    IFS=, read -ra items <<< "$2,$3"
    for e in "${items[@]}"; do [[ -n "$e" ]] && drop[$e]=1; done
    IFS=, read -ra items <<< "$1"
    for e in "${items[@]}"; do
        [[ -z "$e" || -n "${drop[$e]:-}" ]] && continue
        out+="${out:+,}$e"
    done
    printf '%s' "$out"
}

# Turns the allowlists an older unit baked in into probe.env lines, so the first
# refresh keeps them. Superset of the defaults: only the additions move over.
_probe_env_from_unit() {
    local unit="$1" line key val defaults extra missing retired
    while IFS= read -r line; do
        [[ "$line" == Environment=MILOG_PROBE_* ]] || continue
        line=${line#Environment=}
        key=${line%%=*} val=${line#*=}
        case "$key" in
            MILOG_PROBE_ALERT_USER) continue ;;
            MILOG_PROBE_FILE_ALLOWLIST) defaults=$_PROBE_DEFAULT_FILE_ALLOWLIST retired=$_PROBE_RETIRED_COMMS ;;
            MILOG_PROBE_NET_ALLOWLIST)  defaults=$_PROBE_DEFAULT_NET_ALLOWLIST retired="" ;;
            *) printf '%s=%s\n' "$key" "$val"; continue ;;
        esac
        missing=$(_probe_list_minus "$defaults" "$val" "")
        if [[ -n "$missing" ]]; then
            printf '%s=%s\n' "$key" "$(_probe_list_minus "$val" "" "$retired")"
        else
            extra=$(_probe_list_minus "$val" "$defaults" "$retired")
            [[ -n "$extra" ]] && printf '%s_EXTRA=%s\n' "$key" "$extra"
        fi
    done < "$unit"
    return 0
}

# Lines for a new probe.env from the MILOG_PROBE_* allowlist vars passed to install-service.
_probe_env_from_vars() {
    local key
    for key in MILOG_PROBE_FILE_ALLOWLIST MILOG_PROBE_FILE_ALLOWLIST_EXTRA \
               MILOG_PROBE_NET_ALLOWLIST MILOG_PROBE_NET_ALLOWLIST_EXTRA; do
        [[ -n "${!key:-}" ]] || continue
        # A newline would add arbitrary lines to a root service's environment.
        if [[ "${!key}" == *$'\n'* ]]; then
            echo -e "${R}${key} contains a newline; not writing it${NC}" >&2
            continue
        fi
        printf '%s=%s\n' "$key" "${!key}"
    done
    return 0
}

# Creates probe.env once, from the passed vars or the current unit; never rewrites it.
_probe_env_ensure() {
    local body
    if [[ -e "$_PROBE_ENV_FILE" ]]; then
        if [[ -n "$(_probe_env_from_vars)" ]]; then
            echo -e "${Y}note: ${_PROBE_ENV_FILE} already exists, so the MILOG_PROBE_* allowlist vars you passed were ignored${NC}" >&2
            echo -e "${D}  edit it instead:  sudoedit ${_PROBE_ENV_FILE}${NC}" >&2
        fi
        return 0
    fi
    body=$(_probe_env_from_vars)
    if [[ -z "$body" && -f "$_PROBE_SYSTEMD_UNIT" ]]; then
        body=$(_probe_env_from_unit "$_PROBE_SYSTEMD_UNIT")
        [[ -n "$body" ]] && echo -e "${G}✓${NC} moved this host's allowlists from the old unit into ${_PROBE_ENV_FILE}"
    fi
    mkdir -p -m 0755 "$(dirname "$_PROBE_ENV_FILE")" || return 1
    {
        echo "# milog-probe host settings. Kept across updates and reinstalls."
        echo "# *_EXTRA appends to the defaults; MILOG_PROBE_FILE_ALLOWLIST / _NET_ALLOWLIST replace them."
        echo "# Apply with: sudo systemctl restart milog-probe"
        if [[ -n "$body" ]]; then printf '%s\n' "$body"; fi
    } > "$_PROBE_ENV_FILE" || return 1
    chmod 0644 "$_PROBE_ENV_FILE"
}

_probe_service_install() {
    local kernel; kernel=$(uname -s 2>/dev/null)
    if [[ "$kernel" != "Linux" ]]; then
        echo -e "${R}milog-probe is Linux-only (eBPF doesn't exist on $kernel)${NC}" >&2
        return 1
    fi
    if ! command -v systemctl >/dev/null 2>&1; then
        echo -e "${R}systemctl not found — this host doesn't use systemd${NC}" >&2
        return 1
    fi
    if [[ $(id -u) -ne 0 ]]; then
        echo -e "${R}milog probe install-service needs root${NC}" >&2
        echo -e "${D}  eBPF + writing to /etc/systemd/system/ both require it${NC}" >&2
        echo -e "${D}  retry:  sudo milog probe install-service${NC}" >&2
        return 1
    fi
    local probe_bin
    probe_bin=$(_probe_binary) || { _probe_no_binary_error; return 1; }
    probe_bin=$(readlink -f "$probe_bin")
    if ! _root_trusted_path "$probe_bin"; then
        echo -e "${R}refusing to run ${probe_bin} as root: it or its directory is not root-owned or is group/other-writable${NC}" >&2
        echo -e "${D}  fix:  sudo install -o root -g root -m 0755 ${probe_bin} /usr/local/bin/milog-probe${NC}" >&2
        return 1
    fi

    # SUDO_USER, else logname, else root.
    local target_user="${SUDO_USER:-$(logname 2>/dev/null || echo root)}"
    local target_home
    target_home=$(getent passwd "$target_user" 2>/dev/null | cut -d: -f6)
    [[ -n "$target_home" ]] || target_home="/home/$target_user"
    [[ -d "$target_home" ]] || target_home="/root"
    local target_config="${target_home}/.config/milog/config.sh"

    if [[ ! -f "$target_config" ]]; then
        echo -e "${Y}warning: ${target_config} not found${NC}" >&2
        echo -e "${D}  alerts will fall back to defaults until you run:${NC}" >&2
        echo -e "${D}    milog config init   (as ${target_user}, not root)${NC}" >&2
        echo -e "${D}    milog config set DISCORD_WEBHOOK \"https://...\"${NC}" >&2
    fi

    # The probe exits once every program fails to load, so a unit here would only crash-loop.
    local check_out check_rc=0
    check_out=$("$probe_bin" --check 2>&1) || check_rc=$?
    if (( check_rc == 2 )) && [[ "$check_out" == *"flag provided but not defined"* ]]; then
        echo -e "${D}  ${probe_bin} predates --check; skipping the load check${NC}" >&2
    elif (( check_rc != 0 )); then
        echo -e "${R}milog-probe could not load any eBPF program ($(_probe_kernel_summary)); not installing the unit${NC}" >&2
        printf '%s\n' "$check_out" | sed 's/^/  /' >&2
        echo -e "${D}  the probe is optional: every other milog feature works without it${NC}" >&2
        return 1
    else
        printf '%s\n' "$check_out" | sed 's/^/  /'
    fi

    # CAP_BPF / CAP_PERFMON only exist from 5.8; older kernels gate eBPF on CAP_SYS_ADMIN.
    local caps="CAP_BPF CAP_PERFMON CAP_SYS_RESOURCE CAP_SETUID CAP_SETGID"
    _probe_kernel_before_5_8 && caps="$caps CAP_SYS_ADMIN"

    _probe_env_ensure || { echo -e "${R}could not write ${_PROBE_ENV_FILE}${NC}" >&2; return 1; }
    _probe_unit "$probe_bin" "$target_user" "$target_home" "$target_config" \
        "$_PROBE_DEFAULT_FILE_ALLOWLIST" "$caps" "$_PROBE_DEFAULT_NET_ALLOWLIST" > "$_PROBE_SYSTEMD_UNIT"

    echo -e "${G}✓${NC} wrote $_PROBE_SYSTEMD_UNIT"

    systemctl daemon-reload 2>/dev/null \
        || { echo -e "${R}systemctl daemon-reload failed${NC}" >&2; return 1; }
    if ! systemctl enable --now milog-probe.service 2>&1; then
        echo -e "${R}failed to enable milog-probe.service${NC}" >&2
        echo -e "${D}  tail logs: sudo journalctl -u milog-probe.service -b${NC}" >&2
        return 1
    fi

    echo -e "${G}✓${NC} systemctl enable --now milog-probe.service"

    printf '%b' "
${W}milog-probe.service${NC} installed and running.

  ${D}invoking user: ${target_user}  →  alerts route through ${target_config}${NC}

  ${W}manage:${NC}
    sudo systemctl status   milog-probe.service
    sudo systemctl restart  milog-probe.service
    sudo journalctl -u milog-probe.service -f      ${D}# live log stream${NC}
    sudo milog probe uninstall-service             ${D}# remove the unit${NC}

  ${W}retune the allowlists:${NC}
    sudoedit ${_PROBE_ENV_FILE}                     ${D}# MILOG_PROBE_FILE_ALLOWLIST_EXTRA (comms) / MILOG_PROBE_NET_ALLOWLIST_EXTRA (dest CIDRs)${NC}
    sudo systemctl restart milog-probe.service

"
}

_probe_service_uninstall() {
    if ! command -v systemctl >/dev/null 2>&1; then
        echo -e "${D}systemctl not found — nothing to uninstall${NC}"
        return 0
    fi
    if [[ $(id -u) -ne 0 ]]; then
        echo -e "${R}milog probe uninstall-service needs root${NC}" >&2
        echo -e "${D}  retry:  sudo milog probe uninstall-service${NC}" >&2
        return 1
    fi
    if [[ -f "$_PROBE_SYSTEMD_UNIT" ]]; then
        systemctl stop    milog-probe.service 2>/dev/null || true
        systemctl disable milog-probe.service 2>/dev/null || true
        rm -f "$_PROBE_SYSTEMD_UNIT"
        systemctl daemon-reload 2>/dev/null || true
        echo -e "${G}✓${NC} milog-probe.service stopped, disabled, removed"
        [[ -f "$_PROBE_ENV_FILE" ]] && echo -e "${D}kept ${_PROBE_ENV_FILE}; delete it to reset the allowlists${NC}"
    else
        echo -e "${D}no unit at $_PROBE_SYSTEMD_UNIT${NC}"
    fi
}

mode_probe() {
    case "${1:-}" in
        status)            _probe_status; return ;;
        install-service)   _probe_service_install; return ;;
        uninstall-service) _probe_service_uninstall; return ;;
        ""|-h|--help|help)
            printf '%b' "
${W}milog probe${NC} — manage the eBPF probe sidecar (Linux only)

  ${W}USAGE${NC}
    milog probe status                  run state + log pointer
    sudo milog probe install-service    write + enable + start systemd unit
    sudo milog probe uninstall-service  stop + disable + remove the unit

  ${D}The probe runs as a system service (root) and shells out to milog
  for every rule hit. HOME + MILOG_CONFIG in the unit pin to the user
  who ran install-service so alerts run as that user and route through
  their webhook config + silences, not root's.${NC}

  ${W}covers:${NC}
    exec  ·  tcp connect  ·  file open  ·  ptrace  ·  kmod load
    tcp retransmit  ·  syscall rate (Welford σ)  ·  bpf prog load

"
            return 0 ;;
        *)
            echo -e "${R}usage: milog probe [status|install-service|uninstall-service]${NC}" >&2
            return 1 ;;
    esac
}
