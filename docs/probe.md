# `milog probe` — eBPF kernel-event sidecar (Linux only)

The probe is a separate Go binary (`milog-probe`) that loads eBPF
programs into the kernel and streams matched events through the
existing milog alert pipeline. eBPF needs root or
`CAP_BPF + CAP_PERFMON` (kernel ≥ 5.8), so the probe runs as a system
service, not the user-mode `milog daemon`.

The probe **does not** keep its own alert state. Every rule hit shells
out to `milog _internal_alert <key> <title> <body> <color>` — the same
bash daemon you already run, with the same cooldown, silence, dedup,
routing, and hooks. Probe alerts and bash alerts are indistinguishable
once they reach Discord.

### Severity colors

The color carries severity, so a routine event does not look like a
compromise. The tamper rules (shell from a web worker, exec from tmp,
SUID escalation, ptrace inject, kernel-module load, bpf prog-load) fire
**red**. The anomaly rules (`net:retrans_spike`, `process:syscall_burst`)
fire **amber**.

`file:sensitive_read` and `net:unexpected_outbound` judge severity by who
acted. A read or connect from a web-worker child, a `/tmp` binary, or a
shell opening a raw socket is **red**; anything else is **amber**. A
sensitive read names the reader in the title (`comm (uid=N)`) so you can
judge it without opening the body.

## What it watches

Eight independent eBPF programs, each in its own ring buffer with its
own load — a verifier reject on one doesn't take the others down.

| Probe          | BPF tracepoint                              | Rule keys it can fire                                                       |
| -------------- | ------------------------------------------- | --------------------------------------------------------------------------- |
| **exec**       | `sched:sched_process_exec`                  | `process:shell_from_web_worker:…`, `process:exec_from_tmp:<comm>`, `process:suid_escalation:…`, `process:web_triggered_exec:…` |
| **tcp**        | `sock:inet_sock_set_state`                  | `net:unexpected_outbound:<comm>`                                            |
| **file**       | `syscalls:sys_enter_openat`                 | `file:sensitive_read:<comm>:<path>`                                         |
| **ptrace**     | `syscalls:sys_enter_ptrace`                 | `proc:ptrace_inject:<comm>`                                                 |
| **kmod**       | `module:module_load`                        | `proc:kmod_load:<module>`                                                   |
| **retrans**    | `tcp:tcp_retransmit_skb`                    | `net:retrans_spike:<dst>:<port>`                                            |
| **syscall-rate** | `raw_tracepoint:sys_enter` (sampled, Welford σ) | `process:syscall_burst:<comm>`                                          |
| **bpf-load**   | `syscalls:sys_enter_bpf` (filtered to `BPF_PROG_LOAD`) | `proc:bpf_load:<comm>`                                          |

Each BPF program is embedded into the Go binary. None of them uses
CO-RE relocations: they read tracepoint arguments at fixed offsets and
get parent details from `/proc`, so the probe does not need kernel BTF
(`/sys/kernel/btf/vmlinux`). A Go test fails if a CO-RE relocation is
ever added.

## Web-triggered exec

When a web server process (nginx, php-fpm, apache2, httpd, caddy,
haproxy, unicorn, uwsgi) execs any program, the probe waits 3 seconds,
then reads `$HOME/.cache/milog/alerts.log`. If an `exploit:` or `5xx:`
alert was recorded between `MILOG_PROBE_WEB_EXEC_WINDOW` seconds before
the exec and 3 seconds after it, the probe fires
`process:web_triggered_exec:<parent>:<child>`. The body holds the exec
details plus the newest matching alert's rule key, time and body, with
backticks and control characters removed. For an exploit alert, that
body is the request line.

This alert is extra. The other exec rules fire as before, whether or
not a request preceded the exec.

The probe uses alerts.log instead of the access logs because the bash
side has already classified each request there. It reads the file only
after a web-worker exec, skips the read when the file has not changed
within the window, and reads only its last 64 KB. Because the probe
runs as root and the file belongs to your user, it refuses a symlink,
a FIFO, or a file over 16 MB. The limits:

- Any `exploit:` or `5xx:` alert in the window counts, not only the
  request that caused the exec. On a host that is being scanned, an app
  that execs on every request (`convert`, `ffmpeg`) can raise this alert.
- An exploit row recorded more than 3 seconds after the exec is missed.
  That happens when the exploit request stays open, for example a
  reverse shell that keeps a php-fpm worker busy until it times out.
- An exploit alert in cooldown (`ALERT_COOLDOWN`, 300s by default) or
  under a silence is not written to alerts.log, so it cannot be matched.
- A `5xx:` row holds the per-minute count, not a request line.
- `--json` mode does not run this check.

## Install + start

```bash
# Curl-pipe install also fetches milog-probe on Linux:
curl -fsSL https://raw.githubusercontent.com/chud-lori/milog/main/install.sh | sudo bash

# Write + enable + start the systemd unit:
sudo milog probe install-service

# Confirm it's running:
milog probe status
sudo journalctl -u milog-probe.service -f
```

`install-service` writes `/etc/systemd/system/milog-probe.service` and
enables it. The unit captures the **invoking user's** `HOME` and
`MILOG_CONFIG` so probe-fired alerts route through your user's
DISCORD_WEBHOOK + silences + alerts.log — not root's. Re-run
install-service after `milog config set` to pick up changes.

The probe itself stays root, but each alert runs as that user
(`MILOG_PROBE_ALERT_USER`), so your config and hooks never execute as
root. The unit also limits capabilities to what eBPF needs
(`CAP_BPF CAP_PERFMON CAP_SYS_RESOURCE`, plus `CAP_SYS_ADMIN` on kernels
before 5.8, and `CAP_SETUID CAP_SETGID` for the alert switch) and adds
systemd sandboxing. `install-service` refuses a `milog-probe` binary
that is not root-owned or is group/other-writable.

## Pre-flight checklist

What the code needs from the kernel:

- **BPF ring buffer maps.** Six of the eight probes stream events
  through one. Mainline Linux added them in 5.8; some distro kernels
  older than that carry a backport.
- **The tracepoints in the table above**, which need tracefs. The
  `syscalls:` ones also need `CONFIG_FTRACE_SYSCALLS`.
- **Root, or `CAP_BPF` + `CAP_PERFMON`** (both added in 5.8). Below 5.8
  the unit also gets `CAP_SYS_ADMIN`, since those kernels gate eBPF on it.

Kernel BTF is not on this list. The probe has not been tested across a
range of kernels, so check your own host rather than trusting a version
number:

```bash
sudo milog-probe --check
```

`--check` loads and attaches every probe for one second, prints `ok` or
`FAIL <reason>` for each, and exits 1 when none loaded.
`sudo milog probe install-service` runs it first and refuses to install
the unit when nothing loads, because the probe exits once every program
has failed and systemd would restart it every 5 seconds. One probe
failing (say, a missing tracepoint) only loses that probe.
`milog doctor` prints the kernel version and whether BTF is present.
The probe is optional: everything else in milog works without it.

## Tuning the file allowlist

The file probe is the chattiest by far. `/etc/passwd` alerts only when
it is opened for writing (`O_WRONLY`, `O_RDWR`, `O_TRUNC` or
`O_APPEND`): it is world-readable and every `ps`, `getent`, `apt-get`
or `curl` reads it through glibc's NSS. A tool that writes a temp file
and renames it over `/etc/passwd` is not caught here; the audit FIM
check covers that when `AUDIT_ENABLED=1`. The default comm allowlist
covers the obvious system tools (`sshd`, `sudo`, `systemd*`, `mandb`,
`logrotate`, `apt`, `dpkg`, `unattended-upgr`, etc.). Add your own
noisy-but-benign readers with the env var below.

Add them to `/etc/milog/probe.env`, which updates and reinstalls never
touch:

```bash
sudoedit /etc/milog/probe.env     # MILOG_PROBE_FILE_ALLOWLIST_EXTRA=YDService,YDLive
sudo systemctl restart milog-probe.service
```

Default list (set at install time, replaceable as a comma-separated
list of `comm` names):

```
sshd,sshd-session,sshd-socket-gen,sudo,su,login,getty,agetty,
cron,crond,anacron,
systemd,systemd-logind,systemd-userdb,systemd-tmpfile,systemd-resolve,systemd-udevd,
auditd,audisp-syslog,
adduser,useradd,usermod,userdel,chpasswd,passwd,chage,visudo,
pam_unix,nscd,nslcd,sssd,
ps,runc,runc:[2:INIT],watchtower,whoami
```

`MILOG_PROBE_FILE_ALLOWLIST_EXTRA` and `MILOG_PROBE_NET_ALLOWLIST_EXTRA`
append to the defaults, so new defaults in later releases still apply.
`MILOG_PROBE_FILE_ALLOWLIST` and `MILOG_PROBE_NET_ALLOWLIST` **replace**
the default; use them only to drop a default entry. The kmod, syscall and
bpf-load allowlists only have the replacing form.

The first `install-service` that creates `probe.env` moves the allowlist
entries an older unit carried into it, so upgrading keeps them. Passing
`MILOG_PROBE_*_ALLOWLIST*` vars to `install-service` only seeds a new
file; once it exists, edit it instead.

An entry in the file, ptrace, kmod or bpf-load allowlist matches either
the thread name or its process name. Multi-threaded agents name their
threads: Tencent's `YDService` reads files from a thread called
`ParseLoop`, and the `YDService` entry covers it. When the two differ,
the alert body shows both (`comm=ParseLoop proc=YDService`). Rule keys
keep the thread name, so a silence still needs
`file:sensitive_read:ParseLoop:…`.

## Net allowlist + per-comm silences

Background daemons that legitimately call out (Docker watchtower
polling GHCR, your Node app calling external APIs, etc.) are best
silenced at the **rule-key** level instead of polluting the net
allowlist with destination IPs that change. The rule key embeds the
comm:

```bash
milog silence 'net:unexpected_outbound:watchtower' 365d "watchtower polls GHCR"
milog silence 'net:unexpected_outbound:node'       365d "node app outbound; revisit with destinations later"
```

`milog silence list` shows what's muted; `milog silence clear …`
removes early.

Root-owned binaries that routinely talk to the internet (package tools
and backup agents) are silent by default through an exe-path allowlist:
`/usr/bin/rclone`, `/usr/bin/apt`, `/usr/bin/apt-get`, `/usr/bin/dpkg`,
`/usr/bin/unattended-upgrade`, `/usr/bin/snap`, `/usr/sbin/needrestart`,
`/usr/bin/do-agent`, plus anything under `/usr/lib/apt/methods/`. The
match is on the executable path, not the comm, so a dropped binary
named `rclone` does not inherit the allowlist: a non-root attacker
cannot write to those paths. A non-empty `MILOG_PROBE_NET_SRC_ALLOWLIST`
(comma-separated paths) replaces the list.

### milog's own alert delivery

milog sends Discord / Slack / Telegram / Matrix / webhook alerts with
`curl`. The probe skips `net:unexpected_outbound` for a connect only
when both hold:

- the process is in `milog.service` or `milog-probe.service` (cgroup
  `/system.slice/<unit>`, which only root can place a process in)
- its executable is `/usr/bin/curl`, `/bin/curl` or `/usr/local/bin/curl`

Without this, every alert's delivery fired a new
`net:unexpected_outbound:curl` alert, whose delivery fired another.
`curl` anywhere else still alerts, and so does any other binary inside
milog's units, such as a shell spawned from the daemon. A manual
`milog alert test` from a login shell is not in either unit and still
alerts once.

### milog's own audit reads

`milog audit` hashes and parses the files it watches (`sha256sum`,
`awk`, `stat`, `find` over `/etc/sudoers`, `/etc/ssh/sshd_config` and
the rest), so every hourly pass used to fire `file:sensitive_read`. The
probe skips an open only when all of these hold:

- the process is in `milog.service` or `milog-probe.service`
- its executable is `sha256sum`, `stat`, `find`, `awk`, `gawk`, `mawk` or
  `bash`, directly in `/usr/bin`, `/bin` or, on Ubuntu 26.04 and later,
  `/usr/lib/cargo/bin/coreutils`
- it runs as a non-root user
- the open is read-only

A write, a read through `sudo`, any other binary inside milog's units, and
the same read from any other unit, a login shell, or a binary under `/tmp`
all still alert. A reader that exits before the probe looks it up has no
cgroup to check and alerts too, so a busy host can still show the odd one.

`milog` and `milog-probe` are no longer in the default allowlist: a process
name is easy to fake, and the checks above cover milog's own reads. A unit
installed by an older version still lists them; the next
`sudo milog probe install-service` drops them.

The syscall-rate rule skips the probe by its process id, not its name,
so another process named `milog-probe` is still measured.

## Foreground / dry-run modes

Useful before flipping alerts on, or for ad-hoc debugging:

```bash
# Match rules but never fire — print one DRY: line per hit on stderr
sudo milog-probe --dry-run

# Emit every event as JSON to stdout regardless of rule match
sudo milog-probe --json

# Combine — silent stderr except DRY hits, JSON stream of every event on stdout
sudo milog-probe --json --dry-run > /tmp/probe.jsonl
```

`jq` slices the stream by event type:

```bash
# Distribution of event kinds
jq -r 'del(.hits) | keys[0]' /tmp/probe.jsonl | sort | uniq -c | sort -rn

# Only hits (rule matches)
jq -c 'select(.hits != null and (.hits | length) > 0)' /tmp/probe.jsonl
```

## Env vars

The unit sets the defaults with `Environment=` lines; any var in
`/etc/milog/probe.env` overrides them. To change one: `sudoedit
/etc/milog/probe.env`, then restart the probe.

| Var                              | Default                                       | Effect                                                       |
| -------------------------------- | --------------------------------------------- | ------------------------------------------------------------ |
| `HOME`                           | (unset → root's `/root`)                      | Resolves the bash side's `ALERT_STATE_DIR` and `MILOG_CONFIG` lookups. **Set this** or alerts log to `/root/.cache/milog/`. |
| `MILOG_CONFIG`                   | `$HOME/.config/milog/config.sh`               | Bash-side config the probe-spawned milog reads               |
| `MILOG_PROBE_ALERT_USER`         | (unset → alerts run as root)                  | User the probe-spawned milog runs as. Without it, milog running as root only sources a root-owned, non-group/other-writable `MILOG_CONFIG`. |
| `MILOG_PROBE_FILE_ALLOWLIST`     | conservative system-tools list                | Comma-separated `comm` names exempt from `file:sensitive_read` |
| `MILOG_PROBE_FILE_ALLOWLIST_EXTRA` / `MILOG_PROBE_NET_ALLOWLIST_EXTRA` | (unset) | Entries appended to the file or net allowlist |
| `MILOG_PROBE_FILE_SENSITIVE`     | `/etc/shadow`, `/etc/sudoers`, `/root/.ssh/`, etc. (`/etc/passwd` on writes only) | Comma-separated paths the probe watches; replaces the defaults |
| `MILOG_PROBE_NET_ALLOWLIST`      | loopback + private CIDRs + DNS / NTP          | CIDR list + bare port (`:53`) entries; CIDR+port (`10.0.0.0/8:443`) supported |
| `MILOG_PROBE_PTRACE_DEBUGGERS`   | `gdb,lldb,strace,…`                           | Allowlist of legitimate ptracers (replaces, not extends)     |
| `MILOG_PROBE_KMOD_ALLOWLIST`     | conservative module set                       | Set to `""` (explicit empty) to alert on **every** module load |
| `MILOG_PROBE_RETRANS_THRESHOLD`  | retransmits-per-tick threshold                | Lower on tight links to catch flakier issues                 |
| `MILOG_PROBE_SYSCALL_FLOOR`      | absolute floor for syscall-rate σ check       | Prevents low-volume false positives                          |
| `MILOG_PROBE_SYSCALL_BURNIN`     | observations before σ baseline is trusted     | First N samples per PID feed Welford but don't fire          |
| `MILOG_PROBE_BPFLOAD_ALLOWLIST`  | `milog-probe,systemd-udevd,…`                 | Set to a tight list to alert on every ad-hoc bpftrace        |
| `MILOG_PROBE_WEB_EXEC_WINDOW`    | `30`                                          | Seconds an `exploit:` or `5xx:` alert links a later web-worker exec to it |

## Manage / debug

```bash
sudo systemctl status   milog-probe.service
sudo systemctl restart  milog-probe.service        # after editing the unit
sudo journalctl -u milog-probe.service -f          # live event + load log
sudo milog probe uninstall-service                 # full removal
```

The probe logs one line per BPF program load on startup:

```
milog-probe v0.5.0 — watching exec + tcp connect + file open + ptrace
+ kmod load + tcp retransmit + syscall rate + bpf prog-load
(json=false dry-run=false)
```

Followed by a `probe (X): … coverage degraded` line for any program
the verifier rejected — the others keep running. If **all** eight
fail to load, the binary exits non-zero and `Restart=on-failure` in
the unit retries every 5s.

## Common false-positive sources

Real-world hosts surfaced these during smoke testing — allowlist or
silence as appropriate:

| Source                                   | Baseline noise                                                    | Treatment                                  |
| ---------------------------------------- | ----------------------------------------------------------------- | ------------------------------------------ |
| `ps`                                     | reads `/etc/passwd` for UID→name                                  | already in default file allowlist          |
| `runc:[2:INIT]`                          | Docker container init reads `/etc/passwd`                         | already in default file allowlist          |
| `systemd-udevd`                          | udev rules with `OWNER=` read `/etc/passwd`                       | already in default file allowlist          |
| `whoami`                                 | one-shot UID lookup                                               | already in default file allowlist          |
| `watchtower`                             | Docker image-update polling GHCR/Docker Hub                       | silence `net:unexpected_outbound:watchtower` |
| App-level `node` / `python` / `curl`     | normal API calls to external services                             | silence `net:unexpected_outbound:<comm>` (lose attribution for that comm) or extend `MILOG_PROBE_NET_ALLOWLIST` with concrete CIDRs |
| Tencent / AWS / GCP cloud agents (`barad_agent`, `YDService`) | shell-out and file reads from threads such as `ParseLoop` | add the process name (`YDService`) to the allowlist if the agent stays; it covers the agent's threads |

If you hit a recurring source not in this table, the easiest path is
`milog silence <full-rule-key> 1d "investigating"` while you decide.

## Why this exists

Bash + log parsing catches what the application logged. eBPF catches
what happened **before** anything got logged: the shell exec from a
compromised PHP worker, the `/etc/shadow` read by the wrong process,
the outbound to a fresh C2 IP that nginx never sees because the
attacker used the host's `curl` directly. Same alert pipeline, same
Discord channel, same on-call workflow.
