package probe

import (
	"math"
	"os"
	"strings"
	"testing"
	"time"
)

func TestShellFromWebWorker(t *testing.T) {
	cases := []struct {
		name string
		ev   Event
		want bool
	}{
		{
			"nginx → bash fires",
			Event{Comm: "bash", ParentComm: "nginx", Filename: "/bin/bash"},
			true,
		},
		{
			"php-fpm → sh fires",
			Event{Comm: "sh", ParentComm: "php-fpm8.2", Filename: "/bin/sh"},
			true,
		},
		{
			"apache2 → zsh fires",
			Event{Comm: "zsh", ParentComm: "apache2", Filename: "/usr/bin/zsh"},
			true,
		},
		{
			"sshd → bash does NOT fire (admin session)",
			Event{Comm: "bash", ParentComm: "sshd", Filename: "/bin/bash"},
			false,
		},
		{
			"sudo → bash does NOT fire",
			Event{Comm: "bash", ParentComm: "sudo", Filename: "/bin/bash"},
			false,
		},
		{
			"nginx → ls does NOT fire (not a shell)",
			Event{Comm: "ls", ParentComm: "nginx", Filename: "/bin/ls"},
			false,
		},
		{
			"systemd → bash does NOT fire",
			Event{Comm: "bash", ParentComm: "systemd", Filename: "/bin/bash"},
			false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, got := matchShellFromWebWorker(c.ev)
			if got != c.want {
				t.Fatalf("got=%v want=%v event=%+v", got, c.want, c.ev)
			}
		})
	}
}

func TestExecFromTmp(t *testing.T) {
	cases := []struct {
		name string
		path string
		want bool
	}{
		{"/tmp fires", "/tmp/dropper", true},
		{"/var/tmp fires", "/var/tmp/payload", true},
		{"/dev/shm fires", "/dev/shm/.x", true},
		{"/usr/bin does NOT fire", "/usr/bin/ls", false},
		{"/home does NOT fire", "/home/alice/build/foo", false},
		{"empty path does NOT fire", "", false},
		{"/tmpfile (similar prefix) does NOT fire", "/tmpfile", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, got := matchExecFromTmp(Event{Filename: c.path, Comm: "x"})
			if got != c.want {
				t.Fatalf("got=%v want=%v path=%q", got, c.want, c.path)
			}
		})
	}
}

func TestKeyComm(t *testing.T) {
	cases := map[string]string{
		"sh":           "sh",
		"\ncpu":        "_cpu",
		"a\tb\rc\x00d": "a_b_c_d",
		"bad\x7f":      "bad_",
		"php-fpm8.2":   "php-fpm8.2",
	}
	for in, want := range cases {
		if got := keyComm(in); got != want {
			t.Errorf("keyComm(%q) = %q, want %q", in, got, want)
		}
	}
	h, ok := matchExecFromTmp(Event{Filename: "/tmp/x", Comm: "x\ncpu\t1"})
	if !ok || strings.ContainsAny(h.RuleKey+h.Title, "\t\r\n") {
		t.Fatalf("control characters reached the hit: %q / %q", h.RuleKey, h.Title)
	}
}

func TestSuidEscalation(t *testing.T) {
	cases := []struct {
		name string
		ev   Event
		want bool
	}{
		{
			"php-fpm child as uid=0 fires",
			Event{Comm: "id", ParentComm: "php-fpm8.2", UID: 0},
			true,
		},
		{
			"nginx child as uid=0 fires",
			Event{Comm: "whoami", ParentComm: "nginx", UID: 0},
			true,
		},
		{
			"sshd child as uid=0 does NOT fire (admin login is fine)",
			Event{Comm: "bash", ParentComm: "sshd", UID: 0},
			false,
		},
		{
			"php-fpm child as uid=33 (www-data) does NOT fire",
			Event{Comm: "id", ParentComm: "php-fpm8.2", UID: 33},
			false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, got := matchSuidEscalation(c.ev)
			if got != c.want {
				t.Fatalf("got=%v want=%v event=%+v", got, c.want, c.ev)
			}
		})
	}
}

func TestMatch_combinesHits(t *testing.T) {
	// nginx spawning bash from /tmp matches both shell_from_web_worker and exec_from_tmp.
	ev := Event{
		Comm:       "bash",
		ParentComm: "nginx",
		UID:        0,
		Filename:   "/tmp/sh",
		PID:        1234,
		PPID:       1000,
	}
	hits := Match(ev)
	if len(hits) != 3 {
		t.Fatalf("expected 3 hits (shell + tmp + suid), got %d: %+v", len(hits), hits)
	}
	keys := map[string]bool{}
	for _, h := range hits {
		keys[h.RuleKey] = true
	}
	for _, want := range []string{
		"process:shell_from_web_worker:nginx:bash",
		"process:exec_from_tmp:bash",
		"process:suid_escalation:nginx:bash",
	} {
		if !keys[want] {
			t.Errorf("missing rule key %q in hits %+v", want, hits)
		}
	}
}

func TestMatch_cleanEventReturnsNoHits(t *testing.T) {
	// A normal admin shell session: sshd → bash from /bin/bash, not uid=0.
	hits := Match(Event{
		Comm: "bash", ParentComm: "sshd", Filename: "/bin/bash",
		UID: 1000, PID: 4242, PPID: 4000,
	})
	if len(hits) != 0 {
		t.Fatalf("expected zero hits, got %d: %+v", len(hits), hits)
	}
}

func TestUitoa(t *testing.T) {
	cases := map[uint32]string{
		0:          "0",
		1:          "1",
		9:          "9",
		10:         "10",
		1234:       "1234",
		4294967295: "4294967295",
	}
	for v, want := range cases {
		if got := uitoa(v); got != want {
			t.Errorf("uitoa(%d) = %q, want %q", v, got, want)
		}
	}
}

// resetNetAllowlistCache lets each test stage its own MILOG_PROBE_NET_ALLOWLIST.
func resetNetAllowlistCache() {
	cachedAllowlist = netAllowlist{}
	allowlistReady = false
}

func TestMatchNet_DefaultsAllowDNSAndPrivate(t *testing.T) {
	t.Setenv("MILOG_PROBE_NET_ALLOWLIST", "")
	resetNetAllowlistCache()

	cases := []NetEvent{
		{Comm: "systemd-resolved", DAddr: "1.1.1.1", DPort: 53},
		{Comm: "chrony", DAddr: "192.168.1.1", DPort: 123},
		{Comm: "curl", DAddr: "127.0.0.1", DPort: 80},
		{Comm: "curl", DAddr: "::1", DPort: 80},
		{Comm: "ssh", DAddr: "10.0.0.5", DPort: 22},
		{Comm: "ssh", DAddr: "172.16.0.5", DPort: 22},
		{Comm: "ssh", DAddr: "192.168.99.5", DPort: 22},
		{Comm: "wget", DAddr: "169.254.169.254", DPort: 80},
		{Comm: "ipv6tool", DAddr: "fe80::1", DPort: 22},
		{Comm: "ulatool", DAddr: "fd12:3456::1", DPort: 443},
	}
	for _, ev := range cases {
		if hits := MatchNet(ev); len(hits) != 0 {
			t.Errorf("default allowlist should permit %+v, got hits: %+v", ev, hits)
		}
	}
}

func TestMatchNet_FiresOnPublicHTTPS(t *testing.T) {
	t.Setenv("MILOG_PROBE_NET_ALLOWLIST", "")
	resetNetAllowlistCache()

	ev := NetEvent{
		PID: 1234, UID: 33, Comm: "php-fpm8.2", ParentComm: "nginx",
		DAddr: "203.0.113.42", DPort: 443,
	}
	hits := MatchNet(ev)
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit on public outbound, got %d: %+v", len(hits), hits)
	}
	h := hits[0]
	if h.RuleKey != "net:unexpected_outbound:php-fpm8.2" {
		t.Errorf("rule key = %q, want net:unexpected_outbound:php-fpm8.2", h.RuleKey)
	}
	if !strings.Contains(h.Title, "203.0.113.42:443") {
		t.Errorf("title missing destination 203.0.113.42:443: %q", h.Title)
	}
	if !strings.Contains(h.Body, "parent=nginx") {
		t.Errorf("body missing parent context: %q", h.Body)
	}
}

func TestMatchNet_FiresOnPublicIPv6(t *testing.T) {
	t.Setenv("MILOG_PROBE_NET_ALLOWLIST", "")
	resetNetAllowlistCache()

	ev := NetEvent{
		PID: 555, Comm: "wget", DAddr: "2001:db8::1", DPort: 443, IsIPv6: true,
	}
	hits := MatchNet(ev)
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit on public v6 outbound, got %d: %+v", len(hits), hits)
	}
}

func TestMatchNet_CustomAllowlist_TightenedDefault(t *testing.T) {
	// Only DNS and one proxy CIDR allowed; even loopback fires.
	t.Setenv("MILOG_PROBE_NET_ALLOWLIST", ":53,10.7.0.0/16:443")
	resetNetAllowlistCache()

	allowed := []NetEvent{
		{Comm: "resolver", DAddr: "8.8.8.8", DPort: 53},
		{Comm: "curl", DAddr: "10.7.42.1", DPort: 443},
	}
	for _, ev := range allowed {
		if hits := MatchNet(ev); len(hits) != 0 {
			t.Errorf("tightened allowlist should permit %+v, got: %+v", ev, hits)
		}
	}

	denied := []NetEvent{
		{Comm: "curl", DAddr: "127.0.0.1", DPort: 80},      // loopback no longer allowed
		{Comm: "curl", DAddr: "10.7.42.1", DPort: 80},      // wrong port for the CIDR
		{Comm: "curl", DAddr: "10.8.0.1", DPort: 443},      // right port, wrong CIDR
		{Comm: "miner", DAddr: "203.0.113.5", DPort: 3333}, // public, no rule
	}
	for _, ev := range denied {
		if hits := MatchNet(ev); len(hits) != 1 {
			t.Errorf("tightened allowlist should deny %+v, got %d hits", ev, len(hits))
		}
	}
}

func TestMatchNet_BareIPInAllowlist(t *testing.T) {
	// Bare IPs (no /mask) get normalised to /32 (v4) or /128 (v6).
	t.Setenv("MILOG_PROBE_NET_ALLOWLIST", "203.0.113.99,2001:db8::42")
	resetNetAllowlistCache()

	allowed := []NetEvent{
		{Comm: "x", DAddr: "203.0.113.99", DPort: 443},
		{Comm: "x", DAddr: "2001:db8::42", DPort: 80},
	}
	for _, ev := range allowed {
		if hits := MatchNet(ev); len(hits) != 0 {
			t.Errorf("bare-IP allowlist should permit %+v, got: %+v", ev, hits)
		}
	}
	if hits := MatchNet(NetEvent{Comm: "x", DAddr: "203.0.113.100", DPort: 443}); len(hits) != 1 {
		t.Errorf("neighbour IP should fire, got %d hits", len(hits))
	}
}

func TestParseNetAllowlist_MalformedSkipped(t *testing.T) {
	a := parseNetAllowlist(":53,not-a-cidr,10.0.0.0/99,fc00::/7,:abc, ,:8443")
	if _, ok := a.wildcardPorts[53]; !ok {
		t.Errorf("expected port 53 in wildcardPorts: %+v", a.wildcardPorts)
	}
	if _, ok := a.wildcardPorts[8443]; !ok {
		t.Errorf("expected port 8443 in wildcardPorts: %+v", a.wildcardPorts)
	}
	if len(a.nets) != 1 {
		t.Errorf("expected exactly 1 valid CIDR (fc00::/7), got %d: %+v", len(a.nets), a.nets)
	}
}

// resetFileRulesCache lets each test stage its own MILOG_PROBE_FILE_* vars.
func resetFileRulesCache() {
	cachedFileRules = fileRules{}
	fileRulesReady = false
}

func TestMatchFile_DefaultsFireOnSensitiveRead(t *testing.T) {
	t.Setenv("MILOG_PROBE_FILE_SENSITIVE", "")
	t.Setenv("MILOG_PROBE_FILE_ALLOWLIST", "")
	resetFileRulesCache()

	cases := []struct {
		name string
		ev   FileEvent
	}{
		{"php-fpm reading /etc/shadow", FileEvent{
			Comm: "php-fpm8.2", ParentComm: "nginx",
			Filename: "/etc/shadow", PID: 1234, UID: 33,
		}},
		{"curl reading /etc/sudoers", FileEvent{
			Comm: "curl", Filename: "/etc/sudoers",
		}},
		{"cat reading sudoers.d entry", FileEvent{
			Comm: "cat", Filename: "/etc/sudoers.d/90-extra",
		}},
		{"nginx reading authorized_keys", FileEvent{
			Comm: "nginx", Filename: "/root/.ssh/authorized_keys",
		}},
		{"cat reading sshd_config", FileEvent{
			Comm: "cat", Filename: "/etc/ssh/sshd_config",
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			hits := MatchFile(c.ev)
			if len(hits) != 1 {
				t.Fatalf("expected 1 hit for %+v, got %d: %+v", c.ev, len(hits), hits)
			}
			h := hits[0]
			wantKey := "file:sensitive_read:" + c.ev.Comm + ":" + c.ev.Filename
			if h.RuleKey != wantKey {
				t.Errorf("rule key = %q, want %q", h.RuleKey, wantKey)
			}
			if !strings.Contains(h.Body, "comm="+c.ev.Comm) {
				t.Errorf("body missing comm=%s: %q", c.ev.Comm, h.Body)
			}
		})
	}
}

func TestMatchFile_AllowlistedCommsSilent(t *testing.T) {
	t.Setenv("MILOG_PROBE_FILE_SENSITIVE", "")
	t.Setenv("MILOG_PROBE_FILE_ALLOWLIST", "")
	resetFileRulesCache()

	cases := []FileEvent{
		{Comm: "sshd", Filename: "/root/.ssh/authorized_keys"},
		{Comm: "sudo", Filename: "/etc/sudoers"},
		{Comm: "cron", Filename: "/etc/shadow"},
		{Comm: "systemd", Filename: "/etc/shadow"},
		{Comm: "sshd-socket-gen", Filename: "/etc/ssh/sshd_config.d/50-cloud-init.conf"},
		{Comm: "auditd", Filename: "/etc/shadow"},
	}
	for _, ev := range cases {
		if hits := MatchFile(ev); len(hits) != 0 {
			t.Errorf("allowlisted comm should not fire: %+v → %+v", ev, hits)
		}
	}
}

func TestMatchFile_NonSensitivePathSilent(t *testing.T) {
	// BPF's prefix filter is coarse, so non-listed paths under /etc must not fire.
	t.Setenv("MILOG_PROBE_FILE_SENSITIVE", "")
	t.Setenv("MILOG_PROBE_FILE_ALLOWLIST", "")
	resetFileRulesCache()

	cases := []FileEvent{
		{Comm: "nginx", Filename: "/etc/nginx/nginx.conf"},
		{Comm: "vim", Filename: "/home/alice/notes.md"},
		{Comm: "tail", Filename: "/var/log/syslog"},
		{Comm: "less", Filename: "/etc/hostname"},
	}
	for _, ev := range cases {
		if hits := MatchFile(ev); len(hits) != 0 {
			t.Errorf("non-sensitive path should not fire: %+v → %+v", ev, hits)
		}
	}
}

func TestMatchFile_PasswdWritesOnly(t *testing.T) {
	t.Setenv("MILOG_PROBE_FILE_SENSITIVE", "")
	t.Setenv("MILOG_PROBE_FILE_ALLOWLIST", "")
	resetFileRulesCache()

	// O_RDONLY, O_RDONLY|O_CLOEXEC.
	for _, flags := range []uint32{0, 0x80000} {
		if hits := MatchFile(FileEvent{Comm: "getent", Filename: "/etc/passwd", Flags: flags}); len(hits) != 0 {
			t.Errorf("read of /etc/passwd (flags 0x%x) should be silent, got %+v", flags, hits)
		}
	}
	// O_WRONLY|O_APPEND, O_RDWR, O_WRONLY|O_CREAT|O_TRUNC.
	for _, flags := range []uint32{0x401, 0x2, 0x241} {
		if hits := MatchFile(FileEvent{Comm: "bash", Filename: "/etc/passwd", Flags: flags}); len(hits) != 1 {
			t.Errorf("write to /etc/passwd (flags 0x%x) should fire, got %d hits", flags, len(hits))
		}
	}
}

func TestMatchFile_CustomSensitivePaths(t *testing.T) {
	// A custom list replaces the defaults.
	t.Setenv("MILOG_PROBE_FILE_SENSITIVE", "/var/www/.env,/etc/myapp/secret.key")
	t.Setenv("MILOG_PROBE_FILE_ALLOWLIST", "")
	resetFileRulesCache()

	if hits := MatchFile(FileEvent{Comm: "curl", Filename: "/var/www/.env"}); len(hits) != 1 {
		t.Errorf("custom sensitive path should fire, got %d hits", len(hits))
	}
	// The default /etc/shadow should NO LONGER fire — custom list replaces.
	if hits := MatchFile(FileEvent{Comm: "curl", Filename: "/etc/shadow"}); len(hits) != 0 {
		t.Errorf("custom list replaces defaults; /etc/shadow should not fire, got %+v", hits)
	}
}

func TestMatchFile_CustomCommAllowlist(t *testing.T) {
	t.Setenv("MILOG_PROBE_FILE_SENSITIVE", "")
	t.Setenv("MILOG_PROBE_FILE_ALLOWLIST", "rotator,backup-agent")
	resetFileRulesCache()

	if hits := MatchFile(FileEvent{Comm: "rotator", Filename: "/etc/shadow"}); len(hits) != 0 {
		t.Errorf("custom-allowlisted comm should be silent, got %+v", hits)
	}
	// The custom list replaced the defaults, so sshd is no longer allowlisted.
	if hits := MatchFile(FileEvent{Comm: "sshd", Filename: "/etc/shadow"}); len(hits) != 1 {
		t.Errorf("custom allowlist replaces defaults; sshd should now fire, got %+v", hits)
	}
}

func TestUhex(t *testing.T) {
	// 0x0 O_RDONLY, 0x1 O_WRONLY, 0x2 O_RDWR, 0x42 O_RDWR|O_CREAT.
	cases := map[uint32]string{
		0:          "0",
		1:          "1",
		2:          "2",
		0x42:       "42",
		0x80000:    "80000",
		0xffffffff: "ffffffff",
	}
	for v, want := range cases {
		if got := uhex(v); got != want {
			t.Errorf("uhex(0x%x) = %q, want %q", v, got, want)
		}
	}
}

// resetPtraceRulesCache lets each test stage its own MILOG_PROBE_PTRACE_DEBUGGERS.
func resetPtraceRulesCache() {
	cachedPtraceRules = ptraceRules{}
	ptraceRulesReady = false
}

func TestMatchPtrace_DebuggersSilent(t *testing.T) {
	t.Setenv("MILOG_PROBE_PTRACE_DEBUGGERS", "")
	resetPtraceRulesCache()

	cases := []PtraceEvent{
		{Comm: "gdb", TargetPID: 1234, Request: 16},      // ATTACH
		{Comm: "strace", TargetPID: 5678, Request: 16},
		{Comm: "lldb", TargetPID: 9999, Request: 0x4206}, // SEIZE
		{Comm: "dlv", TargetPID: 100, Request: 16},
		{Comm: "py-spy", TargetPID: 200, Request: 0x4206},
		{Comm: "bpftrace", TargetPID: 300, Request: 0x4206},
	}
	for _, ev := range cases {
		if hits := MatchPtrace(ev); len(hits) != 0 {
			t.Errorf("debugger should be silent: %+v → %+v", ev, hits)
		}
	}
}

func TestMatchPtrace_AttackerCommFires(t *testing.T) {
	t.Setenv("MILOG_PROBE_PTRACE_DEBUGGERS", "")
	resetPtraceRulesCache()

	cases := []struct {
		name string
		ev   PtraceEvent
		want string // expected mnemonic in title
	}{
		{"php-fpm ATTACH", PtraceEvent{
			Comm: "php-fpm8.2", ParentComm: "nginx",
			TargetPID: 1, Request: 16,
		}, "ATTACH"},
		{"sh SEIZE", PtraceEvent{
			Comm: "sh", ParentComm: "nginx",
			TargetPID: 4242, Request: 0x4206,
		}, "SEIZE"},
		{"random binary TRACEME", PtraceEvent{
			Comm: "dropper", TargetPID: 0, Request: 0,
		}, "TRACEME"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			hits := MatchPtrace(c.ev)
			if len(hits) != 1 {
				t.Fatalf("expected 1 hit, got %d: %+v", len(hits), hits)
			}
			h := hits[0]
			wantKey := "proc:ptrace_inject:" + c.ev.Comm + ":" + uitoa(c.ev.TargetPID)
			if h.RuleKey != wantKey {
				t.Errorf("rule key = %q, want %q", h.RuleKey, wantKey)
			}
			if !strings.Contains(h.Title, c.want) {
				t.Errorf("title missing %q mnemonic: %q", c.want, h.Title)
			}
		})
	}
}

func TestMatchPtrace_CustomDebuggerAllowlist(t *testing.T) {
	t.Setenv("MILOG_PROBE_PTRACE_DEBUGGERS", "myprofiler,gdb")
	resetPtraceRulesCache()

	if hits := MatchPtrace(PtraceEvent{Comm: "myprofiler", TargetPID: 1, Request: 16}); len(hits) != 0 {
		t.Errorf("custom-allowlisted comm should be silent, got %+v", hits)
	}
	// The custom list replaces the defaults, so strace now fires.
	if hits := MatchPtrace(PtraceEvent{Comm: "strace", TargetPID: 1, Request: 16}); len(hits) != 1 {
		t.Errorf("custom allowlist replaces defaults; strace should now fire, got %+v", hits)
	}
}

func TestPtraceRequestName(t *testing.T) {
	cases := map[uint32]string{
		0:        "TRACEME",
		16:       "ATTACH",
		0x4206:   "SEIZE",
		0xdead:   "0xdead", // unexpected — fall back to hex
	}
	for v, want := range cases {
		if got := ptraceRequestName(v); got != want {
			t.Errorf("ptraceRequestName(0x%x) = %q, want %q", v, got, want)
		}
	}
}

// resetKmodRulesCache lets each test stage its own MILOG_PROBE_KMOD_ALLOWLIST.
func resetKmodRulesCache() {
	cachedKmodRules = kmodRules{}
	kmodRulesReady = false
}

func TestMatchKmod_DefaultsAllowKnownLoaders(t *testing.T) {
	// Unset, not empty: empty means "no allowlist", and t.Setenv can't unset.
	if err := os.Unsetenv("MILOG_PROBE_KMOD_ALLOWLIST"); err != nil {
		t.Fatalf("Unsetenv: %v", err)
	}
	resetKmodRulesCache()

	cases := []KmodEvent{
		{Comm: "modprobe", Module: "nf_conntrack"},
		{Comm: "systemd-udevd", Module: "snd_hda_intel"},
		{Comm: "dkms", Module: "nvidia"},
		{Comm: "systemd-modules", Module: "ip_tables"},
	}
	for _, ev := range cases {
		if hits := MatchKmod(ev); len(hits) != 0 {
			t.Errorf("known loader should be silent: %+v → %+v", ev, hits)
		}
	}
}

func TestMatchKmod_NonAllowlistedFires(t *testing.T) {
	t.Setenv("MILOG_PROBE_KMOD_ALLOWLIST", "modprobe")
	resetKmodRulesCache()

	ev := KmodEvent{
		PID: 4242, UID: 0, Comm: "rootkit-installer", ParentComm: "sh",
		Module: "evil_lkm",
	}
	hits := MatchKmod(ev)
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit, got %d: %+v", len(hits), hits)
	}
	h := hits[0]
	wantKey := "proc:kmod_load:rootkit-installer:evil_lkm"
	if h.RuleKey != wantKey {
		t.Errorf("rule key = %q, want %q", h.RuleKey, wantKey)
	}
	if !strings.Contains(h.Title, "evil_lkm") {
		t.Errorf("title missing module name: %q", h.Title)
	}
}

func TestMatchKmod_ExplicitEmptyDisablesAllowlist(t *testing.T) {
	// MILOG_PROBE_KMOD_ALLOWLIST="" (set but empty) disables the allowlist.
	t.Setenv("MILOG_PROBE_KMOD_ALLOWLIST", "")
	resetKmodRulesCache()

	// modprobe (a default-allowlisted comm) should NOW fire.
	if hits := MatchKmod(KmodEvent{Comm: "modprobe", Module: "anything"}); len(hits) != 1 {
		t.Errorf("explicit-empty allowlist should make modprobe fire, got %d hits", len(hits))
	}
}

func TestMatchKmod_UnknownModuleNameFallback(t *testing.T) {
	// BPF may fail to read the name on exotic kernels; the title still needs a placeholder.
	t.Setenv("MILOG_PROBE_KMOD_ALLOWLIST", "modprobe")
	resetKmodRulesCache()

	hits := MatchKmod(KmodEvent{Comm: "weird-tool", Module: ""})
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit, got %d", len(hits))
	}
	if !strings.Contains(hits[0].Title, "<unknown>") {
		t.Errorf("expected <unknown> placeholder in title, got: %q", hits[0].Title)
	}
}

func TestMatchRetrans_BelowThresholdSilent(t *testing.T) {
	// Default threshold is 10; a few retransmits are normal.
	t.Setenv("MILOG_PROBE_RETRANS_THRESHOLD", "")
	cases := []RetransEvent{
		{DAddr: "1.2.3.4", DPort: 443, Count: 1, Window: 60 * time.Second},
		{DAddr: "1.2.3.4", DPort: 443, Count: 9, Window: 60 * time.Second},
		{DAddr: "::1", DPort: 80, Count: 0, Window: 60 * time.Second},
	}
	for _, ev := range cases {
		if hits := MatchRetrans(ev); len(hits) != 0 {
			t.Errorf("count=%d below threshold should not fire: %+v", ev.Count, hits)
		}
	}
}

func TestMatchRetrans_AtAndAboveThresholdFires(t *testing.T) {
	t.Setenv("MILOG_PROBE_RETRANS_THRESHOLD", "")
	cases := []RetransEvent{
		{DAddr: "203.0.113.42", DPort: 443, Count: 10, Window: 60 * time.Second},
		{DAddr: "203.0.113.42", DPort: 443, Count: 50, Window: 60 * time.Second},
		{DAddr: "2001:db8::1", DPort: 8080, Count: 100, Window: 30 * time.Second, IsIPv6: true},
	}
	for _, ev := range cases {
		hits := MatchRetrans(ev)
		if len(hits) != 1 {
			t.Fatalf("expected 1 hit for %+v, got %d: %+v", ev, len(hits), hits)
		}
		h := hits[0]
		wantKey := "net:retrans_spike:" + ev.DAddr + ":" + uitoa(uint32(ev.DPort))
		if h.RuleKey != wantKey {
			t.Errorf("rule key = %q, want %q", h.RuleKey, wantKey)
		}
		if !strings.Contains(h.Title, ev.DAddr) {
			t.Errorf("title missing destination %q: %q", ev.DAddr, h.Title)
		}
		if !strings.Contains(h.Body, "retrans=") {
			t.Errorf("body missing retrans=N counter: %q", h.Body)
		}
	}
}

func TestMatchRetrans_CustomThreshold(t *testing.T) {
	t.Setenv("MILOG_PROBE_RETRANS_THRESHOLD", "3")

	// Count=3 fires now, count=2 doesn't.
	if hits := MatchRetrans(RetransEvent{DAddr: "1.1.1.1", DPort: 53, Count: 3, Window: 60 * time.Second}); len(hits) != 1 {
		t.Errorf("count=3 with threshold=3 should fire, got %d hits", len(hits))
	}
	if hits := MatchRetrans(RetransEvent{DAddr: "1.1.1.1", DPort: 53, Count: 2, Window: 60 * time.Second}); len(hits) != 0 {
		t.Errorf("count=2 with threshold=3 should NOT fire, got %d hits", len(hits))
	}
}

func TestMatchRetrans_MalformedThresholdFallsBackToDefault(t *testing.T) {
	// A bad value falls back to the default instead of disabling the rule.
	t.Setenv("MILOG_PROBE_RETRANS_THRESHOLD", "not-a-number")
	if hits := MatchRetrans(RetransEvent{DAddr: "1.1.1.1", DPort: 80, Count: 11, Window: 60 * time.Second}); len(hits) != 1 {
		t.Errorf("malformed env should fall back to default 10; count=11 should fire, got %d hits", len(hits))
	}
	if hits := MatchRetrans(RetransEvent{DAddr: "1.1.1.1", DPort: 80, Count: 5, Window: 60 * time.Second}); len(hits) != 0 {
		t.Errorf("malformed env fall back to default 10; count=5 should NOT fire, got %d hits", len(hits))
	}
}

func TestUitoa64(t *testing.T) {
	cases := map[uint64]string{
		0:                    "0",
		1:                    "1",
		1234567890:           "1234567890",
		18446744073709551615: "18446744073709551615", // max uint64
	}
	for v, want := range cases {
		if got := uitoa64(v); got != want {
			t.Errorf("uitoa64(%d) = %q, want %q", v, got, want)
		}
	}
}

func TestWelford_TextbookValues(t *testing.T) {
	// Sample {1, 2, 3, 4, 5}: mean=3, sample-variance=2.5, σ=√2.5
	w := Welford{}
	for _, x := range []float64{1, 2, 3, 4, 5} {
		w.Update(x)
	}
	if w.N != 5 {
		t.Errorf("N = %d, want 5", w.N)
	}
	const eps = 1e-9
	if math.Abs(w.Mean-3.0) > eps {
		t.Errorf("Mean = %v, want 3.0", w.Mean)
	}
	if math.Abs(w.Variance()-2.5) > eps {
		t.Errorf("Variance = %v, want 2.5", w.Variance())
	}
	if math.Abs(w.Stddev()-math.Sqrt(2.5)) > eps {
		t.Errorf("Stddev = %v, want sqrt(2.5)", w.Stddev())
	}
}

func TestWelford_DegenerateCases(t *testing.T) {
	// Both n=0 and n=1 give variance 0, the "no baseline yet" signal.
	var w Welford
	if w.Variance() != 0 || w.Stddev() != 0 {
		t.Errorf("zero-sample Welford should report 0 variance/stddev")
	}
	w.Update(42)
	if w.N != 1 || w.Mean != 42 {
		t.Errorf("after one update: N=%d Mean=%v, want 1, 42", w.N, w.Mean)
	}
	if w.Variance() != 0 || w.Stddev() != 0 {
		t.Errorf("one-sample Welford should still report 0 spread, got Var=%v σ=%v", w.Variance(), w.Stddev())
	}
}

func TestMatchSyscallBurst_BurnInGate(t *testing.T) {
	// Even a 100σ spike should not fire while still in burn-in.
	t.Setenv("MILOG_PROBE_SYSCALL_FLOOR", "")
	t.Setenv("MILOG_PROBE_SYSCALL_BURNIN", "")

	ev := RateAnomalyEvent{
		PID: 1234, Comm: "miner",
		Count:   1_000_000, // huge spike
		Mean:    1000,
		Stddev:  100,
		Window:  60 * time.Second,
		Samples: 5, // below default burn-in (10)
	}
	if hits := MatchRateAnomaly(ev); len(hits) != 0 {
		t.Errorf("burn-in gate should suppress: got %d hits", len(hits))
	}
}

func TestMatchSyscallBurst_FloorGate(t *testing.T) {
	// Many σ above a near-idle baseline, but under the floor.
	t.Setenv("MILOG_PROBE_SYSCALL_FLOOR", "")
	t.Setenv("MILOG_PROBE_SYSCALL_BURNIN", "")

	ev := RateAnomalyEvent{
		PID: 1234, Comm: "idle-daemon",
		Count:   500, // below default floor (1000)
		Mean:    1,
		Stddev:  1,
		Window:  60 * time.Second,
		Samples: 100, // well past burn-in
	}
	if hits := MatchRateAnomaly(ev); len(hits) != 0 {
		t.Errorf("floor gate should suppress: got %d hits", len(hits))
	}
}

func TestMatchSyscallBurst_SpikeAboveBaselineFires(t *testing.T) {
	t.Setenv("MILOG_PROBE_SYSCALL_FLOOR", "")
	t.Setenv("MILOG_PROBE_SYSCALL_BURNIN", "")

	// ~5000 ± 500 per window; 50000 clears 3σ, the floor (1000) and burn-in (10).
	ev := RateAnomalyEvent{
		PID: 4242, PPID: 1, UID: 33,
		Comm: "php-fpm8.2", ParentComm: "nginx",
		Count:   50_000,
		Mean:    5_000,
		Stddev:  500,
		Window:  60 * time.Second,
		Samples: 60, // 1 hour past burn-in
	}
	hits := MatchRateAnomaly(ev)
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit, got %d: %+v", len(hits), hits)
	}
	h := hits[0]
	wantKey := "process:syscall_burst:php-fpm8.2:4242"
	if h.RuleKey != wantKey {
		t.Errorf("rule key = %q, want %q", h.RuleKey, wantKey)
	}
	if !strings.Contains(h.Title, "php-fpm8.2") {
		t.Errorf("title missing comm: %q", h.Title)
	}
	// 50000 / 60s = 833.3/s
	if !strings.Contains(h.Title, "833") {
		t.Errorf("title missing rate ≈833/s: %q", h.Title)
	}
}

func TestMatchSyscallBurst_BelowSigmaSilent(t *testing.T) {
	t.Setenv("MILOG_PROBE_SYSCALL_FLOOR", "")
	t.Setenv("MILOG_PROBE_SYSCALL_BURNIN", "")

	// Sample within 2σ of the mean — normal jitter, not anomaly.
	ev := RateAnomalyEvent{
		PID: 1234, Comm: "nginx",
		Count:   12_000, // mean=10000, σ=1000 → 2σ
		Mean:    10_000,
		Stddev:  1_000,
		Window:  60 * time.Second,
		Samples: 60,
	}
	if hits := MatchRateAnomaly(ev); len(hits) != 0 {
		t.Errorf("2σ jitter should NOT fire, got %d hits", len(hits))
	}
}

func TestMatchSyscallBurst_CustomFloor(t *testing.T) {
	t.Setenv("MILOG_PROBE_SYSCALL_FLOOR", "100")
	t.Setenv("MILOG_PROBE_SYSCALL_BURNIN", "")

	ev := RateAnomalyEvent{
		PID: 1234, Comm: "weird-binary",
		Count:   500,
		Mean:    10,
		Stddev:  3,
		Window:  60 * time.Second,
		Samples: 60,
	}
	if hits := MatchRateAnomaly(ev); len(hits) != 1 {
		t.Errorf("custom-floor 100, count=500 should fire, got %d hits", len(hits))
	}
}

func TestMatchSyscallBurst_ZeroWindowSafe(t *testing.T) {
	// Window=0 must not divide by zero or put NaN in the title.
	t.Setenv("MILOG_PROBE_SYSCALL_FLOOR", "")
	t.Setenv("MILOG_PROBE_SYSCALL_BURNIN", "")

	ev := RateAnomalyEvent{
		PID: 1234, Comm: "x",
		Count: 100_000, Mean: 100, Stddev: 10,
		Window: 0, Samples: 60,
	}
	if hits := MatchRateAnomaly(ev); len(hits) != 0 {
		t.Errorf("zero window should be suppressed defensively, got %+v", hits)
	}
}

func resetBpfLoadRulesCache() {
	cachedBpfLoadRules = bpfLoadRules{}
	bpfLoadRulesReady = false
}

func TestMatchBpfLoad_DefaultsAllowKnownLoaders(t *testing.T) {
	t.Setenv("MILOG_PROBE_BPFLOAD_ALLOWLIST", "")
	resetBpfLoadRulesCache()

	cases := []BpfLoadEvent{
		{Comm: "milog-probe"},
		{Comm: "systemd"},
		{Comm: "systemd-networkd"},
		{Comm: "bpftrace"},
		{Comm: "containerd"},
		{Comm: "dockerd"},
		{Comm: "runc"},
		{Comm: "cilium-agent"},
	}
	for _, ev := range cases {
		if hits := MatchBpfLoad(ev); len(hits) != 0 {
			t.Errorf("default-allowlisted comm should be silent: %+v → %+v", ev, hits)
		}
	}
}

func TestMatchBpfLoad_NonAllowlistedFires(t *testing.T) {
	t.Setenv("MILOG_PROBE_BPFLOAD_ALLOWLIST", "")
	resetBpfLoadRulesCache()

	ev := BpfLoadEvent{
		PID: 4242, UID: 0, Comm: "rootkit-bin", ParentComm: "sh",
		Cmd: 5,
	}
	hits := MatchBpfLoad(ev)
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit, got %d: %+v", len(hits), hits)
	}
	h := hits[0]
	if h.RuleKey != "proc:bpf_load:rootkit-bin" {
		t.Errorf("rule key = %q, want proc:bpf_load:rootkit-bin", h.RuleKey)
	}
	if !strings.Contains(h.Title, "rootkit-bin") {
		t.Errorf("title missing comm: %q", h.Title)
	}
	if !strings.Contains(h.Body, "BPF_PROG_LOAD") {
		t.Errorf("body missing cmd label: %q", h.Body)
	}
}

func TestMatchBpfLoad_CustomTightAllowlist(t *testing.T) {
	// Only milog-probe allowed, so systemd, bpftrace and docker fire.
	t.Setenv("MILOG_PROBE_BPFLOAD_ALLOWLIST", "milog-probe")
	resetBpfLoadRulesCache()

	if hits := MatchBpfLoad(BpfLoadEvent{Comm: "milog-probe"}); len(hits) != 0 {
		t.Errorf("milog-probe still allowed, got %+v", hits)
	}
	if hits := MatchBpfLoad(BpfLoadEvent{Comm: "systemd"}); len(hits) != 1 {
		t.Errorf("custom allowlist replaces; systemd should now fire, got %d hits", len(hits))
	}
	if hits := MatchBpfLoad(BpfLoadEvent{Comm: "bpftrace"}); len(hits) != 1 {
		t.Errorf("custom allowlist replaces; bpftrace should now fire, got %d hits", len(hits))
	}
}

func TestMatchNet_MilogDeliverySilent(t *testing.T) {
	t.Setenv("MILOG_PROBE_NET_ALLOWLIST", "")
	resetNetAllowlistCache()

	cases := []NetEvent{
		{Comm: "curl", Exe: "/usr/bin/curl", Cgroup: "/system.slice/milog.service", DAddr: "162.159.128.233", DPort: 443},
		{Comm: "curl", Exe: "/usr/bin/curl", Cgroup: "/system.slice/milog-probe.service", DAddr: "162.159.137.232", DPort: 443},
		{Comm: "curl", Exe: "/usr/local/bin/curl", Cgroup: "/system.slice/milog.service", DAddr: "2001:db8::1", DPort: 443, IsIPv6: true},
	}
	for _, ev := range cases {
		if hits := MatchNet(ev); len(hits) != 0 {
			t.Errorf("milog's own delivery should be silent: %+v → %+v", ev, hits)
		}
	}
}

func TestMatchNet_MilogLookalikesFire(t *testing.T) {
	t.Setenv("MILOG_PROBE_NET_ALLOWLIST", "")
	resetNetAllowlistCache()

	cases := []struct {
		name string
		ev   NetEvent
	}{
		{"curl outside milog's units", NetEvent{
			Comm: "curl", Exe: "/usr/bin/curl", Cgroup: "/system.slice/nginx.service",
		}},
		{"curl in a user-manager unit named milog.service", NetEvent{
			Comm: "curl", Exe: "/usr/bin/curl",
			Cgroup: "/user.slice/user-1000.slice/user@1000.service/app.slice/milog.service",
		}},
		{"sub-cgroup of milog.service", NetEvent{
			Comm: "curl", Exe: "/usr/bin/curl", Cgroup: "/system.slice/milog.service/x",
		}},
		{"non-curl binary in milog.service", NetEvent{
			Comm: "nc", Exe: "/usr/bin/nc.openbsd", Cgroup: "/system.slice/milog.service",
		}},
		{"binary renamed to curl in milog.service", NetEvent{
			Comm: "curl", Exe: "/tmp/curl", Cgroup: "/system.slice/milog-probe.service",
		}},
		{"process gone before /proc lookup", NetEvent{Comm: "curl"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.ev.DAddr, c.ev.DPort = "203.0.113.42", 443
			if hits := MatchNet(c.ev); len(hits) != 1 {
				t.Errorf("expected 1 hit, got %d: %+v", len(hits), hits)
			}
		})
	}
}

func TestCgroupPathParse(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"unified", "0::/system.slice/milog.service\n", "/system.slice/milog.service"},
		{"hybrid prefers unified",
			"12:pids:/system.slice/milog.service\n1:name=systemd:/system.slice/legacy.service\n0::/system.slice/milog.service\n",
			"/system.slice/milog.service"},
		{"legacy v1", "4:memory:/x\n1:name=systemd:/system.slice/milog-probe.service\n", "/system.slice/milog-probe.service"},
		{"empty", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := cgroupPath(c.in); got != c.want {
				t.Errorf("cgroupPath = %q, want %q", got, c.want)
			}
		})
	}
}

func TestProcCommMatchesAllowlists(t *testing.T) {
	t.Setenv("MILOG_PROBE_FILE_SENSITIVE", "")
	t.Setenv("MILOG_PROBE_FILE_ALLOWLIST", "YDService")
	t.Setenv("MILOG_PROBE_PTRACE_DEBUGGERS", "YDService")
	t.Setenv("MILOG_PROBE_KMOD_ALLOWLIST", "YDService")
	t.Setenv("MILOG_PROBE_BPFLOAD_ALLOWLIST", "YDService")
	resetFileRulesCache()
	resetPtraceRulesCache()
	resetKmodRulesCache()
	resetBpfLoadRulesCache()

	if hits := MatchFile(FileEvent{Comm: "ParseLoop", ProcComm: "YDService", Filename: "/etc/shadow"}); len(hits) != 0 {
		t.Errorf("file: thread of allowlisted process should be silent, got %+v", hits)
	}
	if hits := MatchPtrace(PtraceEvent{Comm: "ParseLoop", ProcComm: "YDService", TargetPID: 1, Request: 16}); len(hits) != 0 {
		t.Errorf("ptrace: thread of allowlisted process should be silent, got %+v", hits)
	}
	if hits := MatchKmod(KmodEvent{Comm: "ParseLoop", ProcComm: "YDService", Module: "x"}); len(hits) != 0 {
		t.Errorf("kmod: thread of allowlisted process should be silent, got %+v", hits)
	}
	if hits := MatchBpfLoad(BpfLoadEvent{Comm: "ParseLoop", ProcComm: "YDService"}); len(hits) != 0 {
		t.Errorf("bpf-load: thread of allowlisted process should be silent, got %+v", hits)
	}

	hits := MatchFile(FileEvent{Comm: "ParseLoop", ProcComm: "otheragent", Filename: "/etc/shadow"})
	if len(hits) != 1 {
		t.Fatalf("file: unlisted process should fire, got %d hits", len(hits))
	}
	if h := hits[0]; h.RuleKey != "file:sensitive_read:ParseLoop:/etc/shadow" || !strings.Contains(h.Body, "comm=ParseLoop proc=otheragent ") {
		t.Errorf("unexpected hit: %+v", h)
	}
	hits = MatchFile(FileEvent{Comm: "cat", ProcComm: "cat", Filename: "/etc/shadow"})
	if len(hits) != 1 || strings.Contains(hits[0].Body, "proc=") {
		t.Errorf("proc= should be omitted when it equals comm: %+v", hits)
	}
}

func TestColorFor(t *testing.T) {
	cases := []struct {
		key  string
		want string
	}{
		{"file:sensitive_read:cat:/etc/shadow", colorAmber},
		{"net:unexpected_outbound:curl", colorAmber},
		{"net:retrans_spike:1.2.3.4:443", colorAmber},
		{"process:syscall_burst:systemd:1", colorAmber},
		{"process:shell_from_web_worker:nginx:bash", colorRed},
		{"process:exec_from_tmp:x", colorRed},
		{"process:suid_escalation:nginx:id", colorRed},
		{"proc:ptrace_inject:gdb:42", colorRed},
		{"proc:kmod_load:insmod:evil", colorRed},
		{"proc:bpf_load:loader", colorRed},
	}
	for _, c := range cases {
		if got := ColorFor(c.key); got != c.want {
			t.Errorf("ColorFor(%q) = %q, want %q", c.key, got, c.want)
		}
	}
}

func TestMatchFile_MandbAllowlisted(t *testing.T) {
	t.Setenv("MILOG_PROBE_FILE_SENSITIVE", "")
	t.Setenv("MILOG_PROBE_FILE_ALLOWLIST", "")
	resetFileRulesCache()

	ev := FileEvent{Comm: "mandb", ParentComm: "systemd", Filename: "/etc/ld.so.preload", UID: 6}
	if hits := MatchFile(ev); len(hits) != 0 {
		t.Errorf("mandb reading ld.so.preload should be silent, got %+v", hits)
	}
}

func TestMatchFile_TitleCarriesUID(t *testing.T) {
	t.Setenv("MILOG_PROBE_FILE_SENSITIVE", "")
	t.Setenv("MILOG_PROBE_FILE_ALLOWLIST", "")
	resetFileRulesCache()

	ev := FileEvent{Comm: "bash", Filename: "/etc/sudoers.d/90-extra", UID: 1000}
	hits := MatchFile(ev)
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit, got %d", len(hits))
	}
	if !strings.Contains(hits[0].Title, "uid=1000") {
		t.Errorf("title missing uid: %q", hits[0].Title)
	}
}

func resetOutboundExeCache() {
	cachedOutboundExe = nil
	outboundExeReady = false
}

func TestMatchNet_ExeAllowlistSilent(t *testing.T) {
	t.Setenv("MILOG_PROBE_NET_ALLOWLIST", "")
	t.Setenv("MILOG_PROBE_NET_SRC_ALLOWLIST", "")
	allowlistReady = false
	resetOutboundExeCache()

	cases := []NetEvent{
		{Comm: "rclone", ParentComm: "sudo", Exe: "/usr/bin/rclone", DAddr: "172.64.66.1", DPort: 443, UID: 0},
		{Comm: "https", ParentComm: "apt-get", Exe: "/usr/lib/apt/methods/https", DAddr: "18.155.68.17", DPort: 443, UID: 42},
	}
	for _, e := range cases {
		if hits := MatchNet(e); len(hits) != 0 {
			t.Errorf("exe %q should be silent, got %+v", e.Exe, hits)
		}
	}
}

func TestMatchNet_SpoofedCommStillAlerts(t *testing.T) {
	t.Setenv("MILOG_PROBE_NET_ALLOWLIST", "")
	t.Setenv("MILOG_PROBE_NET_SRC_ALLOWLIST", "")
	allowlistReady = false
	resetOutboundExeCache()

	// A dropped binary named "rclone" must not inherit the allowlist.
	ev := NetEvent{Comm: "rclone", ParentComm: "bash", Exe: "/tmp/rclone", DAddr: "203.0.113.5", DPort: 443, UID: 1001}
	hits := MatchNet(ev)
	if len(hits) != 1 {
		t.Fatalf("spoofed rclone should alert, got %d hits", len(hits))
	}
	if hits[0].Color != colorRed {
		t.Errorf("tmp exe color = %q, want red", hits[0].Color)
	}
}

func TestMatchNet_SuspiciousSourceIsRed(t *testing.T) {
	t.Setenv("MILOG_PROBE_NET_ALLOWLIST", "")
	t.Setenv("MILOG_PROBE_NET_SRC_ALLOWLIST", "")
	allowlistReady = false
	resetOutboundExeCache()

	ev := NetEvent{Comm: "curl", ParentComm: "nginx", Exe: "/usr/bin/curl", DAddr: "203.0.113.5", DPort: 443, UID: 33}
	hits := MatchNet(ev)
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit, got %d", len(hits))
	}
	if hits[0].Color != colorRed {
		t.Errorf("web-worker child outbound color = %q, want red", hits[0].Color)
	}
}

func TestMatchNet_OrdinarySourceIsAmber(t *testing.T) {
	t.Setenv("MILOG_PROBE_NET_ALLOWLIST", "")
	t.Setenv("MILOG_PROBE_NET_SRC_ALLOWLIST", "")
	allowlistReady = false
	resetOutboundExeCache()

	ev := NetEvent{Comm: "myapp", ParentComm: "systemd", Exe: "/usr/bin/myapp", DAddr: "203.0.113.5", DPort: 443, UID: 1001}
	hits := MatchNet(ev)
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit, got %d", len(hits))
	}
	if hits[0].Color != colorAmber {
		t.Errorf("ordinary outbound color = %q, want amber", hits[0].Color)
	}
}

func TestMatchFile_SuspiciousReaderIsRed(t *testing.T) {
	t.Setenv("MILOG_PROBE_FILE_SENSITIVE", "")
	t.Setenv("MILOG_PROBE_FILE_ALLOWLIST", "")
	resetFileRulesCache()

	ev := FileEvent{Comm: "cat", ParentComm: "php-fpm8.2", Filename: "/etc/shadow", UID: 33, Flags: 0}
	hits := MatchFile(ev)
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit, got %d", len(hits))
	}
	if hits[0].Color != colorRed {
		t.Errorf("web-worker-child read color = %q, want red", hits[0].Color)
	}
}

func TestMatchFile_OrdinaryReaderIsAmber(t *testing.T) {
	t.Setenv("MILOG_PROBE_FILE_SENSITIVE", "")
	t.Setenv("MILOG_PROBE_FILE_ALLOWLIST", "")
	resetFileRulesCache()

	ev := FileEvent{Comm: "bash", ParentComm: "bash", Filename: "/etc/sudoers.d/90-x", UID: 1000}
	hits := MatchFile(ev)
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit, got %d", len(hits))
	}
	if hits[0].Color != colorAmber {
		t.Errorf("ordinary read color = %q, want amber", hits[0].Color)
	}
}

func TestMatchFile_DpkgPreconfigureSilent(t *testing.T) {
	t.Setenv("MILOG_PROBE_FILE_SENSITIVE", "")
	t.Setenv("MILOG_PROBE_FILE_ALLOWLIST", "")
	resetFileRulesCache()

	ev := FileEvent{Comm: "dpkg-preconfigu", ParentComm: "sh", Filename: "/etc/shadow", UID: 0, Flags: 0x80000}
	if hits := MatchFile(ev); len(hits) != 0 {
		t.Errorf("dpkg-preconfigure read should be silent, got %+v", hits)
	}
}

func TestMatchRateAnomaly_ProbeExcludesItself(t *testing.T) {
	ev := RateAnomalyEvent{
		PID: uint32(os.Getpid()), Comm: "milog-probe", Count: 1000000, Mean: 100, Stddev: 10,
		Window: time.Minute, Samples: 1000,
	}
	if hits := MatchRateAnomaly(ev); len(hits) != 0 {
		t.Errorf("milog-probe should not alert on itself, got %+v", hits)
	}
}

func TestMatchRateAnomaly_SpoofedProbeCommFires(t *testing.T) {
	ev := RateAnomalyEvent{
		PID: uint32(os.Getpid()) + 1, Comm: "milog-probe", Count: 1000000, Mean: 100, Stddev: 10,
		Window: time.Minute, Samples: 1000,
	}
	if hits := MatchRateAnomaly(ev); len(hits) != 1 {
		t.Errorf("another process named milog-probe should alert, got %d hits", len(hits))
	}
}

func TestMatchFile_MilogSelfReadSilent(t *testing.T) {
	t.Setenv("MILOG_PROBE_FILE_SENSITIVE", "")
	t.Setenv("MILOG_PROBE_FILE_ALLOWLIST", "")
	resetFileRulesCache()

	cases := []FileEvent{
		{Comm: "sha256sum", Exe: "/usr/bin/sha256sum", UID: 1000, Cgroup: "/system.slice/milog.service", Filename: "/etc/ssh/sshd_config"},
		{Comm: "awk", Exe: "/usr/bin/gawk", UID: 1000, Cgroup: "/system.slice/milog.service", Filename: "/etc/sudoers"},
		{Comm: "bash", Exe: "/bin/bash", UID: 1000, Cgroup: "/system.slice/milog.service", Filename: "/etc/sudoers.d/"},
		{Comm: "stat", Exe: "/usr/bin/stat", UID: 1000, Cgroup: "/system.slice/milog.service", Filename: "/etc/shadow"},
		{Comm: "find", Exe: "/usr/bin/find", UID: 1000, Cgroup: "/system.slice/milog.service", Filename: "/root/.ssh/authorized_keys"},
		{Comm: "sha256sum", Exe: "/usr/lib/cargo/bin/coreutils/sha256sum", UID: 1000, Cgroup: "/system.slice/milog.service", Filename: "/etc/ssh/sshd_config"},
		{Comm: "sha256sum", UID: 1000, Cgroup: "/system.slice/milog.service", Filename: "/etc/ssh/sshd_config"},
		{Comm: "awk", UID: 1000, Cgroup: "/system.slice/milog.service", Filename: "/etc/sudoers"},
	}
	for _, ev := range cases {
		if hits := MatchFile(ev); len(hits) != 0 {
			t.Errorf("milog's own audit read should be silent: %+v → %+v", ev, hits)
		}
	}
}

func TestMatchFile_MilogSelfReadLookalikesFire(t *testing.T) {
	t.Setenv("MILOG_PROBE_FILE_SENSITIVE", "")
	t.Setenv("MILOG_PROBE_FILE_ALLOWLIST", "")
	resetFileRulesCache()

	cases := []struct {
		name string
		ev   FileEvent
	}{
		{"same comm and exe from another unit", FileEvent{
			Comm: "awk", Exe: "/usr/bin/gawk", Cgroup: "/system.slice/nginx.service", Filename: "/etc/sudoers",
		}},
		{"user-manager unit named milog.service", FileEvent{
			Comm: "awk", Exe: "/usr/bin/gawk",
			Cgroup: "/user.slice/user-1000.slice/user@1000.service/app.slice/milog.service", Filename: "/etc/sudoers",
		}},
		{"sub-cgroup of milog.service", FileEvent{
			Comm: "awk", Exe: "/usr/bin/gawk", Cgroup: "/system.slice/milog.service/x", Filename: "/etc/sudoers",
		}},
		{"spoofed comm with exe under /tmp", FileEvent{
			Comm: "sha256sum", Exe: "/tmp/sha256sum", Cgroup: "/system.slice/milog.service", Filename: "/etc/shadow",
		}},
		{"exe in a /usr/bin subdirectory", FileEvent{
			Comm: "awk", Exe: "/usr/bin/x/awk", Cgroup: "/system.slice/milog.service", Filename: "/etc/shadow",
		}},
		{"process gone before /proc lookup", FileEvent{
			Comm: "sha256sum", Filename: "/etc/ssh/sshd_config",
		}},
		{"write from inside milog.service", FileEvent{
			Comm: "tee", Exe: "/usr/bin/tee", UID: 1000, Flags: 0x401, Cgroup: "/system.slice/milog.service", Filename: "/root/.ssh/authorized_keys",
		}},
		{"audit binary writing", FileEvent{
			Comm: "bash", Exe: "/usr/bin/bash", UID: 1000, Flags: 0x241, Cgroup: "/system.slice/milog.service", Filename: "/etc/sudoers",
		}},
		{"root read via sudo from a hook", FileEvent{
			Comm: "awk", Exe: "/usr/bin/gawk", UID: 0, Cgroup: "/system.slice/milog.service", Filename: "/etc/shadow",
		}},
		{"non-audit binary inside milog.service", FileEvent{
			Comm: "cat", Exe: "/usr/bin/cat", UID: 1000, Cgroup: "/system.slice/milog.service", Filename: "/etc/shadow",
		}},
		{"exited non-audit reader inside milog.service", FileEvent{
			Comm: "cat", UID: 1000, Cgroup: "/system.slice/milog.service", Filename: "/etc/shadow",
		}},
		{"exited root reader inside milog.service", FileEvent{
			Comm: "awk", UID: 0, Cgroup: "/system.slice/milog.service", Filename: "/etc/shadow",
		}},
		{"binary renamed milog under /tmp", FileEvent{
			Comm: "milog", Exe: "/tmp/milog", UID: 1000, Cgroup: "/user.slice/user-1000.slice/session-1.scope", Filename: "/etc/shadow",
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if hits := MatchFile(c.ev); len(hits) != 1 {
				t.Errorf("expected 1 hit, got %d: %+v", len(hits), hits)
			}
		})
	}
}

func TestAllowlistExtraAppends(t *testing.T) {
	t.Setenv("MILOG_PROBE_FILE_ALLOWLIST", "")
	t.Setenv("MILOG_PROBE_FILE_ALLOWLIST_EXTRA", "YDService,YDLive")
	t.Setenv("MILOG_PROBE_NET_ALLOWLIST", "")
	t.Setenv("MILOG_PROBE_NET_ALLOWLIST_EXTRA", "162.159.0.0/16")
	resetFileRulesCache()
	resetNetAllowlistCache()
	t.Cleanup(func() { resetFileRulesCache(); resetNetAllowlistCache() })

	files := loadFileRules()
	for _, c := range []string{"sshd", "YDService", "YDLive"} {
		if !files.commAllowed(c) {
			t.Errorf("comm %q should be allowed with the default plus _EXTRA", c)
		}
	}
	nets := loadNetAllowlist()
	if !nets.permits("10.1.2.3", 443) {
		t.Error("default private range dropped when _EXTRA is set")
	}
	if !nets.permits("162.159.1.1", 443) {
		t.Error("_EXTRA CIDR not allowed")
	}
}

func TestAllowlistExtraAppendsToOverride(t *testing.T) {
	t.Setenv("MILOG_PROBE_FILE_ALLOWLIST", "sshd")
	t.Setenv("MILOG_PROBE_FILE_ALLOWLIST_EXTRA", "YDService")
	resetFileRulesCache()
	t.Cleanup(resetFileRulesCache)

	files := loadFileRules()
	if !files.commAllowed("sshd") || !files.commAllowed("YDService") {
		t.Error("override plus _EXTRA should allow both")
	}
	if files.commAllowed("cron") {
		t.Error("override should still replace the default list")
	}
}
