//go:build linux

package probe

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestMilogUnitByCgroupID(t *testing.T) {
	root := t.TempDir()
	unit := filepath.Join(root, "system.slice", "milog.service")
	if err := os.MkdirAll(unit, 0o755); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(unit, &st); err != nil {
		t.Fatal(err)
	}
	saved := cgroupRoots
	cgroupRoots = []string{filepath.Join(root, "absent"), root}
	t.Cleanup(func() { cgroupRoots = saved })

	if got := milogUnitByCgroupID(st.Ino); got != "/system.slice/milog.service" {
		t.Errorf("unit inode: got %q, want /system.slice/milog.service", got)
	}
	if got := milogUnitByCgroupID(st.Ino + 1); got != "" {
		t.Errorf("other inode: got %q, want empty", got)
	}
	if got := milogUnitByCgroupID(0); got != "" {
		t.Errorf("zero id: got %q, want empty", got)
	}
}
