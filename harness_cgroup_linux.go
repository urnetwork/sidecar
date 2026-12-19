//go:build linux && !android && !sidecar_http && !ios_extension

// A Linux service can delegate a cgroup v2 subtree to the daemon. Only
// the confined engine is born in the new leaf. Neither the desktop nor
// the daemon's event controller is moved by writing a pid.
package sidecar

import (
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// Both controllers must already be enabled by the host. Never change
// controller delegation or alter the service's existing limits.
func harnessEngineHigh(controllers, maxBytes string, total int64, margin float64) int64 {
	names := strings.Fields(controllers)
	if !slices.Contains(names, "memory") || !slices.Contains(names, "cpu") || total <= 0 || margin < 0 || margin >= 1 {
		return 0
	}
	if maxBytes != "max" {
		parent, err := strconv.ParseInt(maxBytes, 10, 64)
		if err != nil || parent <= 0 {
			return 0
		}
		total = min(total, parent)
	}
	return harnessHostRoom(total, total, margin)
}

// Pin the unified hierarchy and reject a cgroup-namespace escape or
// the root of the machine. The current delegated subtree must be owned
// by this unprivileged service account.
func harnessEngineSubtree() *os.Root {
	if os.Geteuid() == 0 {
		return nil
	}
	line := harnessLinuxMetric("/proc/self/cgroup")
	name, ok := strings.CutPrefix(line, "0::/")
	if !ok || name == "" || strings.ContainsAny(name, "\x00\n") || path.Clean(name) != name || strings.HasPrefix(name, "/") || strings.HasPrefix(name, "..") {
		return nil
	}
	root, err := os.OpenRoot("/sys/fs/cgroup")
	if err != nil {
		return nil
	}
	defer root.Close()
	parent, err := root.OpenRoot(name)
	if err != nil {
		return nil
	}
	descriptor, err := parent.Open(".")
	if err != nil {
		parent.Close()
		return nil
	}
	defer descriptor.Close()
	var stat unix.Stat_t
	var fs unix.Statfs_t
	fd := int(descriptor.Fd())
	if unix.Fstat(fd, &stat) != nil || stat.Uid != uint32(os.Geteuid()) || unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		parent.Close()
		return nil
	}
	return parent
}

// Set the kernel minimum cpu.weight and keep headroom even under a
// tighter service memory.max. The new descriptor is used for clone3
// only. Cleanup targets the original empty leaf after the child exits.
func harnessEngineGroup(command *exec.Cmd) func() {
	none := func() {}
	if command.SysProcAttr != nil {
		return none
	}
	parent := harnessEngineSubtree()
	if parent == nil {
		return none
	}
	controllers, _ := parent.ReadFile("cgroup.subtree_control")
	maximum, _ := parent.ReadFile("memory.max")
	total, _ := harnessLinuxMemory(harnessLinuxMetric("/proc/meminfo"))
	high := harnessEngineHigh(string(controllers), strings.TrimSpace(string(maximum)), total, DefaultHarnessSettings().Hosts.MemoryMargin)
	name := "ur-engine-" + NewId().String()
	if high <= 0 || parent.Mkdir(name, 0700) != nil {
		parent.Close()
		return none
	}
	group, err := parent.Open(name)
	if err != nil {
		parent.Remove(name)
		parent.Close()
		return none
	}
	release := func() {
		original, err := group.Stat()
		current, nowErr := parent.Stat(name)
		if err == nil && nowErr == nil && os.SameFile(original, current) {
			parent.Remove(name)
		}
		group.Close()
		parent.Close()
	}
	for control, value := range map[string]string{"cpu.weight": "1", "memory.high": strconv.FormatInt(high, 10)} {
		fd, err := unix.Openat(int(group.Fd()), control, unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			release()
			return none
		}
		n, err := unix.Write(fd, []byte(value))
		unix.Close(fd)
		if err != nil || n != len(value) {
			release()
			return none
		}
	}
	command.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(group.Fd())}
	return release
}
