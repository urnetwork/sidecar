//go:build linux && !android && !sidecar_http && !ios_extension

// The daemon's unit delegates a cgroup v2 subtree to it (cli/unit.go), with
// the daemon itself in a subgroup. Only the confined engine goes in the new
// leaf beside it, before it loads a model. Neither the desktop nor the daemon
// itself is moved.
package sidecar

import (
	"golang.org/x/sys/unix"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Both controllers must be on, and the service's existing limits stay.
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

// The cgroup above the daemon's own, from /proc/self/cgroup, or "". The kernel
// lets no cgroup with processes of its own hand out cpu or memory, so the
// daemon's own never holds the engine's. A cgroup-namespace escape and the
// root of the machine are refused.
func harnessEngineParent(line string) string {
	name, ok := strings.CutPrefix(line, "0::/")
	if !ok || name == "" || strings.ContainsAny(name, "\x00\n") || path.Clean(name) != name || strings.HasPrefix(name, "/") || strings.HasPrefix(name, "..") {
		return ""
	}
	if parent := path.Dir(name); parent != "." {
		return parent
	}
	return ""
}

// Pin the unified hierarchy. The subtree must be owned by this unprivileged
// service account, and marked by the service manager as delegated to it.
func harnessEngineSubtree() *os.Root {
	if os.Geteuid() == 0 {
		return nil
	}
	name := harnessEngineParent(harnessLinuxMetric("/proc/self/cgroup"))
	if name == "" {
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
	delegated := make([]byte, 2)
	if n, err := unix.Fgetxattr(fd, "user.delegate", delegated); err != nil || string(delegated[:n]) != "1" {
		parent.Close()
		return nil
	}
	return parent
}

// Writes one control of the cgroup that is open at directory.
func harnessCgroupSet(directory *os.File, control, value string) error {
	fd, err := unix.Openat(int(directory.Fd()), control, unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	_, err = unix.Write(fd, []byte(value))
	return err
}

// Hands cpu and memory out to the subtree's groups, as only who the subtree was
// delegated to can, and answers the controllers that are on.
func harnessEngineControllers(parent *os.Root) string {
	directory, err := parent.Open(".")
	if err != nil {
		return ""
	}
	defer directory.Close()
	if err := harnessCgroupSet(directory, "cgroup.subtree_control", "+cpu +memory"); err != nil {
		return ""
	}
	controllers, _ := parent.ReadFile("cgroup.subtree_control")
	return string(controllers)
}

// Moves the engine that just started, and has yet to be waited for, to a new
// group. Set the kernel minimum cpu.weight and keep headroom even under a
// tighter service memory.max. Where there is no such group the engine runs on
// at its lowered priority. Cleanup targets the original empty leaf after the
// child exits.
func harnessEngineGroup(pid int) func() {
	none := func() {}
	parent := harnessEngineSubtree()
	if parent == nil {
		return none
	}
	controllers := harnessEngineControllers(parent)
	maximum, _ := parent.ReadFile("memory.max")
	total, _ := harnessLinuxMemory(harnessLinuxMetric("/proc/meminfo"))
	high := harnessEngineHigh(controllers, strings.TrimSpace(string(maximum)), total, DefaultHarnessSettings().Hosts.MemoryMargin)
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
	for _, set := range []struct{ control, value string }{
		{control: "cpu.weight", value: "1"},
		{control: "memory.high", value: strconv.FormatInt(high, 10)},
		{control: "cgroup.procs", value: strconv.Itoa(pid)},
	} {
		if err := harnessCgroupSet(group, set.control, set.value); err != nil {
			release()
			return none
		}
	}
	return release
}
