//go:build !android && !sidecar_http && !ios_extension

// What the Linux host reads in its cgroup files (harness_cgroup_linux.go). Nothing here opens one, so the tests run on
// every machine that builds the daemon.
package sidecar

import (
	"path"
	"slices"
	"strconv"
	"strings"
)

// The subgroup of its unit that the daemon runs in (cli/unit.go).
const DaemonCgroup = "daemon"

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

// Whether the daemon runs in the subgroup that the service manager makes for it (DelegateSubgroup), which it does in a
// unit delegated to it alone. Only the system's manager marks a delegated cgroup with user.delegate. A person's own,
// which runs the daemon, leaves theirs without a mark.
func harnessEngineUnit(line string) bool {
	unit := harnessEngineParent(line)
	return path.Base(line) == DaemonCgroup && (strings.HasSuffix(unit, ".service") || strings.HasSuffix(unit, ".scope"))
}
