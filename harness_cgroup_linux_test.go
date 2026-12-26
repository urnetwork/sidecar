//go:build linux && !android && !sidecar_http && !ios_extension

// The engine's cgroup on a kernel that hands one out, as the service manager does for the daemon's unit.
package sidecar

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Set, this test runs as the daemon's unit runs the daemon (cli/unit.go): unprivileged, in a subgroup of a cgroup of its
// own, which carries the service manager's mark of a delegated one. No ordinary host or container is laid out so.
const testOwnCgroupEnv = "UR_TEST_OWN_CGROUP"

// DUE-22 (DESIGN-COMPUTE §35.19). The kernel lets no cgroup with processes of its own hand out cpu or memory, so an engine
// that started goes to a group beside the daemon's, with the least weight and a bound on its memory, the daemon stays where
// it is, and the group goes with the engine.
func TestHarnessEngineGroupIsBesideTheDaemons(t *testing.T) {
	if os.Getenv(testOwnCgroupEnv) == "" {
		t.Skip("only in a cgroup delegated as the daemon's unit has it, which " + testOwnCgroupEnv + " says this is")
	}
	groupOf := func(process string) string {
		t.Helper()
		line, err := os.ReadFile("/proc/" + process + "/cgroup")
		if err != nil {
			t.Fatal(err)
		}
		group, ok := strings.CutPrefix(strings.TrimSpace(string(line)), "0::")
		if !ok {
			t.Fatalf("%s is in no unified cgroup: %q", process, line)
		}
		return group
	}
	own := groupOf("self")
	engine := exec.Command("sleep", "1000")
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	end := sync.OnceFunc(func() {
		engine.Process.Kill()
		engine.Wait()
	})
	defer end()
	release := sync.OnceFunc(harnessEngineGroup(engine.Process.Pid))
	defer release()

	group := groupOf(strconv.Itoa(engine.Process.Pid))
	if path.Dir(group) != path.Dir(own) || !strings.HasPrefix(path.Base(group), "ur-engine-") {
		t.Fatalf("the engine runs in %s, and the daemon in %s", group, own)
	}
	if now := groupOf("self"); now != own {
		t.Errorf("the daemon moved from %s to %s", own, now)
	}
	folder := path.Join("/sys/fs/cgroup", group)
	control := func(name string) string {
		t.Helper()
		value, err := os.ReadFile(path.Join(folder, name))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(value))
	}
	if weight := control("cpu.weight"); weight != "1" {
		t.Errorf("the engine's weight is %s", weight)
	}
	if high, err := strconv.ParseInt(control("memory.high"), 10, 64); err != nil || high <= 0 {
		t.Errorf("nothing bounds the engine's memory: %d, %v", high, err)
	}
	end()
	release()
	if _, err := os.Stat(folder); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the engine's group outlived it: %v", err)
	}
}
