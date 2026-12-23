//go:build !ios_extension && !sidecar_http && !js

package sidecar

// D5's per-command limits (enclave_container_limits.go) over a directory of cgroup files: what is written, from which
// ceiling, and that an absent controller refuses. The kernel's own reading of them is enclave_container_linux_test.go's.

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A directory holding cgroup files with the given text.
func enclaveLimitsTestCgroup(t *testing.T, parent string, name string, files map[string]string) string {
	t.Helper()
	directory := filepath.Join(parent, name)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	for file, text := range files {
		if err := os.WriteFile(filepath.Join(directory, file), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return directory
}

// A cgroup file's text.
func enclaveLimitsTestRead(t *testing.T, directory string, name string) string {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(directory, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

func TestEnclaveContainerExecLimits(t *testing.T) {
	limits := &EnclaveContainerExecLimits{CpuWeight: 100, MemoryMaxPercent: 50}
	vmMemory := func() (int64, error) { return 8 * 1024 * 1024 * 1024, nil }
	for ceiling, want := range map[string]string{
		// half of the scope's own ceiling, or of the VM's where the scope has none
		"1000000000\n": "500000000",
		"max\n":        "4294967296",
	} {
		root := t.TempDir()
		scope := enclaveLimitsTestCgroup(t, root, "scope", map[string]string{"cgroup.subtree_control": "", "memory.max": ceiling})
		exec := enclaveLimitsTestCgroup(t, scope, "ur-exec", map[string]string{"cgroup.subtree_control": ""})
		leaf := enclaveLimitsTestCgroup(t, exec, "exec-1", map[string]string{"cpu.weight": "", "memory.max": ""})
		if err := limits.prepare(scope, exec); err != nil {
			t.Fatal(err)
		}
		for _, directory := range []string{scope, exec} {
			if text := enclaveLimitsTestRead(t, directory, "cgroup.subtree_control"); text != "+cpu +memory" {
				t.Errorf("%s turns on %q", filepath.Base(directory), text)
			}
		}
		if err := limits.apply(scope, leaf, vmMemory); err != nil {
			t.Fatal(err)
		}
		if weight, memory := enclaveLimitsTestRead(t, leaf, "cpu.weight"), enclaveLimitsTestRead(t, leaf, "memory.max"); weight != "100" || memory != want {
			t.Errorf("under %q a command takes cpu.weight %q and memory.max %q, not %s", strings.TrimSpace(ceiling), weight, memory, want)
		}
	}
	// no limits ask nothing of the kernel
	if err := (&EnclaveContainerExecLimits{}).prepare("/nonexistent", "/nonexistent"); err != nil {
		t.Error(err)
	}
	if err := (&EnclaveContainerExecLimits{}).apply("/nonexistent", "/nonexistent", vmMemory); err != nil {
		t.Error(err)
	}
}

// Without the controllers nothing runs: an absent file is never made, and each absence is an error.
func TestEnclaveContainerExecLimitsFailClosed(t *testing.T) {
	limits := &EnclaveContainerExecLimits{CpuWeight: 100, MemoryMaxPercent: 50}
	root := t.TempDir()
	scope := enclaveLimitsTestCgroup(t, root, "scope", map[string]string{"cgroup.subtree_control": "", "memory.max": "max"})
	exec := enclaveLimitsTestCgroup(t, scope, "ur-exec", nil)
	if err := limits.prepare(scope, exec); !errors.Is(err, ErrEnclaveContainerKernel) {
		t.Errorf("no controllers beneath the scope: %v", err)
	}
	leaf := enclaveLimitsTestCgroup(t, exec, "exec-1", map[string]string{"cpu.weight": ""})
	if err := limits.apply(scope, leaf, func() (int64, error) { return 1 << 30, nil }); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no memory controller in the leaf: %v", err)
	}
	if _, err := os.Stat(filepath.Join(leaf, "memory.max")); !os.IsNotExist(err) {
		t.Errorf("a cgroup file was made: %v", err)
	}
	if err := os.WriteFile(filepath.Join(scope, "memory.max"), []byte("lots\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := limits.apply(scope, leaf, func() (int64, error) { return 1 << 30, nil }); !errors.Is(err, errEnclaveCgroupFile) {
		t.Errorf("a ceiling that does not read: %v", err)
	}
}

func TestParseEnclaveMemTotal(t *testing.T) {
	byteCount, err := parseEnclaveMemTotal("MemTotal:       16384 kB\nMemFree:        1 kB\n")
	if err != nil || byteCount != 16*1024*1024 {
		t.Errorf("%d %v", byteCount, err)
	}
	for _, text := range []string{"", "MemTotal: x kB\n", "MemTotal: 0 kB\n", "MemTotal: 9223372036854775807 kB\n", "MemFree: 1 kB\n"} {
		if _, err := parseEnclaveMemTotal(text); !errors.Is(err, errEnclaveCgroupFile) {
			t.Errorf("%q: %v", text, err)
		}
	}
}
