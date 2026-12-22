//go:build linux && ur_enclave

package sidecar

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// What a private command must find: itself first in a PID namespace of its own, as the private user with one
// capability and no way to more, its value on its descriptor alone, the container's files, and nothing of the leader's.
const enclaveTestPrivateScript = `value=$(cat /dev/fd/3)
[ "$value" = "$(cat /fixture/expected)" ] && echo value
[ "$(id -u):$(id -g)" = 60800:60800 ] && echo user
grep -q '^NoNewPrivs:	1$' /proc/self/status && grep -q '^Seccomp:	2$' /proc/self/status && grep -q '^CapEff:	0000000000000002$' /proc/self/status && echo held
[ "$(tr '\0' '\n' < /proc/$$/environ | grep -c .)" = 2 ] && ! tr '\0' ' ' < /proc/1/cmdline | grep -q "$value" && echo clean
kill -0 "$LEADER" 2>/dev/null || echo alone
echo stored > /fixture/stored && echo stored
(sleep 1000 &) ; exit 9`

// The isolation on a real kernel: a private command runs beside a stand-in for the container's first process, sees its
// files and nothing else of it, and leaves nothing running. The stand-in's namespaces are this test binary's own, so a
// container of systemd-nspawn's stays unproved here.
func TestEnclaveContainerPrivateIsolation(t *testing.T) {
	enclaveTestNeedsRoot(t)
	scope := filepath.Join("/sys/fs/cgroup", "ur-enclave-private-"+strconv.Itoa(os.Getpid()))
	if err := os.Mkdir(scope, 0o755); err != nil {
		t.Skipf("no writable cgroup v2 root: %v", err)
	}
	defer os.Remove(scope)
	payload := filepath.Join(scope, "payload")
	if err := os.Mkdir(payload, 0o755); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(payload)
	if err := os.Mkdir("/fixture", 0o755); err != nil {
		t.Skipf("no directory of its own at the root: %v", err)
	}
	defer os.RemoveAll("/fixture")
	const base = 0x80000
	const value = "synthetic plum"
	if err := os.WriteFile("/fixture/expected", []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"/fixture", "/fixture/expected"} {
		if err := os.Chown(name, base, base); err != nil {
			t.Fatal(err)
		}
	}
	system := newEnclaveContainerLinuxSystem()
	plan := &EnclaveContainerPlan{ScopeCgroupPath: scope, ExecCgroupPath: filepath.Join(scope, "ur-exec"), UrPath: enclaveTestExecutable(t),
		MachineName: "ur-agents", UidBase: base, UidCount: 0x10000}
	leader := startEnclaveTestLeader(t, payload)
	if err := system.PrepareExecCgroup(plan); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(plan.ExecCgroupPath)
	var stdout, stderr bytes.Buffer
	command := &EnclaveContainerPrivateCommand{LeaderPid: leader.cmd.Process.Pid, Uid: 60800, CgroupPath: plan.ExecCgroupPath,
		EnclaveContainerPrivate: EnclaveContainerPrivate{Argv: []string{"/bin/bash", "-c", enclaveTestPrivateScript}, Values: [][]byte{[]byte(value)},
			Env: []string{"PATH=/usr/bin:/bin", fmt.Sprintf("LEADER=%d", leader.cmd.Process.Pid)}, Stdout: &stdout, Stderr: &stderr}}
	process, err := system.RunPrivate(t.Context(), plan, command)
	if err != nil {
		t.Fatal(err)
	}
	code, err := process.Wait()
	if err != nil || code != 9 || stdout.String() != "value\nuser\nheld\nclean\nalone\nstored\n" {
		t.Fatalf("the private command ended %d, %v:\n%s%s", code, err, stdout.String(), stderr.String())
	}
	var stat unix.Stat_t
	if err := unix.Stat("/fixture/stored", &stat); err != nil || stat.Uid != base+60800 {
		t.Fatalf("what it stored in the container's files: %+v, %v", stat, err)
	}
	if left, err := os.ReadDir(plan.ExecCgroupPath); err != nil {
		t.Fatal(err)
	} else {
		for _, entry := range left {
			if entry.IsDir() {
				t.Fatalf("the command left %s behind", entry.Name())
			}
		}
	}

	// a first process that is not the scope's own is no container's, so nothing starts in its files
	command.LeaderPid = os.Getpid()
	if _, err := system.RunPrivate(t.Context(), plan, command); err == nil {
		t.Fatal("a private command started in the files of a process that is no container's")
	}
}

// The shim runs nothing outside a PID namespace of its own, whatever it is told.
func TestEnclaveContainerPrivateShimRefuses(t *testing.T) {
	for _, args := range [][]string{nil, {"0", "60800", "ur-agents", "--"}, {"0", "0", "ur-agents", "--", "/bin/true"}, {"0", "60800", "ur-agents", "--", "/bin/true"}, {"x", "60800", "ur-agents", "--", "/bin/true"}} {
		if code := enclavePrivateShimMain(args); code != enclaveSeccompShimUsage {
			t.Errorf("%s ended %d", strings.Join(args, " "), code)
		}
	}
}
