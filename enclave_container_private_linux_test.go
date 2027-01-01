//go:build linux && ur_enclave

package sidecar

// A private command's isolation on a real kernel (enclave_container_private_linux.go).

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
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
	// it would end with any other thread that made it, whose end is not the daemon's to say
	if system.privateStarter.starts == nil {
		t.Error("the private command is not made on the system's own thread")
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

// A stand-in for the agents' container whose root is what theirs is: root of a user namespace of its own, first in a PID
// namespace with its own /proc, over the same files. It runs each script it is given. /outer in it is the /proc of the
// test, where the agents' has none, so a pid it could never learn can be tried too.
type enclaveTestAgents struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	answer *bufio.Scanner
}

// Starts a shell in the plan's cgroup, ids and namespaces, that runs each line it is given and says when it ended.
func startEnclaveTestAgents(t *testing.T, cgroupPath string, plan *EnclaveContainerPlan) *enclaveTestAgents {
	t.Helper()
	cgroup, err := unix.Open(cgroupPath, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(cgroup)
	const serve = `mount --rbind /proc /outer && mount -t proc proc /proc && while IFS= read -r line; do eval "$line"; echo "ended"; done`
	cmd := exec.Command("/bin/bash", "-c", serve)
	ids := []syscall.SysProcIDMap{{ContainerID: 0, HostID: int(plan.UidBase), Size: int(plan.UidCount)}}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, UseCgroupFD: true, CgroupFD: cgroup, Credential: &syscall.Credential{},
		Cloneflags:  unix.CLONE_NEWUSER | unix.CLONE_NEWNS | unix.CLONE_NEWPID | unix.CLONE_NEWNET,
		UidMappings: ids, GidMappings: ids, GidMappingsEnableSetgroups: true}
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := enclaveTestStarter.start(cmd.Start); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stdin.Close()
		cmd.Process.Kill()
		cmd.Wait()
	})
	return &enclaveTestAgents{cmd: cmd, stdin: stdin, answer: bufio.NewScanner(stdout)}
}

// What one line of shell prints as the agents' root.
func (self *enclaveTestAgents) run(t *testing.T, line string) string {
	t.Helper()
	if _, err := io.WriteString(self.stdin, line+"\n"); err != nil {
		t.Fatal(err)
	}
	printed := []string{}
	for self.answer.Scan() {
		if self.answer.Text() == "ended" {
			return strings.Join(printed, "\n")
		}
		printed = append(printed, self.answer.Text())
	}
	t.Fatalf("the agents' shell ended at %q", line)
	return ""
}

// HUMAN-5's second step on a real kernel. While a private command holds its value in a descriptor, a shell's memory and
// a child's environment, the agents' root and the agents' own user of the command's number look for it: in every process
// they see, in the files they share, and in the command's processes by pids they could never learn. They find a decoy of
// their own by the same looks, and nothing of the command.
func TestEnclaveContainerPrivateHidden(t *testing.T) {
	enclaveTestNeedsRoot(t)
	scope := filepath.Join("/sys/fs/cgroup", "ur-enclave-hidden-"+strconv.Itoa(os.Getpid()))
	if err := os.Mkdir(scope, 0o755); err != nil {
		t.Skipf("no writable cgroup v2 root: %v", err)
	}
	defer os.Remove(scope)
	payload := filepath.Join(scope, "payload")
	if err := os.Mkdir(payload, 0o755); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(payload)
	const base, uid = 0x90000, 60800
	const value, decoy = "synthetic plum", "synthetic decoy"
	for _, name := range []string{"/fixture", "/outer"} {
		if err := os.Mkdir(name, 0o777); err != nil {
			t.Skipf("no directory of its own at the root: %v", err)
		}
		defer os.RemoveAll(name)
		if err := errors.Join(os.Chown(name, base, base), os.Chmod(name, 0o777)); err != nil {
			t.Fatal(err)
		}
	}
	system := newEnclaveContainerLinuxSystem()
	plan := &EnclaveContainerPlan{ScopeCgroupPath: scope, ExecCgroupPath: filepath.Join(scope, "ur-exec"), UrPath: enclaveTestExecutable(t),
		MachineName: "ur-agents", UidBase: base, UidCount: 0x10000}
	agents := startEnclaveTestAgents(t, payload, plan)
	if err := system.PrepareExecCgroup(plan); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(plan.ExecCgroupPath)
	if own := agents.run(t, `echo "$$ $(id -u) $(awk '{print $3}' /proc/self/uid_map)"`); own != "1 0 65536" {
		t.Fatalf("the agents' root is %q", own)
	}

	var stdout, stderr bytes.Buffer
	// it waits in a read, so the processes looked at below are all there to the end
	const holds = `value=$(cat /dev/fd/3); mkfifo -m 666 /fixture/go; HELD="$value" sleep 300 & echo held > /fixture/held; read -r go < /fixture/go; echo "$value" | wc -c`
	process, err := system.RunPrivate(t.Context(), plan, &EnclaveContainerPrivateCommand{LeaderPid: agents.cmd.Process.Pid, Uid: uid, CgroupPath: plan.ExecCgroupPath,
		EnclaveContainerPrivate: EnclaveContainerPrivate{Argv: []string{"/bin/bash", "-c", holds}, Values: [][]byte{[]byte(value)},
			Env: []string{"PATH=/usr/bin:/bin"}, Stdout: &stdout, Stderr: &stderr}})
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	defer func() {
		process.Kill()
		<-ended
	}()
	code := 0
	go func() {
		defer close(ended)
		code, _ = process.Wait()
	}()
	if waited := agents.run(t, `for i in $(seq 600); do [ -e /fixture/held ] && break; sleep 0.05; done; cat /fixture/held`); waited != "held" {
		t.Fatalf("the command did not take its value: %q\n%s", waited, stderr.String())
	}
	// its processes as the kernel numbers them for the test
	pids := []string{}
	next := []string{strconv.Itoa(process.Pid())}
	for len(next) != 0 {
		pid := next[0]
		pids, next = append(pids, pid), next[1:]
		children, err := os.ReadFile("/proc/" + pid + "/task/" + pid + "/children")
		if err != nil {
			t.Fatal(err)
		}
		next = append(next, strings.Fields(string(children))...)
	}
	found := 0
	for _, pid := range pids {
		if environ, err := os.ReadFile("/proc/" + pid + "/environ"); err == nil && bytes.Contains(environ, []byte(value)) {
			found++
		}
	}
	if len(pids) < 3 || found != 1 {
		t.Fatalf("the test itself sees the value in %d of the command's %d processes, want its one child", found, len(pids))
	}

	agents.run(t, `echo "`+decoy+`" > /fixture/decoy; HELD="`+decoy+`" setpriv --reuid 60800 --regid 60800 --clear-groups sleep 300 > /dev/null & `)
	if ready := agents.run(t, `for i in $(seq 600); do grep -q sleep /proc/$!/comm && echo ready && break; sleep 0.05; done`); ready != "ready" {
		t.Fatalf("the decoy did not start: %q", ready)
	}
	// one look: every process's environment and arguments under a /proc, then the files both share
	look := func(who string, processes string, word string) string {
		return who + ` bash -c 'for p in ` + processes + `; do for f in environ cmdline; do tr "\\0" "\\n" 2>/dev/null < $p/$f | grep -q "` + word + `" && echo $f; done; done; ` +
			`grep -D skip -rl "` + word + `" /fixture /tmp /dev/shm 2>/dev/null; true'`
	}
	outer := []string{}
	for _, pid := range pids {
		outer = append(outer, "/outer/"+pid)
	}
	for _, who := range []string{"", "setpriv --reuid 60800 --regid 60800 --clear-groups"} {
		// the decoy's look names it, so a look that can find nothing fails here. A word in the look's own arguments is
		// split, or each look would find itself
		if seen := agents.run(t, look(who, "/proc/[0-9]*", `synthetic[ ]decoy`)); seen != "environ\n/fixture/decoy" {
			t.Errorf("the look by %q does not find the agents' own decoy: %q", who, seen)
		}
		if seen := agents.run(t, look(who, "/proc/[0-9]*", `synthetic[ ]plum`)); seen != "" {
			t.Errorf("the agents see the value by %q in %s", who, seen)
		}
		if seen := agents.run(t, look(who, strings.Join(outer, " "), `synthetic[ ]plum`)); seen != "" {
			t.Errorf("the agents read the command's processes by %q: %s", who, seen)
		}
		for _, pid := range pids {
			if read := agents.run(t, who+` head -c 1 /outer/`+pid+`/mem 2>&1`); !strings.Contains(read, "Permission denied") {
				t.Errorf("%q opened the memory of the command's process %s: %s", who, pid, read)
			}
			if opened := agents.run(t, who+` bash -c 'readlink /outer/`+pid+`/fd/* 2>/dev/null; true'`); opened != "" {
				t.Errorf("%q followed the descriptors of the command's process %s: %s", who, pid, opened)
			}
		}
	}
	agents.run(t, `echo go > /fixture/go`)
	<-ended
	if code != 0 || strings.TrimSpace(stdout.String()) != strconv.Itoa(len(value)+1) {
		t.Fatalf("the private command ended %d: %q\n%s", code, stdout.String(), stderr.String())
	}
	if left := agents.run(t, `ls /outer/`+pids[len(pids)-1]+` >/dev/null 2>&1 && echo left; true`); left != "" {
		t.Error("the command's child outlived it")
	}
}

// What the daemon makes with a parent-death kill runs on through every other goroutine that ends its thread, as a private
// command's look at the container's files does, and a thread that could not come back takes what it made with it.
func TestEnclaveContainerStarterKeepsItsThread(t *testing.T) {
	system := newEnclaveContainerLinuxSystem()
	started, err := system.run(t.Context(), &EnclaveContainerCommand{Argv: []string{"/bin/sleep", "300"}})
	if err != nil {
		t.Fatal(err)
	}
	defer started.Kill()
	if system.starter.starts == nil {
		t.Fatal("the container's processes are not made on the system's own thread")
	}
	thread := func() int {
		id := 0
		if err := system.starter.start(func() error { id = unix.Gettid(); return nil }); err != nil {
			t.Fatal(err)
		}
		return id
	}
	own := thread()
	if own == os.Getpid() {
		t.Error("the container's processes are made on the program's first thread, which never ends")
	}
	var ending sync.WaitGroup
	ended := make(chan int, 8*runtime.GOMAXPROCS(0))
	for range cap(ended) {
		ending.Go(func() {
			if err := enclavePrivateThread(func() error { ended <- unix.Gettid(); return nil }); err != nil {
				t.Error(err)
			}
		})
	}
	ending.Wait()
	close(ended)
	for other := range ended {
		if other == own {
			t.Error("another goroutine ended the thread that made the container's processes")
		}
	}
	if again := thread(); again != own {
		t.Errorf("the thread moved from %d to %d", own, again)
	}
	status, err := os.ReadFile("/proc/" + strconv.Itoa(started.Pid()) + "/status")
	if err != nil || strings.Contains(string(status), "State:\tZ") {
		t.Fatalf("the process ended with another goroutine's thread: %v\n%s", err, status)
	}

	if err := system.starter.start(func() error { return errors.Join(errEnclaveContainerThread, unix.EPERM) }); !errors.Is(err, unix.EPERM) {
		t.Fatalf("a thread that could not return: %v", err)
	}
	if code, err := started.Wait(); code == 0 {
		t.Errorf("a process outlived the thread the daemon gave up: %d, %v", code, err)
	}
	if next := thread(); next == own {
		t.Error("the thread that was given up made another process")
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
