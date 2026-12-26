//go:build sidecar_testhooks && (darwin || linux) && !ios_extension && !sidecar_http

// A stand-in for the agents' container, for tests of what a Harness does in an
// enclave: each command is a real process of this host's, and the container's
// own /workspace and later checkouts are folders under a root the test owns.
// The tools, the gates, the checkout and its commits are the product's. The
// container's namespaces, limits and measured boot are not here.
package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"golang.org/x/net/bpf"
)

// Runs an enclave's commands on this host.
type HarnessProcessContainerForTest struct {
	root string
	into *strings.Replacer
	out  *strings.Replacer
	// Whether the daemon reads and changes its repositories (ScanThreads).
	scans atomic.Bool
}

// A container whose /workspace is a folder under root. The search path is this
// host's, after any directories the test puts first.
func NewHarnessProcessContainerForTest(t testing.TB, root string) *HarnessProcessContainerForTest {
	t.Helper()
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"workspace", "tmp", "home"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	into, out := []string{harnessAttemptSource, filepath.Join(root, "workspace")}, []string{filepath.Join(root, "workspace"), harnessAttemptSource}
	// the clones a harness makes beside the workspace
	for _, copied := range []string{"/tmp/ur-later-", "/tmp/ur-idle-", "/tmp/ur-attempt-"} {
		into, out = append(into, copied, root+copied), append(out, root+copied, copied)
	}
	return &HarnessProcessContainerForTest{root: root, into: strings.NewReplacer(into...), out: strings.NewReplacer(out...)}
}

// Gives a Harness this container, and with it the enclave's profile, before its device opens.
func (self *HarnessProcessContainerForTest) Serve(t testing.TB, settings *HarnessSettings) {
	t.Helper()
	if settings == nil || settings.container != nil {
		t.Fatal("give the container to a new device's own Harness settings")
	}
	settings.container, settings.unmeasuredContainer = self, true
}

// Where the container's /workspace is on this host.
func (self *HarnessProcessContainerForTest) Workspace() string {
	return filepath.Join(self.root, "workspace")
}

// Says the container holds a repository, as the agents' role does.
func (self *HarnessProcessContainerForTest) Plan() *EnclaveContainerPlan {
	return &EnclaveContainerPlan{Role: EnclaveContainerRoleAgents}
}

// From now on each run's end check scans the container's repositories, and the person's Finish, Drop and Restore reach
// them, as a measured one's workers do. Off, the container has no worker: a run's own thread_file is all that files
// what it left, and its work can only be asked about.
func (self *HarnessProcessContainerForTest) ScanThreads() { self.scans.Store(true) }

// The worker's own code over the container's root, in this process and not one of the container's.
func (self *HarnessProcessContainerForTest) threadContainerRun(ctx context.Context, request []byte, limit int64) ([]byte, error) {
	if !self.scans.Load() {
		return nil, errThreadContainerWorker
	}
	output := &bytes.Buffer{}
	if err := serveThreadContainer(ctx, self.root, bytes.NewReader(request), output); err != nil {
		return output.Bytes(), errThreadContainerScan
	}
	return output.Bytes(), nil
}

// The bundled Git over the container's root, its remote reached by harness's own client.
func (self *HarnessProcessContainerForTest) threadContainerGit(ctx context.Context, harness *Harness, directory string, args []string) (*GitResult, error) {
	if !self.scans.Load() || harness == nil {
		return nil, errThreadContainerWorker
	}
	tool := NewGitTool(harness, nil)
	clientId := tool.clientOf()
	if clientId == nil {
		return nil, errThreadContainerWorker
	}
	files, closeFiles, err := NewGitOsFileSystem(filepath.Join(self.root, directory), nil)
	if err != nil {
		return nil, err
	}
	defer closeFiles()
	return GitRun(ctx, &GitRunArgs{FileSystem: files, Dir: directory, Settings: tool.settings, Args: args, RunTainted: true,
		Committer: &GitCommitter{ClientId: *clientId, Name: "agent"},
		Connect: func(ctx context.Context, remote *GitRemoteUrl) (*GitEvsArgs, error) {
			client, err := tool.networkEvs(ctx, nil, remote)
			if err != nil {
				return nil, err
			}
			return &GitEvsArgs{Evs: client, Taint: func(context.Context) error { return nil }}, nil
		}}), nil
}

// Runs one command in a process group of its own. Its output is written once
// it has ended, with the container's own paths back in place.
func (self *HarnessProcessContainerForTest) Exec(ctx context.Context, spec *EnclaveContainerExec) (EnclaveContainerProcess, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(spec.Argv) == 0 {
		return nil, ErrEnclaveContainerRefused
	}
	asked, room, own := self.roomCommand(spec.Argv)
	argv := make([]string, 0, len(asked))
	for _, argument := range asked {
		argv = append(argv, self.into.Replace(argument))
	}
	cmd := exec.Command(self.program(argv[0], spec.Env), argv[1:]...)
	cmd.Args[0] = argv[0]
	cmd.Dir = "/"
	if spec.Dir != "" {
		cmd.Dir = self.into.Replace(spec.Dir)
	}
	// macOS's tar would otherwise add a file of its own beside each it packs
	cmd.Env = append(slices.Clone(spec.Env), "HOME="+filepath.Join(self.root, "home"), "TMPDIR="+filepath.Join(self.root, "tmp"), "PATH="+self.searchPath(spec.Env), "COPYFILE_DISABLE=1")
	if room != nil {
		// a measured agent has its own home, and none of the container's
		cmd.Env = append(slices.Clone(spec.Env), "PATH="+self.searchPath(spec.Env))
		if !own {
			// the product's own room goes into its tree by itself
			cmd.Dir = room.folder()
		}
	}
	cmd.Stdin = spec.Stdin
	process := &harnessTestProcess{cmd: cmd, container: self, spec: spec}
	cmd.Stdout, cmd.Stderr = &process.stdout, &process.stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return process, nil
}

// Whether this host lets a test make the product's own rooms, asked once. The end-to-end tests' container doesn't.
var harnessTestRooms = sync.OnceValue(func() bool {
	return exec.Command("unshare", "--net", "--mount", "--pid", "--ipc", "--fork", "--propagation", "private", "--", "true").Run() == nil
})

// Takes every network, this host's own loopback too, from the user ids the rooms have in such a container, once.
var harnessTestRoomRoutes = sync.OnceValue(func() error {
	for _, family := range []string{"-4", "-6"} {
		if _, err := os.Stat("/proc/net/if_inet6"); family == "-6" && err != nil {
			continue
		}
		for _, rule := range []string{"add pref 10 lookup local", "add pref 5 uidrange 52000-59999 prohibit", "del pref 0"} {
			if output, err := exec.Command("ip", append([]string{family, "rule"}, strings.Fields(rule)...)...).CombinedOutput(); err != nil {
				return fmt.Errorf("ip %s rule %s: %w: %s", family, rule, err, output)
			}
		}
	}
	return nil
})

// The command of a measured agent's room as this host can run it, with its room, nil for any other command, and whether
// that room is the product's own. A Linux host that may make namespaces makes that one (local/rooms.sh). Elsewhere
// something stands in, and what the product asks a room about itself is answered for it, so nothing here proves the
// namespaces there:
//
//	macOS             its sandbox: no network at all, and of the template's work directory the room and the pinned
//	                  tools alone, under this user's own id
//	a test container  the room's own user id, which no route takes anywhere, no capability, and of the files the
//	                  system's, the pinned tools and the room alone. Tests that aren't its root keep their own user id,
//	                  and a filter refuses the room every socket but a local one
func (self *HarnessProcessContainerForTest) roomCommand(argv []string) (command []string, room *programTemplateRoom, own bool) {
	at := slices.Index(argv, templateRoomScript)
	switch {
	case (runtime.GOOS == "darwin" || os.Getuid() != 0) && argv[0] == "chown":
		return []string{"true"}, nil, false
	case argv[0] != "unshare" || at < 0 || len(argv) < at+7:
		return argv, nil, false
	}
	userId, err := strconv.Atoi(argv[at+5])
	if err != nil {
		return argv, nil, false
	}
	room = &programTemplateRoom{work: argv[at+2], root: argv[at+3], name: argv[at+4], userId: userId}
	if runtime.GOOS != "darwin" && harnessTestRooms() {
		return argv, room, true
	}
	command = argv[at+6:]
	if slices.Contains(command, templateRoomProbe) {
		command = []string{"printf", "%s", room.sealed()}
	}
	if runtime.GOOS != "darwin" {
		var standing []string
		if os.Getuid() != 0 {
			filter, err := self.roomFilter()
			if err != nil {
				return argv, nil, false
			}
			standing = []string{"setpriv", "--inh-caps=-all", "--no-new-privs", "--seccomp-filter", filter, "--landlock-access", "fs"}
		} else {
			if err := harnessTestRoomRoutes(); err != nil || userId < 52000 || 59999 < userId {
				return argv, nil, false
			}
			// its user passes through the folders above it, and Landlock keeps it from all they hold
			for dir := room.root; dir != "/" && dir != "."; dir = filepath.Dir(dir) {
				if info, err := os.Stat(dir); err != nil || info.Mode().Perm()&0o001 == 0 && os.Chmod(dir, info.Mode().Perm()|0o001) != nil {
					return argv, nil, false
				}
			}
			user := strconv.Itoa(userId)
			standing = []string{"setpriv", "--reuid", user, "--regid", user, "--clear-groups", "--inh-caps=-all", "--bounding-set=-all", "--no-new-privs", "--landlock-access", "fs"}
		}
		for _, rule := range []struct{ may, dir string }{
			{may: "execute,read-file,read-dir", dir: "/usr"}, {may: "execute,read-file,read-dir", dir: "/etc"},
			{may: "read-file,write-file,read-dir", dir: "/dev"}, {may: "read-file,read-dir", dir: "/proc"},
			{may: "execute,read-file,read-dir", dir: filepath.Join(room.root, "bin")}, {may: "execute,read-file,read-dir", dir: filepath.Join(room.root, "tools")},
			{may: "execute,write-file,read-file,read-dir,remove-dir,remove-file,make-dir,make-reg,make-sock,make-fifo,make-sym,refer,truncate", dir: filepath.Join(room.root, room.name)},
		} {
			standing = append(standing, "--landlock-rule", "path-beneath:"+rule.may+":"+rule.dir)
		}
		return append(append(standing, "--"), command...), room, false
	}
	within := func(name string) string {
		if resolved, err := filepath.EvalSymlinks(name); err == nil {
			name = resolved
		}
		return strconv.Quote(name)
	}
	profile := "(version 1)(allow default)(deny network*)(deny file-read* file-write* (subpath " + within(room.work) + "))(allow file-read-metadata (subpath " + within(room.work) + "))" +
		"(allow file-read* (subpath " + within(filepath.Join(room.root, "bin")) + ") (subpath " + within(filepath.Join(room.root, "tools")) + "))" +
		"(allow file-read* file-write* (subpath " + within(filepath.Join(room.root, room.name)) + "))"
	return append([]string{"sandbox-exec", "-p", profile}, command...), room, false
}

// The file of the seccomp filter that refuses a room's commands every socket but a local one, in setpriv's form.
func (self *HarnessProcessContainerForTest) roomFilter() (string, error) {
	calls, ok := map[string]struct{ arch, socket uint32 }{"amd64": {arch: 0xc000003e, socket: 41}, "arm64": {arch: 0xc00000b7, socket: 198}}[runtime.GOARCH]
	if !ok {
		return "", ErrEnclaveContainerRefused
	}
	const allow, unreachable = 0x7fff0000, 0x00050000 | uint32(syscall.ENETUNREACH)
	program, err := bpf.Assemble([]bpf.Instruction{
		bpf.LoadAbsolute{Off: 4, Size: 4},
		bpf.JumpIf{Val: calls.arch, SkipFalse: 5},
		bpf.LoadAbsolute{Off: 0, Size: 4},
		bpf.JumpIf{Val: calls.socket, SkipFalse: 2},
		bpf.LoadAbsolute{Off: 16, Size: 4},
		bpf.JumpIf{Val: syscall.AF_UNIX, SkipFalse: 1},
		bpf.RetConstant{Val: allow},
		bpf.RetConstant{Val: unreachable},
	})
	if err != nil {
		return "", err
	}
	filter := []byte{}
	for _, instruction := range program {
		filter = binary.NativeEndian.AppendUint16(filter, instruction.Op)
		filter = binary.NativeEndian.AppendUint32(append(filter, instruction.Jt, instruction.Jf), instruction.K)
	}
	// each command has its own, since a room's commands may start together
	file, err := os.CreateTemp(self.root, "room-*.bpf")
	if err != nil {
		return "", err
	}
	_, err = file.Write(filter)
	return file.Name(), errors.Join(err, file.Close())
}

// This host's search path in place of the container's own, after any directory the command puts before that one: a
// template's pinned tools stand there.
func (self *HarnessProcessContainerForTest) searchPath(env []string) string {
	container := strings.Split(DefaultEnclaveContainerSettings().ExecSearchPath, ":")
	first := []string{}
	for _, variable := range env {
		if value, ok := strings.CutPrefix(variable, "PATH="); ok {
			first = first[:0]
			for _, dir := range strings.Split(value, ":") {
				if !slices.Contains(container, dir) {
					first = append(first, self.into.Replace(dir))
				}
			}
		}
	}
	return strings.Join(append(first, os.Getenv("PATH")), ":")
}

// The file a command's name stands for: the first on its own search path, as the container's runtime finds it. Go would
// look on this process's path instead, and so start the host's git where a template pins one.
func (self *HarnessProcessContainerForTest) program(name string, env []string) string {
	if strings.ContainsRune(name, filepath.Separator) {
		return name
	}
	for _, dir := range filepath.SplitList(self.searchPath(env)) {
		file := filepath.Join(dir, name)
		if info, err := os.Stat(file); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return file
		}
	}
	return name
}

// One command, ended as the container's cgroup ends one: with everything it started.
type harnessTestProcess struct {
	cmd            *exec.Cmd
	container      *HarnessProcessContainerForTest
	spec           *EnclaveContainerExec
	stdout, stderr bytes.Buffer
}

// Its pid on this host.
func (self *harnessTestProcess) Pid() int {
	return self.cmd.Process.Pid
}

// Its exit code, -1 for a signal, once its output has been handed over whole.
func (self *harnessTestProcess) Wait() (int, error) {
	err := self.cmd.Wait()
	for _, stream := range []struct {
		from *bytes.Buffer
		to   io.Writer
	}{{from: &self.stdout, to: self.spec.Stdout}, {from: &self.stderr, to: self.spec.Stderr}} {
		if stream.to != nil {
			if _, writeErr := io.WriteString(stream.to, self.container.out.Replace(stream.from.String())); writeErr != nil {
				return -1, writeErr
			}
		}
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return -1, err
	}
	return self.cmd.ProcessState.ExitCode(), nil
}

// Sends the signal to its whole group.
func (self *harnessTestProcess) Signal(signal os.Signal) error {
	number, ok := signal.(syscall.Signal)
	if !ok {
		return ErrEnclaveContainerRefused
	}
	err := syscall.Kill(-self.cmd.Process.Pid, number)
	if errors.Is(err, syscall.ESRCH) || runtime.GOOS == "darwin" && errors.Is(err, syscall.EPERM) {
		// every process of the group is this user's, so macOS refuses only where all of them have ended and one isn't
		// reaped yet
		return nil
	}
	return err
}

// Asks it to end.
func (self *harnessTestProcess) Terminate() error {
	return self.Signal(syscall.SIGTERM)
}

// Ends it and everything it started.
func (self *harnessTestProcess) Kill() error {
	return self.Signal(syscall.SIGKILL)
}
