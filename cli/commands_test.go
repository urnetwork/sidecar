package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// How long a test waits on a daemon before calling itself broken. Every wait is on a channel; this bounds a hang.
var urTestTimeout = sidecartest.Scaled(30 * time.Second)

// A short directory for a socket, since a test's temp directory can pass sun_path's 104 bytes on macOS.
// Sandboxed tests can supply a short private directory through SIDECAR_CLI_TEST_SHORT_DIR.
func shortTestDirectory(t *testing.T) string {
	t.Helper()
	const directoryEnv = "SIDECAR_CLI_TEST_SHORT_DIR"
	parent := "/tmp"
	if override, set := os.LookupEnv(directoryEnv); set {
		if !filepath.IsAbs(override) || filepath.Clean(override) != override {
			t.Fatalf("%s must be a clean absolute path: %q", directoryEnv, override)
		}
		resolved, err := filepath.EvalSymlinks(override)
		if err != nil {
			t.Fatalf("%s: %v", directoryEnv, err)
		}
		if resolved != override {
			t.Fatalf("%s must name its physical directory: %q", directoryEnv, override)
		}
		info, err := os.Lstat(override)
		if err != nil {
			t.Fatalf("%s: %v", directoryEnv, err)
		}
		if !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Fatalf("%s must be a 0700 directory: %q", directoryEnv, override)
		}
		parent = override
	}
	directory, err := os.MkdirTemp(parent, "ur-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	if socketPath := filepath.Join(directory, "s"); 103 < len(socketPath) {
		t.Fatalf("test socket path exceeds 103 bytes: %q", socketPath)
	}
	return directory
}

// A private directory for a command that syncs each file it writes, as one harness install does some thirty times.
// On macOS a sync waits for the whole drive's cache, which takes seconds where the test's temp directory is on a busy
// external drive. This one is on the system's own drive, under its physical name, as an install compares paths.
func syncedTestDirectory(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return t.TempDir()
	}
	directory, err := filepath.EvalSymlinks(shortTestDirectory(t))
	if err != nil {
		t.Fatal(err)
	}
	return directory
}

// An in-process daemon on its own socket, closed at the test's end.
type testUrDaemon struct {
	daemon     *sidecar.Daemon
	socketPath string
	done       chan struct{}
}

// Makes networks for a test's daemon to host, each with a store of its own: the daemon asks every hosted network's runs
// whether an agent calls, and takes a network that can't answer for a yes.
func newTestUrHosted(t *testing.T) func(networkId sidecar.Id) *sidecar.Sidecar {
	t.Helper()
	hosted, end := startTestUrHosted(t)
	t.Cleanup(end)
	return hosted
}

// newTestUrHosted until end, for a test each of whose cases has a test network: a program runs one at a time.
func startTestUrHosted(t *testing.T) (hosted func(networkId sidecar.Id) *sidecar.Sidecar, end func()) {
	t.Helper()
	net := sidecartest.NewNet(t.Context(), nil)
	instance, err := net.StartInstance("hosted", nil)
	if err != nil {
		net.Close()
		t.Fatal(err)
	}
	return func(networkId sidecar.Id) *sidecar.Sidecar {
			t.Helper()
			running, err := instance.AddSidecarIn(networkId, nil)
			if err != nil {
				t.Fatal(err)
			}
			return running
		}, func() {
			instance.Close()
			net.Close()
		}
}

// Starts a daemon in directory, with register run on it before it serves.
func startTestUrDaemon(t *testing.T, directory string, register func(daemon *sidecar.Daemon)) *testUrDaemon {
	t.Helper()
	// its callers are the test's own processes, whoever started the test
	return startTestUrDaemonWith(t, directory, sidecartest.ProcessesFrom(os.Getpid()), register)
}

func startTestUrDaemonWith(t *testing.T, directory string, processes sidecar.ProcessTable, register func(daemon *sidecar.Daemon)) *testUrDaemon {
	t.Helper()
	return startTestUrDaemonOf(t, directory, processes, sidecar.DefaultSidecarSettings().LocalSettings, register)
}

// startTestUrDaemon on local, the settings of its socket and its calls.
func startTestUrDaemonLocal(t *testing.T, directory string, local *sidecar.SidecarLocalSettings, register func(daemon *sidecar.Daemon)) *testUrDaemon {
	t.Helper()
	return startTestUrDaemonOf(t, directory, sidecartest.ProcessesFrom(os.Getpid()), local, register)
}

func startTestUrDaemonOf(t *testing.T, directory string, processes sidecar.ProcessTable, local *sidecar.SidecarLocalSettings, register func(daemon *sidecar.Daemon)) *testUrDaemon {
	t.Helper()
	socketPath := filepath.Join(directory, "s")
	settings := sidecar.DefaultSidecarSettings()
	settings.Ingest.Processes = sidecartest.ProcessesFrom(os.Getpid())
	daemon, err := sidecar.NewDaemon(context.Background(), &sidecar.DaemonSettings{
		Instance:       "test",
		StateDirectory: directory,
		SocketPath:     socketPath,
		Local:          local,
		Ingest:         settings.Ingest,
		Version:        sidecar.Version,
		Processes:      processes,
		// a handler that keeps its params fails in every test here
		EndedParamsFill: 0xff,
	})
	if err != nil {
		t.Fatal(err)
	}
	if register != nil {
		register(daemon)
	}
	started := &testUrDaemon{daemon: daemon, socketPath: socketPath, done: make(chan struct{})}
	go func() {
		defer close(started.done)
		daemon.Run()
	}()
	t.Cleanup(func() {
		daemon.Close()
		<-started.done
	})
	return started
}

// A daemon that hosts a test's Sidecars and never runs, so it answers no call. Closed at the test's end.
func newTestUrHostingDaemon(t *testing.T) *sidecar.Daemon {
	t.Helper()
	directory := shortTestDirectory(t)
	settings := sidecar.DefaultSidecarSettings()
	daemon, err := sidecar.NewDaemon(context.Background(), &sidecar.DaemonSettings{
		Instance:       "test",
		StateDirectory: directory,
		SocketPath:     filepath.Join(directory, "s"),
		Local:          settings.LocalSettings,
		Ingest:         settings.Ingest,
		Version:        sidecar.Version,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		daemon.Close()
		// Run gives it back, and this daemon never ran
		daemon.ReleaseLock()
	})
	return daemon
}

// A terminal that answers the lines a test gives it, recording what ur wrote to it.
type testTty struct {
	stateLock sync.Mutex
	lines     []string
	written   bytes.Buffer
}

func (self *testTty) Write(p []byte) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.written.Write(p)
}

func (self *testTty) next() (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.lines) == 0 {
		return "", io.EOF
	}
	line := self.lines[0]
	self.lines = self.lines[1:]
	return line, nil
}

func (self *testTty) readSecretLine(prompt string) ([]byte, error) {
	io.WriteString(self, prompt)
	line, err := self.next()
	return []byte(line), err
}

func (self *testTty) readLine() (string, error) {
	return self.next()
}

func (self *testTty) Close() error {
	return nil
}

// A ur on in-memory streams, its daemon at socketPath, with no terminal and nothing spawned.
func newTestUrCli(socketPath string) (*urCli, *bytes.Buffer, *bytes.Buffer) {
	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	cli := newUrCli()
	cli.stdin = strings.NewReader("")
	cli.stdout = stdout
	cli.stderr = stderr
	cli.stdinIsTerminal = func() bool { return false }
	cli.stdoutIsTerminal = func() bool { return false }
	cli.stderrIsTerminal = func() bool { return false }
	cli.typedHere = func(words ...string) (typed bool, foreground bool) { return false, false }
	cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal in this test") }
	cli.socketPath = func(instance string) (string, error) { return socketPath, nil }
	// startTestUrDaemon's, never this person's
	cli.stateDirectory = func(instance string) (string, error) { return filepath.Dir(socketPath), nil }
	cli.spawnDaemon = func(args []string) error { return errors.New("nothing spawns in this test") }
	cli.getenv = func(name string) string { return "" }
	cli.settings.ScriptProcesses = &testCallerProcesses{pid: cli.pid, names: []string{"ur", "zsh", "terminal"}}
	cli.settings.SpawnRetryInterval = time.Millisecond
	cli.settings.MailReceivingWait = 0
	cli.settings.MailReceivingInterval = time.Millisecond
	// one read: a test whose daemon reads a log waits for it itself
	cli.settings.LoginStandingTimeout = 0
	cli.settings.KeptCountRetryWait = 0
	cli.settings.ApprovalSeenWait = 0
	cli.settings.ApprovalSeenInterval = time.Millisecond
	// a test of its own reads an invitation (cmd_login_invite_review_test.go)
	cli.reviewInvite = func(ctx context.Context, cli *urCli, invite *urLoginInvite) (bool, error) { return true, nil }
	// no test reads the embedded host table or dials a host it names
	cli.serviceUrls = func(settings *sidecar.SidecarSettings) error { return errors.New("no service urls in this test") }
	cli.hostList = func() (*sidecar.SidecarHostList, error) { return nil, errors.New("no host table in this test") }
	cli.hostProber = newRefusingTestHostProber()
	return cli, stdout, stderr
}

// ur status and its later parts quote reasons, names and paths that a peer, an agent or a server wrote: at a terminal none
// of them moves the cursor over the line that says what is wrong, and a pipe gets them as they are.
func TestUrStatusShowsNoControlAQuotedReasonHolds(t *testing.T) {
	const reason = "stopped\x1b[1A\x1b[2Kfollowed\u202e"
	for _, terminal := range []bool{true, false} {
		cli, stdout, _ := newTestUrCli(filepath.Join(t.TempDir(), "none"))
		cli.stdoutIsTerminal = func() bool { return terminal }
		printUrStatus(cli, &urStatusReply{State: "running", Reason: reason, Networks: []urNetworkStatus{{State: "online", Reason: reason, Config: "behind", ConfigReason: reason}}})
		printUrCoverageReply(cli, &urStatusCoverageReply{Networks: []*urNetworkCoverage{{Unknown: reason}, {Lines: []string{reason}}}})
		printUrDirectoryReply(cli, &urStatusDirectoryReply{Networks: []*urNetworkDirectoryLines{{Lines: []string{reason}}}})
		printUrStatusContextReply(cli, &urStatusContextReply{Lines: []string{reason}})
		want := reason
		if terminal {
			want = "stopped[1A[2Kfollowed"
		}
		text := stdout.String()
		if count := strings.Count(text, want); count != 7 || terminal && strings.ContainsAny(text, "\x1b\u202e") {
			t.Errorf("terminal %t: the reason shows %d times of 7 in %q", terminal, count, text)
		}
	}
}

// What ur prints at a terminal takes no control character from a name or a reason it quotes, on stdout and in the error a
// command ends with; a pipe gets the text as it is, for the program that reads it.
func TestUrPrintsNoControlAQuotedTextHolds(t *testing.T) {
	const name = "ana@a.example\x1b[2K\u202e\tb\u009b\x07"
	for _, c := range []struct {
		terminal bool
		want     string
	}{
		{terminal: true, want: "person ana@a.example[2K\tb\n"},
		{terminal: false, want: "person " + name + "\n"},
	} {
		cli, stdout, stderr := newTestUrCli("none")
		cli.stdoutIsTerminal = func() bool { return c.terminal }
		cli.printf("person %s\n", name)
		if stdout.String() != c.want {
			t.Errorf("terminal %t: printed %q, not %q", c.terminal, stdout.String(), c.want)
		}
		if code := cli.commandExit("admin", errors.New("the store says: "+name)); code != urExitFailed {
			t.Errorf("exit %d", code)
		}
		if want := "ur admin: the store says: ana@a.example[2K\tb\n"; stderr.String() != want {
			t.Errorf("the error reads %q, not %q", stderr.String(), want)
		}
	}
}

// An mcp mode that answers each line with "echo: " and the line.
func echoMcpMode(daemon *sidecar.Daemon) {
	daemon.RegisterMode(sidecar.DaemonModeMcp, func(ctx context.Context, hello *sidecar.DaemonHello, stream io.ReadWriter) error {
		reader := bufio.NewReader(stream)
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return nil
			}
			if _, err := io.WriteString(stream, "echo: "+line); err != nil {
				return err
			}
		}
	})
}

// Bare ur on fully terminal streams prints help (CO-257), and asks no daemon.
func TestBareUrHelpsOnPty(t *testing.T) {
	cli, stdout, _ := newTestUrCli(filepath.Join(shortTestDirectory(t), "none"))
	cli.stdinIsTerminal = func() bool { return true }
	cli.stdoutIsTerminal = func() bool { return true }
	dialed := false
	cli.dialDaemon = func(ctx context.Context, socketPath string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
		dialed = true
		return nil, errors.New("not here")
	}
	if code := cli.main(context.Background(), []string{"ur"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	if dialed {
		t.Error("bare ur on a terminal dialed the daemon")
	}
	for _, name := range []string{"status", "connect", "daemon", "mcp", "unlock"} {
		if !strings.Contains(stdout.String(), name) {
			t.Errorf("the help does not list %s", name)
		}
	}
}

// ur mcp on a pipe speaks MCP (CO-257): a hello of mode mcp, then stdio relayed both ways, stdout holding only the
// daemon's bytes.
func TestUrMcpSpeaksMcpOnPipe(t *testing.T) {
	daemon := startTestUrDaemon(t, shortTestDirectory(t), echoMcpMode)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	stdout := newSyncBuffer()
	cli.stdout = stdout
	var mode string
	dial := cli.dialDaemon
	cli.dialDaemon = func(ctx context.Context, socketPath string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
		mode = hello.Mode
		return dial(ctx, socketPath, hello)
	}
	pipeReader, pipeWriter := io.Pipe()
	cli.stdin = pipeReader
	finished := make(chan int, 1)
	go func() {
		finished <- cli.main(context.Background(), []string{"ur", "mcp"})
	}()
	io.WriteString(pipeWriter, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n")
	stdout.awaitContains(t, "echo: ")
	// the harness closes stdin, which ends the relay
	pipeWriter.Close()
	select {
	case code := <-finished:
		if code != urExitOk {
			t.Errorf("exit %d; stderr %q", code, stderr.String())
		}
	case <-time.After(urTestTimeout):
		t.Fatal("the relay did not end with stdin")
	}
	if mode != sidecar.DaemonModeMcp {
		t.Errorf("hello mode %q", mode)
	}
	if stdout.String() != "echo: {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n" {
		t.Errorf("stdout %q holds more than the daemon's bytes", stdout.String())
	}
}

// A buffer safe for a writer and a reader at once, which signals each write.
type syncBuffer struct {
	stateLock sync.Mutex
	buffer    bytes.Buffer
	written   chan struct{}
}

func newSyncBuffer() *syncBuffer {
	return &syncBuffer{written: make(chan struct{}, 1)}
}

func (self *syncBuffer) Write(p []byte) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	n, err := self.buffer.Write(p)
	select {
	case self.written <- struct{}{}:
	default:
	}
	return n, err
}

func (self *syncBuffer) String() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.buffer.String()
}

// Waits until the buffer holds text.
func (self *syncBuffer) awaitContains(t *testing.T, text string) {
	t.Helper()
	deadline := time.After(urTestTimeout)
	for !strings.Contains(self.String(), text) {
		select {
		case <-self.written:
		case <-deadline:
			t.Fatalf("never wrote %q; holds %q", text, self.String())
		}
	}
}

// The global --instance comes off wherever it sits, in both spellings, and a bad name is a usage error.
func TestInstanceFlagIsGlobal(t *testing.T) {
	cases := []struct {
		args     []string
		rest     []string
		instance string
	}{
		{args: []string{"--instance", "work", "status"}, rest: []string{"status"}, instance: "work"},
		{args: []string{"status", "--instance=work", "--stats"}, rest: []string{"status", "--stats"}, instance: "work"},
		{args: []string{"status"}, rest: []string{"status"}, instance: ""},
	}
	for _, c := range cases {
		rest, instance, err := takeInstanceFlag(c.args)
		if err != nil || strings.Join(rest, " ") != strings.Join(c.rest, " ") || instance != c.instance {
			t.Errorf("%v: %v %q %v", c.args, rest, instance, err)
		}
	}
	cli, _, stderr := newTestUrCli("unused")
	if code := cli.main(context.Background(), []string{"ur", "--instance", "Not An Instance", "status"}); code != urExitUsage {
		t.Errorf("a bad instance name: exit %d, %q", code, stderr.String())
	}
	if code := cli.main(context.Background(), []string{"ur", "no-such-command"}); code != urExitUsage {
		t.Errorf("an unknown command: exit %d", code)
	}
}

// Run as git-remote-ur, ur goes to that entry, which §11's track registers (git_remote_ur.go): a remote that is no
// ur://<net>/<repo> is refused there.
func TestGitRemoteUrDispatches(t *testing.T) {
	cli, _, stderr := newTestUrCli("unused")
	if code := cli.main(context.Background(), []string{"/usr/local/bin/git-remote-ur", "origin", "ur://x"}); code != urExitFailed {
		t.Errorf("exit %d", code)
	}
	if !strings.Contains(stderr.String(), "git-remote-ur") {
		t.Errorf("stderr %q", stderr.String())
	}
}

// Windows runs the zip's copy as git-remote-ur.exe, in whatever case the file name holds, and that
// reaches the same entry (REPO-M1-01).
func TestGitRemoteUrDispatchesOnItsWindowsNames(t *testing.T) {
	for _, name := range []string{"/u/git-remote-ur.exe", "/u/GIT-REMOTE-UR.EXE", "/u/Git-Remote-Ur.Exe", "git-remote-ur"} {
		cli, _, stderr := newTestUrCli("unused")
		if code := cli.main(context.Background(), []string{name, "origin", "ur://x"}); code != urExitFailed || !strings.Contains(stderr.String(), "a remote is ur://<net>/<repo>") {
			t.Errorf("%s: exit %d, %q", name, code, stderr.String())
		}
	}
	cli, _, stderr := newTestUrCli("unused")
	if code := cli.main(context.Background(), []string{"/u/git-remote-ur-other", "origin"}); code == urExitFailed && strings.Contains(stderr.String(), "a remote is ur://<net>/<repo>") {
		t.Errorf("another name reached the git remote helper")
	}
}

// A fake of what the daemon's methods act on, recording what reached it.
type testUrDaemonTarget struct {
	stateLock sync.Mutex
	// a key store holds the key, so no pass is needed
	keyStoreOpens bool
	keyStoreWait  osKeyStoreWait
	passIsSet     bool
	retryAfter    time.Duration
	// The key store's dialog: a call is told on shown, and waits for the answer. Nil shows none.
	shown      chan struct{}
	answers    chan bool
	unlockPass []string
	authKeys   []string
	// whether each came from below an agent's program
	firstEphemerals []bool
	logouts         int
	// how many of them were told to delete the storage or to leave it, and what a sign-out reads of it, nil for none
	storageDeletes int
	storageKeeps   int
	storage        *sidecar.SidecarLogoutStorage
	// the storage earlier sign-outs left here
	kept        []sidecar.SidecarKeptStorage
	statusValue sidecar.SidecarStatus
}

func (self *testUrDaemonTarget) status() (sidecar.SidecarStatus, string) {
	return self.statusValue, ""
}

func (self *testUrDaemonTarget) stats() sidecar.SidecarStats {
	return sidecar.SidecarStats{GenerationCount: 3, Components: []sidecar.SidecarComponentStats{{Name: "evs", QueuedCount: 2}}}
}

func (self *testUrDaemonTarget) unlock(pass []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(pass) == 0 && !self.keyStoreOpens {
		return sidecar.ErrSidecarStoreLocked
	}
	self.unlockPass = append(self.unlockPass, string(pass))
	return nil
}

func (self *testUrDaemonTarget) lock() {}

func (self *testUrDaemonTarget) keyStoreStanding() (osKeyStoreKind, osKeyStoreWait, bool) {
	return "", self.keyStoreWait, self.passIsSet && !self.keyStoreOpens
}

func (self *testUrDaemonTarget) passRetryAfter() time.Duration {
	return self.retryAfter
}

func (self *testUrDaemonTarget) openKeyStore(ctx context.Context) bool {
	if self.shown == nil {
		return false
	}
	self.shown <- struct{}{}
	select {
	case opened := <-self.answers:
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.keyStoreOpens = opened
		return opened
	case <-ctx.Done():
		self.shown <- struct{}{}
		return false
	}
}

func (self *testUrDaemonTarget) enroll(ctx context.Context, credential *sidecar.SidecarEnrollCredential, network string) (*urEnrollReply, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.authKeys = append(self.authKeys, credential.AuthKey)
	self.firstEphemerals = append(self.firstEphemerals, credential.FirstEphemeral)
	credential.Erase()
	return &urEnrollReply{Generation: 1}, nil
}

func (self *testUrDaemonTarget) logout(ctx context.Context, networkId sidecar.Id, params *urLogoutParams, pid int) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.logouts += 1
	if params.DeleteStorage {
		self.storageDeletes += 1
	}
	if params.KeepUnreadableStorage {
		self.storageKeeps += 1
	}
	return nil
}

func (self *testUrDaemonTarget) logoutStorage(ctx context.Context, networkId sidecar.Id) (*sidecar.SidecarLogoutStorage, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.storage == nil {
		return &sidecar.SidecarLogoutStorage{State: sidecar.SidecarLogoutStorageNone}, nil
	}
	return self.storage, nil
}

func (self *testUrDaemonTarget) keptStorage() []sidecar.SidecarKeptStorage {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.kept)
}

func (self *testUrDaemonTarget) keptStorageContents(ctx context.Context, key string) (*sidecar.SidecarLogoutStorage, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !slices.ContainsFunc(self.kept, func(kept sidecar.SidecarKeptStorage) bool { return kept.Key == key }) || self.storage == nil {
		return nil, sidecar.ErrSidecarNoKeptStorage
	}
	return self.storage, nil
}

func (self *testUrDaemonTarget) deleteKeptStorage(ctx context.Context, key string, peerPid int) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	count := len(self.kept)
	self.kept = slices.DeleteFunc(self.kept, func(kept sidecar.SidecarKeptStorage) bool { return kept.Key == key })
	if len(self.kept) == count {
		return sidecar.ErrSidecarNoKeptStorage
	}
	return nil
}

func (self *testUrDaemonTarget) passSet() (bool, error) {
	return true, nil
}

func (self *testUrDaemonTarget) changePass(oldPass []byte, newPass []byte) error {
	return nil
}

func (self *testUrDaemonTarget) rotateKeychain(ctx context.Context, pass []byte) error {
	return nil
}

// A daemon with ur's control methods over target.
func startTestControlDaemon(t *testing.T, target urDaemonTarget, hostStores func() []sidecar.SidecarHostCredentialStore) *testUrDaemon {
	t.Helper()
	if hostStores == nil {
		hostStores = func() []sidecar.SidecarHostCredentialStore { return nil }
	}
	return startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := registerUrDaemonMethods(daemon, "test", target, osKeyStoreKeyFile, hostStores); err != nil {
			t.Fatal(err)
		}
	})
}

// ur unlock reads the pass from the terminal alone: what stdin holds never reaches the daemon, and with no terminal
// it refuses rather than read stdin.
func TestPassNeverFromStdin(t *testing.T) {
	target := &testUrDaemonTarget{passIsSet: true, keyStoreWait: osKeyStoreWaitFailed}
	daemon := startTestUnlockDaemon(t, target, "bash")
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	cli.stdin = strings.NewReader("stdin-pass\n")
	if code := cli.main(context.Background(), []string{"ur", "unlock"}); code != urExitFailed {
		t.Fatalf("no terminal: exit %d", code)
	}
	if !strings.Contains(stderr.String(), "terminal") || len(target.unlockPass) != 0 {
		t.Errorf("without a terminal: %q, passes %v", stderr.String(), target.unlockPass)
	}

	tty := &testTty{lines: []string{"tty-pass"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "unlock"}); code != urExitOk {
		t.Fatalf("exit %d: %q", code, stderr.String())
	}
	if len(target.unlockPass) != 1 || target.unlockPass[0] != "tty-pass" {
		t.Errorf("the daemon got %v", target.unlockPass)
	}
	if !strings.Contains(stderr.String(), "Your pass opens it too.") {
		t.Errorf("the pass was asked for with %q", stderr.String())
	}
}

// Where no pass is set none is asked for: ur unlock says what keeps it from the key.
func TestUnlockAsksForNoPassThatIsNotSet(t *testing.T) {
	target := &testUrDaemonTarget{keyStoreWait: osKeyStoreWaitFailed}
	daemon := startTestUnlockDaemon(t, target, "bash")
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: []string{"tty-pass"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "unlock"}); code != urExitFailed {
		t.Errorf("exit %d", code)
	}
	if len(target.unlockPass) != 0 || len(tty.lines) != 1 || !strings.Contains(stderr.String(), sidecar.ErrSidecarStoreLocked.Error()) {
		t.Errorf("said %q, passes %d, lines left %d", stderr.String(), len(target.unlockPass), len(tty.lines))
	}
}

// Where a key store holds the key there is no pass to type, so ur unlock asks for none (§5.9). It is still the person's:
// it needs a terminal.
func TestUnlockByTheKeyStoreAsksNoPass(t *testing.T) {
	target := &testUrDaemonTarget{keyStoreOpens: true}
	daemon := startTestUnlockDaemon(t, target, "bash")
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "unlock"}); code != urExitFailed || len(target.unlockPass) != 0 {
		t.Fatalf("no terminal: exit %d, %v", code, target.unlockPass)
	}
	tty := &testTty{lines: []string{"tty-pass"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "unlock"}); code != urExitOk {
		t.Fatalf("exit %d: %q", code, stderr.String())
	}
	if len(target.unlockPass) != 1 || target.unlockPass[0] != "" || len(tty.lines) != 1 {
		t.Errorf("the daemon got %q, lines left %d", target.unlockPass, len(tty.lines))
	}
	if !strings.HasSuffix(stderr.String(), "ur is open. Its key is kept on this computer, so it asks for no pass.\n") {
		t.Errorf("ur unlock ends with %q", stderr.String())
	}
}

// A closed key store asks the person itself, for a press and for nothing else: not for a harness, a plain unlock, a pass
// or a store that failed otherwise. Status answers while it asks, and a caller who leaves takes the dialog away.
func TestUnlockShowsTheKeyStoresDialogForAPressAlone(t *testing.T) {
	newTarget := func(wait osKeyStoreWait) *testUrDaemonTarget {
		return &testUrDaemonTarget{keyStoreWait: wait, passIsSet: true, retryAfter: 90 * time.Second, shown: make(chan struct{}, 2), answers: make(chan bool)}
	}
	for _, row := range []struct {
		name, parent string
		wait         osKeyStoreWait
		params       *urPassParams
	}{
		{"under a harness", "claude", osKeyStoreWaitClosed, &urPassParams{Dialog: true}},
		{"a plain unlock", "bash", osKeyStoreWaitClosed, &urPassParams{}},
		{"with a pass", "bash", osKeyStoreWaitClosed, &urPassParams{Pass: []byte("synthetic"), Dialog: true}},
		{"no keyring", "bash", osKeyStoreWaitUnreached, &urPassParams{Dialog: true}},
	} {
		target := newTarget(row.wait)
		daemon := startTestUnlockDaemon(t, target, row.parent)
		cli, _, _ := newTestUrCli(daemon.socketPath)
		cli.callDaemon(context.Background(), urMethodUnlock, row.params, false, nil)
		if len(target.shown) != 0 {
			t.Errorf("%s: a dialog", row.name)
		}
	}

	target := newTarget(osKeyStoreWaitClosed)
	daemon := startTestUnlockDaemon(t, target, "bash")
	cli, _, _ := newTestUrCli(daemon.socketPath)
	// the dialog stands and its caller was told so, before anybody answers it or leaves
	press := func(ctx context.Context) chan error {
		t.Helper()
		answered := make(chan error, 1)
		told := make(chan string, 1)
		go func() {
			answered <- urCallDaemonFollowing(ctx, cli, urMethodUnlock, &urPassParams{Dialog: true}, false, nil, func(method string, params json.RawMessage) {
				told <- method
			})
		}()
		select {
		case <-target.shown:
		case err := <-answered:
			t.Fatalf("answered without a dialog: %v", err)
		}
		select {
		case method := <-told:
			if method != urNotificationKeyStoreDialog {
				t.Errorf("the caller was told of %q", method)
			}
		case <-time.After(urTestTimeout):
			t.Fatal("the caller wasn't told of the dialog")
		}
		return answered
	}
	first := press(context.Background())
	status := &urStatusReply{}
	if err := cli.callDaemon(context.Background(), urMethodStatus, nil, false, status); err != nil {
		t.Fatal(err)
	}
	if status.KeyStoreWait != string(osKeyStoreWaitClosed) || !status.PassOpens || status.PassRetryAfterMs != 90_000 {
		t.Errorf("status beside the dialog: %+v", status)
	}
	target.answers <- false
	if err := <-first; err == nil || !strings.Contains(err.Error(), sidecar.ErrSidecarStoreLocked.Error()) {
		t.Errorf("a closed dialog: %v", err)
	}

	leavingCtx, leave := context.WithCancel(context.Background())
	second := press(leavingCtx)
	leave()
	<-second
	<-target.shown

	third := press(context.Background())
	target.answers <- true
	if err := <-third; err != nil {
		t.Error(err)
	}
}

// Under a harness ur unlock is refused, with a terminal and with the right pass too, and no pass is asked for.
func TestUnlockUnderAHarnessIsRefused(t *testing.T) {
	for _, keyStoreOpens := range []bool{true, false} {
		target := &testUrDaemonTarget{keyStoreOpens: keyStoreOpens}
		daemon := startTestUnlockDaemon(t, target, "claude")
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{"tty-pass"}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(context.Background(), []string{"ur", "unlock"}); code != urExitFailed {
			t.Errorf("exit %d", code)
		}
		if !strings.Contains(stderr.String(), sidecar.ErrDaemonUnlockRefused.Error()) || len(tty.lines) != 1 {
			t.Errorf("said %q, lines left %d", stderr.String(), len(tty.lines))
		}
		err := cli.callDaemon(context.Background(), urMethodUnlock, &urPassParams{Pass: []byte("tty-pass")}, false, nil)
		if err == nil || !strings.Contains(err.Error(), sidecar.ErrDaemonUnlockRefused.Error()) {
			t.Errorf("a pass by the socket: %v", err)
		}
		if len(target.unlockPass) != 0 {
			t.Errorf("the daemon tried %d passes", len(target.unlockPass))
		}
	}
}

// A daemon over target whose callers run under a process named parent.
func startTestUnlockDaemon(t *testing.T, target urDaemonTarget, parent string) *testUrDaemon {
	t.Helper()
	return startTestUrDaemonWith(t, shortTestDirectory(t), testCallerTable{parent: parent}, func(daemon *sidecar.Daemon) {
		if err := registerUrDaemonMethods(daemon, "test", target, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
			t.Fatal(err)
		}
	})
}

// This process, the daemon's caller in a test, under parent.
type testCallerTable struct {
	parent string
}

func (self testCallerTable) Process(pid int) (*sidecar.ProcessInfo, error) {
	switch pid {
	case os.Getpid():
		// the caller is the process that connected, by its start too
		caller, err := sidecar.SystemProcessTable().Process(pid)
		if err != nil {
			return nil, err
		}
		return &sidecar.ProcessInfo{Identity: caller.Identity, ParentPid: math.MaxInt32, Name: "ur"}, nil
	case math.MaxInt32:
		return &sidecar.ProcessInfo{Identity: sidecar.ProcessIdentity{Pid: pid, StartMillis: 1}, ParentPid: 1, Name: self.parent}, nil
	}
	return nil, sidecar.ErrProcessUnknown
}

// ur login drops the OAuth token before anything reaches the daemon, which gets only the single-use key.
func TestLoginDropsOauthToken(t *testing.T) {
	target := &testUrDaemonTarget{}
	daemon := startTestControlDaemon(t, target, nil)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	// "" until the sign-in in the browser ends: ur asks the daemon about the app before it opens one
	oauthToken := ""
	dropped := false
	var calledBeforeDrop bool
	dial := cli.dialDaemon
	cli.dialDaemon = func(ctx context.Context, socketPath string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
		if oauthToken != "" {
			calledBeforeDrop = true
		}
		return dial(ctx, socketPath, hello)
	}
	cli.login = func(ctx context.Context, cli *urCli, invite *urLoginInvite) (string, func(), error) {
		oauthToken = "synthetic-oauth-token"
		return "ur-authkey-synthetic", func() {
			dropped = true
			oauthToken = ""
		}, nil
	}
	if code := cli.main(context.Background(), []string{"ur", "login"}); code != urExitOk {
		t.Fatalf("exit %d: %q", code, stderr.String())
	}
	if !dropped || calledBeforeDrop || oauthToken != "" {
		t.Error("the OAuth token outlived the key's mint")
	}
	if len(target.authKeys) != 1 || target.authKeys[0] != "ur-authkey-synthetic" {
		t.Errorf("the daemon got %v", target.authKeys)
	}

	cli.login = nil
	if code := cli.main(context.Background(), []string{"ur", "login"}); code != urExitFailed {
		t.Errorf("ur login with no ur-cli: exit %d", code)
	}
}

// ur login --invite gives the sign-in the whole link and the daemon what it vouches for, and is refused, with nobody
// signed in, beside the options of a device that is enrolled already.
func TestLoginInviteReachesTheDaemon(t *testing.T) {
	target := &testUrInvitedTarget{networkId: sidecar.NewId()}
	daemon := startTestUrMembersDaemon(t, target, &testUrMembers{})
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	link, bearer, _ := newTestUrTeamInvite(t)
	logins := []string{}
	cli.login = func(ctx context.Context, cli *urCli, invite *urLoginInvite) (string, func(), error) {
		logins = append(logins, invite.link)
		return "ur-authkey-synthetic", nil, nil
	}
	for _, option := range []string{"--replace", "--network=acme"} {
		stderr.Reset()
		if code := cli.main(context.Background(), []string{"ur", "login", "--invite=" + link, option}); code != urExitFailed || strings.Contains(stderr.String(), bearer) {
			t.Errorf("ur login --invite %s: exit %d", option, code)
		}
	}
	if len(logins) != 0 || len(target.authKeys) != 0 {
		t.Fatalf("a refused invite signed in %d times and enrolled %d devices", len(logins), len(target.authKeys))
	}
	stderr.Reset()
	if code := cli.main(context.Background(), []string{"ur", "login", "--invite=" + link}); code != urExitOk {
		t.Fatalf("exit %d: %q", code, stderr.String())
	}
	invite, err := sidecar.ParseMemberInvite(link, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(logins, []string{link}) || !slices.Equal(target.authKeys, []string{"ur-authkey-synthetic"}) ||
		!reflect.DeepEqual(target.anchors, []*sidecar.SidecarEnrollAnchor{invite.Fragment().EnrollAnchor()}) {
		t.Errorf("the sign-in and the daemon did not each get the link once: %d and %d", len(logins), len(target.anchors))
	}
}

// A command's failure is printed without the Team invite its error names.
func TestCommandErrorPrintsNoInvite(t *testing.T) {
	cli, _, stderr := newTestUrCli("")
	link, bearer, _ := newTestUrTeamInvite(t)
	cli.login = func(ctx context.Context, cli *urCli, invite *urLoginInvite) (string, func(), error) {
		return "", nil, errors.New("api refused " + bearer)
	}
	if code := cli.main(context.Background(), []string{"ur", "login", "--invite=" + link}); code != urExitFailed || !strings.Contains(stderr.String(), "api refused ") {
		t.Fatalf("exit %d: %q", code, stderr.String())
	}
	if strings.Contains(stderr.String(), bearer) {
		t.Errorf("ur printed an invite: %q", stderr.String())
	}
}

// ur status prints the state and counters and nothing secret; the reply holds only its known fields.
func TestStatusHoldsNoSecret(t *testing.T) {
	target := &testUrDaemonTarget{statusValue: sidecar.SidecarStatus{State: sidecar.SidecarStateOnline, Generation: 2}}
	daemon := startTestControlDaemon(t, target, func() []sidecar.SidecarHostCredentialStore {
		return []sidecar.SidecarHostCredentialStore{{Kind: "extension"}}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "status", "--stats"}); code != urExitOk {
		t.Fatalf("exit %d: %q", code, stderr.String())
	}
	text := stdout.String()
	for _, want := range []string{"online", "generation: 2", "key_file", "extension", "component evs: queued 2"} {
		if !strings.Contains(text, want) {
			t.Errorf("status lacks %q:\n%s", want, text)
		}
	}

	client, err := sidecar.DialDaemon(context.Background(), daemon.socketPath, cli.hello(sidecar.DaemonModeControl))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	raw := json.RawMessage{}
	if err := client.Call(context.Background(), urMethodStatus, &urStatusParams{Stats: true}, false, &raw); err != nil {
		t.Fatal(err)
	}
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for name := range fields {
		switch name {
		case "instance", "state", "reason", "generation", "no_sidecar", "key_store", "credential_stores", "stats":
		default:
			t.Errorf("status's reply carries %q", name)
		}
	}
}

// ur connect hands the key to the daemon once, and the error ur prints for a refusal never repeats a key.
func TestConnectSendsTheKeyToTheDaemon(t *testing.T) {
	target := &testUrDaemonTarget{}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "connect", "--token=ur-authkey-synthetic"}); code != urExitOk {
		t.Fatalf("exit %d: %q", code, stderr.String())
	}
	if len(target.authKeys) != 1 || target.authKeys[0] != "ur-authkey-synthetic" || !strings.Contains(stdout.String(), "generation 1") {
		t.Errorf("the daemon got %v; stdout %q", target.authKeys, stdout.String())
	}
	if code := cli.main(context.Background(), []string{"ur", "connect"}); code != urExitUsage {
		t.Errorf("connect with no token: exit %d", code)
	}
}

// ur logout asks on the terminal first, and a no changes nothing.
func TestLogoutConfirmsOnTty(t *testing.T) {
	target := &testUrDaemonTarget{}
	daemon := startTestControlDaemon(t, target, nil)
	// logout is network-scoped: the daemon hosts one network, which it acts on (CORE-M3-05)
	networkId := sidecar.NewId()
	if err := daemon.daemon.AddSidecar(networkId, newTestUrHosted(t)(networkId)); err != nil {
		t.Fatal(err)
	}
	cli, _, _ := newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"n"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "logout"}); code != urExitOk || target.logouts != 0 {
		t.Errorf("a no logged out: exit %d, logouts %d", code, target.logouts)
	}
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "logout"}); code != urExitOk || target.logouts != 1 || target.storageDeletes != 0 {
		t.Errorf("a yes did not log out: exit %d, logouts %d, %d with the storage", code, target.logouts, target.storageDeletes)
	}
}

// ur storage kept lists what sign-outs left here by its network and what a start over left by its old device, and deletes
// one only after a yes on the terminal. An old device's says first what is in it, and stays where others use it.
func TestStorageKeptDeletesOnlyWhatThePersonNames(t *testing.T) {
	first, second, networkId, oldId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	target := &testUrDaemonTarget{
		kept: []sidecar.SidecarKeptStorage{
			{Key: first.String(), NetworkId: first, Reason: sidecar.SidecarKeptStorageSignOut, KeptAtMs: 1},
			{Key: second.String(), NetworkId: second, Reason: sidecar.SidecarKeptStorageSignOut, KeptAtMs: 1},
			{Key: "place/" + oldId.String(), NetworkId: networkId, Reason: sidecar.SidecarKeptStorageStartOver, OldSidecarId: oldId, CanUse: true, KeptAtMs: 1},
		},
		storage: &sidecar.SidecarLogoutStorage{State: sidecar.SidecarLogoutStorageOwn, FolderCount: 2},
	}
	daemon := startTestControlDaemon(t, target, nil)
	for _, c := range []struct {
		args  []string
		line  string
		code  int
		left  int
		wants string
		// what the question says, and whether others use the old device's storage
		asks   string
		shared bool
	}{
		{args: []string{"ur", "storage", "kept"}, left: 3, wants: second.String()},
		{args: []string{"ur", "storage", "kept"}, left: 3, wants: oldId.String()},
		{args: []string{"ur", "storage", "kept", "delete", first.String()}, line: "n", left: 3, wants: "nothing changed"},
		{args: []string{"ur", "storage", "kept", "delete", "desk"}, line: "y", code: urExitFailed, left: 3, wants: "no network's id"},
		{args: []string{"ur", "storage", "kept", "delete", first.String()}, line: "y", left: 2, wants: "deleted"},
		{args: []string{"ur", "storage", "kept", "delete", first.String()}, line: "y", code: urExitFailed, left: 2, wants: "nothing was deleted"},
		{args: []string{"ur", "storage", "kept", "delete", networkId.String()}, line: "y", code: urExitFailed, left: 2, wants: "nothing was deleted"},
		{args: []string{"ur", "storage", "kept", "delete", oldId.String()}, line: "n", left: 2, wants: "nothing changed", asks: "It has 2 folders of files."},
		{args: []string{"ur", "storage", "kept", "delete", oldId.String()}, line: "y", code: urExitFailed, left: 2, wants: "others use this storage", shared: true},
		{args: []string{"ur", "storage", "kept", "delete", oldId.String()}, line: "y", left: 1, wants: "deleted", asks: "can't be taken back"},
	} {
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{c.line}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		target.storage.State = sidecar.SidecarLogoutStorageOwn
		if c.shared {
			target.storage.State = sidecar.SidecarLogoutStorageShared
		}
		if code := cli.main(context.Background(), c.args); code != c.code || len(target.keptStorage()) != c.left ||
			!strings.Contains(stdout.String()+stderr.String(), c.wants) || !strings.Contains(tty.written.String(), c.asks) {
			t.Errorf("%v with %q: exit %d, %d left, %q %q, asked %q", c.args, c.line, code, len(target.keptStorage()), stdout.String(), stderr.String(), tty.written.String())
		}
	}
}

// ur logout on a device that holds the network's storage says what goes for good and asks for it apart from the
// sign-out. With --json, or no terminal, only --delete-storage says yes. Storage that can't be read stays, asked for
// apart too, and only --keep-unreadable-storage says that yes. Neither flag stands for the other, and storage that others
// use refuses the sign-out whatever the flags, naming who.
func TestLogoutAsksForTheStorageItDeletes(t *testing.T) {
	own := &sidecar.SidecarLogoutStorage{State: sidecar.SidecarLogoutStorageOwn, FolderCount: 2, MailboxCount: 1, StoreByteCount: 3 << 20}
	awayId, personId := sidecar.NewId(), sidecar.NewId()
	shared := &sidecar.SidecarLogoutStorage{State: sidecar.SidecarLogoutStorageShared, FolderCount: 1, Others: []sidecar.SidecarLogoutOther{
		{SidecarId: awayId, Name: "old laptop", Mine: true}, {MemberId: personId},
	}}
	removed := &sidecar.SidecarLogoutStorage{State: sidecar.SidecarLogoutStorageOwn, StoreByteCount: 3 << 20, Removed: true}
	refused := &sidecar.SidecarLogoutStorage{State: sidecar.SidecarLogoutStorageOwn, StoreByteCount: 3 << 20, Removed: true, RemovedByServers: true, Others: shared.Others}
	unread := &sidecar.SidecarLogoutStorage{State: sidecar.SidecarLogoutStorageUnknown}
	moving := &sidecar.SidecarLogoutStorage{State: sidecar.SidecarLogoutStorageUnknown, Moving: true}
	hosted := newTestUrHosted(t)
	for _, c := range []struct {
		name    string
		storage *sidecar.SidecarLogoutStorage
		args    []string
		// the terminal's answers, nil for no terminal
		lines  []string
		out    bool
		kept   bool
		failed bool
		says   []string
	}{
		{name: "a no to the loss", storage: own, lines: []string{"n"}, says: []string{"Only this device", "3 MiB", "2 folders of files, 1 mailbox", "URnetwork has no copy", "nothing changed"}},
		{name: "a no to the sign-out", storage: own, lines: []string{"y", "n"}, says: []string{"nothing changed"}},
		{name: "a yes to both", storage: own, lines: []string{"y", "y"}, out: true, says: []string{"logged out"}},
		{name: "no terminal", storage: own, failed: true, says: []string{"--delete-storage"}},
		{name: "no terminal, the flag", storage: own, args: []string{"--delete-storage"}, out: true},
		{name: "json", storage: own, args: []string{"--json"}, lines: []string{"y", "y"}, failed: true, says: []string{`"logged_out":false`, `"state":"own"`, "--delete-storage"}},
		{name: "the other flag", storage: own, args: []string{"--keep-unreadable-storage"}, lines: []string{"y", "y"}, failed: true, says: []string{"--delete-storage"}},
		{name: "json, the flag", storage: own, args: []string{"--json", "--delete-storage"}, out: true, says: []string{`"logged_out":true`}},
		{name: "removed", storage: removed, lines: []string{"n"}, says: []string{"was removed from your network", "3 MiB", "saved only here", "ur storage export", "nothing changed"}},
		{name: "removed, as our servers alone say", storage: refused, lines: []string{"n"}, says: []string{
			"URnetwork says that this device was removed", "Its own records don't say so", "3 MiB", "what they saved only here", "old laptop", awayId.String(), personId.String(),
			"ur storage export", "nothing changed",
		}},
		{name: "shared", storage: shared, lines: []string{"y", "y"}, failed: true, says: []string{"old laptop", awayId.String(), personId.String(), "ur storage move"}},
		{name: "shared, the flag", storage: shared, args: []string{"--delete-storage"}, failed: true, says: []string{"old laptop"}},
		{name: "shared, the other flag", storage: shared, args: []string{"--keep-unreadable-storage"}, failed: true, says: []string{"old laptop"}},
		{name: "unreadable, a no", storage: unread, lines: []string{"n"}, says: []string{"It stays here", "nothing changed"}},
		{name: "unreadable, a yes", storage: unread, lines: []string{"y", "y"}, out: true, kept: true, says: []string{"logged out"}},
		{name: "unreadable, no terminal", storage: unread, failed: true, says: []string{"--keep-unreadable-storage"}},
		{name: "unreadable, the other flag", storage: unread, args: []string{"--delete-storage"}, lines: []string{"y", "y"}, failed: true, says: []string{"--keep-unreadable-storage"}},
		{name: "unreadable, the flag", storage: unread, args: []string{"--json", "--keep-unreadable-storage"}, out: true, kept: true, says: []string{`"logged_out":true`}},
		{name: "being moved", storage: moving, args: []string{"--json"}, failed: true, says: []string{`"moving":true`, "ur storage migrate"}},
		{name: "being moved, a no", storage: moving, lines: []string{"n"}, says: []string{"Your storage is being moved", "once that's finished", "nothing changed"}},
	} {
		target := &testUrDaemonTarget{storage: c.storage}
		daemon := startTestControlDaemon(t, target, nil)
		networkId := sidecar.NewId()
		if err := daemon.daemon.AddSidecar(networkId, hosted(networkId)); err != nil {
			t.Fatal(err)
		}
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		cli.openTty = func() (urTty, error) {
			if c.lines == nil {
				return nil, errors.New("no terminal here")
			}
			line := c.lines[0]
			c.lines = c.lines[1:]
			return &testTty{lines: []string{line}}, nil
		}
		code := cli.main(context.Background(), append([]string{"ur", "logout"}, c.args...))
		target.stateLock.Lock()
		logouts, deletes, keeps := target.logouts, target.storageDeletes, target.storageKeeps
		target.stateLock.Unlock()
		wantLogouts, wantDeletes, wantKeeps := 0, 0, 0
		if c.out {
			wantLogouts = 1
			if c.kept {
				wantKeeps = 1
			} else {
				wantDeletes = 1
			}
		}
		if (code != urExitOk) != c.failed || logouts != wantLogouts || deletes != wantDeletes || keeps != wantKeeps {
			t.Errorf("%s: exit %d, %d sign-outs, %d with the storage, %d without: %s", c.name, code, logouts, deletes, keeps, stderr.String())
		}
		for _, text := range c.says {
			if !strings.Contains(stdout.String()+stderr.String(), text) {
				t.Errorf("%s: %q isn't in %q %q", c.name, text, stdout.String(), stderr.String())
			}
		}
	}
}
