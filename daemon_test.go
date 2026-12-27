//go:build !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The daemon over a real Unix socket in a short temporary directory, since a test's own directory can pass
// sun_path's 104 bytes on macOS.

const testDaemonVersion = "synthetic-version"

// A short directory of its own, removed at the test's end.
func shortTestDirectory(t *testing.T) string {
	t.Helper()
	directory, err := os.MkdirTemp("", "ur")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	return directory
}

// A serving daemon and its socket path. Run's result arrives on the channel once it returns.
type testDaemon struct {
	daemon     *Daemon
	socketPath string
	stateDir   string
	ran        chan error
}

func startTestDaemon(t *testing.T, edit func(settings *DaemonSettings)) *testDaemon {
	t.Helper()
	directory := shortTestDirectory(t)
	settings := &DaemonSettings{
		Instance:       "default",
		StateDirectory: filepath.Join(directory, "state"),
		SocketPath:     filepath.Join(directory, "run", "default.sock"),
		Local:          DefaultSidecarSettings().LocalSettings,
		Ingest:         cheapKeychainSettings().Ingest,
		Version:        testDaemonVersion,
		Log:            NewNoopLogger(),
		// a handler that keeps its params fails in every test here
		EndedParamsFill: 0xff,
	}
	if edit != nil {
		edit(settings)
	}
	daemon, err := NewDaemon(context.Background(), settings)
	if err != nil {
		t.Fatal(err)
	}
	started := &testDaemon{daemon: daemon, socketPath: settings.SocketPath, stateDir: settings.StateDirectory, ran: make(chan error, 1)}
	go func() {
		started.ran <- daemon.Run()
	}()
	t.Cleanup(func() {
		daemon.Close()
		<-started.ran
	})
	return started
}

// A control session's client.
func dialTestDaemon(t *testing.T, started *testDaemon, mode string) *DaemonClient {
	t.Helper()
	client, err := DialDaemon(context.Background(), started.socketPath, &DaemonHello{Mode: mode, Version: testDaemonVersion})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

// The real peer check passes this process's own connections, and a peer of another uid is refused before its hello
// is read (§5.8, owner decision 84).
func TestOtherUidRefused(t *testing.T) {
	started := startTestDaemon(t, nil)
	if err := started.daemon.RegisterMethod(&DaemonMethod{Name: "synthetic.read", Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		return "ok", nil
	}}); err != nil {
		t.Fatal(err)
	}
	client := dialTestDaemon(t, started, DaemonModeControl)
	var answer string
	if err := client.Call(context.Background(), "synthetic.read", nil, false, &answer); err != nil || answer != "ok" {
		t.Fatalf("the same uid: %v %q", err, answer)
	}

	started.daemon.setPeerCheck(func(conn net.Conn) error {
		return checkDaemonPeerUid(os.Getuid()+1, os.Getuid())
	})
	if _, err := DialDaemon(context.Background(), started.socketPath, &DaemonHello{Mode: DaemonModeControl, Version: testDaemonVersion}); err == nil {
		t.Fatal("a peer of another uid got a session")
	}
	if checkDaemonPeerUid(os.Getuid(), os.Getuid()) != nil || checkDaemonPeerUid(0, 1) == nil {
		t.Fatal("the uid comparison")
	}
}

// One daemon per instance: a second takes no lock while the first holds it, and takes it once the first stops.
func TestTwoDaemonsOneLock(t *testing.T) {
	directory := shortTestDirectory(t)
	settings := func(socketName string) *DaemonSettings {
		return &DaemonSettings{
			Instance:       "default",
			StateDirectory: filepath.Join(directory, "state"),
			SocketPath:     filepath.Join(directory, "run", socketName),
			Local:          DefaultSidecarSettings().LocalSettings,
			Version:        testDaemonVersion,
		}
	}
	first, err := NewDaemon(context.Background(), settings("a.sock"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewDaemon(context.Background(), settings("b.sock")); !errors.Is(err, ErrDaemonRunning) {
		t.Fatalf("a second daemon: %v", err)
	}
	ran := make(chan error, 1)
	go func() { ran <- first.Run() }()
	first.Close()
	if err := <-ran; err != nil {
		t.Fatal(err)
	}
	second, err := NewDaemon(context.Background(), settings("b.sock"))
	if err != nil {
		t.Fatalf("after the first stopped: %v", err)
	}
	second.Close()
	second.shutdown()
}

// A daemon whose caller holds the lock past Run leaves it held until the caller gives it back.
func TestDaemonHoldLockOutlastsRun(t *testing.T) {
	directory := shortTestDirectory(t)
	settings := func() *DaemonSettings {
		return &DaemonSettings{
			Instance:       "default",
			StateDirectory: filepath.Join(directory, "state"),
			SocketPath:     filepath.Join(directory, "run", "a.sock"),
			Local:          DefaultSidecarSettings().LocalSettings,
			Version:        testDaemonVersion,
			HoldLock:       true,
		}
	}
	first, err := NewDaemon(context.Background(), settings())
	if err != nil {
		t.Fatal(err)
	}
	ran := make(chan error, 1)
	go func() { ran <- first.Run() }()
	first.Close()
	if err := <-ran; err != nil {
		t.Fatal(err)
	}
	if _, err := NewDaemon(context.Background(), settings()); !errors.Is(err, ErrDaemonRunning) {
		t.Fatalf("a second daemon while the first still closes: %v", err)
	}
	first.ReleaseLock()
	first.ReleaseLock()
	second, err := NewDaemon(context.Background(), settings())
	if err != nil {
		t.Fatalf("after the first gave the lock back: %v", err)
	}
	second.Close()
	second.shutdown()
	second.ReleaseLock()
}

// A ur of another version is refused with the daemon's version in every mode but hook, so a just-upgraded ur restarts
// the daemon rather than relaying through it.
func TestVersionSkewRefused(t *testing.T) {
	started := startTestDaemon(t, nil)
	for _, hello := range []*DaemonHello{
		{Mode: DaemonModeMcp},
		{Mode: DaemonModeControl},
		{Mode: DaemonModeGit, Repo: "k7q2m9/repo", Service: daemonGitUploadPack},
		{Mode: DaemonModeGitHook, Service: daemonGitHookPreReceive},
		{Mode: DaemonModeSocket, Socket: "k7q2m9:db/primary"},
		{Mode: DaemonModeHarnessRpc, RpcMode: "manage", RpcHarness: "ur"},
	} {
		hello.Version = "another-version"
		_, err := DialDaemon(context.Background(), started.socketPath, hello)
		refusal := &DaemonHelloRefusal{}
		if !errors.As(err, &refusal) || refusal.Code != DaemonHelloErrorVersionSkew || refusal.Version != testDaemonVersion || refusal.InApp {
			t.Errorf("mode %s: %v", hello.Mode, err)
		}
	}
}

// Between an update and the daemon's restart the hooks of the new release tell the old daemon their events, and reach
// nothing else of it: no other method that a hook of the daemon's own version reaches, and none it does not have.
func TestVersionSkewTakesHookEventsAlone(t *testing.T) {
	started := startTestDaemon(t, nil)
	ran := make(chan string, 8)
	for _, name := range []string{daemonHookMethod, "synthetic.read"} {
		if err := started.daemon.RegisterMethod(&DaemonMethod{Name: name, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			ran <- call.Hello.Version + " " + name
			return "ok", nil
		}}); err != nil {
			t.Fatal(err)
		}
	}
	call := func(version string, method string) error {
		t.Helper()
		client, err := DialDaemon(context.Background(), started.socketPath, &DaemonHello{Mode: DaemonModeHook, Version: version})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		return client.Call(context.Background(), method, nil, false, nil)
	}
	for _, method := range []string{"synthetic.read", "synthetic.missing"} {
		var refusal *DaemonRpcError
		if err := call("another-version", method); !errors.As(err, &refusal) || refusal.Code != DaemonRpcFailedPrecondition {
			t.Errorf("another version's hook asked for %s: %v", method, err)
		}
	}
	for _, version := range []string{"another-version", testDaemonVersion} {
		if err := call(version, daemonHookMethod); err != nil {
			t.Errorf("a hook event of %s: %v", version, err)
		}
	}
	if err := call(testDaemonVersion, "synthetic.read"); err != nil {
		t.Errorf("the daemon's own version asked for synthetic.read: %v", err)
	}
	close(ran)
	took := []string{}
	for each := range ran {
		took = append(took, each)
	}
	if want := []string{"another-version " + daemonHookMethod, testDaemonVersion + " " + daemonHookMethod, testDaemonVersion + " synthetic.read"}; !slices.Equal(took, want) {
		t.Errorf("the daemon ran %q, want %q", took, want)
	}
}

// A daemon in the app's own process says so where it refuses a ur, which has the person update the app or itself, and
// says nothing of it to one it serves.
func TestRefusalNamesTheApp(t *testing.T) {
	started := startTestDaemon(t, func(settings *DaemonSettings) { settings.InApp = true })
	_, err := DialDaemon(context.Background(), started.socketPath, &DaemonHello{Mode: DaemonModeControl, Version: "another-version"})
	refusal := &DaemonHelloRefusal{}
	if !errors.As(err, &refusal) || refusal.Code != DaemonHelloErrorVersionSkew || !refusal.InApp {
		t.Fatalf("%v", err)
	}
	conn, err := net.Dial("unix", started.socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := fmt.Fprintf(conn, "{\"ur_local\":1,\"mode\":\"control\",\"version\":%q}\n", testDaemonVersion); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(conn).ReadString('\n'); err != nil || strings.Contains(line, "in_app") {
		t.Errorf("a served session's answer: %q, %v", line, err)
	}
}

// mcp and git hand the stream to their mode's handler, past the hello, and reach no control method; a mode with no
// handler is refused.
func TestModeHandlersTakeTheStream(t *testing.T) {
	started := startTestDaemon(t, nil)
	if _, err := DialDaemon(context.Background(), started.socketPath, &DaemonHello{Mode: DaemonModeMcp, Version: testDaemonVersion}); err == nil {
		t.Fatal("mcp with no handler got a session")
	}
	ran := false
	if err := started.daemon.RegisterMethod(&DaemonMethod{Name: "synthetic.read", Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		ran = true
		return "ok", nil
	}}); err != nil {
		t.Fatal(err)
	}
	if err := started.daemon.RegisterMode(DaemonModeMcp, func(ctx context.Context, hello *DaemonHello, stream io.ReadWriter) error {
		line, err := bufio.NewReader(stream).ReadString('\n')
		if err != nil {
			return err
		}
		_, err = stream.Write([]byte("echo " + line))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	client := dialTestDaemon(t, started, DaemonModeMcp)
	stream := client.Stream()
	if _, err := stream.Write([]byte(`{"jsonrpc":"2.0","id":1,"method":"synthetic.read"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	echoed, err := bufio.NewReader(stream).ReadString('\n')
	if err != nil || !strings.HasPrefix(echoed, "echo ") || ran {
		t.Fatalf("%q %v, ran %t", echoed, err, ran)
	}
}

// §5.9's socket path fits sun_path: a long TMPDIR or XDG_RUNTIME_DIR falls back to /tmp/ur-<uid>, and a relative
// one is ignored.
func TestLongStatePathFitsSunPath(t *testing.T) {
	longInstance := strings.Repeat("a", 32)
	longBase := "/" + strings.Repeat("d", 90)
	cases := []struct {
		goos string
		env  map[string]string
		want string
	}{
		{goos: "darwin", env: map[string]string{"TMPDIR": "/var/folders/synthetic/T/"}, want: "/var/folders/synthetic/T/ur/" + longInstance + ".sock"},
		{goos: "darwin", env: map[string]string{"TMPDIR": longBase}, want: "/tmp/ur-501/" + longInstance + ".sock"},
		{goos: "linux", env: map[string]string{"XDG_RUNTIME_DIR": "/run/user/501"}, want: "/run/user/501/ur/" + longInstance + ".sock"},
		{goos: "linux", env: map[string]string{"XDG_RUNTIME_DIR": longBase}, want: "/tmp/ur-501/" + longInstance + ".sock"},
		{goos: "linux", env: map[string]string{"XDG_RUNTIME_DIR": "relative/dir"}, want: "/tmp/ur-501/" + longInstance + ".sock"},
		{goos: "linux", env: map[string]string{}, want: "/tmp/ur-501/" + longInstance + ".sock"},
	}
	for _, c := range cases {
		socketPath, err := daemonSocketPathFor(longInstance, c.goos, func(name string) string { return c.env[name] }, 501)
		if err != nil || socketPath != c.want {
			t.Errorf("%s %v: %q %v", c.goos, c.env, socketPath, err)
		}
		if daemonSunPathMaxByteCount(c.goos) < len(socketPath) {
			t.Errorf("%q is past sun_path", socketPath)
		}
		// a process in a cleaned environment that is given DaemonSocketEnvironment's finds the same socket
		cleaned := map[string]string{}
		for _, entry := range daemonSocketEnvironmentFor(c.goos, func(name string) string { return c.env[name] }) {
			name, value, _ := strings.Cut(entry, "=")
			cleaned[name] = value
		}
		if found, err := daemonSocketPathFor(longInstance, c.goos, func(name string) string { return cleaned[name] }, 501); err != nil || found != c.want {
			t.Errorf("%s %v: a cleaned environment finds %q %v", c.goos, c.env, found, err)
		}
	}
	if _, err := daemonSocketPathFor("Not An Instance", "linux", func(string) string { return "" }, 501); err == nil {
		t.Fatal("an invalid instance name made a path")
	}
}

// A socket directory another user could reach is refused, not used.
func TestOpenSocketDirectoryRefused(t *testing.T) {
	directory := filepath.Join(shortTestDirectory(t), "open")
	if err := os.Mkdir(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := listenDaemon(filepath.Join(directory, "d.sock"), DefaultSidecarSettings().LocalSettings); err == nil {
		t.Fatal("a daemon listened in a directory open to others")
	}
}

// An auto-spawned daemon exits after IdleExitTimeout with no session and no request, never while a session is open
// or its busy rule holds, and a unit-run one never does.
func TestIdleExit(t *testing.T) {
	clock := newTokenTestClock()
	busy := false
	busyLock := sync.Mutex{}
	started := startTestDaemon(t, func(settings *DaemonSettings) {
		settings.AutoSpawned = true
		settings.Clock = clock
		settings.Busy = func() bool {
			busyLock.Lock()
			defer busyLock.Unlock()
			return busy
		}
	})
	armed := clock.awaitArmed(t, 1)
	if armed != 10*time.Minute {
		t.Fatalf("waits %v", armed)
	}
	// a session holds it open past the timeout
	client := dialTestDaemon(t, started, DaemonModeControl)
	clock.Advance(20 * time.Minute)
	select {
	case <-started.ran:
		t.Fatal("exited with a session open")
	default:
	}
	// busy holds it too, once the session is gone
	busyLock.Lock()
	busy = true
	busyLock.Unlock()
	armedBefore := clock.armed.Value()
	client.Close()
	clock.awaitArmed(t, armedBefore+1)
	clock.Advance(10 * time.Minute)
	clock.awaitArmed(t, armedBefore+2)
	select {
	case <-started.ran:
		t.Fatal("exited while busy")
	default:
	}
	if started.daemon.IdledOut() {
		t.Fatal("a daemon that runs has idled out")
	}
	busyLock.Lock()
	busy = false
	busyLock.Unlock()
	clock.Advance(10 * time.Minute)
	select {
	case err := <-started.ran:
		if err != nil {
			t.Fatal(err)
		}
		started.ran <- nil
	case <-time.After(10 * time.Second):
		t.Fatal("an idle auto-spawned daemon did not exit")
	}
	if !started.daemon.IdledOut() {
		t.Fatal("a daemon that nothing used says that another's word ended it")
	}
}

// An auto-spawned daemon that another ur's word ends did not idle out, whatever time passes over it as it closes.
func TestDaemonAnotherEndedDidNotIdleOut(t *testing.T) {
	clock := newTokenTestClock()
	started := startTestDaemon(t, func(settings *DaemonSettings) {
		settings.AutoSpawned = true
		settings.Clock = clock
	})
	registerTestDaemonEnd(t, started.daemon, nil)
	client := dialTestDaemon(t, started, DaemonModeControl)
	reply := &DaemonEndReply{}
	if err := client.Call(t.Context(), "synthetic.end", nil, false, reply); err != nil || !reply.Ends {
		t.Fatalf("asked to end: %v, %v", reply.Ends, err)
	}
	client.Close()
	err := <-started.ran
	started.ran <- err
	if err != nil {
		t.Fatal(err)
	}
	awaitTestDaemonSessionCount(t, started.daemon, 0)
	clock.Advance(time.Hour)
	// a look that read the time as the daemon closed
	started.daemon.idle()
	if started.daemon.IdledOut() {
		t.Error("a daemon that was asked to end says that nothing used it")
	}
}

// A unit-run daemon arms no wait and never idles out, until its host says that it ends once idle; and one told that it no
// longer does stays.
func TestUnitRunDaemonNeverIdlesOut(t *testing.T) {
	clock := newTokenTestClock()
	started := startTestDaemon(t, func(settings *DaemonSettings) {
		settings.Clock = clock
	})
	client := dialTestDaemon(t, started, DaemonModeControl)
	client.Close()
	clock.Advance(24 * time.Hour)
	if armed := clock.armed.Value(); armed != 0 || started.daemon.ShouldIdleExit() {
		t.Fatalf("a unit-run daemon armed %d waits", armed)
	}
	// long idle, it is to end at once; a session holds it
	client = dialTestDaemon(t, started, DaemonModeControl)
	started.daemon.SetIdleExit(true)
	select {
	case <-started.ran:
		t.Fatal("ended with a session open")
	default:
	}
	started.daemon.SetIdleExit(false)
	_, closed := started.daemon.activity.Get()
	client.Close()
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("the session did not close")
	}
	clock.Advance(24 * time.Hour)
	if started.daemon.ShouldIdleExit() {
		t.Fatal("told to stay, it would end")
	}
	started.daemon.SetIdleExit(true)
	select {
	case err := <-started.ran:
		if err != nil {
			t.Fatal(err)
		}
		started.ran <- nil
	case <-time.After(10 * time.Second):
		t.Fatal("a daemon that is to end once idle did not")
	}
}

// A request line past SidecarLocalSettings.RequestByteCount closes its session, since what follows cannot be framed.
func TestOversizeRequestClosesSession(t *testing.T) {
	started := startTestDaemon(t, func(settings *DaemonSettings) {
		local := *settings.Local
		local.RequestByteCount = 1024
		settings.Local = &local
	})
	if err := started.daemon.RegisterMethod(&DaemonMethod{Name: "synthetic.read", Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		return "ok", nil
	}}); err != nil {
		t.Fatal(err)
	}
	client := dialTestDaemon(t, started, DaemonModeControl)
	err := client.Call(context.Background(), "synthetic.read", map[string]string{"pad": strings.Repeat("x", 2048)}, false, nil)
	if err == nil {
		t.Fatal("an oversize request was answered")
	}
	if err := client.Call(context.Background(), "synthetic.read", nil, false, nil); err == nil {
		t.Fatal("the session stayed open")
	}
}

// A method past SidecarLocalSettings.RequestTimeout answers a timeout, on the daemon's clock.
func TestRequestTimeoutAnswers(t *testing.T) {
	clock := newTokenTestClock()
	started := startTestDaemon(t, func(settings *DaemonSettings) {
		settings.Clock = clock
	})
	entered := make(chan struct{})
	if err := started.daemon.RegisterMethod(&DaemonMethod{Name: "synthetic.slow", Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	}}); err != nil {
		t.Fatal(err)
	}
	client := dialTestDaemon(t, started, DaemonModeControl)
	result := make(chan error, 1)
	go func() {
		result <- client.Call(context.Background(), "synthetic.slow", nil, false, nil)
	}()
	<-entered
	clock.awaitArmed(t, 1)
	clock.Advance(30 * time.Second)
	err := <-result
	rpcErr := &DaemonRpcError{}
	if !errors.As(err, &rpcErr) || rpcErr.Code != DaemonRpcTimeout {
		t.Fatalf("%v", err)
	}
}

// A call that fails because its network's storage is moving says so beside its own message, and the same failure once the
// storage has moved doesn't.
func TestDaemonNamesStorageThatIsMoving(t *testing.T) {
	started := startTestDaemon(t, nil)
	networkId := NewId()
	sidecar := withTestRuns(t, newTestSidecar(t), networkId)
	if err := started.daemon.AddSidecar(networkId, sidecar); err != nil {
		t.Fatal(err)
	}
	if err := started.daemon.RegisterMethod(&DaemonMethod{Name: "synthetic.save", Network: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		return nil, ErrThreadVaultUnavailable
	}}); err != nil {
		t.Fatal(err)
	}
	client := dialTestDaemon(t, started, DaemonModeControl)
	sidecar.storageJoin().rebinding.Store(true)
	sidecar.storageJoin().switchingSince = sidecar.clock.Now()
	for _, want := range []string{StorageSwitching, ""} {
		err := client.Call(t.Context(), "synthetic.save", nil, false, nil)
		rpcErr := &DaemonRpcError{}
		if !errors.As(err, &rpcErr) || rpcErr.Message != ErrThreadVaultUnavailable.Error() || RecordVaultWaitingReason(err) != want {
			t.Fatalf("%v is named %q, not %q", err, RecordVaultWaitingReason(err), want)
		}
		sidecar.storageJoin().endSwitching()
	}
}

// A call refused because the person's vault isn't made or isn't open to this device yet says so by a fixed reason beside
// its message, which the caller finds as the daemon's own error; any other failure carries none.
func TestDaemonNamesAVaultThatIsNotMadeYet(t *testing.T) {
	holderId := NewId()
	started := startTestDaemon(t, nil)
	for name, failure := range map[string]error{
		"synthetic.not_ready":    fmt.Errorf("%w: %w", ErrRecordVaultNotReady, ErrThreadVaultUnavailable),
		"synthetic.other_device": fmt.Errorf("%w: %w", ErrRecordVaultOtherDevice, ErrThreadVaultUnavailable),
		"synthetic.key_waiting":  fmt.Errorf("%w: %w: %w", ErrRecordVaultKeyWaiting, ErrGkmUnavailable, ErrGkmKeyMissing),
		"synthetic.no_device":    fmt.Errorf("%w: %w: %w", ErrRecordVaultKeyNoDevice, ErrGkmUnavailable, ErrGkmKeyMissing),
		"synthetic.switching":    fmt.Errorf("%w: %w", &StorageSwitchingError{}, ErrStorageStoreUnreachable),
		"synthetic.waits":        fmt.Errorf("%w: %w", &StorageSwitchingError{Waits: true, HolderId: &holderId}, ErrStorageStoreUnreachable),
		"synthetic.waits_for":    &StorageSwitchingError{Waits: true},
		"synthetic.refused":      ErrThreadVaultUnavailable,
	} {
		if err := started.daemon.RegisterMethod(&DaemonMethod{Name: name, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			return nil, failure
		}}); err != nil {
			t.Fatal(err)
		}
	}
	client := dialTestDaemon(t, started, DaemonModeControl)
	for name, want := range map[string]string{
		"synthetic.not_ready":    RecordVaultWaitingNotReady,
		"synthetic.other_device": RecordVaultWaitingOtherDevice,
		"synthetic.key_waiting":  RecordVaultWaitingKey,
		"synthetic.no_device":    RecordVaultWaitingKeyNoDevice,
		"synthetic.switching":    StorageSwitching,
		"synthetic.waits":        StorageSwitchingWaits,
		"synthetic.waits_for":    StorageSwitchingWaits,
		"synthetic.refused":      "",
	} {
		err := client.Call(context.Background(), name, nil, false, nil)
		rpcErr := &DaemonRpcError{}
		if !errors.As(err, &rpcErr) || rpcErr.Code != DaemonRpcFailed {
			t.Fatalf("%s: %v", name, err)
		}
		if reason := RecordVaultWaitingReason(err); reason != want || (rpcErr.Data != nil) != (want != "") {
			t.Errorf("%s: %q, not %q (%+v)", name, reason, want, rpcErr.Data)
		}
		named := rpcErr.Data != nil && rpcErr.Data.HolderId != nil && *rpcErr.Data.HolderId == holderId
		if named != (name == "synthetic.waits") {
			t.Errorf("%s: the device it waits for: %+v", name, rpcErr.Data)
		}
	}
}

// A Long method's work runs on past the request bound, as an import of a large repository does, and is stopped once its
// caller is gone, as by a Ctrl-C in ur (STORE-3).
func TestLongMethodRunsWhileItsCallerWaits(t *testing.T) {
	clock := newTokenTestClock()
	started := startTestDaemon(t, func(settings *DaemonSettings) {
		settings.Clock = clock
	})
	entered, release, ended := make(chan struct{}, 2), make(chan struct{}), make(chan error, 2)
	if err := started.daemon.RegisterMethod(&DaemonMethod{Name: "synthetic.long", Long: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		entered <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		ended <- ctx.Err()
		return true, ctx.Err()
	}}); err != nil {
		t.Fatal(err)
	}
	call := func(client *DaemonClient) <-chan error {
		result := make(chan error, 1)
		go func() { result <- client.Call(context.Background(), "synthetic.long", nil, false, nil) }()
		<-entered
		return result
	}
	finished := call(dialTestDaemon(t, started, DaemonModeControl))
	clock.Advance(24 * time.Hour)
	release <- struct{}{}
	if err := <-finished; err != nil {
		t.Fatalf("a day's work was not answered: %v", err)
	}
	if err := <-ended; err != nil {
		t.Fatalf("a day's work was stopped: %v", err)
	}
	left := dialTestDaemon(t, started, DaemonModeControl)
	stopped := call(left)
	left.Close()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("the work ran on with no caller: %v", err)
	}
	<-stopped
}

// Somebody waits for every answer of the daemon's, a Long and a Finishes method's too: a store holder that call finds
// away is redialed soon (DESIGN 9.9's offline row).
func TestEveryMethodsCallerWaitsForTheHolder(t *testing.T) {
	started := startTestDaemon(t, nil)
	waited := func(ctx context.Context, call *DaemonCall) (any, error) { return HolderWaited(ctx), nil }
	for _, method := range []*DaemonMethod{
		{Name: "synthetic.short", Handler: waited}, {Name: "synthetic.long", Long: true, Handler: waited}, {Name: "synthetic.finishes", Finishes: true, Handler: waited},
	} {
		if err := started.daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
		var answer bool
		if err := dialTestDaemon(t, started, DaemonModeControl).Call(t.Context(), method.Name, nil, false, &answer); err != nil || !answer {
			t.Errorf("%s: its caller waits %v, %v", method.Name, answer, err)
		}
	}
}

// A Finishes method's work runs on past the request bound and past its caller, as a confirmed launch does once a machine
// was asked for (ATTACH-16).
func TestFinishesMethodRunsOnWithoutItsCaller(t *testing.T) {
	clock := newTokenTestClock()
	started := startTestDaemon(t, func(settings *DaemonSettings) {
		settings.Clock = clock
	})
	entered, release, ended := make(chan struct{}, 1), make(chan struct{}), make(chan error, 1)
	if err := started.daemon.RegisterMethod(&DaemonMethod{Name: "synthetic.finishes", Finishes: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		entered <- struct{}{}
		<-call.SessionDone
		<-release
		ended <- ctx.Err()
		return true, ctx.Err()
	}}); err != nil {
		t.Fatal(err)
	}
	caller := dialTestDaemon(t, started, DaemonModeControl)
	left := make(chan error, 1)
	go func() { left <- caller.Call(context.Background(), "synthetic.finishes", nil, false, nil) }()
	<-entered
	clock.Advance(2 * started.daemon.settings.Local.RequestTimeout)
	caller.Close()
	<-left
	release <- struct{}{}
	if err := <-ended; err != nil {
		t.Fatalf("the work was stopped: %v", err)
	}
}
