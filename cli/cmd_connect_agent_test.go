// A sign-in from below an agent's program (owner decisions 1171 and 1173): it enrolls an ephemeral machine that never
// had a network, once, with a key for an ephemeral device, as a cloud session's start does, and nothing else. A server's
// own script, which has no terminal and no agent above it, signs its machine in as before.

package cli

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The system's processes with this test's below others: starters, the nearest first.
type testProcessesBelow struct {
	system   sidecar.ProcessTable
	starters []string
}

const testStarterPid = 1 << 28

func (self *testProcessesBelow) Process(pid int) (*sidecar.ProcessInfo, error) {
	parent := func(at int) int {
		if len(self.starters) <= at {
			return 1
		}
		return testStarterPid + at
	}
	if at := pid - testStarterPid; 0 <= at && at < len(self.starters) {
		return &sidecar.ProcessInfo{
			Identity: sidecar.ProcessIdentity{Pid: pid, StartMillis: int64(len(self.starters) - at)}, ParentPid: parent(at + 1), Name: self.starters[at],
		}, nil
	}
	process, err := self.system.Process(pid)
	if err == nil && pid == os.Getpid() {
		process.ParentPid = parent(0)
	}
	return process, err
}

// A machine whose daemon runs below starters, with its keys in memory, on a Net whose server answers its sign-ins.
type testConnectMachine struct {
	api            *sidecartest.FakeApi
	networkId      sidecar.Id
	instance       *sidecar.SidecarInstance
	daemon         *sidecar.Daemon
	socketPath     string
	stateDirectory string
}

func newTestConnectMachine(t *testing.T, starters ...string) *testConnectMachine {
	t.Helper()
	net := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(net.Close)
	api, err := net.Api()
	if err != nil {
		t.Fatal(err)
	}
	api.SetLocalStore(net.DefaultNetworkId(), true)
	// the daemon and every network it hosts read the same processes, as on a real machine
	processes := &testProcessesBelow{system: sidecartest.ProcessesFrom(os.Getpid()), starters: starters}
	vm, err := net.StartFakeCloudVm("machine", sidecartest.FakeCloudVmGcp, &sidecartest.TestInstanceArgs{Settings: func() *sidecar.SidecarSettings {
		settings := sidecar.DefaultSidecarSettings()
		settings.Ingest.Processes = processes
		return settings
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(vm.Close)
	root := shortTestDirectory(t)
	directory := filepath.Join(root, "ur", "test")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	settings := sidecar.DefaultSidecarSettings()
	settings.Ingest.Processes = processes
	machine := &testConnectMachine{api: api, networkId: net.DefaultNetworkId(), instance: vm.Instance().Instance(), socketPath: filepath.Join(root, "s"), stateDirectory: directory}
	machine.daemon, err = sidecar.NewDaemon(context.Background(), &sidecar.DaemonSettings{
		Instance: "test", StateDirectory: directory, SocketPath: machine.socketPath, Local: settings.LocalSettings, Ingest: settings.Ingest,
		Version: sidecar.Version, AccountHome: func() string { return filepath.Join(root, "home") },
	})
	if err != nil {
		t.Fatal(err)
	}
	network := &urDaemonNetwork{instance: machine.instance, daemon: machine.daemon, start: vm.StartSidecar}
	methods := urDaemonCoreMethods("test", network, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil })
	for _, method := range append(methods, urLogoutMethods(network)...) {
		if err := machine.daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		machine.daemon.Run()
	}()
	t.Cleanup(func() {
		machine.daemon.Close()
		<-done
	})
	return machine
}

// `ur connect` with args and a key of the network from a file, as a session's start runs it: no terminal. Answers the
// exit code, stdout and stderr.
func (self *testConnectMachine) connect(t *testing.T, ephemeralKey bool, args ...string) (int, string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "authkey")
	key := self.api.NewAuthKey(&sidecartest.FakeApiAuthKeyArgs{NetworkId: self.networkId, Ephemeral: ephemeralKey})
	if err := os.WriteFile(path, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cli, stdout, stderr := newTestUrCli(self.socketPath)
	code := cli.main(t.Context(), append([]string{"ur", "connect", "--token-file=" + path}, args...))
	return code, stdout.String(), stderr.String()
}

func TestAnAgentSignsInAnEmptyEphemeralMachineOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no owner-only file mode")
	}
	machine := newTestConnectMachine(t, "bash", "claude")
	code, stdout, stderr := machine.connect(t, true, "--ephemeral")
	if code != urExitOk || !strings.Contains(stdout, "enrolled in network ") || !strings.Contains(stdout, machine.networkId.String()) {
		t.Fatalf("the session's start: exit %d, %q, %q", code, stdout, stderr)
	}
	network, ok := sidecar.DaemonEphemeralNetworkOf(machine.stateDirectory)
	if !ok || network.NetworkId != machine.networkId || network.LeftClientId != nil {
		t.Errorf("the machine's network is noted as %+v", network)
	}

	// the hook of a later session names it, in the harness that shows a hook's message
	cli, hookOut, _ := newTestUrCli(machine.socketPath)
	cli.stateDirectory = func(string) (string, error) { return machine.stateDirectory, nil }
	event := &mcp.HookEvent{Harness: "claude", Kind: mcp.HookEventSessionStart}
	if notice := string(urHookNetworkNotice(cli, event)); !strings.Contains(notice, `"systemMessage"`) || !strings.Contains(notice, machine.networkId.String()) || hookOut.Len() != 0 {
		t.Errorf("the hook's notice %q", notice)
	}

	// everything after the first is the person's: another network, the same one again, and a sign-out
	for _, args := range [][]string{{"--ephemeral"}, {}, {"--replace"}, {"--ephemeral", "--network=" + machine.networkId.String()}} {
		if code, _, stderr := machine.connect(t, true, args...); code == urExitOk || !strings.Contains(stderr, sidecar.ErrDaemonMethodPersonOnly.Error()) {
			t.Errorf("a second sign-in with %q: exit %d, %q", args, code, stderr)
		}
	}
	if hosted := machine.daemon.Sidecars(); len(hosted) != 1 || hosted[0].NetworkId != machine.networkId {
		t.Errorf("the daemon hosts %d networks", len(hosted))
	}
}

// A key for a lasting device, whatever the flag says.
func TestAnAgentSignsInNoLastingDevice(t *testing.T) {
	testAnAgentSignsInNothing(t, false, []string{"--ephemeral"}, sidecar.ErrSidecarEnrollFirstEphemeral, nil)
}

func TestAnAgentSignsInNothingWithoutTheFlag(t *testing.T) {
	testAnAgentSignsInNothing(t, true, nil, sidecar.ErrDaemonFirstSignIn, nil)
}

func TestAnAgentSignsInNoFolderThatHadANetwork(t *testing.T) {
	testAnAgentSignsInNothing(t, true, []string{"--ephemeral"}, sidecar.ErrDaemonFirstSignIn, func(machine *testConnectMachine) {
		if err := os.WriteFile(filepath.Join(machine.stateDirectory, "sidecar.json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	})
}

func TestAnAgentSignsInNoMachineThePersonSignedIn(t *testing.T) {
	testAnAgentSignsInNothing(t, true, []string{"--ephemeral"}, sidecar.ErrDaemonFirstSignIn, func(machine *testConnectMachine) {
		if err := machine.daemon.AddSidecar(sidecar.NewId(), &sidecar.Sidecar{}); err != nil {
			t.Fatal(err)
		}
	})
}

// `ur connect` with args below an agent, on a machine that prepare, where given, had its way with first: it answers want and
// changes nothing.
func testAnAgentSignsInNothing(t *testing.T, ephemeralKey bool, args []string, want error, prepare func(machine *testConnectMachine)) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("no owner-only file mode")
	}
	machine := newTestConnectMachine(t, "bash", "claude")
	if prepare != nil {
		prepare(machine)
	}
	before := len(machine.daemon.Sidecars())
	if code, stdout, stderr := machine.connect(t, ephemeralKey, args...); code == urExitOk || !strings.Contains(stderr, want.Error()) {
		t.Errorf("exit %d, %q, %q", code, stdout, stderr)
	}
	if hosted := machine.daemon.Sidecars(); len(hosted) != before {
		t.Errorf("the daemon hosts %d networks", len(hosted))
	}
	if network, ok := sidecar.DaemonEphemeralNetworkOf(machine.stateDirectory); ok {
		t.Errorf("a network is noted: %+v", network)
	}
}

// A server's own script or service has no terminal and no agent above it: its sign-in goes through, with a key for a
// lasting device too. Where the machine is in that network already, its own device says so, and not the rule for agents.
func TestAServersScriptSignsItsMachineIn(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no owner-only file mode")
	}
	machine := newTestConnectMachine(t, "sh", "systemd-run")
	if code, stdout, stderr := machine.connect(t, false); code != urExitOk || !strings.Contains(stdout, machine.networkId.String()) {
		t.Fatalf("exit %d, %q, %q", code, stdout, stderr)
	}
	if code, _, stderr := machine.connect(t, false, "--replace", "--network="+machine.networkId.String()); code == urExitOk ||
		!strings.Contains(stderr, sidecar.ErrSidecarEnrolled.Error()) || strings.Contains(stderr, sidecar.ErrDaemonFirstSignIn.Error()) {
		t.Errorf("again, replacing: exit %d, %q", code, stderr)
	}
	if _, ok := sidecar.DaemonEphemeralNetworkOf(machine.stateDirectory); ok {
		t.Error("a lasting machine is noted as an ephemeral one")
	}
}

// A sign-out and the methods over the keychain's pass run neither for a process below an agent's program, which sends the
// yes all the same, nor for a call without the yes (owner decisions 1171 and 1178). A refused one changed nothing: the
// network is still hosted, and no pass wrap was written, since the person can still set the first pass.
func TestAnAgentsShellSignsNothingOutAndSetsNoPass(t *testing.T) {
	testShellSignsNothingOutAndSetsNoPass(t, true, sidecar.ErrDaemonMethodPersonOnly.Error(), "bash", "claude")
}

func TestAShellSignsNothingOutAndSetsNoPassUnasked(t *testing.T) {
	testShellSignsNothingOutAndSetsNoPass(t, false, "confirmation", "bash")
}

func testShellSignsNothingOutAndSetsNoPass(t *testing.T, confirmed bool, want string, starters ...string) {
	t.Helper()
	machine := newTestConnectMachine(t, starters...)
	if err := machine.daemon.AddSidecar(machine.networkId, &sidecar.Sidecar{}); err != nil {
		t.Fatal(err)
	}
	client, err := sidecar.DialDaemon(t.Context(), machine.socketPath, &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, Version: sidecar.Version})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for method, params := range map[string]any{
		urMethodLogout:         nil,
		urMethodKeychainPass:   &urPassChangeParams{NewPass: []byte("an agent's pass")},
		urMethodKeychainRotate: &urPassParams{Pass: []byte("an agent's pass")},
	} {
		if err := client.Call(t.Context(), method, params, confirmed, nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", method, err)
		}
	}
	if hosted := machine.daemon.Sidecars(); len(hosted) != 1 {
		t.Errorf("the daemon hosts %d networks", len(hosted))
	}
	if err := machine.instance.ChangePass(nil, []byte("the person's pass")); err != nil {
		t.Errorf("a pass was set: %v", err)
	}
}

// A computer whose unlock answers each asking with answer, and keeps what it was asked.
type testUrUnlock struct {
	stateLock sync.Mutex
	answer    error
	prompts   []sidecar.PersonUnlockPrompt
}

func (self *testUrUnlock) Unlock(ctx context.Context, prompt *sidecar.PersonUnlockPrompt) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.prompts = append(self.prompts, *prompt)
	return self.answer
}

// The first pass over ur's keys asks for the computer's unlock (owner decision 1178), and one that the person turned
// down sets none. A later change needs the older pass and asks for no unlock.
func TestTheFirstPassNeedsTheComputersUnlock(t *testing.T) {
	machine := newTestConnectMachine(t, "bash")
	unlock := &testUrUnlock{answer: &sidecar.PersonUnlockRefusal{Reason: sidecar.PersonUnlockDeclined}}
	machine.daemon.SetPersonUnlock(unlock)
	set := func(oldPass string, newPass string) (sidecar.PersonUnlockReason, error) {
		t.Helper()
		client, err := sidecar.DialDaemon(t.Context(), machine.socketPath, &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, Version: sidecar.Version})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		reply := &urPassChangeReply{}
		err = client.Call(t.Context(), urMethodKeychainPass, &urPassChangeParams{OldPass: []byte(oldPass), NewPass: []byte(newPass)}, true, reply)
		return reply.Refused, err
	}
	asked := func(want int) {
		t.Helper()
		if len(unlock.prompts) != want {
			t.Errorf("asked %d times, want %d: %+v", len(unlock.prompts), want, unlock.prompts)
		}
	}
	if refused, err := set("", "a first pass"); err != nil || refused != sidecar.PersonUnlockDeclined {
		t.Errorf("turned down: %q, %v", refused, err)
	}
	asked(1)
	if there, err := machine.instance.PassSet(); there || err != nil {
		t.Fatalf("a pass stands after a prompt that was turned down: %t, %v", there, err)
	}
	unlock.answer = nil
	if refused, err := set("", "a first pass"); err != nil || refused != "" {
		t.Errorf("unlocked: %q, %v", refused, err)
	}
	asked(2)
	if there, err := machine.instance.PassSet(); !there || err != nil {
		t.Fatalf("no pass stands after the unlock: %t, %v", there, err)
	}
	if _, err := set("", "another pass"); err == nil {
		t.Error("a pass was changed without the older one")
	}
	if refused, err := set("a first pass", "another pass"); err != nil || refused != "" {
		t.Errorf("a change: %q, %v", refused, err)
	}
	asked(2)
}
