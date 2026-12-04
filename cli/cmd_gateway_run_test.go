package main

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// GW-M12-08's command (DESIGN-COMPUTE §8.8, Q-GW-6's answer (b)): ur gateway run against a control daemon whose gateway
// methods a test fakes, starting a real child, /bin/sh with a script, whose environment, run token and exit code the
// test reads. The runner's own checks and relay are sidecar's gateway_run_test.go's.

// How long a test waits on the child or the daemon before it fails: a guard, never the proof.
var testUrGatewayRunWait = sidecartest.Scaled(10 * time.Second)

// The child's script: it exits 9 unless its environment holds the runner's base URL and key under every name and
// none it inherited, then waits for a line on stdin and exits 7.
const testUrGatewayRunScript = `[ -n "$UR_GATEWAY_KEY" ] && [ "$OPENAI_API_KEY" = "$UR_GATEWAY_KEY" ] && [ "$UR_API_KEY" = "$UR_GATEWAY_KEY" ] && ` +
	`[ "$OPENAI_BASE_URL" = "$UR_GATEWAY_BASE_URL" ] && [ "$OPENAI_API_BASE" = "$UR_GATEWAY_BASE_URL" ] || exit 9
read line
exit 7`

// ur gateway run starts the harness with the runner's base URL and session key in its environment, in place of the
// inherited ones; asks the daemon for a run token naming that very child, the listener proved first; and exits with the
// harness's own exit code.
func TestGatewayRunStartsTheHarnessAndBindsIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the child is a POSIX shell")
	}
	t.Setenv("OPENAI_API_KEY", "a-parent-key-the-harness-never-sees")
	t.Setenv("UR_GATEWAY_KEY", "another-parent-key")
	directory := shortTestDirectory(t)
	fake := newTestUrGatewayDaemon()
	fake.grants = []*sidecar.GatewayGrant{{GrantId: sidecar.NewId(), Harness: "aider", AgentLabel: "aider"}}
	asked := make(chan *sidecar.GatewayRunTokenParams, 16)
	methods := append(fake.methods(),
		&sidecar.DaemonMethod{Name: sidecar.DaemonMethodGatewayKey, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return &sidecar.GatewayListenerKey{KeyId: "synthetic", Key: "c3ludGhldGlj", Port: fake.port,
				Addresses: sidecar.GatewayLoopbackAddresses(fake.port)}, nil
		}},
		&sidecar.DaemonMethod{Name: sidecar.DaemonMethodGatewayRunToken, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.GatewayRunTokenParams{}
			if err := json.Unmarshal(call.Params, params); err != nil {
				return nil, err
			}
			asked <- params
			return &sidecar.GatewayTokenReply{Token: testUrGatewayToken, ExpiresMillis: time.Now().Add(time.Hour).UnixMilli(), Bound: true}, nil
		}},
	)
	daemon := startTestUrMethodsDaemon(t, directory, &testUrDaemonTarget{}, methods...)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	input, inputWriter := io.Pipe()
	cli.stdin = input
	// the child's read ends at the test's end whatever failed first, so no child outlives the test
	t.Cleanup(func() { inputWriter.Close() })
	proved := []string{}
	proveLock := sync.Mutex{}
	prove, start := urGatewayProve, urGatewayRunStart
	urGatewayProve = func(ctx context.Context, key *sidecar.GatewayListenerKey, address string) error {
		proveLock.Lock()
		defer proveLock.Unlock()
		proved = append(proved, address)
		return nil
	}
	children := make(chan int, 1)
	urGatewayRunStart = func(cli *urCli, command []string, environment []string) (*exec.Cmd, error) {
		child, err := start(cli, command, environment)
		if err == nil {
			children <- child.Process.Pid
		}
		return child, err
	}
	t.Cleanup(func() { urGatewayProve, urGatewayRunStart = prove, start })
	exited := make(chan int, 1)
	go func() {
		exited <- cli.main(context.Background(), []string{"ur", "gateway", "run", "aider", "--", "/bin/sh", "-c", testUrGatewayRunScript})
	}()
	var childPid int
	select {
	case childPid = <-children:
	case code := <-exited:
		t.Fatalf("ur exited %d before the child started: %s", code, stderr.String())
	case <-time.After(testUrGatewayRunWait):
		t.Fatal("the child never started")
	}
	var params *sidecar.GatewayRunTokenParams
	select {
	case params = <-asked:
	case code := <-exited:
		t.Fatalf("ur exited %d before a run token was asked: %s %s", code, stdout.String(), stderr.String())
	case <-time.After(testUrGatewayRunWait):
		t.Fatal("no run token was asked")
	}
	if params.Harness != "aider" || params.Child.Pid != childPid || params.Child.StartMillis == 0 {
		t.Errorf("the run token asked %+v for child %d", params, childPid)
	}
	proveLock.Lock()
	if len(proved) == 0 || proved[0] != sidecar.GatewayLoopbackAddresses(fake.port)[0] {
		t.Errorf("the listener proved on %v", proved)
	}
	proveLock.Unlock()
	inputWriter.Write([]byte("go\n"))
	inputWriter.Close()
	select {
	case code := <-exited:
		if code != 7 {
			t.Errorf("ur exited %d, not the harness's 7: %s", code, stderr.String())
		}
	case <-time.After(testUrGatewayRunWait):
		t.Fatal("ur did not exit with its harness")
	}
	if strings.Contains(stdout.String(), "a-parent-key") {
		t.Error("an inherited key reached the output")
	}
}

// The harness's environment is this one's less every name the runner sets, then the runner's; a variable it does not
// set stays as it was.
func TestGatewayRunEnvironmentReplacesInherited(t *testing.T) {
	environment := urGatewayRunEnvironment([]string{"PATH=/usr/bin", "OPENAI_API_KEY=inherited", "HOME=/home/synthetic"},
		sidecar.GatewayRunEnvironment("http://127.0.0.1:41000/v1", "ur_gwrun_synthetic"))
	values := map[string][]string{}
	for _, entry := range environment {
		name, value, _ := strings.Cut(entry, "=")
		values[name] = append(values[name], value)
	}
	if len(values["OPENAI_API_KEY"]) != 1 || values["OPENAI_API_KEY"][0] != "ur_gwrun_synthetic" {
		t.Errorf("OPENAI_API_KEY: %v", values["OPENAI_API_KEY"])
	}
	if values["PATH"][0] != "/usr/bin" || values["HOME"][0] != "/home/synthetic" {
		t.Errorf("the rest: %v", values)
	}
	if _, ok := os.LookupEnv("UR_GATEWAY_KEY"); ok && values[sidecar.GatewayRunKeyVariable][0] != "ur_gwrun_synthetic" {
		t.Error("the runner's key lost to an inherited one")
	}
}
