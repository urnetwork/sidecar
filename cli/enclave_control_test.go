// Root's control route on an enclave (enclave_control.go), over a network's verified config on sidecartest's Net: a map
// onto the agents' container's port asks the network's approvers however the call says it was confirmed, and nothing
// else is taken; and ur in the enclave's image dials that route only where its socket stands.

package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestEnclaveControlTakesOnlyAMapOfTheContainerAndNeverConfirmed(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	member, target := network.ConsentedMember("enclave sponsor")
	running, err := world.instance.AddSidecarIn(network.NetworkId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	network.AdmitSidecar(target, running.Identity(), member, 0)
	world.saveBlock(network, 80)
	world.standing(running, network)
	key, _, err := sidecar.NewGkmFirstGeneration(network.ConfigRepoId(), network.Id("enclave config group"), &sidecar.GkmGenerationArgs{
		Cause: sidecar.GkmCauseRequest, Auth: network.Tip(), Time: network.Clock().Now(), HoldersSha256: make([]byte, sha256.Size),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(running.InstallConfigKeys(testUrForwardKeys{key}))

	directory, err := os.MkdirTemp("", "ec")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	container := netip.MustParseAddr("10.88.0.2")
	args := &urEnclaveControlArgs{
		Instance: "test", NetworkId: network.NetworkId(), Sidecar: running, Bridges: world.bridges, Container: container,
		SocketPath: filepath.Join(directory, "control", "s"), StateDirectory: filepath.Join(directory, "state"),
		Local: sidecar.DefaultSidecarSettings().LocalSettings,
	}
	control, err := startUrEnclaveControl(world.ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	defer control.close()
	client, err := sidecar.DialDaemon(world.ctx, args.SocketPath, &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, Version: sidecar.Version})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	call := func(method string, params any) (*sidecar.DaemonBridgeFilingReply, error) {
		reply := &sidecar.DaemonBridgeFilingReply{}
		// a caller that says a person confirmed it
		err := client.Call(world.ctx, method, params, true, reply)
		return reply, err
	}
	for name, params := range map[string]*sidecar.DaemonBridgeExposeParams{
		"an exit":            {Exit: true},
		"a route":            {Prefixes: []string{"10.88.0.0/30"}},
		"a port of the host": {Port: 8080, Protocol: "tcp"},
		"another target":     {Port: 8080, Protocol: "tcp", Target: "10.88.0.1", TargetPort: 8000},
		"a route's target":   {Prefixes: []string{"10.88.0.0/30"}, Target: container.String()},
	} {
		var refusal *sidecar.DaemonRpcError
		if _, err := call(sidecar.DaemonMethodBridgeExpose, params); !errors.As(err, &refusal) || refusal.Message != errUrEnclaveControlExpose.Error() {
			t.Errorf("%s: %v", name, err)
		}
	}
	for method, params := range map[string]any{
		sidecar.DaemonMethodBridgeForward: &sidecar.DaemonBridgeForwardParams{Target: target.SidecarId.String(), Port: 22, LocalPort: 10022},
		sidecar.DaemonMethodBridgeEgress:  &sidecar.DaemonBridgeEgressParams{Mode: "auto"},
	} {
		var refusal *sidecar.DaemonRpcError
		if _, err := call(method, params); !errors.As(err, &refusal) || refusal.Message != "method not found" {
			t.Errorf("%s: %v", method, err)
		}
	}

	pending, err := call(sidecar.DaemonMethodBridgeExpose, &sidecar.DaemonBridgeExposeParams{Port: 8080, Protocol: "tcp", Target: container.String(), TargetPort: 8000})
	if err != nil || pending.ApprovalPendingId == nil || pending.RuleId != "" {
		t.Fatalf("a map of the container's port: %+v, %v", pending, err)
	}
	ledger, err := running.ApprovalLedger()
	if err != nil {
		t.Fatal(err)
	}
	entry, err := ledger.State(*pending.ApprovalPendingId)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := sidecar.ParseStoredApprovalRequest(entry.Request)
	if err != nil {
		t.Fatal(err)
	}
	if action := stored.Action.Action; sidecar.SidecarActionKind(action.GetKind()) != sidecar.SidecarActionExpose || action.GetTargetPort() != 8000 {
		t.Fatalf("the approver is asked for %+v", action)
	}
}

func TestEnclaveImageDialsRootsRouteOnlyWhereItStands(t *testing.T) {
	directory, err := os.MkdirTemp("", "ei")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	control, container := filepath.Join(directory, "c"), "/run/ur/ur.sock"
	if path := urEnclaveImageSocketPath(control, container); path != container {
		t.Fatalf("with no control socket: %s", path)
	}
	if err := os.WriteFile(control, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if path := urEnclaveImageSocketPath(control, container); path != container {
		t.Fatalf("with a file in its place: %s", path)
	}
	if err := os.Remove(control); err != nil {
		t.Fatal(err)
	}
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", control)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if path := urEnclaveImageSocketPath(control, container); path != control {
		t.Fatalf("with the control socket: %s", path)
	}
}
