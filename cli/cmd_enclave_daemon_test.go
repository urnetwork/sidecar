//go:build linux && ur_enclave

// What the enclave's daemon composes for its role: the filer behind root's control route, and the Harness's server.
package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// NET-1 (QD-2018). An agents' enclave keeps port 22 of its address for ur ssh, as a device's daemon does, so root's control
// route refuses a port map over it: the map would be approved and reach nobody.
func TestUrEnclaveFilerRefusesTheDaemonsOwnPort(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	running := world.host(network, nil)
	world.saveBlock(network, 80)
	world.standing(running, network)
	ctx, cancel := context.WithTimeout(world.ctx, urTestTimeout)
	defer cancel()
	follower := running.ConfigFollower()
	client := follower.Client()
	wire, err := newUrBridgeWire(ctx, &urBridgeWireArgs{
		NetworkId: network.NetworkId(), Sidecar: running, Config: client, Heads: follower.Heads(),
		Rows: follower.Rows(), RepoKeyAt: follower.RepoKeyAt, AclLocal: follower.AclLocal, AclLocalChanged: follower.AclLocalChanged,
		StateDirectory: t.TempDir(), SidecarSettings: sidecar.DefaultSidecarSettings(), Log: sidecar.NewNoopLogger(), EnclaveEgressNone: true,
		EnclaveSsh: connect.NewEgressTcpEndpoint(func(context.Context, connect.BridgePrincipal) (net.Conn, error) {
			return nil, errors.New("no SSH server runs here")
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	// closes the wire where it fails, and with its answer's close
	built, err := newUrEnclaveBridgeNetwork(wire, running, follower, client)
	if err != nil {
		t.Fatal(err)
	}
	defer built.close()
	// past this check nothing here approves a map, which is refused in other words
	own := &sidecar.BridgeMapRequest{FirstPort: uint32(device.BridgeDeviceSshPort)}
	_, err = built.config.Filer.ExposeMap(ctx, &sidecar.BridgeFileOrigin{Act: sidecar.SidecarActConfirmed}, own)
	if !errors.Is(err, sidecar.ErrBridgeFileRefused) || !strings.Contains(err.Error(), "is its daemon's own") {
		t.Errorf("a map on the port ur ssh reaches: %v", err)
	}
}

// A guest's quote, firewall and broker, none of which a Harness asks for anything: the broker holds the first poll until
// the boot ends, and by then the guest has the keys that its SSH binding needs.
type testUrEnclaveGuestHost struct {
	stateLock sync.Mutex
	table     string
	polled    chan struct{}
	pollOnce  sync.Once
}

func (self *testUrEnclaveGuestHost) Quote(ctx context.Context, reportData [64]byte) (*sidecar.EnclaveGuestQuote, error) {
	return &sidecar.EnclaveGuestQuote{Provider: "sev_guest", Evidence: append([]byte("synthetic-quote:"), reportData[:]...)}, nil
}

func (self *testUrEnclaveGuestHost) Apply(ctx context.Context, script string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// the table, past the lines that create and delete it
	self.table = strings.SplitN(script, "\n", 3)[2]
	return nil
}

func (self *testUrEnclaveGuestHost) List(ctx context.Context, family string, table string) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.table == "" {
		return "", sidecar.ErrEnclaveFirewallAbsent
	}
	return self.table, nil
}

func (self *testUrEnclaveGuestHost) Exchange(ctx context.Context, post *protocol.EnclaveVmEvidencePost) (*protocol.EnclaveVmEvidencePoll, error) {
	self.pollOnce.Do(func() { close(self.polled) })
	<-ctx.Done()
	return nil, ctx.Err()
}

// The SSH binding of an agents' enclave of running's network, running its first incarnation, over a guest that a broker
// booted. Both end with the test.
func newTestUrEnclaveBinding(t *testing.T, running *sidecar.Sidecar) *sidecar.EnclaveSshBinding {
	t.Helper()
	formats, guestSettings := sidecar.DefaultEnclaveFormatSettings(), sidecar.DefaultEnclaveGuestSettings()
	identity := running.Identity()
	payloadRoot := sha256.Sum256([]byte("synthetic ur-enclave payload"))
	raw, err := sidecar.NewEnclaveBootstrap(&sidecar.EnclaveBootstrapArgs{
		EnclaveId: sidecar.NewEnclaveId(), Incarnation: 1, NetworkId: identity.NetworkId, Role: protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS,
		ImageVersion: "2026.12.2-test", PayloadRootSha256: payloadRoot[:], BrokerUrl: "https://compute.example", SidecarId: sidecar.NewId(),
	}, formats)
	if err != nil {
		t.Fatal(err)
	}
	bootstrap, err := sidecar.ParseEnclaveBootstrap(raw, formats)
	if err != nil {
		t.Fatal(err)
	}
	launch := t.TempDir()
	for name, content := range map[string][]byte{sidecar.EnclaveLaunchBootstrapFileName: raw, sidecar.EnclaveLaunchVmTokenFileName: []byte("vm-token-synthetic")} {
		if err := os.WriteFile(filepath.Join(launch, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	host := &testUrEnclaveGuestHost{polled: make(chan struct{})}
	guest, err := sidecar.NewEnclaveGuest(&sidecar.EnclaveGuestArgs{
		Settings: guestSettings, Launch: &sidecar.EnclaveLaunchDirectory{Path: launch, Settings: guestSettings}, Quoter: host,
		Broker:   func(*sidecar.EnclaveGuestBrokerTarget, []byte) (sidecar.EnclaveGuestBroker, error) { return host, nil },
		Firewall: sidecar.NewEnclaveHostFirewall(&sidecar.EnclaveHostFirewallArgs{System: host}), TunInterface: "ur-ur",
		Enroll: func(context.Context, *sidecar.SidecarEnrollCredential) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	booted := make(chan error, 1)
	go func() { booted <- guest.Boot(ctx) }()
	select {
	case <-host.polled:
	case err := <-booted:
		cancel()
		t.Fatalf("the boot ended before its first poll: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		<-booted
	})
	binding, err := running.NewEnclaveSshBinding(ctx, guest, &sidecar.EnclaveGuestJoined{
		BootstrapBytes: raw, Bootstrap: bootstrap, SidecarId: identity.SidecarId,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(binding.Close)
	return binding
}

// The enclave's record applies the taints that its hooks spooled while the network was Locked, as the daemon's does
// (TestDaemonRecordsTakeLockedTaints): a record that stops at one seals nothing after it.
func TestUrEnclaveHarnessTakesLockedTaints(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	cluster := sidecartest.NewNet(ctx, nil)
	t.Cleanup(cluster.Close)
	instance, err := cluster.StartInstance("agents enclave", &sidecartest.TestInstanceArgs{Settings: func() *sidecar.SidecarSettings {
		settings := sidecar.DefaultSidecarSettings()
		if err := settings.Harness.ReserveEnclaveProfile(); err != nil {
			t.Error(err)
		}
		return settings
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	running, err := instance.AddSidecarIn(sidecar.NewId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	settings := sidecar.DefaultSidecarSettings()
	container, err := sidecar.NewEnclaveContainer(&sidecar.EnclaveContainerArgs{Settings: settings.Enclave.Container, Role: sidecar.EnclaveContainerRoleAgents})
	if err != nil {
		t.Fatal(err)
	}
	harness, err := buildUrEnclaveHarness(ctx, &urEnclaveBootState{Sidecar: running, Settings: settings}, newTestUrEnclaveBinding(t, running), container,
		func(context.Context) (*sidecar.EnclaveDaemonSponsorSettings, error) {
			return nil, sidecar.ErrEnclaveSettingsUnavailable
		}, func() {})
	if err != nil {
		t.Fatal(err)
	}
	defer harness.Close()

	runId := sidecar.NewId()
	spool, err := running.Spool()
	if err != nil {
		t.Fatal(err)
	}
	// as the hooks' binder spools a web tool's taint
	if err := spool.Append(&sidecar.SpoolRecord{
		Kind: sidecar.SpoolRecordTaint, RunId: runId,
		Bytes: []byte(`{"version":1,"harness":"claude","session_id":"s1","ancestors":[],"reason":"web_tool"}`),
	}); err != nil {
		t.Fatal(err)
	}
	record, err := running.Record()
	if err != nil {
		t.Fatal(err)
	}
	if err := record.DrainSpool(ctx); err != nil {
		t.Errorf("the record's drain stopped: %s", err)
	}
	if runs, err := running.Runs(); err != nil || !runs.TaintRecorded(runId) {
		t.Errorf("the run's taint is not recorded: %v", err)
	}
}
