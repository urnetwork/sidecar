// The daemon's config followers and the bridges built over them (QD-796), on sidecartest's Net: one instance hosting a
// Sidecar per network, each started with startUrConfigFollower as ur daemon starts it, each network an admission world
// whose log a FakeApi on the Net's cluster serves and whose in-memory config repo stands in for the head reader over
// evs (urDaemonConfigHeads). ur tun comes up over a network's bridge, built per network over that network's follower,
// where it answered "no bridge runs for this network" before, and each bridge compiles its own network's verified state
// from its follower's log and heads; a network whose follower refused its log answers why, and the other networks'
// bridges come up; and a Sidecar takes one follower. Every wait is on a channel or a monitor, bounded by a real-time
// guard only a broken wiring reaches.

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/mcp"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
	"google.golang.org/protobuf/proto"
)

// Networks of admission worlds on one Net, one instance hosting a Sidecar in each that the daemon's composition
// follows, a control daemon hosting them all, and the daemon's bridges over a fake platform with a tun.
type testUrFollowWorld struct {
	t        *testing.T
	ctx      context.Context
	net      *sidecartest.Net
	instance *sidecartest.TestInstance
	networks []*sidecartest.AdmissionNet
	system   *testTunSystem
	bridges  *urBridgeDaemon
	// set where the world composes as ur daemon does in full: the bridges each hosted Sidecar's follower's standing
	// builds its network's bridge in (urBridgeDaemon.follow), nil where only ur tun and the commands build one
	following atomic.Pointer[urBridgeDaemon]
	// each build a follower's standing started, as the daemon's barrier hands it
	followBuilt chan testUrFollowBuilt
	// nil where the daemon's devices read each head as it was saved
	headPolicy atomic.Pointer[testUrHeadPolicy]
}

// One build a follower's standing started.
type testUrFollowBuilt struct {
	networkId sidecar.Id
	err       error
}

// A world of networkCount networks, nothing hosted yet: the daemon's head reader hook reads each Sidecar's own
// network's config repo.
func newTestUrFollowWorld(t *testing.T, networkCount int) *testUrFollowWorld {
	return newTestUrFollowWorldWithSettings(t, networkCount, nil)
}

// Like a stock instance, with a new settings object for each device or restart.
func newTestUrFollowWorldWithSettings(t *testing.T, networkCount int, settings func() *sidecar.SidecarSettings) *testUrFollowWorld {
	t.Helper()
	return newTestUrFollowWorldComposed(t, networkCount, settings, false, 5*urTestTimeout)
}

// A world composed as ur daemon composes itself in full: each hosted Sidecar's follower, once it stands, has its
// network's bridge built (cmd_daemon.go's network.start; QD-1478).
func newTestUrFollowWorldFollowing(t *testing.T, networkCount int) *testUrFollowWorld {
	t.Helper()
	return newTestUrFollowWorldComposed(t, networkCount, nil, true, 5*urTestTimeout)
}

// Like newTestUrFollowWorldWithSettings, with the world's context ending at timeout rather than 5*urTestTimeout.
func newTestUrFollowWorldWithTimeout(t *testing.T, networkCount int, settings func() *sidecar.SidecarSettings, timeout time.Duration) *testUrFollowWorld {
	t.Helper()
	return newTestUrFollowWorldComposed(t, networkCount, settings, false, timeout)
}

// A world of networkCount networks, each hosted Sidecar's follower building its network's bridge as it stands where
// following says, under a context that ends at timeout. Each network answers Pro's tier (testUrHostedTier): its
// devices learn their tier at each generation on every host (QD-1887), and the Net's engines they stand on are a
// hosted store, which only Pro and Team networks have; a test that means Community sets it before its first device.
func newTestUrFollowWorldComposed(t *testing.T, networkCount int, settings func() *sidecar.SidecarSettings, following bool, timeout time.Duration) *testUrFollowWorld {
	t.Helper()
	return newTestUrFollowWorldOn(t, nil, networkCount, settings, following, timeout)
}

// The same on a Net of netSettings, nil for the defaults.
func newTestUrFollowWorldOn(t *testing.T, netSettings *sidecartest.NetSettings, networkCount int, settings func() *sidecar.SidecarSettings, following bool, timeout time.Duration) *testUrFollowWorld {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	t.Cleanup(cancel)
	net := sidecartest.NewNet(ctx, netSettings)
	t.Cleanup(net.Close)
	world := &testUrFollowWorld{t: t, ctx: ctx, net: net, system: newTestTunSystem(), followBuilt: make(chan testUrFollowBuilt, 16)}
	tier, err := net.AdmissionTier()
	if err != nil {
		t.Fatal(err)
	}
	api, err := net.Api()
	if err != nil {
		t.Fatal(err)
	}
	// The enrolled host and the other devices post to the same network sequencer.
	tier.NewApi = func(sidecar.Clock, sidecar.BlobCluster) sidecartest.AdmissionApi {
		return sidecartest.FakeApiAdmission(api)
	}
	tier.AclCompile = sidecartest.AclAdmissionCompile
	tier.AclSpendCheck = sidecar.NewSpendCheck(nil)
	for range networkCount {
		network := sidecartest.NewAdmissionNet(t, tier)
		t.Cleanup(network.Close)
		world.networks = append(world.networks, network)
		testUrHostedTier(world, network.NetworkId())
	}
	previousHeads := urDaemonConfigHeads
	t.Cleanup(func() { urDaemonConfigHeads = previousHeads })
	urDaemonConfigHeads = func(running *sidecar.Sidecar) sidecar.ConfigHeadReader {
		return &testUrConfigHeads{world: world, running: running}
	}
	previousPlatform := urTunPlatform
	t.Cleanup(func() { urTunPlatform = previousPlatform })
	urTunPlatform = func(settings *urTunSettings, log sidecar.Logger) urTunSystem { return world.system }

	world.instance, err = net.StartInstance("daemon", &sidecartest.TestInstanceArgs{
		Settings: settings,
		Start: func(running *sidecar.Sidecar) error {
			follower := startUrConfigFollower(running, sidecar.NewNoopLogger())
			if follower == nil {
				return errors.New("no follower started")
			}
			if bridges := world.following.Load(); bridges != nil {
				bridges.follow(running, follower)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(world.instance.Close)
	world.bridges = newUrBridgeDaemon(ctx, &urBridgeDaemonArgs{
		Instance: "test",
		System:   world.system,
		Settings: testUrTunSettings(),
		Build: newUrBridgeBuild(&urBridgeBuildArgs{
			StateDirectory: t.TempDir(),
			Settings:       sidecar.DefaultSidecarSettings(),
			Log:            sidecar.NewNoopLogger(),
		}),
		OnFollowBuilt: func(networkId sidecar.Id, err error) {
			// never blocking, so no wait of the daemon's close's outlives a test that read none
			select {
			case world.followBuilt <- testUrFollowBuilt{networkId: networkId, err: err}:
			default:
			}
		},
	})
	t.Cleanup(world.bridges.close)
	if following {
		world.following.Store(world.bridges)
	}
	return world
}

// Waits for the build a follower's standing starts for network, failing the test on its error.
func (self *testUrFollowWorld) awaitFollowBuilt(network *sidecartest.AdmissionNet) *urBridgeNetwork {
	self.t.Helper()
	guard := time.After(urTestTimeout)
	for {
		select {
		case built := <-self.followBuilt:
			if built.networkId != network.NetworkId() {
				continue
			}
			if built.err != nil {
				self.t.Fatalf("network %s's bridge as its follower stood: %v", built.networkId, built.err)
			}
			held := self.heldBridges()[built.networkId]
			if held == nil {
				self.t.Fatalf("network %s's bridge was built and is not held", built.networkId)
			}
			return held
		case <-guard:
			self.t.Fatalf("no bridge was built as network %s's follower stood", network.NetworkId())
			return nil
		}
	}
}

// A Sidecar enrolled in network on the instance, anchored as anchor says, and admitted there by its owner's device.
func (self *testUrFollowWorld) host(network *sidecartest.AdmissionNet, anchor *sidecar.SidecarEnrollAnchor) *sidecar.Sidecar {
	self.t.Helper()
	running, err := self.instance.AddSidecarIn(network.NetworkId(), anchor)
	if err != nil {
		self.t.Fatal(err)
	}
	network.AdmitSidecar(network.Owner(), running.Identity(), network.Owner().MemberId, 0)
	return running
}

// Waits for running's follower to stand at network's tip.
func (self *testUrFollowWorld) standing(running *sidecar.Sidecar, network *sidecartest.AdmissionNet) {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(self.ctx, urTestTimeout)
	defer cancel()
	client, err := running.ConfigFollower().WaitStanding(ctx)
	if err != nil {
		self.t.Fatalf("network %s: %v", network.NetworkId(), err)
	}
	if _, err := client.WaitFor(ctx, network.Tip().GetVersion()); err != nil {
		self.t.Fatalf("network %s at %d: %v", network.NetworkId(), network.Tip().GetVersion(), err)
	}
}

type testUrForwardKeys struct{ key *sidecar.EvsRepoKey }

func (self testUrForwardKeys) CurrentConfigKey(context.Context) (*sidecar.EvsRepoKey, error) {
	return self.key, nil
}

func (self testUrForwardKeys) ConfigKeyAt(generation uint64) *sidecar.EvsRepoKey {
	if self.key.Generation() == generation {
		return self.key
	}
	return nil
}

// The native bridge files the regular member's request and checks its signed activation on the local log before
// returning the route. The first call binds no listener until the member's other device approves.
func TestUrDaemonFollowsVerifiedForwardApproval(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	member, target := network.ConsentedMember("forward member")
	running, err := world.instance.AddSidecarIn(network.NetworkId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	network.AdmitSidecar(target, running.Identity(), member, 0)
	requester := running.Identity().SidecarId
	world.saveBlock(network, 80)
	network.SaveAclPolicy([]byte(`{"requests":[{"src":["autogroup:member"],"dst":["autogroup:self"],"allow":["dial"]}]}`), nil)
	world.standing(running, network)
	now := network.Clock().Now()
	world.saveSealedAddress(running, network, target, 0x6450010e)
	control, err := newUrDaemonBridges(world.bridges, func(*sidecar.DaemonLocalListenArgs) (*sidecar.DaemonLocalListener, error) {
		t.Fatal("a pending forward attempted to bind a listener")
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	origin := &sidecar.BridgeFileOrigin{Act: sidecar.SidecarActConfirmed}
	pending, err := control.Forward(world.ctx, network.NetworkId(), running, origin, &sidecar.DaemonBridgeForwardParams{
		Target: target.SidecarId.String(), Protocol: "tcp", Port: 5353, LocalPort: 10053, LifetimeSeconds: 900,
	})
	if err != nil || pending.ApprovalPendingId == nil {
		t.Fatalf("native forward request: %+v, %v", pending, err)
	}
	approvalId := *pending.ApprovalPendingId
	ledger, err := running.ApprovalLedger()
	if err != nil {
		t.Fatal(err)
	}
	entry, err := ledger.State(approvalId)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := sidecar.ParseStoredApprovalRequest(entry.Request)
	if err != nil {
		t.Fatal(err)
	}
	payload := stored.Action.PayloadSha256()
	deadline := stored.Action.Action.GetExpiresMillis()
	requestDigest := stored.Sha256()
	body, err := proto.Marshal(&protocol.ApprovalDecision{
		ApprovalId: approvalId.Bytes(), RequestSha256: requestDigest[:], PayloadSha256: payload[:],
		Decision: uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE), Uses: 1, NotAfterMillis: stored.Request.GetNotAfterMillis(),
		ApproverMemberId: member.Bytes(), Channel: uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE),
		RequesterSidecarId: requester.Bytes(), AuthPin: network.Tip(), Version: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	kind := bridge.SignedType_SIGNED_APPROVAL_DECISION
	origin.Decision = &bridge.Signed{Body: body, SignerId: target.SidecarId.Bytes(), Type: uint32(kind),
		Signature: sidecartest.SigningKeyOf(target.Key).Sign(sidecar.ApprovalPurpose, kind, body)}
	backends := &urBridgeBackends{bridges: world.bridges, networkIdBackends: map[sidecar.Id]*urBridgeBackend{}}
	defer backends.close()
	backend, err := backends.backend(world.ctx, network.NetworkId(), running)
	if err != nil {
		t.Fatal(err)
	}
	request := &sidecar.BridgeForwardRequest{Target: target.SidecarId, Protocol: 6, Port: 5353, LocalPort: 10053, Lifetime: 15 * time.Minute}
	filed, err := backend.Forward(world.ctx, origin, request)
	grantId := sidecar.AclGrantId(approvalId, payload)
	if err != nil || !bytes.Equal(filed.GrantId, grantId[:]) || filed.ApprovalId != approvalId {
		t.Fatalf("native approval receipt: %+v, %v", filed, err)
	}
	route, err := backend.ForwardRoute(world.ctx, request, filed.GrantId)
	if err != nil || !route.Live || route.Address != netip.MustParseAddr("100.80.1.14") || route.ExpiresAt.UnixMilli() != deadline {
		t.Fatalf("native approved route: %+v, %v", route, err)
	}
	acl, err := running.ConfigFollower().Client().State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	from := sidecar.AclSidecarSubject(requester)
	rules := acl.DialRules(from, sidecar.AclSidecarSubject(target.SidecarId), now)
	if len(rules) != 1 || !bytes.Equal(rules[0].GrantId, grantId[:]) || !rules[0].PortsLimited || rules[0].ExpiresMs != deadline {
		t.Fatalf("daemon's verified forward grant: %+v", rules)
	}
	if other := acl.DialRules(from, sidecar.AclSidecarSubject(network.Owner().SidecarId), now); len(other) != 0 {
		t.Fatalf("daemon's grants for a different member's device: %+v", other)
	}
	if _, err := backend.Close(world.ctx, &sidecar.BridgeFileOrigin{Act: sidecar.SidecarActConfirmed}, filed.GrantId, false); err != nil {
		t.Fatal(err)
	}
	network.Sync()
	world.standing(running, network)
	if withdrawn, err := backend.ForwardRoute(world.ctx, request, filed.GrantId); err != nil || withdrawn.Live {
		t.Fatalf("native withdrawn route: %+v, %v", withdrawn, err)
	}
}

// ur tun ip <ip> on the bridge ur daemon builds: the person's command claims the address through the network's own filer,
// so it stands in the log; the same call with no confirmation is refused, and so is a second address.
func TestUrTunIpClaimsAnAddressInTheLog(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	running := world.host(network, nil)
	world.saveBlock(network, 80)
	key, _, err := sidecar.NewGkmFirstGeneration(network.ConfigRepoId(), network.Id("tun ip config group"), &sidecar.GkmGenerationArgs{
		Cause: sidecar.GkmCauseRequest, Auth: network.Tip(), Time: network.Clock().Now(), HoldersSha256: make([]byte, sha256.Size),
	})
	if err != nil {
		t.Fatal(err)
	}
	world.standing(running, network)
	// after the follower's own, which it installs before it stands and which has no key to seal with here
	t.Cleanup(running.InstallConfigKeys(testUrForwardKeys{key}))
	daemon := world.daemon(running)

	client, err := sidecar.DialDaemon(world.ctx, daemon.socketPath, &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, Version: sidecar.Version})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Call(world.ctx, urMethodTunIp, &urTunParams{Address: "100.80.3.7"}, false, &urTunIpReply{}); err == nil || !strings.Contains(err.Error(), errUrTunIpPerson.Error()) {
		t.Fatalf("a claim nobody confirmed: %v", err)
	}
	ur := func(address string) (string, string, int) {
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		code := cli.main(world.ctx, []string{"ur", "tun", "ip", address})
		return stdout.String(), stderr.String(), code
	}
	if stdout, stderr, code := ur("100.80.3.7"); code != urExitOk || !strings.Contains(stdout, "claimed    100.80.3.7") {
		t.Fatalf("ur tun ip 100.80.3.7: %d %s%s", code, stdout, stderr)
	}
	network.Sync()
	world.standing(running, network)
	if stdout, stderr, code := ur("100.80.3.8"); code == urExitOk {
		t.Fatalf("a second address: %s%s", stdout, stderr)
	}
}

// A member's only device may take its harness's own prompt, or a yes on ur's terminal, for the person's (§16.6's
// harness_ok). The daemon's bridge build has to give the network's gate those prompts: without them the gate files the
// same request and nobody could ever answer it.
func TestUrDaemonGateAsksTheHarnessPrompts(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	member := network.AdmitMember(network.Owner(), "solo member", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	running, err := world.instance.AddSidecarIn(network.NetworkId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	network.AdmitSidecar(network.Owner(), running.Identity(), member, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))
	world.saveBlock(network, 80)
	network.SaveAclPolicy([]byte(`{"requests":[{"src":["autogroup:member"],"dst":["autogroup:member"],"allow":["dial"],"approver":["autogroup:self"]}]}`), nil)
	world.standing(running, network)
	world.saveSealedAddress(running, network, network.Owner(), 0x6450010e)
	settings := sidecar.DefaultSidecarSettings()
	bridges := newUrBridgeDaemon(world.ctx, &urBridgeDaemonArgs{
		Instance: "test",
		System:   world.system,
		Settings: testUrTunSettings(),
		Build: newUrBridgeBuild(&urBridgeBuildArgs{
			StateDirectory: t.TempDir(),
			Settings:       settings,
			Log:            sidecar.NewNoopLogger(),
			// on the network's clock, as ur daemon gives its store and its Sidecars one
			Harness: mcp.NewHarnessEvidenceStore(settings.Ingest, network.Clock()),
		}),
	})
	defer bridges.close()
	control, err := newUrDaemonBridges(bridges, func(*sidecar.DaemonLocalListenArgs) (*sidecar.DaemonLocalListener, error) {
		t.Fatal("a pending forward attempted to bind a listener")
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	// the network has no vault, so the confirmation's own entry waits in the spool: the gate asked for it, and takes none
	confirmed := sha256.Sum256([]byte("the command as she typed it"))
	pending, err := control.Forward(mcp.WithHarnessTtyConfirmation(world.ctx, confirmed[:]), network.NetworkId(), running,
		&sidecar.BridgeFileOrigin{Act: sidecar.SidecarActConfirmed}, &sidecar.DaemonBridgeForwardParams{
			Target: network.Owner().SidecarId.String(), Protocol: "tcp", Port: 5353, LocalPort: 10053, LifetimeSeconds: 900,
		})
	if err != nil || pending.ApprovalPendingId == nil {
		t.Fatalf("native forward request: %+v, %v", pending, err)
	}
	spool, err := running.Spool()
	if err != nil {
		t.Fatal(err)
	}
	asked := 0
	if err := spool.Drain(world.ctx, func(id sidecar.SpoolRecordId, record *sidecar.SpoolRecord) error {
		// a draft waits as its prefix and then JSON, whose body is the entry's
		_, encoded, found := bytes.Cut(record.Bytes, []byte("{"))
		if !found {
			return nil
		}
		var draft struct {
			Body []byte `json:"body"`
		}
		if err := json.Unmarshal(append([]byte("{"), encoded...), &draft); err != nil {
			return err
		}
		if bytes.Contains(draft.Body, confirmed[:]) {
			asked++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if asked != 1 {
		t.Fatalf("the network's gate asked %d times for what the person confirmed at the terminal", asked)
	}
}

// A control daemon hosting each Sidecar under its network, serving the tun's methods over the world's bridges.
func (self *testUrFollowWorld) daemon(sidecars ...*sidecar.Sidecar) *testUrDaemon {
	self.t.Helper()
	return startTestUrDaemon(self.t, shortTestDirectory(self.t), func(daemon *sidecar.Daemon) {
		for _, running := range sidecars {
			if err := daemon.AddSidecar(*running.NetworkId(), running); err != nil {
				self.t.Fatal(err)
			}
		}
		shown := &urTunShown{bridges: self.bridges, networkName: func(sidecar.Id) string { return "plum-home" }}
		for _, method := range append(urTunDaemonMethods(self.bridges), shown.method()) {
			if err := daemon.RegisterMethod(method); err != nil {
				self.t.Fatal(err)
			}
		}
	})
}

// Saves a config head holding a block of 100.<second>.0.0/16, signed by the network's owner, and lands its base, in
// place of the block the bootstrap drew; where it drew this very block, signed alike, the head holds it already.
func (self *testUrFollowWorld) saveBlock(network *sidecartest.AdmissionNet, second byte) {
	self.t.Helper()
	signed := network.Sign(network.Owner(), bridge.SignedType_SIGNED_BRIDGE_BLOCK, &bridge.BridgeBlock{
		Ipv4Prefix: &bridge.BridgeIpv4Prefix{Address: 100<<24 | uint32(second)<<16, Length: 16},
	})
	network.SaveHeadIfAny(func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		return head.WithFile(sidecar.ConfigHeadBridgeBlockPath, signed)
	})
}

// Lands target's own bridge address, sealed to a first config key that running holds, so a request to dial the target
// finds where it is without gkm.
func (self *testUrFollowWorld) saveSealedAddress(running *sidecar.Sidecar, network *sidecartest.AdmissionNet, target *sidecartest.AdmissionDevice, ipv4 uint32) {
	self.t.Helper()
	key, _, err := sidecar.NewGkmFirstGeneration(network.ConfigRepoId(), network.Id("forward config group"), &sidecar.GkmGenerationArgs{
		Cause: sidecar.GkmCauseRequest, Auth: network.Tip(), Time: network.Clock().Now(), HoldersSha256: make([]byte, sha256.Size),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(running.InstallConfigKeys(testUrForwardKeys{key}))
	header := network.Header()
	kind := bridge.SignedType_SIGNED_BRIDGE_ADDRESS
	sealed, err := sidecar.SealConfigBody(key, sidecar.NewConfigSealContext(kind, header), &bridge.BridgeAddressBody{Ipv4: ipv4}, nil)
	if err != nil {
		self.t.Fatal(err)
	}
	network.MustLand(network.Sign(target, kind, &bridge.BridgeAddress{Header: header, SidecarId: target.SidecarId.Bytes(), SealedBody: sealed}))
	self.standing(running, network)
}

// Waits until built's device role enforces a verified state.
func (self *testUrFollowWorld) awaitEnforcing(built *urBridgeNetwork) {
	self.t.Helper()
	changed := make(chan struct{}, 1)
	remove := built.bridge.AddChangeCallback(func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	})
	defer remove()
	guard := time.After(urTestTimeout)
	for {
		switch built.bridge.Decision().State {
		case device.PostureEnforcingDocument, device.PostureEnforcingNoDocument:
			return
		}
		select {
		case <-changed:
		case <-guard:
			self.t.Fatalf("network %s's bridge is %s", built.networkId, built.bridge.Status().State)
		}
	}
}

// The bridges the daemon holds, by network.
func (self *testUrFollowWorld) heldBridges() map[sidecar.Id]*urBridgeNetwork {
	self.bridges.stateLock.Lock()
	defer self.bridges.stateLock.Unlock()
	held := map[sidecar.Id]*urBridgeNetwork{}
	for networkId, network := range self.bridges.networks {
		held[networkId] = network
	}
	return held
}

// The head reader the daemon's hook gives running: its own network's config repo.
type testUrConfigHeads struct {
	world   *testUrFollowWorld
	running *sidecar.Sidecar
}

// A policy that the daemon's devices alone read, in every head after a config version.
type testUrHeadPolicy struct {
	after  uint64
	source []byte
}

func (self *testUrConfigHeads) ReadConfigHead(ctx context.Context, version uint64, configHeadSha256 []byte) (*sidecar.ConfigHead, error) {
	networkId := self.running.NetworkId()
	if networkId == nil {
		return nil, sidecar.ErrConfigHeadUnavailable
	}
	for _, network := range self.world.networks {
		if network.NetworkId() == *networkId {
			head, err := network.Heads().ReadConfigHead(ctx, version, configHeadSha256)
			if policy := self.world.headPolicy.Load(); err == nil && policy != nil && policy.after < version {
				return head.WithFile(sidecar.ConfigHeadPolicyPath, policy.source)
			}
			return head, err
		}
	}
	return nil, sidecar.ErrConfigHeadUnavailable
}

// The normal CLI bridge builder serves the authenticated config-backed methods after the follower is standing.
func TestBridgeStatusReadsItsStandingFollower(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	running := world.host(network, nil)
	world.saveBlock(network, 80)
	world.standing(running, network)
	control, err := newUrDaemonBridges(world.bridges, sidecar.DaemonLocalListen)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	networkId := network.NetworkId()
	if _, err := control.Status(world.ctx, networkId, running); err != nil {
		t.Fatal(err)
	}
	world.awaitEnforcing(world.heldBridges()[networkId])
	status, err := control.Status(world.ctx, networkId, running)
	if err != nil || status.List == nil || status.List.NetworkId != networkId {
		t.Fatalf("standing network's bridge status: %+v, %v", status, err)
	}
}

// ur tun brings the tun up over a network's bridge, built over that network's own follower, where it answered "no
// bridge runs for this network" before: each network's bridge, built when ur tun ip first asks for it, compiles its own
// network's verified state, the block its config head holds, from its own follower's log, rows and heads, and ur tun
// carries the first network's.
func TestTunBringsUpABridgeOverEachNetworksFollower(t *testing.T) {
	world := newTestUrFollowWorld(t, 2)
	blocks := []string{"100.80.0.0/16", "100.81.0.0/16"}
	sidecars := []*sidecar.Sidecar{}
	for i, network := range world.networks {
		running := world.host(network, nil)
		world.saveBlock(network, byte(80+i))
		world.standing(running, network)
		sidecars = append(sidecars, running)
	}
	daemon := world.daemon(sidecars...)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	for i, network := range world.networks {
		networkId := network.NetworkId()
		if code := cli.main(world.ctx, []string{"ur", "tun", "ip", "--network=" + networkId.String()}); code != urExitOk {
			t.Fatalf("ur tun ip for network %d exited %d: %s", i, code, stderr.String())
		}
		built := world.heldBridges()[networkId]
		if built == nil {
			t.Fatalf("no bridge was built for network %d", i)
		}
		world.awaitEnforcing(built)
		stdout.Reset()
		if code := cli.main(world.ctx, []string{"ur", "tun", "ip", "--network=" + networkId.String()}); code != urExitOk ||
			!strings.Contains(stdout.String(), "block      "+blocks[i]) {
			t.Fatalf("ur tun ip for network %d exited %d:\n%s%s", i, code, stdout.String(), stderr.String())
		}
	}
	held := world.heldBridges()
	first, second := world.networks[0].NetworkId(), world.networks[1].NetworkId()
	if len(held) != 2 || held[first].bridge == held[second].bridge {
		t.Fatalf("the daemon holds %d bridges", len(held))
	}

	stdout.Reset()
	if code := cli.main(world.ctx, []string{"ur", "tun", "--network=" + first.String()}); code != urExitOk {
		t.Fatalf("ur tun exited %d: %s", code, stderr.String())
	}
	if printed := stdout.String(); !strings.Contains(printed, "ur-test carries network "+first.String()+" (enforcing") ||
		!strings.Contains(printed, "block      "+blocks[0]) {
		t.Fatalf("ur tun printed:\n%s", printed)
	}
	if status := world.bridges.tunStatus(); status == nil || status.NetworkId != first {
		t.Fatalf("the tun is %+v", status)
	}
	target := &urDaemonNetwork{bridges: world.bridges}
	if !target.carriesOverBridge() {
		t.Error("ur tun is up and does not keep the daemon busy")
	}
	if code := cli.main(world.ctx, []string{"ur", "tun", "down"}); code != urExitOk {
		t.Fatalf("ur tun down exited %d: %s", code, stderr.String())
	}
	if target.carriesOverBridge() {
		t.Error("ur tun is down and still keeps the daemon busy")
	}
	for i, running := range sidecars {
		if running.ConfigFollower().Client() == nil || !running.Admitted() {
			t.Fatalf("network %d stopped following under its bridge", i)
		}
	}
}

// QD-1478: a daemon composed in full builds each followed network's bridge once its follower stands, with no ur tun
// asked: the bridge is held, its component on the network's Sidecar, and its device role enforces the network's
// verified state, while no tun opened; a network whose follower refused its log gets none, and ur tun ip then takes
// the bridge built rather than building another.
func TestDaemonBuildsAFollowedNetworksBridgeWithoutTun(t *testing.T) {
	world := newTestUrFollowWorldFollowing(t, 2)
	good, refused := world.networks[0], world.networks[1]
	running := world.host(good, nil)
	other := sha256.Sum256([]byte("a genesis no network here signed"))
	world.host(refused, &sidecar.SidecarEnrollAnchor{GenesisSha256: other[:]})
	built := world.awaitFollowBuilt(good)
	world.awaitEnforcing(built)
	if !built.bridge.Status().Block.IsValid() {
		t.Error("the followed network's bridge holds no block")
	}
	if remove, err := running.AddComponent(&testUrNamedComponent{name: "bridge"}); err == nil {
		remove()
		t.Error("the network's Sidecar holds no bridge component")
	}
	world.system.stateLock.Lock()
	opened := len(world.system.opened)
	world.system.stateLock.Unlock()
	if opened != 0 || world.bridges.tunStatus() != nil {
		t.Errorf("a tun opened for a bridge nobody asked ur tun for: %d", opened)
	}
	// such a bridge carries nothing, so the daemon idles out and its keychain locks as ever (§5.8, §5.9)
	if running.Busy() || (&urDaemonNetwork{bridges: world.bridges}).carriesOverBridge() {
		t.Error("a bridge nobody asked for keeps the daemon busy")
	}
	if held := world.heldBridges(); len(held) != 1 || held[refused.NetworkId()] != nil {
		t.Errorf("the daemon holds %d bridges, the refused network's among them: %t", len(held), held[refused.NetworkId()] != nil)
	}
	again, err := world.bridges.bridgeNetwork(good.NetworkId(), running)
	if err != nil || again != built {
		t.Fatalf("ur tun ip's bridge: %v, the one built %t", err, again == built)
	}
}

// The posture of a store a device holds is that store's alone, so a device that leaves its island's log for its network's
// own store is not held to the island's chain. Hosted's is one, whichever genesis is served, and so is a log's that no
// store names.
func TestUrBridgePostureDirectoryIsOnePerStore(t *testing.T) {
	networkId := sidecar.NewId()
	island, network := sha256.Sum256([]byte("the island's genesis")), sha256.Sum256([]byte("the store's genesis"))
	stores := []sidecar.StorageStoreRef{
		{Mode: sidecar.StorageModeNetwork, GenesisSha256: network[:]}, {Mode: sidecar.StorageModeIsland, GenesisSha256: island[:]},
	}
	base := filepath.Join("state", "bridge", networkId.String())
	for _, each := range []struct {
		name    string
		genesis []byte
		stores  []sidecar.StorageStoreRef
		want    string
	}{
		{"the store it joined", network[:], stores, fmt.Sprintf("%s-network-%x", base, network[:8])},
		{"the island it left", island[:], stores, fmt.Sprintf("%s-island-%x", base, island[:8])},
		{"hosted", network[:], []sidecar.StorageStoreRef{{Mode: sidecar.StorageModeHosted, GenesisSha256: network[:]}}, base},
		{"another chain than any store's", island[:], stores[:1], base},
		{"a store whose genesis is not read yet", network[:], []sidecar.StorageStoreRef{{Mode: sidecar.StorageModeNetwork}}, base},
		{"no log yet", nil, []sidecar.StorageStoreRef{{Mode: sidecar.StorageModeNetwork}}, base},
	} {
		if got := urBridgePostureDirectory("state", networkId, each.genesis, each.stores...); got != each.want {
			t.Errorf("%s: %s, not %s", each.name, got, each.want)
		}
	}
}

// A device that joins its network's own store follows it with another follower, the first one closed with its clients
// (NET-1 on a NAS's store). The bridge built over the first is then retired with its component, its tun and its filer,
// and the network's next one is built over the follower that stands now, the tun up again over it.
func TestDaemonRebuildsABridgeWhoseFollowerWasReplaced(t *testing.T) {
	world := newTestUrFollowWorldFollowing(t, 1)
	network := world.networks[0]
	networkId := network.NetworkId()
	running := world.host(network, nil)
	world.saveBlock(network, 80)
	first := world.awaitFollowBuilt(network)
	world.awaitEnforcing(first)
	if _, err := world.bridges.tunUp(networkId, running, nil); err != nil {
		t.Fatal(err)
	}
	previous := running.ConfigFollower()
	args := urConfigFollowerArgs(running, sidecar.NewNoopLogger(), func(follower *sidecar.SidecarConfigFollower) { world.bridges.follow(running, follower) })
	previous.Close()
	start, err := args.PrepareStoreJoin()
	if err != nil {
		t.Fatal(err)
	}
	// between the two the network has no bridge to file or to route with, and says so
	if _, err := world.bridges.bridgeNetwork(networkId, running); !errors.Is(err, errUrBridgeUnwired) || world.bridges.tunStatus() != nil {
		t.Fatalf("a bridge without a follower: %v, its tun %+v", err, world.bridges.tunStatus())
	}
	func() {
		world.system.stateLock.Lock()
		defer world.system.stateLock.Unlock()
		// the first device closed with its tun
		world.system.iface = newTestTunInterface()
	}()
	if err := start(); err != nil {
		t.Fatal(err)
	}
	second := world.awaitFollowBuilt(network)
	if second == first || first.followed() || !second.followed() {
		t.Fatal("the bridge still follows the closed follower")
	}
	world.awaitEnforcing(second)
	if status := world.bridges.tunStatus(); status == nil || status.NetworkId != networkId {
		t.Fatalf("the tun over the new bridge is %+v", status)
	}
	if held, err := world.bridges.bridgeNetwork(networkId, running); err != nil || held != second {
		t.Fatalf("the bridge held: %v, the new one %t", err, held == second)
	}
}

// The network's follower replaced as TestDaemonRebuildsABridgeWhoseFollowerWasReplaced has it, the device over the next
// bridge refused with refusal: what the tun waits for while it is owed again.
func (self *testUrFollowWorld) refuseTheReturningTun(refusal error) *testTunInterface {
	self.t.Helper()
	network := self.networks[0]
	running := self.host(network, nil)
	self.saveBlock(network, 80)
	self.awaitEnforcing(self.awaitFollowBuilt(network))
	if _, err := self.bridges.tunUp(network.NetworkId(), running, nil); err != nil {
		self.t.Fatal(err)
	}
	args := urConfigFollowerArgs(running, sidecar.NewNoopLogger(), func(follower *sidecar.SidecarConfigFollower) { self.bridges.follow(running, follower) })
	running.ConfigFollower().Close()
	start, err := args.PrepareStoreJoin()
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := self.bridges.bridgeNetwork(network.NetworkId(), running); !errors.Is(err, errUrBridgeUnwired) {
		self.t.Fatalf("a bridge without a follower: %v", err)
	}
	next := newTestTunInterface()
	self.system.answer(next, refusal)
	if err := start(); err != nil {
		self.t.Fatal(err)
	}
	self.awaitFollowBuilt(network)
	if self.bridges.tunStatus() != nil || !self.bridges.holdsTun() {
		self.t.Fatalf("a tun whose device was refused is %+v, and owed: %t", self.bridges.tunStatus(), self.bridges.holdsTun())
	}
	return next
}

// A computer under ur tun whose device or resolver is away for the moment its bridge is built again comes back onto the
// network by itself once it answers: nobody was told that it left.
func TestDaemonTriesAgainATunThatDidNotComeBack(t *testing.T) {
	world := newTestUrFollowWorldFollowing(t, 1)
	world.bridges.settings.SyncRetryInterval = 10 * time.Millisecond
	next := world.refuseTheReturningTun(errors.New("a device that is busy"))
	world.system.answer(next, nil)
	waitTunEvents(t, next.events, "the tun over the new bridge", func() bool {
		// the event is a start's, which holds this lock until its tun is held
		world.bridges.operationLock.Lock()
		defer world.bridges.operationLock.Unlock()
		return world.bridges.tunStatus() != nil
	})
	if status := world.bridges.tunStatus(); status.NetworkId != world.networks[0].NetworkId() {
		t.Fatalf("the tun over the new bridge is %+v", status)
	}
	if !world.bridges.tunDown() || world.bridges.holdsTun() {
		t.Fatal("ur tun down leaves a tun that came back owed")
	}
}

// ur tun down while the tun waits to come back is the person's word: nothing brings it up after, and the wait ends.
func TestDaemonBringsNoTunBackAfterTunDown(t *testing.T) {
	world := newTestUrFollowWorldFollowing(t, 1)
	world.bridges.settings.SyncRetryInterval = 10 * time.Millisecond
	next := world.refuseTheReturningTun(errors.New("a device that is busy"))
	if !world.bridges.tunDown() {
		t.Error("ur tun down says that no tun was up, of one that was to come back")
	}
	world.system.answer(next, nil)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		world.bridges.followers.Wait()
	}()
	select {
	case <-ended:
	case <-time.After(urTestTimeout):
		t.Fatal("the daemon still tries a tun the person took down")
	}
	if world.bridges.tunStatus() != nil || world.bridges.holdsTun() {
		t.Fatalf("a tun the person took down is %+v", world.bridges.tunStatus())
	}
}

// An app's bridge that took the network's block over while the daemon's was built again keeps it: the tun yields, and is
// not tried until the person asks for it (§17.11's yield).
func TestDaemonLeavesAReturningTunToTheAppsBridge(t *testing.T) {
	networkId := sidecar.NewId()
	system := newTestTunSystem()
	system.holder = "tun7"
	bridges, _ := newTestUrBridgeDaemon(t, system, networkId, true)
	bridges.owedTun = &networkId
	if err := bridges.returnOwedTun(networkId, nil); err != nil || bridges.holdsTun() || bridges.tunStatus() != nil {
		t.Fatalf("beside an app's bridge: %v, still owed %t, the tun %+v", err, bridges.holdsTun(), bridges.tunStatus())
	}
}

// A network whose follower refused its log, an invite's anchor naming another genesis than api serves, has no bridge:
// ur status and ur tun say why, naming the refusal rather than an unwired daemon, and ur tun opens nothing; the other
// network's tun comes up over its own follower (CORE-M6-01).
func TestTunNamesTheRefusalOfANetworksFollower(t *testing.T) {
	world := newTestUrFollowWorld(t, 2)
	good, refused := world.networks[0], world.networks[1]
	goodSidecar := world.host(good, nil)
	other := sha256.Sum256([]byte("a genesis no network here signed"))
	refusedSidecar := world.host(refused, &sidecar.SidecarEnrollAnchor{GenesisSha256: other[:]})
	ctx, cancel := context.WithTimeout(world.ctx, urTestTimeout)
	defer cancel()
	if _, err := refusedSidecar.ConfigFollower().WaitStanding(ctx); !errors.Is(err, sidecar.ErrSidecarConfigRefused) {
		t.Fatalf("a follower shown another genesis: %v", err)
	}
	world.standing(goodSidecar, good)
	daemon := world.daemon(goodSidecar, refusedSidecar)

	// ur status names each network's follower: the position one stands at, and why the other refused
	statusCli, statusOut, _ := newTestUrCli(daemon.socketPath)
	printUrStatus(statusCli, &urStatusReply{Instance: "test", KeyStore: "memory",
		Networks: (&urDaemonNetwork{daemon: daemon.daemon}).networkStatuses()})
	if shown := statusOut.String(); !strings.Contains(shown, "config:   followed, at position") ||
		!strings.Contains(shown, "config:   refused: ") || !strings.Contains(shown, "another genesis") {
		t.Fatalf("ur status printed:\n%s", shown)
	} else if strings.Count(shown, "witness:") != 1 || !strings.Contains(shown, "witness:  none yet: no other device has shown that it holds the same log") {
		// the log that stands is compared, and no other device of this member has seen it. The refused one is not
		t.Errorf("ur status says of the comparison with other devices:\n%s", shown)
	}

	cli, _, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(world.ctx, []string{"ur", "tun", "--network=" + refused.NetworkId().String()}); code == urExitOk {
		t.Fatal("ur tun came up over a refused log")
	}
	if shown := stderr.String(); !strings.Contains(shown, "does not stand") || !strings.Contains(shown, "refused") ||
		strings.Contains(shown, "does not follow its config yet") {
		t.Fatalf("ur tun answered: %s", shown)
	}
	world.system.stateLock.Lock()
	opened := len(world.system.opened)
	world.system.stateLock.Unlock()
	if opened != 0 {
		t.Fatal("a device opened for a refused network")
	}
	stderr.Reset()
	if code := cli.main(world.ctx, []string{"ur", "tun", "--network=" + good.NetworkId().String()}); code != urExitOk {
		t.Fatalf("the other network's ur tun exited %d: %s", code, stderr.String())
	}
}

// The daemon runs one follower a Sidecar: a second start is refused and logged, and the first follows on; and a
// network that runs none gets no bridge, ur tun answering that the daemon does not follow its config.
func TestDaemonRunsOneFollowerASidecar(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	running := world.host(network, nil)
	world.standing(running, network)
	first := running.ConfigFollower()
	if again := startUrConfigFollower(running, sidecar.NewNoopLogger()); again != nil {
		t.Fatal("a second follower started on one Sidecar")
	}
	if running.ConfigFollower() != first || first.Client() == nil {
		t.Fatal("the first follower stopped")
	}
	first.Close()
	if _, err := world.bridges.bridgeNetwork(network.NetworkId(), running); !errors.Is(err, errUrBridgeUnwired) {
		t.Fatalf("a network with no follower: %v", err)
	}
	if len(world.heldBridges()) != 0 {
		t.Fatal("a bridge was built with no follower")
	}
}

// The stock TLS installer attaches to an enrolled daemon's verified follower. The real publish handler then
// evaluates the reserved system name, and removing the component makes that same handler unavailable again.
func TestUrDesktopTlsInstallsTheDaemonPublisher(t *testing.T) {
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	running := world.host(network, nil)
	world.saveBlock(network, 80)
	world.standing(running, network)
	service := &urDesktopTls{
		running: running, follower: running.ConfigFollower(), stateDirectory: t.TempDir(), network: &urDaemonNetwork{},
	}
	if _, err := service.follower.ClientNames(world.ctx); err != nil {
		t.Fatalf("client names from the verified config head: %v", err)
	}
	var publish *sidecar.DaemonMethod
	for _, method := range sidecar.DaemonTlsMethods() {
		if method.Name == sidecar.DaemonMethodTlsPublish {
			publish = method
		}
	}
	if publish == nil {
		t.Fatal("the daemon has no TLS publish handler")
	}
	call := &sidecar.DaemonCall{Sidecar: running, Params: []byte(`{"host":"mta-sts","target":"8080"}`)}
	if _, err := publish.Handler(world.ctx, call); !errors.Is(err, sidecar.ErrTlsComponentAbsent) {
		t.Fatalf("publish before TLS installation: %v", err)
	}
	remove, err := service.install(world.ctx, sidecar.NewNoopLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	if _, err := publish.Handler(world.ctx, call); !errors.Is(err, sidecar.ErrTlsPublishHostTaken) {
		t.Fatalf("reserved publish through installed TLS: %v", err)
	}
	remove()
	if _, err := publish.Handler(world.ctx, call); !errors.Is(err, sidecar.ErrTlsComponentAbsent) {
		t.Fatalf("publish after removing TLS: %v", err)
	}
}
