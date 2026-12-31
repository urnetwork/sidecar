//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A running Sidecar of one of a member's devices, whose record's keeper makes the member's vault, on a network where no
// device of theirs has made one.
type testMemberVaultFiler struct {
	*testConfigClientWorld
	laptop  testConfigDevice
	client  *ConfigClient
	running *Sidecar
	record  *SidecarRecord
	config  *MemberHarnessConfig
	evs     *EvsClient
}

// The device on evs, which is told whose device it serves.
func newTestMemberVaultFiler(t *testing.T, evs *EvsClient) *testMemberVaultFiler {
	t.Helper()
	world := newTestConfigClientWorld(t)
	net := world.net
	_, laptop := net.consentedMember("dana")
	world.publish()
	// a vault is begun only once the log is read to its end
	client := world.client(nil)
	world.caughtUp(client)
	local := newSearchTestSidecar(t, nil)
	local.clock.current = time.UnixMilli(net.timeMs)
	running := local.sidecar
	if _, err := local.instance.createKeychain(net.networkId); err != nil {
		t.Fatal(err)
	}
	running.networkId = &net.networkId
	running.identity = &SidecarIdentity{NetworkId: net.networkId, SidecarId: laptop.sidecarId, ClientId: NewId(), Generation: 1, IdentityPublicKey: laptop.publicKey()}
	evs.args.NetworkId, evs.args.Identity = net.networkId, running.Identity
	running.leg = &sidecarConnectLeg{sidecar: running, components: []SidecarComponent{&EvsComponent{client: evs}}}
	follower := &SidecarConfigFollower{
		sidecar: running, args: &SidecarConfigFollowerArgs{}, client: client, state: NewMonitorValue(SidecarConfigFollowerStanding),
	}
	running.configFollower.Store(follower)
	running.authorities.authority = &ConfigAuthority{client: client}
	running.compute.Store(newSidecarComputeComponents(running, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(sidecarModelsComponentName, newSidecarModels, nil),
	}))
	record, err := running.Record()
	if err != nil {
		t.Fatal(err)
	}
	attach, err := follower.attachRecord(record, client, evs)
	if err != nil {
		t.Fatal(err)
	}
	// between the two, as the follower binds it: the vault's keeper asks the record's binding whose device this is
	if err := record.BindMemberReplica(follower.Client(), evs); err != nil {
		t.Fatal(err)
	}
	remove, err := attach()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remove)
	config, err := running.MemberHarnessConfig()
	if err != nil {
		t.Fatal(err)
	}
	if record.writer.vaultFiler == nil {
		t.Fatal("the record's push loop has nobody to file the vault")
	}
	return &testMemberVaultFiler{testConfigClientWorld: world, laptop: laptop, client: client, running: running, record: record, config: config, evs: evs}
}

// Who files a member's vault through their own Sidecar. The record's push loop asks for one that nobody confirmed, which a
// client with a poster of its own files and a daemon's refuses; a change to the harness config that the person confirmed
// files it on a daemon too, as their own act (UPD-8, DESIGN §16.6).
func TestASidecarFilesItsMembersVaultForWhoAskedForIt(t *testing.T) {
	world := newTestMemberVaultFiler(t, &EvsClient{args: &EvsClientArgs{}})
	evs, record, config := world.evs, world.record, world.config
	asked, stops := []bridge.SignedType{}, errors.New("the filing stops here")
	evs.args.FileStatement = func(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
		asked = append(asked, kind)
		return stops
	}
	if err := record.writer.vaultFiler(t.Context()); !errors.Is(err, stops) || !slices.Equal(asked, []bridge.SignedType{bridge.SignedType_SIGNED_REPO_CREATE}) {
		t.Fatalf("the push loop of a device with a poster files %v: %v", asked, err)
	}
	evs.args.FileStatement = nil
	if err := record.writer.vaultFiler(t.Context()); !errors.Is(err, ErrEvsNoStatementPoster) {
		t.Fatalf("a daemon's push loop files a vault that nobody confirmed: %v", err)
	}
	if err := config.args.FileVault(t.Context()); err == nil || errors.Is(err, ErrEvsNoStatementPoster) {
		t.Fatalf("a change the person confirmed has nobody to file their vault: %v", err)
	}
}
