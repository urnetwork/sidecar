//go:build !ios_extension && !sidecar_http && !js

// Who may use the room of an import, by the policy of the enclave whose daemon hosts it.
package sidecar

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A statement of anybody's reaches the enclave a moment before the policy compiled from it. An owner who calls the
// import's room then, or whose setup ends then, is judged by that policy, and not refused for the moment between. It
// fails closed where the policy never comes, and a device that is not the person's is not waited for.
func TestProgramImportRoomWaitsForTheHeadsPolicy(t *testing.T) {
	fixture := newTestConnectionServiceWorldOf(t, AuthFeatureComputePolicy|AuthFeatureEnclaves)
	clock := &testReadRuleClock{}
	core := fixture.core
	core.clock = clock
	statement := func(signedType bridge.SignedType, body proto.Message) {
		fixture.net.mustPost(fixture.consented, signedType, body)
		entry := fixture.net.entries[len(fixture.net.entries)-1]
		fixture.apply(fixture.member, entry)
		fixture.apply(fixture.admission, entry)
		clock.now = time.UnixMilli(fixture.member.State().TimeMs())
	}
	admit := func(label string) testConfigDevice {
		incarnation := fixture.net.incarnation(label)
		statement(bridge.SignedType_SIGNED_SIDECAR_ADMIT, fixture.net.enclaveAdmission(incarnation, fixture.consented.memberId, testConfigId(label)))
		return incarnation
	}

	// the fixture's Sidecar becomes the daemon of the import's enclave
	enclave := admit("import")
	core.identity.SidecarId = enclave.sidecarId
	engine := NewAclEngine(enclave.sidecarId, &sidecarConfigFollowerAclStates{client: fixture.member}, nil, nil)
	fixture.replica.follower.aclEngine, fixture.acl.args.Engine = engine, engine
	fixture.compileACL()
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(fetchEnclaveComponentName, func(*Sidecar) (*fetchEnclaveComponent, error) {
			return &fetchEnclaveComponent{installed: &testFetchEnclaveEgress{}}, nil
		}, nil),
	}))
	core.generation = &sidecarGeneration{ctx: t.Context(), leg: &sidecarConnectGeneration{subprotocol: newTestRpcPair(t).add(newTestRpcIdentity(), nil).subprotocol}}
	writes, err := (&ProgramSettings{}).ReserveProgramImport(clock)
	if err != nil {
		t.Fatal(err)
	}
	started := errors.New("nothing starts here")
	room, err := core.HostProgramImportRoom(t.Context(), ProgramImportRoomArgs{
		Settings: DefaultProgramImportRoomSettings(), EnclaveId: testConfigId("import"), Incarnation: 1, LayerPath: t.TempDir(), ScratchPath: t.TempDir(),
		ResolverAddress: netip.MustParseAddr("127.83.0.1"),
		StartSetup:      func(context.Context) (ProgramImportRoomContainer, error) { return nil, started },
		StartAgents: func(context.Context) (ProgramImportRoomContainer, *EnclaveDaemonService, error) {
			return nil, nil, started
		},
		ReadVault: func(context.Context, Id, string, io.Writer) error { return started },
		Writes:    writes, Egress: func() EnclaveEgressMode { return "auto" },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer room.Close()

	owner := fixture.consented.sidecarId
	clock.waited = func() { t.Error("waited for a policy that stands") }
	if !room.args.Authorize(t.Context(), owner) || room.args.Authorize(t.Context(), NewId()) || room.args.Authorize(t.Context(), enclave.sidecarId) {
		t.Fatal("the settled policy does not let the person's own device through, and it alone")
	}

	admit("another enclave")
	waits := 0
	clock.waited = func() {
		waits += 1
		if waits == 2 {
			fixture.compileACL()
		}
	}
	if !room.args.Authorize(t.Context(), owner) || waits != 2 {
		t.Fatalf("the owner was refused after %d waits, before the head's policy was installed", waits)
	}

	admit("a third enclave")
	clock.waited = nil
	began := clock.now
	if room.args.Authorize(t.Context(), owner) || clock.now.Sub(began) != DefaultModelsKeySettings().ReadRuleMovedTimeout {
		t.Fatalf("a policy that never came let the owner through, or was waited for %s", clock.now.Sub(began))
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	began = clock.now
	if room.args.Authorize(ended, owner) || DefaultModelsKeySettings().ReadRuleMovedTimeout <= clock.now.Sub(began) {
		t.Fatal("a call that ended was waited for to the end")
	}
}
