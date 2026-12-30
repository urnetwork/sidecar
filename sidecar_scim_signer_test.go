//go:build !ios_extension && !sidecar_http && !js

// What scim_signer signs, on the builds that may run it: never a browser, where a removal that no person confirms is refused
// (§3.6; js/cmd/sidecarwasm's list of the components that a page leaves out).
//
// The daemon's scim_signer component (QD-829) on the act harness's sidecar over the test network: it makes SCIM's queue
// source only once the verified state names this sidecar as scim_signer, signs the queue's removal of a member outside
// the AdminSet at once, and drops the source when the designation goes. Each look is woken by an entry the installed
// authority applies; the harness's clock never fires, so no pass runs on the interval.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The sources a component made, and the api each was made over.
type testScimSourceFactory struct {
	source    ScimChangeSource
	stateLock sync.Mutex
	apis      []*SidecarApi
}

func (self *testScimSourceFactory) newSource(api *SidecarApi) ScimChangeSource {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.apis = append(self.apis, api)
	return self.source
}

func (self *testScimSourceFactory) made() []*SidecarApi {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.apis)
}

func TestTheScimSignerComponentInstallsItsSourceOnlyWhileDesignated(t *testing.T) {
	net := newTestConfigNet(t)
	leaver, _ := net.consentedMember("component leaver")
	admin := net.admitAdmin("component admin")
	sidecar, authority, deltaApi, _ := newTestMemberRemoveSidecar(t, net)
	identity := sidecar.currentIdentity()
	// the harness's sidecar admitted under its own identity key, the first device of a member outside the AdminSet, so
	// it stands as the verifier asks of a scim_signer
	indexerMember := testConfigId("component indexer member")
	net.admitMember(net.owner, indexerMember, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	admit := net.admission(testConfigDevice{sidecarId: identity.SidecarId, memberId: indexerMember, key: testConfigDeviceKey("component indexer")},
		nil, false, 0, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))
	admit.IdentityPublicKey = bytes.Clone(identity.IdentityPublicKey)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
	factory := &testScimSourceFactory{source: &testScimChangeSource{memberIds: []Id{admin.memberId, leaver}}}
	settings := DefaultConfigScimSignerSettings()
	component := &SidecarScimSigner{sidecar: sidecar, settings: settings, newSource: factory.newSource, changes: NewMonitorValue[uint64](0)}

	// a real-time bound only a broken wiring reaches
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	generationCtx, endGeneration := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		component.run(generationCtx, identity.SidecarId, sidecar.sidecarApi)
	}()
	wake := func() {
		state := net.log.State()
		authority.setState(state)
		authority.apply(&SidecarAuthorityEntry{Pin: state.Pin(), TimeMs: net.timeMs, Kind: bridge.AuthEntryKindBase, Applied: true})
	}

	status, err := component.WaitStatus(ctx, func(status *SidecarScimSignerStatus) bool { return 1 <= status.LookCount })
	if err != nil {
		t.Fatal(err)
	}
	if status.Installed || status.PassCount != 0 || len(factory.made()) != 0 || len(deltaApi.postsSoFar()) != 0 {
		t.Fatalf("before any designation: %+v, %d sources", status, len(factory.made()))
	}

	// another sidecar named: still no source
	net.designateScimSigner(testConfigId("another indexer"), 2)
	looks := status.LookCount
	wake()
	status, err = component.WaitStatus(ctx, func(status *SidecarScimSignerStatus) bool { return looks < status.LookCount })
	if err != nil || status.Installed || len(factory.made()) != 0 {
		t.Fatalf("with another sidecar named: %+v %v, %d sources", status, err, len(factory.made()))
	}

	// this sidecar named: the source over its api, and a pass at once that signs the member outside the AdminSet
	net.designateScimSigner(identity.SidecarId, 3)
	wake()
	status, err = component.WaitStatus(ctx, func(status *SidecarScimSignerStatus) bool { return status.Installed && 1 <= status.PassCount })
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(status.Signed, []Id{leaver}) || status.PassErr != "" {
		t.Errorf("the pass: %+v", status)
	}
	if made := factory.made(); len(made) != 1 || made[0] != sidecar.sidecarApi {
		t.Errorf("%d sources made", len(made))
	}
	posts := deltaApi.postsSoFar()
	signed := &bridge.Signed{}
	revoke := &bridge.MemberRevoke{}
	if len(posts) != 1 || proto.Unmarshal(posts[0], signed) != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_MEMBER_REVOKE ||
		proto.Unmarshal(signed.GetBody(), revoke) != nil {
		t.Fatalf("posted %d statements", len(posts))
	}
	if revokedId, err := IdFromBytes(revoke.GetMemberId()); err != nil || revokedId != leaver {
		t.Errorf("the MemberRevoke names %x", revoke.GetMemberId())
	}

	// the designation goes: so does the source, and no pass runs without one
	net.designateScimSigner(testConfigId("a later indexer"), 4)
	wake()
	status, err = component.WaitStatus(ctx, func(status *SidecarScimSignerStatus) bool { return !status.Installed })
	if err != nil || status.PassCount != 1 || len(deltaApi.postsSoFar()) != 1 {
		t.Fatalf("undesignated: %+v %v", status, err)
	}

	endGeneration()
	<-done
	if component.Status().Installed {
		t.Error("the source outlived its generation")
	}
}

// ConfigScimSigner on the indexer scim_signer names: of the queue, a member outside the AdminSet gets its MemberRevoke,
// an AdminSet member is left to admin devices, a member already gone is passed; on a sidecar the setting does not
// name, a pass signs nothing; and where the log covers the act with a presence countersignature, the pass stops.
func TestTheScimSignerSignsTheQueueItMay(t *testing.T) {
	net := newTestConfigNet(t)
	leaver, _ := net.consentedMember("queued leaver")
	admin := net.admitAdmin("queued admin")
	sidecar, authority, deltaApi, _ := newTestMemberRemoveSidecar(t, net)
	identity := sidecar.currentIdentity()
	gone := testConfigId("already gone")
	source := &testScimChangeSource{memberIds: []Id{gone, admin.memberId, leaver}}
	signer := NewConfigScimSigner(context.Background(), sidecar, source, &ConfigScimSignerSettings{PassMaxCount: 64})
	defer signer.Close()

	pass, err := signer.Pass(context.Background())
	if err != nil || pass.Designated || len(deltaApi.postsSoFar()) != 0 {
		t.Fatalf("a pass on a sidecar the setting does not name: %+v %v", pass, err)
	}

	net.designateScimSigner(identity.SidecarId, 2)
	authority.setState(net.log.State())
	pass, err = signer.Pass(context.Background())
	if err != nil || !pass.Designated {
		t.Fatalf("the pass: %+v %v", pass, err)
	}
	if !slices.Equal(pass.Signed, []Id{leaver}) || !slices.Equal(pass.AdminSet, []Id{admin.memberId}) || !slices.Equal(pass.Gone, []Id{gone}) {
		t.Errorf("signed %v, admin set %v, gone %v", pass.Signed, pass.AdminSet, pass.Gone)
	}
	posts := deltaApi.postsSoFar()
	signed := &bridge.Signed{}
	if len(posts) != 1 || proto.Unmarshal(posts[0], signed) != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_MEMBER_REVOKE {
		t.Fatalf("posted %d statements", len(posts))
	}

	// a live presence key the log covers the MemberRevoke by: the headless indexer stops rather than sign
	addTestPresenceKey(t, authority.testActAuthority)
	authority.edit(func() {
		authority.covered[bridge.SignedType_SIGNED_MEMBER_REVOKE] = true
	})
	pass, err = signer.Pass(context.Background())
	if err != nil || !pass.PresenceNeeded || len(pass.Signed) != 0 || len(deltaApi.postsSoFar()) != 1 {
		t.Errorf("a covered pass: %+v %v, %d posts", pass, err, len(deltaApi.postsSoFar()))
	}

	source.err = errors.New("the queue is unreachable")
	if _, err := signer.Pass(context.Background()); err == nil {
		t.Error("a queue that answers no list passed")
	}
}

// The removals a SCIM signer signs sign first for what each leaving member moved in, as a person's removal does. Nobody
// is there to ask, so stores that refuse the signing keep no removal back.
func TestTheScimSignerSignsForWhatALeaverMovedIn(t *testing.T) {
	for _, refused := range []error{nil, errTestMovedAgainAway} {
		net := newTestConfigNet(t)
		leaver, phone := net.consentedMember("queued leaver")
		stores := net.movedReposOfPhone(phone, 2)
		sidecar, authority, deltaApi, _ := newTestMemberRemoveSidecar(t, net)
		// the owner's device, which reads the repos and may sign there once the phone is gone, is the scim_signer
		func() {
			sidecar.stateLock.Lock()
			defer sidecar.stateLock.Unlock()
			sidecar.identity.SidecarId = net.owner.sidecarId
		}()
		net.designateScimSigner(net.owner.sidecarId, 2)
		authority.setState(net.log.State())
		sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{&EvsComponent{client: stores.client(net.owner.sidecarId)}}}
		pauses := atomic.Int64{}
		stores.sign = func(ctx context.Context, repoId Id) error {
			if pauses.Load() != 1 {
				t.Errorf("repo %s is signed for on the time of the request that asks, %d pauses", repoId, pauses.Load())
			}
			if posts := deltaApi.postsSoFar(); len(posts) != 0 {
				t.Errorf("repo %s is signed for after %d statements went out", repoId, len(posts))
			}
			return refused
		}
		signer := NewConfigScimSigner(t.Context(), sidecar, &testScimChangeSource{memberIds: []Id{leaver}}, &ConfigScimSignerSettings{PassMaxCount: 64})
		defer signer.Close()
		pass, err := signer.Pass(withRequestPause(t.Context(), func() func() {
			pauses.Add(1)
			return func() { pauses.Add(-1) }
		}))
		if err != nil || !slices.Equal(pass.Signed, []Id{leaver}) || len(deltaApi.postsSoFar()) != 1 {
			t.Fatalf("stores that answer %v: %+v, %v, %d statements", refused, pass, err, len(deltaApi.postsSoFar()))
		}
		if pauses.Load() != 0 {
			t.Errorf("stores that answer %v: %d pauses outlast the pass", refused, pauses.Load())
		}
		if _, signedIds := stores.take(); len(signedIds) != 2 {
			t.Errorf("stores that answer %v: %d of 2 repos were signed for before the removal", refused, len(signedIds))
		}
	}
}
