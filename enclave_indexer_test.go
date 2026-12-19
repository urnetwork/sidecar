//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"crypto/sha256"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A real sealed network designation and two independent approvals, the
// designation opening to mail and the tag's current listen grant.
func testEnclaveMailGate(t *testing.T, team bool) (*testEnclaveNet, *EnclaveIndexerServingGate, *mailReceiverTestWorld) {
	t.Helper()
	net := newTestEnclaveNet(t)
	enclaveId := NewEnclaveId()
	host := net.incarnation("mail host")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(host, enclaveId))
	key := testConfigSealKey(3)
	set := net.sealedIndexerSet(host, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, key, protocol.IndexerService_INDEXER_SERVICE_MAIL)
	set.SidecarId = nil
	set.EnclaveId = enclaveId.Bytes()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, set)
	if team {
		net.withAclRows(func(rows *protocol.AclRows) {
			rows.Repos = append(rows.Repos, &protocol.AclRepo{RepoId: testConfigId("team record").Bytes(), Kind: protocol.RepoKind_REPO_KIND_TEAM_RECORD})
		})
	}
	gate := &EnclaveIndexerServingGate{
		SidecarId: host.sidecarId,
		State:     func() (*ConfigState, error) { return net.log.State(), nil },
		Services:  ConfigIndexerServicesOpener(func(uint64) *EvsRepoKey { return key }),
		MayListen: func() bool { return true },
		Settings:  DefaultEnclaveSettings(),
	}
	world := newMailReceiverTestWorld(t, nil)
	world.clock.now = time.UnixMilli(net.timeMs)
	world.newReceiver(func(args *MailReceiverArgs) { args.Indexer = gate })
	return net, gate, world
}

// A registered listener remains dark until the original Team announcement
// has been visible for the whole interval, even with its key already live.
func TestIndexerTeamReceptionAfter24Hours(t *testing.T) {
	net, gate, world := testEnclaveMailGate(t, true)
	designation, ok := net.log.State().EnclaveIndexer(net.timeMs, gate.Settings.IndexerTeamReceptionDelay, nil)
	if !ok || !net.log.State().teamNetwork() {
		t.Fatal("missing Team designation")
	}
	start := world.clock.Now()
	eligible := time.UnixMilli(designation.TimeMs).Add(24 * time.Hour)
	world.receiver.keyPass(world.ctx, world.listener, false)
	if len(world.publisher.publishes()) != 1 || world.receiver.Status().Serving {
		t.Fatal("the key must publish while registration stays dark")
	}
	world.clock.Advance(eligible.Sub(start) - time.Millisecond)
	_, at := world.receiver.keyPass(world.ctx, world.listener, false)
	if !at.Equal(eligible) || world.receiver.Status().Serving {
		t.Fatalf("early receiver at %v, want next pass at %v", world.clock.Now(), eligible)
	}
	world.clock.Advance(time.Millisecond)
	world.receiver.keyPass(world.ctx, world.listener, false)
	if serving, _ := world.listener.serving.Get(); !serving || !world.receiver.Status().Serving {
		t.Fatalf("no receiver after the Team's notice period: %+v", world.receiver.Status())
	}
}

// Key publication and grant expiry are independent of indexer health and
// the daemon must withdraw a serving key at the first refused pass.
func TestIndexerDelayedGrantOrKeyNotReceiving(t *testing.T) {
	_, gate, world := testEnclaveMailGate(t, false)
	world.receiver.keyPass(world.ctx, world.listener, false)
	world.clock.Advance(600*time.Second - time.Millisecond)
	world.receiver.keyPass(world.ctx, world.listener, false)
	if world.receiver.Status().Serving {
		t.Fatal("mail served before two published lifetimes")
	}
	world.clock.Advance(time.Millisecond)
	granted := false
	gate.MayListen = func() bool { return granted }
	world.receiver.keyPass(world.ctx, world.listener, false)
	if world.receiver.Status().Serving {
		t.Fatal("mail served without the listen grant")
	}
	granted = true
	world.receiver.keyPass(world.ctx, world.listener, false)
	if !world.receiver.Status().Serving {
		t.Fatalf("mail did not serve with a live key and grant: %+v", world.receiver.Status())
	}
	granted = false
	world.receiver.keyPass(world.ctx, world.listener, false)
	if serving, _ := world.listener.serving.Get(); serving || world.receiver.Status().Serving {
		t.Fatal("listener retained serving permission after withdrawal")
	}
}

// No designation applies to a different incarnation or a service that cannot be opened.
func TestIndexerEnclaveRequiresADesignatedMailService(t *testing.T) {
	net, gate, world := testEnclaveMailGate(t, false)
	now := world.clock.Now()
	if allowed, _ := gate.receiving(now); !allowed {
		t.Fatal("the network's signed designation did not open")
	}
	device := gate.SidecarId
	gate.SidecarId = net.owner.sidecarId
	if allowed, _ := gate.receiving(now); allowed {
		t.Fatal("another device used the enclave's designation")
	}
	gate.SidecarId = device
	gate.Services = testConfigSearchServices
	if allowed, _ := gate.receiving(now); allowed {
		t.Fatal("a search-only designation served mail")
	}
	gate.Services = nil
	if allowed, _ := gate.receiving(now); allowed {
		t.Fatal("an unopened designation served mail")
	}
}

// The indexer has neither an agents' Harness nor an SSH requirement.
func TestIndexerReadyOnHealthAlone(t *testing.T) {
	indexer := protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
	agents := protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS
	for _, health := range []EnclaveReadiness{
		{}, {MailReceiverUp: true}, {SearchUp: true}, {HarnessServing: true, CardsTakenOver: true},
	} {
		if health.RoleReady(indexer) {
			t.Fatalf("partial health entered running: %+v", health)
		}
	}
	up := EnclaveReadiness{MailReceiverUp: true, SearchUp: true}
	if !up.RoleReady(indexer) || up.RoleReady(agents) || up.RoleReady(protocol.EnclaveRole_ENCLAVE_ROLE_UNSPECIFIED) {
		t.Fatal("mail and search health must qualify only the indexer")
	}
}

// A read that waited for the config key must not install the result from
// before a switch to member scopes, even with the listen still granted.
func TestIndexerMemberScopesRefuseNetworkReception(t *testing.T) {
	net, gate, world := testEnclaveMailGate(t, true)
	now := world.clock.Now().Add(gate.Settings.IndexerTeamReceptionDelay)
	open := gate.Services
	gate.Services = func(indexer ConfigIndexer) ([]protocol.IndexerService, bool) {
		version := net.log.State().Base().GetConfigVersion() + 1
		net.source.settings[[sha256.Size]byte(testConfigHeadSha256(version))] = &protocol.ServiceSettings{
			AuthFeatures: uint32(AuthFeatureEnclaves),
			TeamMail:     protocol.TeamMailMode_TEAM_MAIL_MODE_MEMBER_SCOPES,
		}
		if verdict := net.fold(net.owner, net.n, version); !verdict.Accepted() {
			t.Fatal(verdict.Refusal)
		}
		return open(indexer)
	}
	if allowed, _ := gate.receiving(now); allowed {
		t.Fatal("the old mode survived the switch")
	}
	gate.Services = open
	if allowed, _ := gate.receiving(now); allowed {
		t.Fatal("the enclave received mail for member scopes")
	}
}

// Community binds its persistent volume to the admitted sidecar, never
// the stable enclave id. Both the signed store and current holder must match.
func TestIndexerEnclaveCommunityStoreHoldsMail(t *testing.T) {
	net := newTestEnclaveNet(t)
	device := net.incarnation("indexer with persistent volume")
	admission := net.indexerEnclaveAdmission(device, NewEnclaveId())
	admission.Capabilities = configCapabilityPersistentDisk
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admission)
	key := testConfigSealKey(3)
	set := net.sealedIndexerSet(device, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, key, protocol.IndexerService_INDEXER_SERVICE_MAIL)
	set.Store = true
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, set)
	clock := newMailReceiverTestClock()
	clock.now = time.UnixMilli(net.timeMs)
	storage := &SidecarStorageState{Mode: string(StorageModeNetwork), HolderThis: true, HolderId: &device.sidecarId}
	client := &MailClient{sidecarId: device.sidecarId, clock: clock, storageStateOverride: func() *SidecarStorageState { return storage }}
	binding := &MailBinding{
		Config:          func() (*ConfigState, error) { return net.log.State(), nil },
		IndexerServices: ConfigIndexerServicesOpener(func(uint64) *EvsRepoKey { return key }),
	}
	if !client.receiverEligible(binding) {
		t.Fatal("the store indexer was not offered its receiver")
	}
	gate := client.indexerServingGate(binding)
	gate.MayListen = func() bool { return true }
	if allowed, _ := gate.receiving(clock.Now()); !allowed {
		t.Fatal("the persistent holder could not serve")
	}
	storage.HolderThis = false
	if allowed, _ := gate.receiving(clock.Now()); allowed || client.receiverEligible(binding) {
		t.Fatal("a former holder remained eligible")
	}
}
