package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A hosted designation at the tip: source's storage moves to the hosted store, or the move's end.
func (self *testConfigNet) hostedIndexerSet(source testConfigDevice, retire bool) *protocol.IndexerSet {
	return &protocol.IndexerSet{
		Header: self.header(), SidecarId: source.sidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_HOSTED, Retire: retire,
	}
}

// The hosted designation is no indexer's: no list of indexers and no reader of the store indexer has it, and a device
// still pairs beside it. It outlives a fold and its device's removal at every reader, and only its retirement ends it.
func TestHostedDesignationIsNoStoreIndexer(t *testing.T) {
	net := newTestConfigNet(t)
	source := net.device("source", net.ownerMemberId)
	net.admitDevice(net.owner, source, 0)
	if _, moving := net.log.State().HostedStorageSource(); moving {
		t.Fatal("a source before any move")
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedIndexerSet(source, false))
	at := net.n
	check := func(when string, state *ConfigState) {
		t.Helper()
		held, moving := state.HostedStorageSource()
		if !moving || held.SidecarId != source.sidecarId || held.At != at || held.Store || len(held.SealedServices) != 0 ||
			held.Signer != net.owner.sidecarId || len(held.Nonce) != configNonceByteCount {
			t.Errorf("%s: the source %+v, %v", when, held, moving)
		}
		if _, ok := state.StoreIndexer(); ok {
			t.Errorf("%s: it reads as a store indexer", when)
		}
		if _, ok := state.communityStoreIndexerAt(net.timeMs); ok {
			t.Errorf("%s: it reads as a network store's holder", when)
		}
		if len(state.Indexers()) != 0 || len(state.aclStoreIndexerSubjects()) != 0 || len(state.IndexerDesignations(source.sidecarId)) != 0 {
			t.Errorf("%s: it is listed as an indexer", when)
		}
	}
	check("at its entry", net.log.State())
	net.admitPaired("laptop")
	net.foldPast(at)
	restored, gate := net.startedReaders()
	for _, reader := range []*ConfigLog{net.log, restored, gate} {
		check("past a fold", reader.State())
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(source, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	check("past its device's removal", net.log.State())
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedIndexerSet(source, true))
	if held, moving := net.log.State().HostedStorageSource(); moving {
		t.Errorf("past its retirement: %+v", held)
	}
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedIndexerSet(source, true), ErrConfigRule)
	net.everyVerifierAgrees()
}

// Who signs a hosted designation, what it may name, that one stands for each device and that the earliest is answered.
func TestHostedDesignationsSignersAndSource(t *testing.T) {
	net := newTestConfigNet(t)
	admin := net.admitAdmin("hosted")
	source := net.device("source", net.ownerMemberId)
	net.admitDevice(net.owner, source, 0)
	other := net.device("other", net.ownerMemberId)
	net.admitDevice(net.owner, other, 0)
	paired := net.admitPaired("paired")
	readOnly := net.device("read only", net.ownerMemberId)
	net.admitDevice(net.owner, readOnly, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	ephemeral := net.device("ephemeral", net.ownerMemberId)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(ephemeral, nil, true, net.timeMs+60*60*1000, 0))
	unknown := net.device("unknown", net.ownerMemberId)

	net.mustRefuse(admin, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedIndexerSet(source, false), ErrConfigAuthority)
	for _, subject := range []testConfigDevice{paired, readOnly, ephemeral, unknown} {
		net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedIndexerSet(subject, false), ErrConfigRule)
	}
	withServices, withStore := net.hostedIndexerSet(source, false), net.hostedIndexerSet(source, false)
	withServices.SealedServices, withStore.Store = []byte("services"), true
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, withServices, ErrConfigRule)
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, withStore, ErrConfigRule)

	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedIndexerSet(source, false))
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedIndexerSet(source, false), ErrConfigRule)
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedIndexerSet(other, true), ErrConfigRule)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedIndexerSet(other, false))
	if held, _ := net.log.State().HostedStorageSource(); held.SidecarId != source.sidecarId || len(net.log.State().HostedStorageSources()) != 2 {
		t.Errorf("beside a second source: %+v", held)
	}
	net.mustRefuse(admin, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedIndexerSet(source, true), ErrConfigAuthority)
	net.mustPost(source, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedIndexerSet(source, true))
	if held, moving := net.log.State().HostedStorageSource(); !moving || held.SidecarId != other.sidecarId {
		t.Errorf("past the first's end: %+v, %v", held, moving)
	}
	net.everyVerifierAgrees()
}

// A paired device is let in fully under the hosted designation alone, by an Owner's device, as the same member's, and
// under the designation its admission was signed at.
func TestPairedDeviceIsLetInUnderTheHostedDesignation(t *testing.T) {
	net := newTestConfigNet(t)
	admin := net.admitAdmin("hosted")
	source := net.device("source", net.ownerMemberId)
	net.admitDevice(net.owner, source, 0)
	laptop := net.admitPaired("laptop")
	unpaired := net.admitPaired("unpaired")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(unpaired, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED))
	full := func(device testConfigDevice) *protocol.SidecarAdmit { return net.admission(device, nil, false, 0, 0) }
	refuse := func(signer testConfigDevice, admit *protocol.SidecarAdmit, sentinel error) {
		t.Helper()
		net.mustRefuse(signer, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit, sentinel)
	}

	refuse(net.owner, full(laptop), ErrConfigRule)
	before := full(laptop)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedIndexerSet(source, false))
	refuse(net.owner, before, ErrConfigRule)
	refuse(admin, full(laptop), ErrConfigAuthority)
	refuse(net.owner, full(unpaired), ErrConfigRule)
	otherMember := full(laptop)
	otherMember.MemberId = admin.memberId.Bytes()
	refuse(net.owner, otherMember, ErrConfigRule)
	otherKey := full(laptop)
	otherKey.IdentityPublicKey = net.device("another key", net.ownerMemberId).publicKey()
	refuse(net.owner, otherKey, ErrConfigRule)

	underFirst := full(laptop)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedIndexerSet(source, true))
	refuse(net.owner, full(laptop), ErrConfigRule)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedIndexerSet(source, false))
	refuse(net.owner, underFirst, ErrConfigRule)

	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, full(laptop))
	row := net.log.State().SidecarRow(laptop.sidecarId)
	if row.GetCapabilities() != 0 || row.GetAdmittedAt() != net.n || row.GetRevokedAt() != 0 {
		t.Errorf("the laptop's admission: %v", row)
	}
	// a full admission never turns back into a pairing
	refuse(net.owner, net.admission(laptop, nil, false, 0, configCapabilityPaired), ErrConfigRule)
	net.everyVerifierAgrees()
}

// The source ends its own designation while it stands alone: removed or suspended it can't, and an Owner's device can.
func TestHostedDesignationIsNotEndedByARemovedSource(t *testing.T) {
	net := newTestConfigNet(t)
	source := net.device("source", net.ownerMemberId)
	net.admitDevice(net.owner, source, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedIndexerSet(source, false))
	suspendId := testConfigId("the source's suspension").Bytes()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: net.header(), Subject: source.sidecarId.Bytes(), SuspendId: suspendId})
	net.mustRefuse(source, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedIndexerSet(source, true), ErrConfigAuthority)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_UNSUSPEND, &bridge.Unsuspend{Header: net.header(), Subject: source.sidecarId.Bytes(), SuspendId: suspendId})
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(source, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	net.mustRefuse(source, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedIndexerSet(source, true), ErrConfigAuthority)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedIndexerSet(source, true))
	net.everyVerifierAgrees()
}

// A paired device's full admission names the member that paired it, under a store indexer as under both designations.
func TestPairedDeviceIsLetInAsTheMemberThatPairedIt(t *testing.T) {
	net := newTestConfigNet(t)
	net.turnTeamRolesOn()
	admin := net.admitAdmin("other")
	laptop := net.admitPaired("laptop")
	holder := net.device("holder", net.ownerMemberId)
	net.admitDevice(net.owner, holder, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(holder))
	refuse := func() {
		t.Helper()
		other := net.admission(laptop, nil, false, 0, 0)
		other.MemberId = admin.memberId.Bytes()
		net.mustRefuse(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, other, ErrConfigRule)
	}
	refuse()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedIndexerSet(holder, false))
	refuse()
	net.admitDevice(net.owner, laptop, 0)
	net.everyVerifierAgrees()
}

// A log without the team_roles feature may hold one for another member, which every reader still takes, in a base's tail
// and past it. Under a hosted designation none did.
func TestAnOlderLogsPairedDeviceStaysAnothersOnceLetIn(t *testing.T) {
	net := newTestConfigNet(t)
	admin := net.admitAdmin("other")
	laptop, tablet := net.admitPaired("laptop"), net.admitPaired("tablet")
	holder := net.device("holder", net.ownerMemberId)
	net.admitDevice(net.owner, holder, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(holder))
	another := func(device testConfigDevice) *protocol.SidecarAdmit {
		admit := net.admission(device, nil, false, 0, 0)
		admit.MemberId = admin.memberId.Bytes()
		return admit
	}
	at := net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, another(laptop)).Pin.GetVersion()
	if verdict := net.fold(net.owner, at-1, net.log.State().Base().GetConfigVersion()); !verdict.Accepted() {
		t.Fatalf("a base with the admission in its tail: %v", verdict.Refusal)
	}
	net.turnTeamRolesOn()
	restored, gate := net.startedReaders()
	for _, reader := range []*ConfigLog{net.log, restored, gate} {
		if memberId, _ := configRowMember(reader.State().SidecarRow(laptop.sidecarId)); reader.Fork() != nil || memberId != admin.memberId {
			t.Errorf("the laptop is %s's: %v", memberId, reader.Fork())
		}
	}
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, another(tablet), ErrConfigRule)

	moving := newTestConfigNet(t)
	other := moving.admitAdmin("other")
	paired := moving.admitPaired("laptop")
	source := moving.device("source", moving.ownerMemberId)
	moving.admitDevice(moving.owner, source, 0)
	moving.mustPost(moving.owner, bridge.SignedType_SIGNED_INDEXER_SET, moving.hostedIndexerSet(source, false))
	admit := moving.admission(paired, nil, false, 0, 0)
	admit.MemberId = other.memberId.Bytes()
	moving.mustRefuse(moving.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit, ErrConfigRule)
}
