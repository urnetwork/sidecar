//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The merge entry of source's own store, vouching for writers, at the tip.
func (self *testConfigNet) hostedMergeSet(source testConfigDevice, store string, writers ...testConfigDevice) *protocol.IndexerSet {
	entry := self.hostedIndexerSet(source, false)
	genesisSha256 := sha256.Sum256([]byte(store))
	entry.Merge = &protocol.HostedMerge{SourceGenesisSha256: genesisSha256[:], MigrationId: testConfigId(store + "'s move").Bytes()}
	for _, writer := range writers {
		keySha256 := bridge.SigningKeyHash(writer.publicKey())
		entry.Merge.Writers = append(entry.Merge.Writers, &protocol.HostedMergeWriter{SidecarId: writer.sidecarId.Bytes(), IdentityKeySha256: keySha256[:]})
	}
	slices.SortFunc(entry.Merge.Writers, func(a *protocol.HostedMergeWriter, b *protocol.HostedMergeWriter) int {
		return bytes.Compare(a.GetSidecarId(), b.GetSidecarId())
	})
	return entry
}

// The retirement of source's designation that names its merge entry's move.
func (self *testConfigNet) hostedMergeEnd(source testConfigDevice, store string) *protocol.IndexerSet {
	retire := self.hostedIndexerSet(source, true)
	retire.Merge = &protocol.HostedMerge{MigrationId: testConfigId(store + "'s move").Bytes()}
	return retire
}

// A device of the Owner's under a hosted designation of its own.
func (self *testConfigNet) designated(label string) testConfigDevice {
	self.t.Helper()
	source := self.device(label, self.ownerMemberId)
	self.admitDevice(self.owner, source, 0)
	self.mustPost(self.owner, bridge.SignedType_SIGNED_INDEXER_SET, self.hostedIndexerSet(source, false))
	return source
}

// The merge entry is its own device's word, in its turn, once for its designation and once for its store.
func TestHostedMergeEntryOnlyByItsOwnDeviceInItsTurnAndOnce(t *testing.T) {
	net := newTestConfigNet(t)
	first, laptop, tablet := net.designated("first"), net.designated("laptop"), net.designated("tablet")
	old := net.device("an old phone", net.ownerMemberId)
	set := bridge.SignedType_SIGNED_INDEXER_SET

	net.mustRefuse(laptop, set, net.hostedMergeSet(laptop, "laptop"), ErrConfigRule)
	net.mustPost(first, set, net.hostedIndexerSet(first, true))
	net.mustRefuse(net.owner, set, net.hostedMergeSet(laptop, "laptop"), ErrConfigAuthority)
	net.mustRefuse(tablet, set, net.hostedMergeSet(tablet, "tablet"), ErrConfigRule)
	if _, given := net.log.State().HostedStoreMerge(laptop.sidecarId); given {
		t.Fatal("a store given over before its entry")
	}

	net.mustPost(laptop, set, net.hostedMergeSet(laptop, "laptop", old))
	merge, given := net.log.State().HostedStoreMerge(laptop.sidecarId)
	if !given || merge.At != net.n || merge.SidecarId != laptop.sidecarId || merge.MigrationId != testConfigId("laptop's move") ||
		merge.SourceGenesisSha256 != sha256.Sum256([]byte("laptop")) || merge.EndedAt != 0 || !merge.GivesOver(laptop.sidecarId) || merge.GivesOver(first.sidecarId) {
		t.Fatalf("the entry: %+v, %v", merge, given)
	}
	if keySha256, vouched := merge.Writer(old.sidecarId); !vouched || keySha256 != bridge.SigningKeyHash(old.publicKey()) {
		t.Error("the old phone's key isn't vouched for")
	}
	if _, vouched := merge.Writer(laptop.sidecarId); vouched {
		t.Error("a sidecar that the entry doesn't name is vouched for")
	}
	if source, moving := net.log.State().HostedStorageSource(); !moving || source.SidecarId != laptop.sidecarId || source.At == merge.At {
		t.Errorf("the entry took the designation's place: %+v", source)
	}
	net.mustRefuse(laptop, set, net.hostedMergeSet(laptop, "another store"), ErrConfigRule)

	net.mustPost(laptop, set, net.hostedMergeEnd(laptop, "laptop"))
	net.mustRefuse(tablet, set, net.hostedMergeSet(tablet, "laptop"), ErrConfigRule)
	otherStore := net.hostedMergeSet(tablet, "tablet")
	otherStore.Merge.MigrationId = testConfigId("laptop's move").Bytes()
	net.mustRefuse(tablet, set, otherStore, ErrConfigRule)
	ownStore := net.hostedMergeSet(tablet, "tablet")
	ownStore.Merge.SourceGenesisSha256 = net.log.State().GenesisSha256()
	net.mustRefuse(tablet, set, ownStore, ErrConfigRule)
	net.mustPost(tablet, set, net.hostedMergeSet(tablet, "tablet"))
	if merges := net.log.State().HostedStoreMerges(); len(merges) != 2 || merges[0].SidecarId != laptop.sidecarId || merges[1].SidecarId != tablet.sidecarId {
		t.Errorf("the entries: %+v", merges)
	}
	net.everyVerifierAgrees()
}

// A merge entry out of form is refused, and so is one beside another designation.
func TestHostedMergeEntryOutOfForm(t *testing.T) {
	net := newTestConfigNet(t)
	laptop := net.designated("laptop")
	one, two := net.device("one", net.ownerMemberId), net.device("two", net.ownerMemberId)
	digest := sha256.Sum256([]byte("a digest"))
	repo := func(first int) *protocol.HostedMergeRepo {
		repoId := Id{byte(1 + first>>8), byte(first)}
		return &protocol.HostedMergeRepo{RepoId: repoId.Bytes(), RefsSha256: digest[:], GroupFormSha256: digest[:]}
	}
	for name, change := range map[string]func(entry *protocol.IndexerSet){
		"no Genesis":         func(entry *protocol.IndexerSet) { entry.Merge.SourceGenesisSha256 = nil },
		"no move":            func(entry *protocol.IndexerSet) { entry.Merge.MigrationId = nil },
		"a zero move":        func(entry *protocol.IndexerSet) { entry.Merge.MigrationId = make([]byte, len(Id{})) },
		"a short key's hash": func(entry *protocol.IndexerSet) { entry.Merge.Writers[0].IdentityKeySha256 = []byte("short") },
		"writers unordered":  func(entry *protocol.IndexerSet) { slices.Reverse(entry.Merge.Writers) },
		"a writer twice":     func(entry *protocol.IndexerSet) { entry.Merge.Writers[1] = entry.Merge.Writers[0] },
		"repos unordered":    func(entry *protocol.IndexerSet) { entry.Merge.Repos = []*protocol.HostedMergeRepo{repo(2), repo(1)} },
		"a repo twice":       func(entry *protocol.IndexerSet) { entry.Merge.Repos = []*protocol.HostedMergeRepo{repo(1), repo(1)} },
		"no repo's id":       func(entry *protocol.IndexerSet) { entry.Merge.Repos[0].RepoId = nil },
		"a zero repo":        func(entry *protocol.IndexerSet) { entry.Merge.Repos[0].RepoId = make([]byte, len(Id{})) },
		"no refs' digest":    func(entry *protocol.IndexerSet) { entry.Merge.Repos[0].RefsSha256 = nil },
		"a short form's":     func(entry *protocol.IndexerSet) { entry.Merge.Repos[0].GroupFormSha256 = digest[1:] },
		"too many repos": func(entry *protocol.IndexerSet) {
			entry.Merge.Repos = nil
			for i := range ConfigHostedMergeRepoMaxCount + 1 {
				entry.Merge.Repos = append(entry.Merge.Repos, repo(i))
			}
		},
		"a store's bit": func(entry *protocol.IndexerSet) { entry.Store = true },
		"services":      func(entry *protocol.IndexerSet) { entry.SealedServices = []byte("services") },
		"network scope": func(entry *protocol.IndexerSet) {
			entry.Scope, entry.SealedServices = protocol.IndexerScope_INDEXER_SCOPE_NETWORK, []byte("services")
		},
		"too many writers": func(entry *protocol.IndexerSet) {
			entry.Merge.Writers = nil
			for i := range ConfigHostedMergeWriterMaxCount + 1 {
				keySha256 := sha256.Sum256(fmt.Append(nil, i))
				entry.Merge.Writers = append(entry.Merge.Writers, &protocol.HostedMergeWriter{
					SidecarId: append(make([]byte, len(Id{})-2), byte(1+i>>8), byte(i)), IdentityKeySha256: keySha256[:],
				})
			}
		},
	} {
		entry := net.hostedMergeSet(laptop, "laptop", one, two)
		entry.Merge.Repos = []*protocol.HostedMergeRepo{repo(1), repo(2)}
		change(entry)
		if verdict := net.post(laptop, bridge.SignedType_SIGNED_INDEXER_SET, entry); verdict.Accepted() {
			t.Errorf("%s was taken", name)
		}
	}
	net.mustPost(laptop, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedMergeSet(laptop, "laptop", one, two))
	net.everyVerifierAgrees()
}

// A device that admins let in under an Owner's name neither designates, is designated, nor gives a store over, until one
// of the Owner's own confirms it.
func TestHostedMergeEntryNeedsAConsentedOwnersDevice(t *testing.T) {
	net := newTestConfigNet(t)
	admin := net.admitAdmin("hosted")
	planted := net.device("planted", net.ownerMemberId)
	net.admitDevice(admin, planted, 0)
	set := bridge.SignedType_SIGNED_INDEXER_SET
	if acl, err := net.log.State().Acl(); err != nil || acl.ConsentedFor(planted.sidecarId, net.ownerMemberId) {
		t.Fatalf("the Owner agreed to a device that an Admin let in: %v", err)
	}

	net.mustRefuse(planted, set, net.hostedIndexerSet(planted, false), ErrConfigRule)
	net.mustRefuse(net.owner, set, net.hostedIndexerSet(planted, false), ErrConfigRule)
	laptop := net.designated("laptop")
	net.mustRefuse(planted, set, net.hostedIndexerSet(laptop, true), ErrConfigAuthority)
	net.mustRefuse(admin, set, net.hostedMergeSet(laptop, "laptop"), ErrConfigAuthority)
	net.mustPost(laptop, set, net.hostedMergeSet(laptop, "laptop"))
	net.mustRefuse(planted, set, net.hostedMergeEnd(laptop, "laptop"), ErrConfigAuthority)
	net.everyVerifierAgrees()
}

// An entry names nobody that this log knows, a removed device too, and a sidecar let in later changes nothing.
func TestHostedMergeEntryNamesNoIdTheLogKnows(t *testing.T) {
	net := newTestConfigNet(t)
	laptop := net.designated("laptop")
	removed := net.device("removed", net.ownerMemberId)
	net.admitDevice(net.owner, removed, 0)
	compromise := net.revocation(removed, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE)
	compromise.SinceN = net.n
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, compromise)
	unknown := net.device("unknown", net.ownerMemberId)
	set := bridge.SignedType_SIGNED_INDEXER_SET
	for _, known := range []testConfigDevice{net.owner, laptop, removed} {
		net.mustRefuse(laptop, set, net.hostedMergeSet(laptop, "laptop", unknown, known), ErrConfigRule)
	}
	net.mustPost(laptop, set, net.hostedMergeSet(laptop, "laptop", unknown))
	net.admitDevice(net.owner, unknown, 0)
	merge, _ := net.log.State().HostedStoreMerge(laptop.sidecarId)
	if keySha256, vouched := merge.Writer(unknown.sidecarId); !vouched || keySha256 != bridge.SigningKeyHash(unknown.publicKey()) {
		t.Error("the entry changed once the log let a writer of it in")
	}
	net.everyVerifierAgrees()
}

// The entry stays for the network's life: past its device's designation, its removal, and at a new device and a
// rows-only gate that never held it. The designation's end names it, and says who ended it.
func TestHostedMergeEntryStaysAfterTheRetire(t *testing.T) {
	net := newTestConfigNet(t)
	laptop, tablet := net.designated("laptop"), net.designated("tablet")
	old := net.device("an old phone", net.ownerMemberId)
	set := bridge.SignedType_SIGNED_INDEXER_SET
	net.mustRefuse(laptop, set, net.hostedMergeEnd(laptop, "laptop"), ErrConfigRule)
	at := net.mustPost(laptop, set, net.hostedMergeSet(laptop, "laptop", old)).Pin.GetVersion()

	// nobody ends it without naming its move
	net.mustRefuse(laptop, set, net.hostedIndexerSet(laptop, true), ErrConfigRule)
	net.mustRefuse(net.owner, set, net.hostedIndexerSet(laptop, true), ErrConfigRule)
	net.mustRefuse(net.owner, set, net.hostedMergeEnd(laptop, "tablet"), ErrConfigRule)
	whole := net.hostedMergeSet(laptop, "laptop", old)
	whole.Retire = true
	net.mustRefuse(laptop, set, whole, ErrConfigRule)
	endedAt := net.mustPost(laptop, set, net.hostedMergeEnd(laptop, "laptop")).Pin.GetVersion()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(laptop, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))

	net.mustPost(tablet, set, net.hostedMergeSet(tablet, "tablet"))
	net.mustPost(net.owner, set, net.hostedMergeEnd(tablet, "tablet"))
	net.foldPast(net.n)
	restored, gate := net.startedReaders()
	for i, reader := range []*ConfigLog{net.log, restored, gate} {
		state := reader.State()
		merge, given := state.HostedStoreMergeOf(sha256.Sum256([]byte("laptop")))
		if !given || merge.At != at || merge.EndedAt != endedAt || merge.EndedBy != laptop.sidecarId || len(merge.Writers) != 1 || merge.Writers[0].SidecarId != old.sidecarId {
			t.Errorf("reader %d: the laptop's entry: %+v, %v", i, merge, given)
		}
		if merge, given := state.HostedStoreMergeOf(sha256.Sum256([]byte("tablet"))); !given || merge.EndedBy != net.owner.sidecarId {
			t.Errorf("reader %d: the tablet's entry, which the Owner's device ended: %+v, %v", i, merge, given)
		}
		if _, moving := state.HostedStorageSource(); moving {
			t.Errorf("reader %d: an ended designation stands", i)
		}
		if _, given := state.HostedStoreMerge(tablet.sidecarId); given {
			t.Errorf("reader %d: an ended entry reads as standing", i)
		}
	}
	// a designation without an entry leaves nothing
	phone := net.designated("phone")
	net.mustPost(phone, set, net.hostedIndexerSet(phone, true))
	if merges := net.log.State().HostedStoreMerges(); len(merges) != 2 {
		t.Errorf("a designation that ended without an entry left one: %+v", merges)
	}
	net.everyVerifierAgrees()
}

// A base neither drops nor alters a merge entry, at a reader that opens no head either.
func TestHostedMergeEntrySurvivesABaseUnchanged(t *testing.T) {
	net := newTestConfigNet(t)
	laptop := net.designated("laptop")
	old := net.device("an old phone", net.ownerMemberId)
	entry := net.hostedMergeSet(laptop, "laptop", old)
	digest, otherDigest := sha256.Sum256([]byte("a digest")), sha256.Sum256([]byte("another digest"))
	entry.Merge.Repos = []*protocol.HostedMergeRepo{{RepoId: testConfigId("a repo").Bytes(), RefsSha256: digest[:], GroupFormSha256: digest[:]}}
	net.mustPost(laptop, bridge.SignedType_SIGNED_INDEXER_SET, entry)
	state := net.log.State()
	held, err := net.log.foldRows(state, &bridge.ProjectionHeader{FoldedThrough: net.n})
	if err != nil {
		t.Fatal(err)
	}
	if err := configCheckLogPart(testConfigMarshal(t, state.Rows()), held); err != nil {
		t.Fatalf("the log's own rows: %v", err)
	}
	for name, change := range map[string]func(rows *bridge.ProjectionRows){
		"dropped":           func(rows *bridge.ProjectionRows) { rows.HostedMerges = nil },
		"another device":    func(rows *bridge.ProjectionRows) { rows.HostedMerges[0].SidecarId = net.owner.sidecarId.Bytes() },
		"another key":       func(rows *bridge.ProjectionRows) { rows.HostedMerges[0].Writers[0].IdentityKeySha256[0] ^= 1 },
		"a writer left out": func(rows *bridge.ProjectionRows) { rows.HostedMerges[0].Writers = nil },
		// as a program that doesn't know the repos folds them
		"the repos left out": func(rows *bridge.ProjectionRows) { rows.HostedMerges[0].Repos = nil },
		"another repo": func(rows *bridge.ProjectionRows) {
			rows.HostedMerges[0].Repos[0].RepoId = testConfigId("another repo").Bytes()
		},
		"other refs":   func(rows *bridge.ProjectionRows) { rows.HostedMerges[0].Repos[0].RefsSha256 = otherDigest[:] },
		"another form": func(rows *bridge.ProjectionRows) { rows.HostedMerges[0].Repos[0].GroupFormSha256 = otherDigest[:] },
		"ended": func(rows *bridge.ProjectionRows) {
			rows.HostedMerges[0].EndedAt, rows.HostedMerges[0].EndedBy = net.n, laptop.sidecarId.Bytes()
		},
	} {
		rows := proto.Clone(state.Rows()).(*bridge.ProjectionRows)
		change(rows)
		if err := configCheckLogPart(testConfigMarshal(t, rows), held); err == nil {
			t.Errorf("%s: a base may change the entry", name)
		}
	}
	ended := proto.Clone(state.Rows().HostedMerges[0]).(*bridge.HostedMergeRow)
	ended.SourceGenesisSha256[0] ^= 1
	ended.EndedAt, ended.EndedBy = net.n+1, laptop.sidecarId.Bytes()
	if err := configLoadHostedMerges(state, append(state.Rows().HostedMerges, ended)); err == nil {
		t.Error("a base may name one move for two stores")
	}
}

// A retirement or an entry signed under one designation and landing late counts for no later one of the same device.
func TestHostedDesignationIsNotEndedByALateRetirement(t *testing.T) {
	net := newTestConfigNet(t)
	laptop := net.designated("laptop")
	set := bridge.SignedType_SIGNED_INDEXER_SET
	lateRetire, lateMerge := net.hostedIndexerSet(laptop, true), net.hostedMergeSet(laptop, "laptop")
	net.mustPost(net.owner, set, net.hostedIndexerSet(laptop, true))
	net.mustPost(net.owner, set, net.hostedIndexerSet(laptop, false))
	at := net.n
	net.mustRefuse(laptop, set, lateRetire, ErrConfigRule)
	net.mustRefuse(laptop, set, lateMerge, ErrConfigRule)
	if source, moving := net.log.State().HostedStorageSource(); !moving || source.At != at {
		t.Errorf("the later designation: %+v, %v", source, moving)
	}
	net.mustPost(laptop, set, net.hostedMergeSet(laptop, "laptop"))
	net.everyVerifierAgrees()
}

// The entry names the move alone, and brings a repo's first copy and the three that may follow it, one id after the other.
func TestHostedMergeBringsTheCopiesMadeAnew(t *testing.T) {
	merge := ConfigHostedMerge{MigrationId: testConfigId("the move")}
	seen := map[Id]bool{}
	arrivalId := merge.MigrationId
	for i := range HostedMergeCopyMaxCount + 1 {
		if !merge.Brings(arrivalId) || seen[arrivalId] {
			t.Fatalf("copy %d under %s", i, arrivalId)
		}
		seen[arrivalId] = true
		arrivalId = NextHostedMergeArrivalId(arrivalId)
	}
	for _, foreignId := range []Id{arrivalId, {}, testConfigId("another move"), NextHostedMergeArrivalId(testConfigId("another move"))} {
		if merge.Brings(foreignId) {
			t.Errorf("the entry brings %s", foreignId)
		}
	}
}

// A store that a device holds takes what the network's own devices kept: any member's, whoever let it in, while it stands. None
// comes from a device for a while, one that only reads, an unknown one or a removed one.
func TestWhoBringsAStoreOfItsOwn(t *testing.T) {
	net := newTestConfigNet(t)
	at := time.UnixMilli(net.timeMs)
	laptop := net.device("laptop", net.ownerMemberId)
	net.admitDevice(net.owner, laptop, 0)
	colleague := net.admitMemberDevice("colleague")
	kiosk := net.device("kiosk", net.ownerMemberId)
	net.admitDevice(net.owner, kiosk, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	agent := net.admitUncoveredAgent("agent", net.timeMs+testSocketKeyDayMs)
	for name, step := range map[string]struct {
		device testConfigDevice
		brings bool
	}{
		"an Owner's": {device: laptop, brings: true}, "a member's": {device: colleague, brings: true},
		"read only": {device: kiosk}, "for a while": {device: agent}, "unknown": {device: net.device("unknown", net.ownerMemberId)},
	} {
		if brings := net.log.State().BringsOwnStore(step.device.sidecarId, at); brings != step.brings {
			t.Errorf("%s: %t", name, brings)
		}
	}
	net.revokeLost(net.owner, laptop.sidecarId)
	if net.log.State().BringsOwnStore(laptop.sidecarId, at) {
		t.Error("a removed device brings its store")
	}
}
