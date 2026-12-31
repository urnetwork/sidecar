//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// What a comparison offers and who could read what it brings (storage_back_compare.go).

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A rule that lets a member read every repo of files, whose target is sixteen zero bytes.
func (self *testConfigNet) readEveryRepo(memberId Id) {
	self.t.Helper()
	self.withAclRows(func(rows *protocol.AclRows) {
		groupId := testConfigId("group of everybody who reads all")
		rows.HasDocument = true
		rows.Atoms = append(rows.Atoms, &protocol.AclAtom{Atom: groupId.Bytes(), MemberIds: [][]byte{memberId.Bytes()}})
		rows.Rules = append(rows.Rules, &protocol.AclRule{
			RuleId: testConfigId("rule of everybody who reads all").Bytes(), SrcAtoms: [][]byte{groupId.Bytes()},
			Targets: []*protocol.AclTarget{{RepoId: make([]byte, len(Id{}))}}, Actions: []uint32{uint32(protocol.AclAction_ACL_ACTION_READ)},
		})
	})
}

// What comes into a repo of its own is read by nobody who couldn't read it where it comes from: not by a member that a
// rule since lets read every repo, by nobody else for a takeout, and the person's own devices are none of others.
func TestNobodyNewReadsWhatComesBack(t *testing.T) {
	net := newTestConfigNet(t)
	repoId := net.createGeneralRepo("notes")
	other := net.admitMemberDevice("ann")
	net.admitDevice(net.owner, net.device("the owner's tablet", net.ownerMemberId), 0)
	before := net.log.State()
	now := time.UnixMilli(net.timeMs)
	readers := func(from *ConfigState, to *ConfigState) []Id {
		t.Helper()
		readerIds, err := storageBackReaders(from, repoId, to, from != nil && storageBackLogsApart(from, to, false), net.owner.sidecarId, now)
		if err != nil {
			t.Fatal(err)
		}
		return readerIds
	}
	if got := readers(before, before); len(got) != 0 {
		t.Errorf("with no rule a new repo is read by %v", got)
	}
	net.readEveryRepo(other.memberId)
	after := net.log.State()
	if got := readers(nil, after); !slices.Equal(got, []Id{other.sidecarId}) {
		t.Errorf("a takeout's files would be read by %v", got)
	}
	// the repo stands, and the member reads it there by the rule
	if got := readers(before, after); len(got) != 0 {
		t.Errorf("one who reads the repo that is here is new to its copy: %v", got)
	}
	// a repo that is gone here is held to its export's own rules
	goneId := testConfigId("a repo that only the export has")
	if got, err := storageBackReaders(before, goneId, after, false, net.owner.sidecarId, now); err != nil || !slices.Equal(got, []Id{other.sidecarId}) {
		t.Errorf("a repo that is gone would be read by %v, %v", got, err)
	}
}

// A full copy's log may have shut somebody out in an entry that the storage's log lost with its holder, and what was written after
// that comes back with the copy. They read the repo again by today's log, and are named all the same.
func TestNobodyShutOutInALostEntryReadsWhatComesBack(t *testing.T) {
	log := func() (*testConfigNet, Id, testConfigDevice) {
		net := newTestConfigNet(t)
		repoId := net.createGeneralRepo("notes")
		other := net.admitMemberDevice("ann")
		net.readEveryRepo(other.memberId)
		return net, repoId, other
	}
	copied, repoId, other := log()
	storage, _, _ := log()
	last := storage.log.State()
	copied.revokeLost(copied.owner, other.sidecarId)
	shutOut := copied.log.State()
	storage.createGeneralRepo("what the storage went on with")
	storage.createGeneralRepo("and with more")
	wentOn := storage.log.State()
	if !bytes.Equal(shutOut.GenesisSha256(), wentOn.GenesisSha256()) {
		t.Fatal("the two logs are of two storages")
	}
	if _, err := wentOn.At(shutOut.Pin()); !errors.Is(err, ErrGkmAuthOffChain) {
		t.Fatalf("the logs went one way: %v", err)
	}
	if _, err := last.At(shutOut.Pin()); !errors.Is(err, ErrGkmAuthAhead) {
		t.Fatalf("the storage that ends before the entry: %v", err)
	}
	now := time.UnixMilli(max(copied.timeMs, storage.timeMs))
	for name, to := range map[string]*ConfigState{"went another way": wentOn, "ends before the entry": last} {
		for _, isCopy := range []bool{false, true} {
			if !storageBackLogsApart(shutOut, to, isCopy) {
				t.Errorf("%s: the logs count as one", name)
			}
		}
		if got, err := storageBackReaders(shutOut, repoId, to, true, storage.owner.sidecarId, now); err != nil || !slices.Equal(got, []Id{other.sidecarId}) {
			t.Errorf("%s: it would be read by %v, %v", name, got, err)
		}
	}
	// the page's line, as a comparison gets there: it opens the source after it was made
	line := func(own *ConfigState, source *ConfigState, isCopy bool) *storageBackPart {
		t.Helper()
		compare := &storageBackCompare{
			sidecar: &Sidecar{clock: newTestAttestClock(now)}, own: own, sidecarId: storage.owner.sidecarId, canName: true, names: map[Id]string{},
			record: &storageBackRecord{SourceKind: StorageBringBackExport, SourceId: NewId(), MadeAtMs: 1795162500000, Own: true, Copy: isCopy},
		}
		compare.setSource(&storageBackSource{state: source})
		readerIds, err := compare.readers(compare.source.state, repoId)
		if err != nil {
			t.Fatal(err)
		}
		part := &storageBackPart{
			StorageBringBackPart: StorageBringBackPart{Key: repoId.String(), Kind: StorageBroughtRepositories, Name: "notes"},
			SourceId:             &repoId, Way: storageBackWayFiles,
		}
		return compare.countedParts(part, &storageBackCount{all: 1, missing: 1}, false, len(readerIds) != 0)[0]
	}
	for _, own := range []*ConfigState{wentOn, last} {
		if closed := line(own, shutOut, true); closed.CanChoose || closed.Chosen || closed.Stayed != StorageStaysNewReaders {
			t.Errorf("the page offers what somebody shut out would read: %+v", closed)
		}
	}
	if open := line(wentOn, wentOn, true); !open.CanChoose || !open.Chosen {
		t.Errorf("the page doesn't offer what nobody new would read: %+v", open)
	}
	// the other way round today's log is the stricter one, and it was before
	if got, err := storageBackReaders(last, repoId, shutOut, storageBackLogsApart(last, shutOut, true), copied.owner.sidecarId, now); err != nil || len(got) != 0 {
		t.Errorf("one who is out today is named: %v, %v", got, err)
	}

	// once the storage no longer keeps the place where the two parted, only a copy counts as apart
	long := newTestConfigNet(t)
	long.admitMemberDevice("ann")
	early := long.log.State()
	long.admitMemberDevice("ben")
	long.foldPast(long.n)
	folded := long.log.State()
	if _, err := folded.At(early.Pin()); !errors.Is(err, ErrGkmAuthNotRetained) {
		t.Fatalf("a place that is folded away: %v", err)
	}
	if storageBackLogsApart(early, folded, false) || !storageBackLogsApart(early, folded, true) || storageBackLogsApart(folded, folded, true) {
		t.Error("what can't be told is an old export's, and not a copy's")
	}
}

// The lines a count makes: what is missing chosen for the person, what was erased on a line of its own that nobody chose,
// what somebody else could read not to be chosen at all, and each under a name that nothing here has.
func TestTheLinesOfAPart(t *testing.T) {
	sourceId, takenId := NewId(), NewId()
	record := &storageBackRecord{
		SourceKind: StorageBringBackExport, SourceId: NewId(), MadeAtMs: 1795162500000, Made: map[string]Id{},
	}
	label := record.label()
	compare := &storageBackCompare{record: record, canName: true, names: map[Id]string{
		sourceId: "notes", takenId: storageMigrateKeptName("notes", label),
	}}
	part := func() *storageBackPart {
		return &storageBackPart{
			StorageBringBackPart: StorageBringBackPart{Key: sourceId.String(), Kind: StorageBroughtRepositories, Name: "notes"},
			SourceId:             &sourceId, Way: storageBackWayFiles,
		}
	}
	both := compare.countedParts(part(), &storageBackCount{all: 5, missing: 2, missingBytes: 20, erased: 1, erasedByteCount: 7}, false, false)
	if len(both) != 2 {
		t.Fatalf("%d lines", len(both))
	}
	missing, erased := both[0], both[1]
	wantAs := storageMigrateKeptName("notes", label+" 2")
	if missing.State != StorageBringBackDiffers || !missing.Chosen || !missing.CanChoose || missing.Count != 2 || missing.ByteCount != 20 || missing.As != wantAs {
		t.Errorf("what is missing: %+v", missing)
	}
	if erased.State != StorageBringBackErased || erased.Chosen || !erased.CanChoose || erased.Count != 1 || erased.ByteCount != 7 || !erased.Erased || erased.Key == missing.Key {
		t.Errorf("what was erased: %+v", erased)
	}
	if same := compare.countedParts(part(), &storageBackCount{all: 5}, false, false); len(same) != 1 || same[0].State != StorageBringBackSame || same[0].CanChoose || same[0].Chosen || same[0].As != "" {
		t.Errorf("what is the same: %+v", same)
	}
	if closed := compare.countedParts(part(), &storageBackCount{all: 1, missing: 1}, false, true); closed[0].CanChoose || closed[0].Chosen || closed[0].Stayed != StorageStaysNewReaders {
		t.Errorf("what somebody else could read: %+v", closed[0])
	}
	compare.canName = false
	if closed := compare.countedParts(part(), &storageBackCount{all: 1, missing: 1}, false, false); closed[0].CanChoose || closed[0].Stayed != StorageStaysRules {
		t.Errorf("a device that names no repo: %+v", closed[0])
	}
	// a repo that is gone here goes on under its own name
	compare.canName, compare.names = true, map[Id]string{}
	if gone := compare.countedParts(part(), &storageBackCount{all: 1, missing: 1}, true, false); gone[0].State != StorageBringBackMissing || gone[0].As != "" {
		t.Errorf("a repo that is gone: %+v", gone[0])
	}
}
