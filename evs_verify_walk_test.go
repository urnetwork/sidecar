// The refs table over a payload's changes walked once (evsCheckRefRulesWalked; owner decision 815), as a push in parts
// gives them from disk, against the table run over the whole list once for each rights, as VerifyPayloadRefRules ran
// it before: the verdicts and their refusals match in every case, the unjudged one included.

package sidecar

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math/bits"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Over the flags the table turns on, none, each and each pair, each ref kind and one it does not know, a record-class
// repo and a general one, a signer that owns the ref, one that does not and a ref with no owner, a deposit's, the
// erasure's and another ref id, and change lists that create, remove, write on a base and grow a directory, alone and
// mixed, those that write on a base with each path state and none: a judged signer with each of writer and admin, and
// an unjudged one, refused only where an admin's run and a writer's alone both refuse, with the admin's refusal. Mixed rights matter there: a BASE of its own stream that
// both removes and creates is held to removals as an admin and to creations as a writer, so each change passes one of
// the runs while neither run passes them all, and the push is refused. Each verdict takes one walk, which stops once
// every run that asks anything of a change has refused.
func TestEvsPayloadRefRulesWalkedOnceMatchTheWholeList(t *testing.T) {
	repoId := evsTestId("walked repo")
	owner := evsTestId("walked owner")
	other := evsTestId("walked other")
	entryOf := func(kind protocol.EvsEntryKind, version uint64, removed [][]byte) []byte {
		entry := &protocol.EvsEntryVersion{Version: version, Kind: uint32(kind)}
		if kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
			entry.Names = &protocol.EvsNameTable{
				Names:         []*protocol.EvsName{{Token: evsTestToken("1").Bytes(), Kind: uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE), SealedName: evsTestBytes("sealed 1", 32)}},
				RemovedTokens: removed,
			}
		}
		entryBytes, err := proto.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		return entryBytes
	}
	changeOf := func(name string, base uint64, entryBytes []byte) *EvsCheckedChange {
		tokenPath := EvsTokenPath{evsTestToken(name)}
		change := &EvsCheckedChange{
			Change:       &protocol.EvsChange{TokenPath: tokenPath.Components(), BaseEntryVersion: base},
			TokenPath:    tokenPath,
			EntryVersion: entryBytes,
		}
		if entryBytes != nil {
			digest := sha256.Sum256(entryBytes)
			change.Change.EntrySha256 = digest[:]
		}
		return change
	}
	directory := protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY
	file := protocol.EvsEntryKind_EVS_ENTRY_FILE
	creation := changeOf("created", 0, entryOf(file, 1, nil))
	removal := changeOf("removed", 0, nil)
	removal.Change.BaseEntryVersion = 2
	baseWrite := changeOf("written", 3, entryOf(file, 4, nil))
	delta := changeOf("grown", 3, entryOf(directory, 4, nil))
	removingDelta := changeOf("shrunk", 3, entryOf(directory, 4, [][]byte{evsTestToken("0").Bytes()}))
	// a statement read alone: a write on a base with no entry version at hand
	alone := changeOf("alone", 3, entryOf(directory, 4, nil))
	alone.EntryVersion = nil
	lists := map[string][]*EvsCheckedChange{
		"none":                                {},
		"a creation":                          {creation},
		"a removal":                           {removal},
		"a creation, then a removal":          {creation, removal},
		"a removal, then a creation":          {removal, creation},
		"a delta":                             {delta},
		"a delta, then a file's base write":   {delta, baseWrite},
		"a creation, a delta and a removal":   {creation, delta, removal},
		"a base write, then a creation":       {baseWrite, creation},
		"a delta removing a name, a removal":  {removingDelta, removal},
		"a delta read alone, then a creation": {alone, creation},
	}
	paths := map[string]func(change *EvsCheckedChange) *EvsCreatesOnlyPath{
		"no path state": nil,
		"a directory at the base": func(change *EvsCheckedChange) *EvsCreatesOnlyPath {
			return &EvsCreatesOnlyPath{Exists: true, Directory: true, Version: 3}
		},
		"a file at the base": func(change *EvsCheckedChange) *EvsCreatesOnlyPath {
			return &EvsCreatesOnlyPath{Exists: true, Version: 3}
		},
	}
	refKinds := []protocol.EvsRefKind{
		protocol.EvsRefKind_EVS_REF_SHARED, protocol.EvsRefKind_EVS_REF_OWNED, protocol.EvsRefKind_EVS_REF_DEPOSIT,
		protocol.EvsRefKind_EVS_REF_ERASURE, protocol.EvsRefKind(99),
	}
	flagBits := []protocol.EvsPushFlag{
		protocol.EvsPushFlag_EVS_PUSH_FORCE, protocol.EvsPushFlag_EVS_PUSH_DELETE, protocol.EvsPushFlag_EVS_PUSH_BASE,
		protocol.EvsPushFlag_EVS_PUSH_CONSUME, protocol.EvsPushFlag_EVS_PUSH_ERASE, protocol.EvsPushFlag_EVS_PUSH_CLOSURE,
	}
	owners := map[string][]byte{"the signer's": owner.Bytes(), "another's": other.Bytes(), "no owner": nil}
	refIds := map[string]Id{
		"its deposit ref": EvsDepositRefId(repoId, owner), "the erasure ref": EvsErasureRefId(repoId),
		"a stream": evsTestId("walked stream"),
	}
	repoKinds := []protocol.RepoKind{protocol.RepoKind_REPO_KIND_RECORD, protocol.RepoKind_REPO_KIND_GENERAL}

	// the table for rights over the whole list, as it ran before the walk: its refusal whatever the changes are, else
	// the first change it refuses, else what it refuses once every change is taken
	wholeList := func(kind protocol.RepoKind, rights evsRefRights, statement *EvsStatement, changes []*EvsCheckedChange, pathOf func(change *EvsCheckedChange) *EvsCreatesOnlyPath, refId Id) error {
		rule := evsRefRuleOf(kind, rights, statement, repoId, refId, owner)
		if rule.refused != nil {
			return rule.refused
		}
		for _, change := range changes {
			if err := rule.check(change, pathOf); err != nil {
				return err
			}
		}
		return rule.finish(statement.Push)
	}
	// each walk taken, and the changes it gave
	walkCount, visitCount := 0, 0
	walkOf := func(changes []*EvsCheckedChange) evsChangeWalk {
		return func(visit func(change *EvsCheckedChange) error) error {
			walkCount += 1
			for _, change := range changes {
				visitCount += 1
				if err := visit(change); err != nil {
					return err
				}
			}
			return nil
		}
	}
	same := func(got error, want error) bool {
		if got == nil || want == nil {
			return got == nil && want == nil
		}
		return errors.Is(got, ErrEvsStatementRefused) && got.Error() == want.Error()
	}

	compared, refused, mixed := 0, 0, 0
	for _, repoKind := range repoKinds {
		for _, refKind := range refKinds {
			for flags := range 1 << len(flagBits) {
				if 2 < bits.OnesCount(uint(flags)) {
					continue
				}
				pushFlags := uint32(0)
				for i, flag := range flagBits {
					if flags&(1<<i) != 0 {
						pushFlags |= uint32(flag)
					}
				}
				for ownerName, ownerBytes := range owners {
					statement := &EvsStatement{Push: &protocol.EvsPush{
						RefKind: uint32(refKind), Flags: pushFlags, OwnerSidecarId: ownerBytes, SignerSidecarId: owner.Bytes(),
					}}
					for refName, refId := range refIds {
						for listName, changes := range lists {
							onBase := slices.ContainsFunc(changes, func(change *EvsCheckedChange) bool {
								return change.WritesEntry() && change.Change.GetBaseEntryVersion() != 0
							})
							for pathName, pathOf := range paths {
								if pathOf != nil && !onBase {
									// a path state is asked only of a write on a base
									continue
								}
								name := func() string {
									return fmt.Sprintf("repo kind %d, ref kind %d, flags %#x, %s owner, %s, %s, %s", repoKind, refKind, pushFlags, ownerName, refName, listName, pathName)
								}
								for _, rights := range []evsRefRights{{}, {writer: true}, {admin: true}, {writer: true, admin: true}} {
									want := wholeList(repoKind, rights, statement, changes, pathOf, refId)
									walkCount = 0
									got := evsCheckRefTable(repoKind, rights, statement, walkOf(changes), pathOf, repoId, refId, owner)
									if !same(got, want) || 1 < walkCount {
										t.Fatalf("%s, %+v: walked %v in %d walks, the whole list %v", name(), rights, got, walkCount, want)
									}
									compared += 1
								}
								admin := wholeList(repoKind, evsRefRights{writer: true, admin: true}, statement, changes, pathOf, refId)
								writer := wholeList(repoKind, evsRefRights{writer: true}, statement, changes, pathOf, refId)
								want := admin
								if admin != nil && writer == nil {
									want = nil
								}
								walkCount = 0
								got := evsCheckRefTableUnjudged(repoKind, statement, walkOf(changes), pathOf, repoId, refId, owner)
								if !same(got, want) || 1 < walkCount {
									t.Fatalf("%s, unjudged: walked %v in %d walks, the whole list %v", name(), got, walkCount, want)
								}
								compared += 1
								if want != nil {
									refused += 1
								}
								// refused by its changes although each passes one run or the other
								outright := evsRefRuleOf(repoKind, evsRefRights{writer: true, admin: true}, statement, repoId, refId, owner).refused != nil ||
									evsRefRuleOf(repoKind, evsRefRights{writer: true}, statement, repoId, refId, owner).refused != nil
								if want != nil && !outright {
									each := true
									for _, change := range changes {
										one := []*EvsCheckedChange{change}
										if wholeList(repoKind, evsRefRights{writer: true, admin: true}, statement, one, pathOf, refId) != nil &&
											wholeList(repoKind, evsRefRights{writer: true}, statement, one, pathOf, refId) != nil {
											each = false
										}
									}
									if each {
										mixed += 1
									}
								}
							}
						}
					}
				}
			}
		}
	}
	if mixed == 0 {
		t.Fatalf("no case refused whose changes each pass one run: the comparison misses mixed rights")
	}
	t.Logf("%d verdicts compared, %d unjudged refusals, %d refused with each change passing one run", compared, refused, mixed)

	// both unjudged runs refuse at the first change, a BASE of its own stream writing on a base: the walk stops there
	base := &EvsStatement{Push: &protocol.EvsPush{
		RefKind: uint32(protocol.EvsRefKind_EVS_REF_OWNED), Flags: uint32(protocol.EvsPushFlag_EVS_PUSH_BASE),
		OwnerSidecarId: owner.Bytes(), SignerSidecarId: owner.Bytes(),
	}}
	long := []*EvsCheckedChange{baseWrite}
	for range 100 {
		long = append(long, creation)
	}
	walkCount, visitCount = 0, 0
	if err := evsCheckRefTableUnjudged(protocol.RepoKind_REPO_KIND_RECORD, base, walkOf(long), nil, repoId, evsTestId("walked stream"), owner); !errors.Is(err, ErrEvsStatementRefused) {
		t.Fatalf("a BASE writing on a base, unjudged: %v", err)
	}
	if walkCount != 1 || visitCount != 1 {
		t.Fatalf("a walk every run refused at its first change: %d walks, %d changes", walkCount, visitCount)
	}
	// a ref every run refuses whatever its changes are takes no walk
	walkCount = 0
	if err := evsCheckRefTableUnjudged(protocol.RepoKind_REPO_KIND_RECORD, &EvsStatement{Push: &protocol.EvsPush{RefKind: 99}}, walkOf(long), nil, repoId, evsTestId("walked stream"), owner); !errors.Is(err, ErrEvsStatementRefused) || walkCount != 0 {
		t.Fatalf("an unknown ref kind: %v in %d walks", err, walkCount)
	}
	// a walk's own failure is the verdict's, never a refusal
	failed := errors.New("a spool that does not read")
	failing := func(visit func(change *EvsCheckedChange) error) error {
		return failed
	}
	if err := evsCheckRefTableUnjudged(protocol.RepoKind_REPO_KIND_RECORD, base, failing, nil, repoId, evsTestId("walked stream"), owner); !errors.Is(err, failed) || errors.Is(err, ErrEvsStatementRefused) {
		t.Fatalf("a walk that fails: %v", err)
	}
}
