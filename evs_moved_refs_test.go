//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network's log years after a move: the pin of what the move's device signed is in at's hands, and the merge entry stands.
type evsMovedEntryConfig struct {
	*evsTestConfig
	entry *ConfigHostedMerge
	at    func(pin *bridge.AuthPin) (GkmAuthView, error)
}

func (self *evsMovedEntryConfig) At(pin *bridge.AuthPin) (GkmAuthView, error) { return self.at(pin) }

func (self *evsMovedEntryConfig) HostedStoreMergeOf(sourceGenesisSha256 [sha256.Size]byte) (ConfigHostedMerge, bool) {
	if self.entry == nil || self.entry.SourceGenesisSha256 != sourceGenesisSha256 {
		return ConfigHostedMerge{}, false
	}
	return *self.entry, true
}

// The fold that evs makes and the tree that the mover makes give one root, and each ref's proof reaches it from that ref at
// that head alone.
func TestEvsMovedRefsProveThemselvesOneByOne(t *testing.T) {
	repoId := evsTestId("a merged repo")
	type ref struct {
		refId   Id
		version uint64
		chain   [sha256.Size]byte
	}
	roots := map[[sha256.Size]byte]int{}
	for count := range 20 {
		refs := []ref{}
		for i := range count {
			refs = append(refs, ref{evsTestId(fmt.Sprintf("ref %d", i)), uint64(i%4 + 1), sha256.Sum256([]byte{byte(i)})})
		}
		slices.SortFunc(refs, func(a ref, b ref) int { return a.refId.Cmp(b.refId) })
		fold, moved := NewEvsMigrationRefsFold(repoId), NewEvsMovedRefs(repoId)
		for i, ref := range refs {
			fold.Add(ref.refId, ref.version, ref.chain)
			moved.Add(ref.refId, ref.version, ref.chain)
			// one that never had a version is in neither
			empty := evsTestId(fmt.Sprintf("an empty ref %d", i))
			fold.Add(empty, 0, [sha256.Size]byte{})
			moved.Add(empty, 0, [sha256.Size]byte{})
		}
		root := moved.Digest()
		if fold.Digest() != root {
			t.Fatalf("%d refs have two roots", count)
		}
		if other, ok := roots[root]; ok {
			t.Fatalf("%d and %d refs have one root", count, other)
		}
		roots[root] = count
		for _, ref := range refs {
			proof, ok := moved.Proof(ref.refId)
			boundary := &EvsMovedBoundary{RepoId: repoId, RefId: ref.refId, Version: ref.version, Chain: ref.chain, RefsProof: proof}
			if !ok || !boundary.amongRefs(root) {
				t.Fatalf("a ref of %d doesn't prove itself", count)
			}
			for name, change := range map[string]func(boundary *EvsMovedBoundary){
				"another repo":    func(boundary *EvsMovedBoundary) { boundary.RepoId = evsTestId("another repo") },
				"another ref":     func(boundary *EvsMovedBoundary) { boundary.RefId = evsTestId("another ref") },
				"a later version": func(boundary *EvsMovedBoundary) { boundary.Version += 1 },
				"another history": func(boundary *EvsMovedBoundary) { boundary.Chain[0] ^= 1 },
				"no proof":        func(boundary *EvsMovedBoundary) { boundary.RefsProof = nil },
				"a leaf of its own choice": func(boundary *EvsMovedBoundary) {
					boundary.RefsProof = proto.Clone(boundary.RefsProof).(*protocol.EvsMerkleProof)
					boundary.RefsProof.Leaf = evsMovedRefLeaf(repoId, ref.refId, ref.version, ref.chain)
				},
			} {
				changed := *boundary
				change(&changed)
				if changed.amongRefs(root) {
					t.Fatalf("%s proves itself among %d", name, count)
				}
			}
		}
		if _, ok := moved.Proof(evsTestId("a ref that isn't there")); ok {
			t.Fatal("a ref that isn't there has a proof")
		}
	}
}

// What a device brought in counts after it was removed, and after the log dropped the pins of its move, by the merge entry
// alone: this very ref and head, by that device, in that move, in a repo that the entry names. The device adds nothing to
// it, whatever date it writes (decision 1439).
func TestEvsMovedCountsByTheEntryOnceItsDeviceIsGone(t *testing.T) {
	world := newEvsTestWorld(t)
	device := evsMovedTestAdmin(world)
	historical := world.config
	otherRefId := evsTestId("another ref of the repo")
	args := evsMovedTestArgs(world, 4, sha256.Sum256([]byte("the moved history")))
	args.Auth = historical.Pin()
	refsOf := func(version uint64, more ...Id) *EvsMovedRefs {
		ids := append([]Id{world.refId, otherRefId}, more...)
		slices.SortFunc(ids, Id.Cmp)
		refs := NewEvsMovedRefs(world.repoId)
		for _, refId := range ids {
			if refId == world.refId {
				refs.Add(refId, version, args.Chain)
			} else {
				refs.Add(refId, 1, sha256.Sum256(refId.Bytes()))
			}
		}
		return refs
	}
	brought := refsOf(args.Version)
	entry := ConfigHostedMerge{
		SourceGenesisSha256: [sha256.Size]byte(args.SourceGenesisSha256), SidecarId: device.sidecarId, MigrationId: args.MigrationId, At: 3,
		Repos: []ConfigHostedMergeRepo{{RepoId: world.repoId, RefsSha256: brought.Digest(), GroupFormSha256: sha256.Sum256([]byte("a form"))}},
	}
	args.RefsProof, _ = brought.Proof(world.refId)
	sign := func(args EvsMovedArgs) []byte {
		t.Helper()
		signed, err := SignEvsMoved(device.sign, &args)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	larger := refsOf(args.Version, evsTestId("a ref made since"))
	added := *args
	added.RefId, added.Version, added.Chain = evsTestId("a ref made since"), 1, sha256.Sum256(evsTestId("a ref made since").Bytes())
	added.RefsProof, _ = larger.Proof(added.RefId)
	longer := *args
	longer.Version = 5
	longer.RefsProof, _ = refsOf(5).Proof(world.refId)
	unproven := *args
	unproven.RefsProof = nil
	secondCopy := *args
	secondCopy.MigrationId = NextHostedMergeArrivalId(args.MigrationId)
	foreignCopy := *args
	foreignCopy.MigrationId = evsTestId("another move")
	removed := &bridge.SidecarRow{SidecarId: device.sidecarId.Bytes(), RevokedAt: 9}
	compromisedFrom := func(from uint64) *bridge.SidecarRow {
		return &bridge.SidecarRow{SidecarId: device.sidecarId.Bytes(), RevokedAt: 9, Cascades: []*bridge.CascadeSpanRow{{From: from, Until: 9}}}
	}
	standing := &bridge.SidecarRow{SidecarId: device.sidecarId.Bytes()}
	withEntry := func(change func(entry *ConfigHostedMerge)) *ConfigHostedMerge {
		changed := entry
		changed.Repos = slices.Clone(entry.Repos)
		change(&changed)
		return &changed
	}
	for _, c := range []struct {
		name  string
		args  EvsMovedArgs
		entry *ConfigHostedMerge
		row   *bridge.SidecarRow
		// taken once the pin is no longer retained, and while it is
		past     bool
		retained bool
	}{
		{name: "removed later", args: *args, entry: &entry, row: removed, past: true, retained: true},
		{name: "lost from a later day on", args: *args, entry: &entry, row: compromisedFrom(4), past: true, retained: true},
		{name: "there still", args: *args, entry: &entry, row: standing, past: true, retained: true},
		{name: "a copy made anew", args: secondCopy, entry: &entry, row: removed, past: true, retained: true},
		{name: "lost from the move's day on", args: *args, entry: &entry, row: compromisedFrom(3)},
		{name: "lost from before the move on", args: *args, entry: &entry, row: compromisedFrom(1)},
		{name: "no entry", args: *args, row: removed},
		{name: "another device's entry", args: *args, row: removed, entry: withEntry(func(entry *ConfigHostedMerge) { entry.SidecarId = evsTestId("another device") })},
		{name: "another move", args: foreignCopy, entry: &entry, row: removed},
		{name: "a repo activated later", args: *args, row: removed, entry: withEntry(func(entry *ConfigHostedMerge) { entry.Repos[0].RepoId = evsTestId("another repo") })},
		{name: "an entry that names no repo", args: *args, row: removed, entry: withEntry(func(entry *ConfigHostedMerge) { entry.Repos = nil })},
		{name: "a ref more", args: added, entry: &entry, row: removed},
		{name: "a longer history", args: longer, entry: &entry, row: removed},
		{name: "no proof", args: unproven, entry: &entry, row: removed},
	} {
		for _, retained := range []bool{false, true} {
			state := &evsMovedEntryConfig{
				evsTestConfig: &evsTestConfig{
					pinVersion: 12, identityKeys: map[Id][]byte{device.sidecarId: device.publicKey()}, rows: map[Id]*bridge.SidecarRow{device.sidecarId: c.row},
					repo: &protocol.AclRepo{RepoId: world.repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Admins: historical.repo.Admins},
				},
				entry: c.entry,
				at: func(*bridge.AuthPin) (GkmAuthView, error) {
					if retained {
						return historical, nil
					}
					return nil, ErrGkmAuthNotRetained
				},
			}
			boundary, err := VerifyEvsMoved(state, sign(c.args), world.repoId, c.args.RefId)
			if want := retained && c.retained || !retained && c.past; want != (err == nil) || err != nil && !errors.Is(err, ErrEvsStatementRefused) {
				t.Errorf("%s, retained %t: %v", c.name, retained, err)
			} else if want && (boundary.Version != c.args.Version || boundary.SignerId != device.sidecarId) {
				t.Errorf("%s, retained %t: the boundary is %+v", c.name, retained, boundary)
			}
		}
	}
}

// A reader that starts years later, its log's oldest base long after the move and the device removed, reads the files that it
// brought in. Without the entry it doesn't.
func TestEvsMovedFilesOutliveTheDeviceThatBroughtThem(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	world.push(&evsTestChange{path: "a.txt", content: []byte("2")})
	device := evsMovedTestAdmin(world)
	refs := NewEvsMovedRefs(world.repoId)
	refs.Add(world.refId, 2, world.commits[1].chain)
	args := evsMovedTestArgs(world, 2, world.commits[1].chain)
	args.Auth = &bridge.AuthPin{Version: 7, Chain: evsTestBytes("auth chain", 32)}
	args.RefsProof, _ = refs.Proof(world.refId)
	signed, err := SignEvsMoved(device.sign, args)
	if err != nil {
		t.Fatal(err)
	}
	world.config.rows[device.sidecarId] = &bridge.SidecarRow{SidecarId: device.sidecarId.Bytes(), RevokedAt: 20}
	later := func(entry *ConfigHostedMerge) *evsMovedEntryConfig {
		return &evsMovedEntryConfig{evsTestConfig: world.config, entry: entry, at: func(pin *bridge.AuthPin) (GkmAuthView, error) {
			if pin.GetVersion() == args.Auth.GetVersion() {
				return nil, ErrGkmAuthNotRetained
			}
			// what the files were signed at lies in the log that the device left
			return nil, ErrGkmAuthOffChain
		}}
	}
	entry := &ConfigHostedMerge{
		SourceGenesisSha256: [sha256.Size]byte(args.SourceGenesisSha256), SidecarId: device.sidecarId, MigrationId: args.MigrationId, At: 8,
		Repos: []ConfigHostedMergeRepo{{RepoId: world.repoId, RefsSha256: refs.Digest()}},
	}
	// one that joins and one that starts again: neither has more than the log and what evs serves
	for _, name := range []string{"a device that joins", "one that starts again"} {
		reader := evsTestFormat2Reader(t, world)
		reader.client.args.Config = func() GkmAuthView { return later(entry) }
		if _, err := reader.client.verifier.AcceptMoved(signed, world.repoId, world.refId); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if content, _, err := evsTestRead(t, reader, world, "a.txt"); err != nil || string(content) != "2" {
			t.Fatalf("%s reads %q, %v", name, content, err)
		}
		evsTestRequireNoAlarm(t, name, reader)
	}
	reader := evsTestFormat2Reader(t, world)
	reader.client.args.Config = func() GkmAuthView { return later(nil) }
	if _, err := reader.client.verifier.AcceptMoved(signed, world.repoId, world.refId); !errors.Is(err, ErrEvsStatementRefused) {
		t.Fatalf("a boundary that no entry names: %v", err)
	}
	if _, _, err := evsTestRead(t, reader, world, "a.txt"); !errors.Is(err, ErrEvsStatementRefused) {
		t.Fatalf("files that no entry names: %v", err)
	}
}

// The same in a network's own log: the laptop that gave its store over is removed, two bases later no reader holds a pin of
// the move, and one that followed all along, one that starts again and one that joins take its files and its keys. They take
// nothing that it signs since, and nothing at all once it is known that it was in other hands when it moved.
func TestHostedMergeEntryKeepsWhatItsDeviceBrought(t *testing.T) {
	set, revoke := bridge.SignedType_SIGNED_INDEXER_SET, bridge.SignedType_SIGNED_SIDECAR_REVOKE
	for _, c := range []struct {
		name  string
		since func(entryAt uint64) uint64
		stays bool
	}{
		{name: "sold", stays: true},
		{name: "lost after the move", since: func(entryAt uint64) uint64 { return entryAt + 1 }, stays: true},
		{name: "in other hands when it moved", since: func(entryAt uint64) uint64 { return entryAt }},
		{name: "in other hands before", since: func(entryAt uint64) uint64 { return entryAt - 1 }},
	} {
		net := newTestConfigNet(t)
		laptop := net.designated("laptop")
		repoId, refId := testConfigId("the laptop's notes"), testConfigId("a ref of the notes")
		net.mustPost(laptop, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
		})
		pin, genesis, moveId := net.log.State().Pin(), sha256.Sum256([]byte("laptop")), testConfigId("laptop's move")
		boundary := func(version uint64) ([]byte, [sha256.Size]byte) {
			t.Helper()
			refs, chain := NewEvsMovedRefs(repoId), sha256.Sum256([]byte("the notes' history"))
			refs.Add(refId, version, chain)
			proof, _ := refs.Proof(refId)
			signed, err := SignEvsMoved(func(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
				return testConfigSignedOf(laptop, purpose, signedType, body), nil
			}, &EvsMovedArgs{
				RepoId: repoId, RefId: refId, Version: version, Chain: chain, MigrationId: moveId, SourceGenesisSha256: genesis[:], Auth: pin, RefsProof: proof,
			})
			if err != nil {
				t.Fatal(err)
			}
			return signed, refs.Digest()
		}
		form := func(ladder string) []byte {
			t.Helper()
			moved := &GkmMovedLadder{MigrationId: moveId, SourceGenesis: genesis, Digest: sha256.Sum256([]byte(ladder)), Cause: GkmCauseRemove}
			signed, err := gkmSignedBytes(testConfigSignedOf(laptop, "group-form", bridge.SignedType_SIGNED_GROUP_FORM, testConfigMarshal(t, &protocol.GroupForm{
				RepoId: repoId.Bytes(), GroupId: testConfigId("the new group").Bytes(), PreviousGroupId: testConfigId("the old group").Bytes(),
				Generation: 1, Auth: pin, Moved: moved.Bytes(),
			})))
			if err != nil {
				t.Fatal(err)
			}
			return signed
		}
		files, refsSha256 := boundary(4)
		keys := form("the ladder")
		keysSha256 := sha256.Sum256(keys)
		entry := net.hostedMergeSet(laptop, "laptop")
		entry.Merge.Repos = []*protocol.HostedMergeRepo{{RepoId: repoId.Bytes(), RefsSha256: refsSha256[:], GroupFormSha256: keysSha256[:]}}
		entryAt := net.mustPost(laptop, set, entry).Pin.GetVersion()
		net.mustPost(laptop, set, net.hostedMergeEnd(laptop, "laptop"))
		longer, _ := boundary(5)
		otherKeys := form("another ladder")

		removal := net.revocation(laptop, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED)
		if c.since != nil {
			removal = net.compromise(laptop, c.since(entryAt))
		}
		look := func(when string, name string, state *ConfigState, stays bool) {
			t.Helper()
			moved, err := VerifyEvsMoved(state, files, repoId, refId)
			if stays != (err == nil) || stays && (moved.Version != 4 || moved.SignerId != laptop.sidecarId) || !stays && !errors.Is(err, ErrEvsStatementRefused) {
				t.Errorf("%s, %s, %s: the files: %v", c.name, when, name, err)
			}
			_, carried, err := GkmVerifyMovedGroupForm(state, repoId, keys)
			if stays != (err == nil) || stays && carried.MigrationId != moveId || !stays && !errors.Is(err, ErrGkmNotWriter) {
				t.Errorf("%s, %s, %s: the keys: %v", c.name, when, name, err)
			}
		}
		look("before the removal", "the network's reader", net.log.State(), true)
		// nothing that a device brought in keeps a person from removing it
		net.mustPost(net.owner, revoke, removal)
		look("right after it", "the network's reader", net.log.State(), c.stays)
		net.foldPast(net.n)
		joined, gate := net.startedReaders()
		for name, reader := range map[string]*ConfigLog{"one that followed": net.log, "one that joins": joined, "a reader of rows": gate} {
			state := reader.State()
			if _, err := state.At(pin); !errors.Is(err, ErrGkmAuthNotRetained) {
				t.Fatalf("%s still keeps the pin of the move: %v", name, err)
			}
			look("two bases later", name, state, c.stays)
			if _, err := VerifyEvsMoved(state, longer, repoId, refId); !errors.Is(err, ErrEvsStatementRefused) {
				t.Errorf("%s, %s: a longer history: %v", c.name, name, err)
			}
			if _, _, err := GkmVerifyMovedGroupForm(state, repoId, otherKeys); !errors.Is(err, ErrGkmNotWriter) {
				t.Errorf("%s, %s: other keys: %v", c.name, name, err)
			}
			if _, err := VerifyEvsMoved(state, files, testConfigId("another repo"), refId); err == nil {
				t.Errorf("%s, %s: the files of another repo", c.name, name)
			}
		}
		net.everyVerifierAgrees()
	}
}

// The largest entry stays under what any reader takes at once, and its row under a base's.
func TestHostedMergeEntryOfTheMostReposIsSmall(t *testing.T) {
	net := newTestConfigNet(t)
	laptop := net.designated("laptop")
	entry := net.hostedMergeSet(laptop, "laptop")
	digest := sha256.Sum256([]byte("a digest"))
	for i := range ConfigHostedMergeWriterMaxCount {
		id := Id{0xff, byte(i >> 8), byte(i)}
		entry.Merge.Writers = append(entry.Merge.Writers, &protocol.HostedMergeWriter{SidecarId: id.Bytes(), IdentityKeySha256: digest[:]})
	}
	for i := range ConfigHostedMergeRepoMaxCount {
		id := Id{1, byte(i >> 8), byte(i)}
		entry.Merge.Repos = append(entry.Merge.Repos, &protocol.HostedMergeRepo{RepoId: id.Bytes(), RefsSha256: digest[:], GroupFormSha256: digest[:]})
	}
	signed := net.sign(laptop, bridge.SignedType_SIGNED_INDEXER_SET, entry)
	if size := base64.StdEncoding.EncodedLen(len(signed)); 256<<10 <= size {
		t.Fatalf("an entry of %d repos has %d bytes, %d in base64", ConfigHostedMergeRepoMaxCount, len(signed), size)
	}
	net.mustPost(laptop, bridge.SignedType_SIGNED_INDEXER_SET, entry)
	net.foldPast(net.n)
	joined, _ := net.startedReaders()
	merge, given := joined.State().HostedStoreMerge(laptop.sidecarId)
	if !given || len(merge.Repos) != ConfigHostedMergeRepoMaxCount || len(merge.Writers) != ConfigHostedMergeWriterMaxCount {
		t.Fatalf("a device that joins reads %d repos, %d writers", len(merge.Repos), len(merge.Writers))
	}
	last := Id{1, byte((ConfigHostedMergeRepoMaxCount - 1) >> 8), byte((ConfigHostedMergeRepoMaxCount - 1) & 0xff)}
	if brought, named := merge.Repo(last); !named || brought.RefsSha256 != digest || brought.GroupFormSha256 != digest {
		t.Fatalf("the last repo is %+v, %v", brought, named)
	}
	net.everyVerifierAgrees()
}

// A statement as a device signs it.
func testConfigSignedOf(device testConfigDevice, purpose string, signedType bridge.SignedType, body []byte) *bridge.Signed {
	signed := &bridge.Signed{
		Body: body, SignerId: device.sidecarId.Bytes(), Signature: device.signingKey().Sign(purpose, signedType, body), Type: uint32(signedType),
	}
	if SignedCarriesSignerKey(signedType) {
		signed.PublicKey = slices.Clone(testIdentityPublicKey(device.key))
	}
	return signed
}
