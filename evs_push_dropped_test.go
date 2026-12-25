package sidecar

// Reads of a push whose segment a drop took versions from (evs_push_dropped.go).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// payload with the entry version of each of tokenPaths as zeros of its length, the rest as it was.
func evsTestZeroed(t testing.TB, statement *EvsStatement, payload []byte, tokenPaths []EvsTokenPath) []byte {
	t.Helper()
	if len(tokenPaths) == 0 {
		return payload
	}
	checked, err := EvsCheckStoredPayload(statement, payload)
	if err != nil {
		t.Fatal(err)
	}
	payload = bytes.Clone(payload)
	entries, err := EvsEntryVersionItems(payload, false)
	if err != nil {
		t.Fatal(err)
	}
	index, count := 0, 0
	for _, change := range checked.Changes {
		if !change.WritesEntry() {
			continue
		}
		if slices.ContainsFunc(tokenPaths, func(tokenPath EvsTokenPath) bool { return tokenPath.Compare(change.TokenPath) == 0 }) {
			clear(entries[index])
			count += 1
		}
		index += 1
	}
	if count != len(tokenPaths) {
		t.Fatalf("%d of %d entries zeroed", count, len(tokenPaths))
	}
	return payload
}

// A world whose signer administers the repo, read by format-2 readers.
func newEvsTestDroppedWorld(t *testing.T) *evsTestWorld {
	return evsTestDroppedWorldOf(newEvsTestWorld(t))
}

// The world with a format 2 reader, its signer as the repo's admin and no content zeroed yet, which is what a DROP
// needs.
func evsTestDroppedWorldOf(world *evsTestWorld) *evsTestWorld {
	world.format2Reader = true
	world.config.repo.Admins = []*protocol.AclRepoAdminRow{{SidecarId: world.signer.sidecarId.Bytes()}}
	world.zeroed = map[uint64][]EvsTokenPath{}
	return world
}

// Commits a DROP of every version of path, its newest content written again as the one that stays, and serves each
// dropped version as zeros from then on, as evs does once an open window passed: the DROP's version and id.
func (self *evsTestWorld) drop(path string, content string) (uint64, Id) {
	self.t.Helper()
	self.stateLock.Lock()
	wrote := []uint64{}
	for _, version := range self.paths[path].versions {
		wrote = append(wrote, version.commitVersion)
	}
	self.stateLock.Unlock()
	version, dropId := self.dropAfter(path, content, 0)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, at := range wrote {
		if !slices.ContainsFunc(self.zeroed[at], func(tokenPath EvsTokenPath) bool { return tokenPath.Compare(self.tokens(path)) == 0 }) {
			self.zeroed[at] = append(self.zeroed[at], self.tokens(path))
		}
	}
	return version, dropId
}

// The DROP alone, its window windowMs long: evs still serves what it lists.
func (self *evsTestWorld) dropAfter(path string, content string, windowMs int64) (uint64, Id) {
	self.t.Helper()
	self.stateLock.Lock()
	state := self.paths[path]
	listed := [][]byte{}
	for _, version := range state.versions {
		digest := sha256.Sum256(version.entryBytes)
		listed = append(listed, digest[:])
	}
	through := state.newest + 1
	self.stateLock.Unlock()
	dropId := evsTestId("drop of " + path)
	head, _ := self.head()
	body := &protocol.EvsDropHistory{
		DropId: dropId.Bytes(), Action: evsDropActionDrop, NotBeforeMs: 1767225600000 + int64(head+1) + windowMs,
		Paths: []*protocol.EvsDropPath{{
			Lineage:        []*protocol.EvsSourcePath{{Epoch: 1, TokenPath: self.tokens(path).Components()}},
			ThroughVersion: through, Boundary: evsDropBoundaryWritten,
		}},
	}
	lists, err := EvsBuildDropLists(body.Paths, [][][]byte{listed})
	if err != nil {
		self.t.Fatal(err)
	}
	return self.pushDrop(body, lists, &evsTestChange{path: path, content: []byte(content)}), dropId
}

// Pushes a drop of history with its lists, beside changes, and answers its version.
func (self *evsTestWorld) pushDrop(body *protocol.EvsDropHistory, lists []byte, changes ...*evsTestChange) uint64 {
	self.t.Helper()
	bodyBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
	if err != nil {
		self.t.Fatal(err)
	}
	self.nextFlags, self.nextDropBody, self.nextDropLists = uint32(protocol.EvsPushFlag_EVS_PUSH_DROP), bodyBytes, lists
	return self.push(changes...)
}

// Commits a cancel of the drop dropId that committed at version.
func (self *evsTestWorld) cancelDrop(dropId Id, version uint64) uint64 {
	self.t.Helper()
	return self.pushDrop(&protocol.EvsDropHistory{
		DropId: evsTestId("cancel").Bytes(), Action: evsDropActionCancel, CancelsDropId: dropId.Bytes(), CancelsVersion: version,
	}, nil)
}

// The ref's history on reader, walked and verified to the head.
func evsTestVerifiedHistory(t *testing.T, reader *evsTestClient, world *evsTestWorld) *EvsVerifiedHead {
	t.Helper()
	repo := reader.client.Repo(world.repoId)
	head, err := repo.pinnedHead(t.Context(), world.refId)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := repo.verifiedHistory(t.Context(), head)
	if err != nil {
		t.Fatal(err)
	}
	return verified
}

// Provenance of a file whose push also wrote a version a drop took reads the push's sealed metadata past the zeros.
func TestEvsProvenanceReadsPastADroppedVersion(t *testing.T) {
	world := newEvsTestDroppedWorld(t)
	sealed, err := EvsSealMetadata(evsTestKeys(t, world.repoId, 1).manifest, &protocol.EvsSealedMetadata{Provenance: &protocol.EvsProvenance{}})
	if err != nil {
		t.Fatal(err)
	}
	world.nextMetadata = sealed
	world.push(&evsTestChange{path: "", children: []string{"a.txt", "b.txt"}},
		&evsTestChange{path: "a.txt", content: []byte("alpha")}, &evsTestChange{path: "b.txt", content: []byte("beside")})
	world.drop("a.txt", "alpha")
	reader := world.reader(t, evsTestId("provenance reader"))
	read, err := reader.client.Repo(world.repoId).Provenance(t.Context(), &EvsReadArgs{Path: "b.txt"})
	if err != nil || read == nil || read.Refused {
		t.Fatalf("the provenance of the file beside a dropped version: %+v, %v", read, err)
	}
	if alarms := reader.eventsOf(SidecarEventEvsAlarm); len(alarms) != 0 {
		t.Errorf("alarms %+v", alarms)
	}
}

// The erasure note a DROP carries reads past what a later drop took of the DROP's own push, its kept head.
func TestEvsErasureNoteReadsPastADroppedVersion(t *testing.T) {
	world := newEvsTestDroppedWorld(t)
	world.push(&evsTestChange{path: "", children: []string{"a.txt"}}, &evsTestChange{path: "a.txt", content: []byte("alpha")})
	manifest := evsTestKeys(t, world.repoId, 1).manifest
	sealed, err := EvsSealMetadata(manifest, &protocol.EvsSealedMetadata{ErasureNote: []byte("the note")})
	if err != nil {
		t.Fatal(err)
	}
	world.nextMetadata = sealed
	first, _ := world.drop("a.txt", "beta")
	world.drop("a.txt", "gamma")
	if len(world.zeroed[first]) != 1 {
		t.Fatal("the second drop took nothing of the first's push")
	}
	reader := world.reader(t, evsTestId("erasure reader"))
	verified := evsTestVerifiedHistory(t, reader, world)
	checked, note, err := reader.client.Repo(world.repoId).erasureNoteOf(t.Context(), verified, verified.Statements[first-1])
	if err != nil || string(note) != "the note" || checked.Drop == nil {
		t.Fatalf("the first DROP's note %q, body %+v: %v", note, checked, err)
	}
}

// The index's retained files are listed past a version a drop took of a file one of their pushes also wrote.
func TestIndexRetainedFilesPastADroppedVersion(t *testing.T) {
	world := newEvsTestDroppedWorld(t)
	reader := world.reader(t, evsTestId("retained reader"))
	store := newIndexEvsStore(reader.client.Repo(world.repoId), nil, false)
	shard := indexNewPaths(false, 1).allShard(0)
	changes := []*evsTestChange{{path: shard, content: []byte("postings")}, {path: "a.txt", content: []byte("alpha")}}
	components := strings.Split(shard, "/")
	for i := 1; i < len(components); i += 1 {
		changes = append(changes, &evsTestChange{path: strings.Join(components[:i], "/"), children: components[i : i+1]})
	}
	world.push(append(changes, &evsTestChange{path: "", children: []string{components[0], "a.txt"}})...)
	world.drop("a.txt", "alpha")
	writes, err := store.retainedFileWrites(t.Context(), evsTestVerifiedHistory(t, reader, world))
	if err != nil || len(writes) != 1 || !writes[shard][1] {
		t.Fatalf("the index's retained writes %v: %v", writes, err)
	}
}

// The paths created since a listing are found past a version a drop took of a file created with them.
func TestEvsListedNameIndexWalksPastADroppedVersion(t *testing.T) {
	world := newEvsTestDroppedWorld(t)
	world.push(&evsTestChange{path: "", children: []string{"a.txt", "b.txt"}},
		&evsTestChange{path: "a.txt", content: []byte("alpha")}, &evsTestChange{path: "b.txt", content: []byte("beside")})
	world.drop("a.txt", "alpha")
	reader := world.reader(t, evsTestId("epoch reader"))
	index, err := newEvsListedNameIndex(t.Context(), reader.client.Repo(world.repoId), world.refId, 1)
	if err != nil {
		t.Fatal(err)
	}
	created, err := index.createdAfterWalk(t.Context(), 0, 0, EvsChainStart(world.repoId, world.refId))
	if err != nil || len(created) != 2 || created[0].Path() != "a.txt" || created[1].Path() != "b.txt" {
		t.Fatalf("%d paths created since the start: %v", len(created), err)
	}
}

// The cards read's records come past a version a drop took, and are refused where no DROP took it.
func TestDirectoryEvsCardsPayloadsPastADroppedVersion(t *testing.T) {
	world := newEvsTestDroppedWorld(t)
	world.push(&evsTestChange{path: "", children: []string{"a.txt", "b.txt"}},
		&evsTestChange{path: "a.txt", content: []byte("alpha")}, &evsTestChange{path: "b.txt", content: []byte("beside")})
	world.drop("a.txt", "alpha")
	read := func() ([]*evsPushContent, error) {
		reader := world.reader(t, evsTestId("cards reader"))
		cards := &DirectoryEvsCards{client: reader.client, settings: DefaultDirectoryEvsCardsSettings()}
		repo := reader.client.Repo(world.repoId)
		verified := evsTestVerifiedHistory(t, reader, world)
		return cards.pushPayloads(t.Context(), repo, verified, verified.Statements, newEvsRefDrops(repo, verified))
	}
	contents, err := read()
	if err != nil || len(contents) != 2 {
		t.Fatalf("%d records: %v", len(contents), err)
	}
	elided := 0
	for _, change := range contents[0].Payload.Changes {
		if change.Elided {
			elided += 1
		} else if len(change.EntryVersion) == 0 {
			t.Error("a kept entry version came empty")
		}
	}
	if elided != 1 {
		t.Errorf("%d changes came as dropped", elided)
	}
	evsClosePushContents(contents)
	world.zeroed[1] = append(world.zeroed[1], world.tokens("b.txt"))
	if _, err := read(); !errors.Is(err, ErrEvsEntryRefused) {
		t.Errorf("zeros no DROP took: %v", err)
	}
}

// A mirror's prefix-rule fold goes on past a version a drop took: the pushes about it are folded and what they breach
// is journalled, up to the DROP, whose record the fold waits for.
func TestEvsMirrorPrefixFoldGoesPastADroppedVersion(t *testing.T) {
	test := newEvsPrefixTest(t)
	world := evsTestDroppedWorldOf(test.world)
	test.file(5, AclPrefixSetOpened, "agents/build")
	world.push(&evsTestChange{path: "", children: []string{"src", "agents"}}, &evsTestChange{path: "src", children: []string{"main.go", "secret.txt"}},
		&evsTestChange{path: "src/main.go", content: []byte("main\n")}, &evsTestChange{path: "src/secret.txt", content: []byte("secret\n")},
		&evsTestChange{path: "agents", children: []string{"build"}})
	test.pushAs(test.held, &evsTestChange{path: "src/main.go", content: []byte("breached\n")})
	world.drop("src/secret.txt", "none\n")
	reader := test.reader("mirroring")
	mirror, err := NewEvsMirror(reader.client, world.repoId, nil)
	if err != nil {
		t.Fatal(err)
	}
	if synced, err := mirror.Sync(t.Context()); err != nil || synced.MissingCount != 0 {
		t.Fatalf("the mirror's sync: %+v, %v", synced, err)
	}
	fold := newEvsPrefixFold()
	if _, err := aclPrefixReadStoreJson(mirror.store.store, evsMirrorFoldName(world.refId), fold); err != nil {
		t.Fatal(err)
	}
	if fold.Through != 2 {
		t.Errorf("the fold went through version %d", fold.Through)
	}
	journalled, err := reader.client.PrefixIgnored(&world.repoId)
	if err != nil || len(journalled) != 1 || journalled[0].CommitVersion != 2 {
		t.Errorf("the breach beside a dropped version: %+v, %v", journalled, err)
	}
}

// A dropped version whose content segments held is served whole, and counts for nothing of the ref's storage all the
// same, until a cancel gives it back.
func TestEvsStorageStatusCountsNoDroppedSegments(t *testing.T) {
	world := newEvsTestDroppedWorld(t)
	world.push(&evsTestChange{path: "", children: []string{"a.txt"}}, &evsTestChange{path: "a.txt", content: bytes.Repeat([]byte("alpha"), 400), segment: true})
	version, dropId := world.drop("a.txt", "kept")
	world.zeroed = map[uint64][]EvsTokenPath{}
	sizeOf := func(pathVersion uint64) uint64 {
		entry := &protocol.EvsEntryVersion{}
		if err := proto.Unmarshal(world.paths["a.txt"].versions[pathVersion].entryBytes, entry); err != nil {
			t.Fatal(err)
		}
		return entry.GetPaddedSize()
	}
	counted := func() uint64 {
		status, err := world.reader(t, evsTestId("status reader")).client.Repo(world.repoId).StorageStatus(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		total := status.UnnamedByteCount
		for _, path := range status.Paths {
			total += path.ByteCount
		}
		return total
	}
	kept, dropped := sizeOf(2), sizeOf(1)
	if kept == 0 || dropped == 0 {
		t.Fatalf("versions of %d and %d bytes", kept, dropped)
	}
	if held := counted(); held != kept {
		t.Errorf("%d bytes counted, of which the drop left %d", held, kept)
	}
	world.cancelDrop(dropId, version)
	if held := counted(); held != kept+dropped {
		t.Errorf("%d bytes counted after the drop's cancel, of %d", held, kept+dropped)
	}
}

// A drop its cancel called off took nothing: zeros of a version it listed are a store withholding content.
func TestEvsZerosUnderACancelledDropAreRefused(t *testing.T) {
	world := newEvsTestDroppedWorld(t)
	world.push(&evsTestChange{path: "", children: []string{"a.txt"}}, &evsTestChange{path: "a.txt", content: []byte("alpha")})
	version, dropId := world.drop("a.txt", "alpha")
	reader := world.reader(t, evsTestId("before the cancel"))
	if _, err := reader.client.Repo(world.repoId).StorageStatus(t.Context(), nil); err != nil {
		t.Fatalf("the ref's storage past an open drop: %v", err)
	}
	world.cancelDrop(dropId, version)
	reader = world.reader(t, evsTestId("after the cancel"))
	if _, err := reader.client.Repo(world.repoId).StorageStatus(t.Context(), nil); !errors.Is(err, ErrEvsEntryRefused) {
		t.Errorf("the ref's storage took zeros of a version its drop's cancel kept: %v", err)
	}
}

// A reader that stands at a head below a DROP meets the version's zeros at once, and looks past its head for the DROP.
func TestEvsZerosOfADropPastTheReadersHead(t *testing.T) {
	world := newEvsTestDroppedWorld(t)
	world.push(&evsTestChange{path: "", children: []string{"a.txt"}}, &evsTestChange{path: "a.txt", content: []byte("alpha")})
	reader := world.reader(t, evsTestId("standing reader"))
	verified := evsTestVerifiedHistory(t, reader, world)
	world.drop("a.txt", "alpha")
	repo := reader.client.Repo(world.repoId)
	drops := newEvsRefDrops(repo, verified)
	payload, err := repo.pushContentDropped(t.Context(), verified, verified.Statements[0], drops)
	if err != nil || !drops.past {
		t.Fatalf("a version dropped past the head: past %t, %v", drops.past, err)
	}
	if !slices.ContainsFunc(payload.Changes, func(change *EvsCheckedChange) bool { return change.Elided }) {
		t.Error("no change came as dropped")
	}
	world.zeroed[1] = append(world.zeroed[1], EvsTokenPath{})
	drops = newEvsRefDrops(repo, verified)
	if _, err := repo.pushContentDropped(t.Context(), verified, verified.Statements[0], drops); err == nil {
		t.Error("the root's entry as zeros was taken")
	}
}

// What a move's walk leaves out: only what an executed DROP past the push lists, never a version whose window is open
// or whose drop was cancelled, and a segment only where no kept version of the push names it.
func TestEvsReplayDropsLeaveOutWhatAnExecutedDropTook(t *testing.T) {
	world := newEvsTestDroppedWorld(t)
	world.push(&evsTestChange{path: "", children: []string{"a.txt", "b.txt"}},
		&evsTestChange{path: "a.txt", content: bytes.Repeat([]byte("alpha"), 40), segment: true}, &evsTestChange{path: "b.txt", content: bytes.Repeat([]byte("beside"), 40), segment: true})
	version, dropId := world.drop("a.txt", "alpha")
	world.zeroed = map[uint64][]EvsTokenPath{}
	segmentOf := func(path string) []byte {
		entry := &protocol.EvsEntryVersion{}
		if err := proto.Unmarshal(world.paths[path].versions[1].entryBytes, entry); err != nil {
			t.Fatal(err)
		}
		return entry.GetChain()[0].GetId()
	}
	absent := func(now time.Time, path string) bool {
		t.Helper()
		reader := world.reader(t, evsTestId("replaying"))
		repo := reader.client.Repo(world.repoId)
		verified := evsTestVerifiedHistory(t, reader, world)
		payload, err := repo.pushContent(t.Context(), verified, verified.Statements[0])
		if err != nil {
			t.Fatal(err)
		}
		drops := &evsReplayDrops{
			now: now, through: verified.Version,
			statementAt: func(version uint64) (*EvsStatement, error) { return verified.Statements[version-1].Statement, nil },
			dropAt: func(ctx context.Context, version uint64, statement *EvsStatement) (*EvsCheckedDrop, error) {
				content, err := repo.pushContent(ctx, verified, verified.Statements[version-1])
				if err != nil {
					return nil, err
				}
				return content.Drop, nil
			},
		}
		took, dropped, err := drops.absent(t.Context(), 1, verified.Statements[0].Statement, evsChangesWalk(payload.Changes), evsEntryNamesSegment(segmentOf(path)))
		if err != nil {
			t.Fatal(err)
		}
		if dropped != (len(took) == 1 && took[version]) || dropped != (len(drops.proofsOf(took)) == 1) {
			t.Errorf("%s dropped %t by %v", path, dropped, took)
		}
		return dropped
	}
	executed := evsTime(1767225600000 + int64(version))
	if !absent(executed, "a.txt") {
		t.Error("a dropped version's segment is needed")
	}
	if absent(executed.Add(-time.Second), "a.txt") {
		t.Error("a segment was left out before its drop's window passed")
	}
	if absent(executed, "b.txt") {
		t.Error("the segment of a version no DROP lists was left out")
	}
	world.cancelDrop(dropId, version)
	if absent(executed.Add(time.Hour), "a.txt") {
		t.Error("a segment was left out by a drop that was called off")
	}
}
