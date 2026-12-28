// EVS1-M2-24's tests on the stand-in evs: reconstruction across a checkpoint and a diff of another generation, a diff
// the store fails under answering no tampering, a large file through the spill, chunk records, a missing segment's
// alarm, a removal reading absent, List's name checks and its root, History's walk, format 2's read states, and the
// receipt gate.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Commits a push creating path with the entry build gives, from the push's id, base version and the path's version.
func (self *evsTestWorld) pushEntry(path string, build func(pushId Id, baseVersion uint64, version uint64) []byte) uint64 {
	self.t.Helper()
	baseVersion, baseChain := self.head()
	version := baseVersion + 1
	pushId := evsTestId(fmt.Sprint("world push ", version, " ", self.generation))
	entryBytes := build(pushId, baseVersion, version)
	metadata := evsTestBytes(fmt.Sprint("metadata ", version), 32)
	if self.nextMetadata != nil {
		metadata, self.nextMetadata = self.nextMetadata, nil
	}
	plan := &EvsPushPlan{
		RepoId: self.repoId, RefId: self.refId, RefKind: protocol.EvsRefKind_EVS_REF_SHARED,
		RefMode: protocol.EvsRefMode_EVS_REF_FILE, PushId: pushId, BaseVersion: baseVersion, BaseChain: baseChain,
		Generation: self.generation, GroupId: evsTestId("world group"), GenerationCommitment: evsTestBytes(fmt.Sprint("commitment ", self.generation), 32),
		PathEpoch: 1, Auth: self.config.Pin(), SignerSidecarId: self.signer.sidecarId, ClientId: evsTestId("world client"),
		TimeMs: 1767225600000 + int64(version), SealedMetadata: metadata,
		Changes: []*EvsPlannedChange{{TokenPath: self.tokens(path), EntryVersion: entryBytes}},
	}
	built, err := NewEvsStatementBuilder(self.signer.sign).Build(plan)
	if err != nil {
		self.t.Fatal(err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.commits = append(self.commits, &evsTestCommit{statement: built.Statement.Bytes, parsed: built.Statement, built: built, chain: EvsChainNext(baseChain, pushId, built.Statement.Sha256)})
	self.paths[path] = &evsTestPath{versions: map[uint64]*evsTestVersion{version: {entryBytes: entryBytes, commitVersion: version, pushId: pushId.Bytes()}}, newest: version}
	return version
}

// A file entry over chain, whose sealed fields name content, sealed under the push's generation.
func (self *evsTestWorld) chainEntry(content []byte, fileId Id, chain []*protocol.EvsLocator, pushId Id, baseVersion uint64, version uint64) []byte {
	keys := evsTestKeys(self.t, self.repoId, self.generation)
	oid, _ := EvsGitBlobOid(bytes.NewReader(content), int64(len(content)))
	sealedFields, err := EvsSealFields(keys.manifest, &protocol.EvsSealedFields{
		FileId: fileId.Bytes(), Mode: 0o100644, GitOid: oid[:], OidKind: protocol.EvsOidKind_EVS_OID_SHA1, Size: uint64(len(content)),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	entryBytes, _ := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EvsEntryVersion{
		Version: version, PushId: pushId.Bytes(), BaseVersion: baseVersion, TimeMs: 1767225600000,
		Kind: uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE), PaddedSize: EvsPadme(uint64(len(content))),
		SealedFields: sealedFields, Chain: chain,
	})
	return entryBytes
}

// A record header of kind giving content's oid.
func evsTestRecordHeader(kind protocol.EvsRecordKind, generation uint64, content []byte) *EvsRecordHeader {
	oid, _ := EvsGitBlobOid(bytes.NewReader(content), int64(len(content)))
	header := &EvsRecordHeader{
		RecordId: NewEvsSlotId(), Generation: generation, Kind: kind,
		KeyRefKind: protocol.EvsKeyRefKind_EVS_KEY_REF_CONTAINER, OidKind: protocol.EvsOidKind_EVS_OID_SHA1,
	}
	copy(header.Oid[:], oid[:])
	return header
}

// Content that a delta can shorten.
func evsTestContent(label string, byteCount int) []byte {
	content := make([]byte, byteCount)
	for i := range content {
		content[i] = byte('a' + (i/7+len(label))%26)
	}
	return content
}

// A checkpoint in a segment of generation 1 and a diff on it in a segment of generation 2, the entry pushed at
// generation 2: the ladder opens each record under its own segment's generation.
func TestEvsReconstructAcrossACheckpointAndAGenerationChange(t *testing.T) {
	world := newEvsTestWorld(t)
	base := evsTestContent("base", 100*1024)
	target := append(bytes.Clone(base[:60*1024]), append([]byte("an edit in the middle"), base[60*1024:]...)...)
	fileId := NewEvsSlotId()
	checkpoint := evsTestRecordHeader(protocol.EvsRecordKind_EVS_RECORD_CHECKPOINT, 1, base)
	first := world.segmentRecord(evsTestKeys(t, world.repoId, 1), fileId, checkpoint, base)
	delta := &bytes.Buffer{}
	if err := EvsGitDeltaEncode(bytes.NewReader(base), bytes.NewReader(target), delta, DefaultEvsGitDeltaSettings()); err != nil {
		t.Fatal(err)
	}
	diff := evsTestRecordHeader(protocol.EvsRecordKind_EVS_RECORD_DIFF, 2, target)
	diff.BaseRecordId = checkpoint.RecordId
	second := world.segmentRecord(evsTestKeys(t, world.repoId, 2), fileId, diff, delta.Bytes())
	world.generation = 2
	world.gkm.newest = 2
	world.pushEntry("big.bin", func(pushId Id, baseVersion uint64, version uint64) []byte {
		return world.chainEntry(target, fileId, []*protocol.EvsLocator{first, second}, pushId, baseVersion, version)
	})
	reader := world.reader(t, evsTestId("reader"))
	content, info, err := evsTestRead(t, reader, world, "big.bin")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(content, target) || info.Size != uint64(len(target)) {
		t.Errorf("reconstructed %d bytes, want %d", len(content), len(target))
	}
}

// A store that fails as a disk can, its opens or its creates, once told to.
type evsTestFailingStore struct {
	SidecarStore
	failOpens   bool
	failCreates bool
}

func (self *evsTestFailingStore) Open(name string) (io.ReadCloser, error) {
	if self.failOpens {
		return nil, errBlobTestStore
	}
	return self.SidecarStore.Open(name)
}

func (self *evsTestFailingStore) Create(name string) (SidecarStoreWriter, error) {
	if self.failCreates {
		return nil, errBlobTestStore
	}
	return self.SidecarStore.Create(name)
}

// A diff the store fails under, reading its base or writing its result, answers the store's error and never
// ErrEvsSealInvalid, since a local failure is no tampering; a delta that does not apply, or whose result is past the
// file bound, still answers it.
func TestEvsDiffTheStoreFailsUnderIsNoTampering(t *testing.T) {
	store := newEvsTestStore(t)
	base := evsTestContent("base", 3*blobChunkByteCount)
	target := append(bytes.Clone(base[:100*1024]), append([]byte("an edit in the middle"), base[100*1024:]...)...)
	delta := &bytes.Buffer{}
	if err := EvsGitDeltaEncode(bytes.NewReader(base), bytes.NewReader(target), delta, DefaultEvsGitDeltaSettings()); err != nil {
		t.Fatal(err)
	}
	fields := &protocol.EvsSealedFields{Size: uint64(len(target))}
	apply := func(baseBlob *Blob, store SidecarStore, delta []byte) ([]byte, error) {
		hashes := newEvsChainHashes(&protocol.EvsEntryVersion{}, fields)
		result, err := evsApplyDiff(store, NewBlobBudget(0), baseBlob, bytes.NewReader(delta), hashes)
		if err != nil {
			return nil, err
		}
		defer result.Close()
		return io.ReadAll(result.Reader())
	}
	// the base in the store, through one that fails once told to
	failing := &evsTestFailingStore{SidecarStore: store}
	baseBlob, err := CopyToBlob(failing, NewBlobBudget(0), bytes.NewReader(base), -1)
	if err != nil {
		t.Fatal(err)
	}
	defer baseBlob.Close()
	if read, err := apply(baseBlob, store, delta.Bytes()); err != nil || !bytes.Equal(read, target) {
		t.Fatalf("a diff applied: %d bytes, %v", len(read), err)
	}

	failing.failOpens = true
	if _, err := apply(baseBlob, store, delta.Bytes()); !errors.Is(err, errBlobTestStore) || errors.Is(err, ErrEvsSealInvalid) {
		t.Errorf("a base the store cannot read: %v", err)
	}
	failing.failOpens, failing.failCreates = false, true
	if _, err := apply(baseBlob, failing, delta.Bytes()); !errors.Is(err, errBlobTestStore) || errors.Is(err, ErrEvsSealInvalid) {
		t.Errorf("a result the store cannot write: %v", err)
	}
	failing.failCreates = false

	for name, malformed := range map[string][]byte{
		"cut short":           delta.Bytes()[:delta.Len()/2],
		"of another base":     evsGitDeltaAppendSize(evsGitDeltaAppendSize(nil, int64(len(base))+1), 1),
		"past the file bound": evsGitDeltaAppendSize(evsGitDeltaAppendSize(nil, int64(len(base))), EvsFileMaxByteCount+1),
	} {
		if _, err := apply(baseBlob, store, malformed); !errors.Is(err, ErrEvsSealInvalid) {
			t.Errorf("a delta %s: %v", name, err)
		}
	}
}

// A file larger than the memory bound reads through blobs in the sealed store, which are gone once the read is.
func TestEvsReadSpillsPastTheMemoryBound(t *testing.T) {
	world := newEvsTestWorld(t)
	content := evsTestContent("large", 300*1024)
	world.push(&evsTestChange{path: "large.bin", content: content, segment: true})
	reader := world.reader(t, evsTestId("reader"))
	reader.client.settings.DeltaBaseMemoryByteCount = 64 * 1024
	read, _, err := evsTestRead(t, reader, world, "large.bin")
	if err != nil || !bytes.Equal(read, content) {
		t.Fatalf("read %d bytes: %v", len(read), err)
	}
	entries, err := blobStoreOf(reader.client.args.Store).List(blobDirectory)
	if err != nil || len(entries) != 0 {
		t.Errorf("blob chunks left: %d %v", len(entries), err)
	}
}

// A large file's chunk records concatenate in order.
func TestEvsChunkRecordsConcatenate(t *testing.T) {
	world := newEvsTestWorld(t)
	first, second := evsTestContent("chunk one", 70*1024), evsTestContent("chunk two", 50*1024)
	whole := append(bytes.Clone(first), second...)
	fileId := NewEvsSlotId()
	keys := evsTestKeys(t, world.repoId, 1)
	locators := []*protocol.EvsLocator{
		world.segmentRecord(keys, fileId, evsTestRecordHeader(protocol.EvsRecordKind_EVS_RECORD_CHUNK, 1, first), first),
		world.segmentRecord(keys, fileId, evsTestRecordHeader(protocol.EvsRecordKind_EVS_RECORD_CHUNK, 1, second), second),
	}
	world.pushEntry("chunked.bin", func(pushId Id, baseVersion uint64, version uint64) []byte {
		return world.chainEntry(whole, fileId, locators, pushId, baseVersion, version)
	})
	read, _, err := evsTestRead(t, world.reader(t, evsTestId("reader")), world, "chunked.bin")
	if err != nil || !bytes.Equal(read, whole) {
		t.Fatalf("read %d bytes: %v", len(read), err)
	}
}

// Content evs answers missing for a path's newest version alarms missing_segment, and nothing is shown.
func TestEvsMissingSegmentAlarms(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.bin", content: []byte("held in a segment"), segment: true})
	world.missingObjects = true
	reader := world.reader(t, evsTestId("reader"))
	read, _, err := evsTestRead(t, reader, world, "a.bin")
	if !errors.Is(err, ErrEvsObjectMissing) || len(read) != 0 {
		t.Fatalf("a missing segment: %v, %d bytes", err, len(read))
	}
	if alarms := reader.eventsOf(SidecarEventEvsAlarm); len(alarms) != 1 || alarms[0].EvsAlarm != SidecarEvsAlarmMissingSegment {
		t.Errorf("alarms %v", alarms)
	}
}

// A removed path reads as absent, its removal checked against the statement that made it.
func TestEvsRemovalReadsAbsent(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("here")})
	world.push(&evsTestChange{path: "a.txt"})
	reader := world.reader(t, evsTestId("reader"))
	if _, _, err := evsTestRead(t, reader, world, "a.txt"); !errors.Is(err, ErrEvsPathAbsent) {
		t.Fatalf("a removed path: %v", err)
	}
	world.mutatePath = func(reply *protocol.EvsReadPathReply) { reply.Removal.PathVersion = 7 }
	if _, _, err := evsTestRead(t, world.reader(t, evsTestId("other reader")), world, "a.txt"); !errors.Is(err, ErrEvsVersionRule) {
		t.Errorf("a marker off its statement: %v", err)
	}
}

// List opens every row against its token, and refuses a table whose row was moved to another child.
func TestEvsListChecksEachNameAgainstItsToken(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(
		&evsTestChange{path: "d", children: []string{"b", "a"}},
		&evsTestChange{path: "d/a", content: []byte("a")},
		&evsTestChange{path: "d/b", content: []byte("b")},
	)
	reader := world.reader(t, evsTestId("reader"))
	listing, err := reader.client.Repo(world.repoId).List(context.Background(), &EvsReadArgs{Path: "d"})
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range listing.Entries {
		names = append(names, string(entry.Name))
	}
	if strings.Join(names, ",") != "a,b" {
		t.Errorf("listed %v", names)
	}
	world.mutatePath = func(reply *protocol.EvsReadPathReply) {
		if reply.Names != nil && 1 < len(reply.Names.Names) {
			rows := reply.Names.Names
			rows[0].SealedName, rows[1].SealedName = rows[1].SealedName, rows[0].SealedName
		}
	}
	if _, err := world.reader(t, evsTestId("other reader")).client.Repo(world.repoId).List(context.Background(), &EvsReadArgs{Path: "d"}); err == nil {
		t.Errorf("swapped names listed")
	}
	// the root, a directory with the empty token path, lists the top-level names its deltas add
	world.mutatePath = nil
	world.push(&evsTestChange{path: "", children: []string{"d"}})
	listing, err = world.reader(t, evsTestId("root reader")).client.Repo(world.repoId).List(context.Background(), &EvsReadArgs{Path: ""})
	if err != nil || len(listing.Entries) != 1 || string(listing.Entries[0].Name) != "d" {
		t.Errorf("the root: %v %v", listing, err)
	}
}

// List of a ref nothing was written to: the root stands empty.
func TestEvsListOfAnEmptyRefsRootIsEmpty(t *testing.T) {
	world := newEvsTestWorld(t)
	listing, err := world.reader(t, evsTestId("reader")).client.Repo(world.repoId).List(context.Background(), &EvsReadArgs{Path: ""})
	if err != nil || len(listing.Entries) != 0 {
		t.Fatalf("an empty ref's root: %v %v", listing, err)
	}
}

// History gives a path's versions newest first, each verified against its own statement.
func TestEvsHistoryWalksVersions(t *testing.T) {
	world := newEvsTestWorld(t)
	for _, content := range []string{"one", "two", "three"} {
		world.push(&evsTestChange{path: "a.txt", content: []byte(content)})
	}
	reader := world.reader(t, evsTestId("reader"))
	history, err := reader.client.Repo(world.repoId).History(context.Background(), &EvsReadArgs{Path: "a.txt"})
	if err != nil {
		t.Fatal(err)
	}
	versions := []uint64{}
	for _, version := range history.Versions {
		versions = append(versions, version.Version)
		if version.State != "kept" || version.SignerSidecarId != world.signer.sidecarId {
			t.Errorf("version %+v", version)
		}
	}
	if fmt.Sprint(versions) != "[3 2 1]" {
		t.Errorf("versions %v", versions)
	}
}

// Each format-2 read state (collected, drop_pending and dropped; EVS2-M2-01) answers a reader of format 1 alone
// FORMAT_UNSUPPORTED, which every reply carries as needs_format 2, for that path, never a fork or tampering, as does each
// of a drop's fields beside a state this reader knows.
func TestEvsFormatTwoReadStateUnsupported(t *testing.T) {
	mutations := map[string]func(reply *protocol.EvsReadPathReply){
		"collected": func(reply *protocol.EvsReadPathReply) {
			reply.State = protocol.EvsReadPathState_EVS_READ_PATH_COLLECTED
		},
		"drop_pending": func(reply *protocol.EvsReadPathReply) {
			reply.State = protocol.EvsReadPathState_EVS_READ_PATH_DROP_PENDING
		},
		"dropped":            func(reply *protocol.EvsReadPathReply) { reply.State = protocol.EvsReadPathState_EVS_READ_PATH_DROPPED },
		"a drop id":          func(reply *protocol.EvsReadPathReply) { reply.DropId = make([]byte, 16) },
		"a drop time":        func(reply *protocol.EvsReadPathReply) { reply.NotBeforeMs = 1 },
		"a drop's version":   func(reply *protocol.EvsReadPathReply) { reply.DropVersion = 1 },
		"a drop's statement": func(reply *protocol.EvsReadPathReply) { reply.DropStatement = []byte("statement") },
		"a drop's body":      func(reply *protocol.EvsReadPathReply) { reply.DropBody = []byte("body") },
	}
	for name, mutate := range mutations {
		world := newEvsTestWorld(t)
		world.push(&evsTestChange{path: "a.txt", content: []byte("one")})
		world.mutatePath = mutate
		for readerName, reader := range evsTestFormat1Readers(t, world) {
			_, _, err := evsTestRead(t, reader, world, "a.txt")
			if !errors.Is(err, ErrEvsFormatUnsupported) {
				t.Fatalf("%s, %s: %v", name, readerName, err)
			}
			if EvsRefusalCodeOf(err) != protocol.EvsRefusalCode_EVS_REFUSAL_FORMAT_UNSUPPORTED {
				t.Errorf("%s, %s: answered %s", name, readerName, EvsRefusalCodeOf(err))
			}
			if 0 < len(reader.eventsOf(SidecarEventEvsAlarm))+len(reader.eventsOf(SidecarEventHeadAlarm)) {
				t.Errorf("%s, %s: a format-2 state alarmed", name, readerName)
			}
		}
	}
}

// A reader of an owner-bound repo that does not write it is refused before anything is decrypted until the receipt
// gate is wired; once it is, the gate sees the objects first.
func TestEvsReceiptGateFailsClosed(t *testing.T) {
	world := newEvsTestWorld(t)
	world.config.repo.Kind = protocol.RepoKind_REPO_KIND_VAULT
	world.push(&evsTestChange{path: "a.txt", content: []byte("secret")})
	reader := world.reader(t, evsTestId("audit reader"))
	read, _, err := evsTestRead(t, reader, world, "a.txt")
	if !errors.Is(err, ErrEvsReceiptGate) || len(read) != 0 {
		t.Fatalf("an owner-bound read with no gate: %v", err)
	}
	gated := 0
	reader.client.SetPreDecrypt(func(ctx context.Context, repoId Id, refId Id, objectIds [][]byte) error {
		gated += 1
		return nil
	})
	read, _, err = evsTestRead(t, reader, world, "a.txt")
	if err != nil || string(read) != "secret" || gated != 1 {
		t.Errorf("through the gate: %q %v %d", read, err, gated)
	}
}
