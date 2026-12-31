// A stand-in evs for the verifying reader's and the reads' tests: one repo's main ref whose pushes are real signed
// statements over real sealed entries, records and segments, served as POST .../read and GET .../log answer them
// (§11.9), with knobs that make it lie the ways a malicious server would.
//
// Path epochs (DESIGN-DETAILS 9.2.4's route) as evs keeps them: each path's entry has a home epoch, the current one
// or a listed source, where a read finds it only by the token path the request names in that epoch; a read naming no
// token path in the current epoch is answered stale_epoch; an entry served from a source carries entry_epoch, its
// table's rows sealed there untagged and older ones carried; every statement's change is proven under the path's token
// path in that statement's own epoch, and a later statement of an epoch the request names none in gets no proof. A
// cut-over (cutOver) leaves entries where they are, and the copy (copyAll) moves them all, translating carried rows,
// and drops the sources.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The verified config state of the world: one state that judges every pin.
type evsTestConfig struct {
	stateLock sync.Mutex
	// what At answers, nil for this one state
	atErr error
	// the least auth version At answers off the chain, as another store's log's pins are, 0 for none
	offChainFrom uint64
	// the least auth version At answers ahead of the state, as a log's later pins are, 0 for none
	aheadFrom uint64
	// the least auth version the state retains, every pin below it answered as not retained, 0 for all of them
	retainedFrom uint64
	// the states At answers at other auth versions than this one's, as a retained history does
	states       map[uint64]GkmAuthView
	identityKeys map[Id][]byte
	writers      []Id
	readers      []Id
	repo         *protocol.AclRepo
	// the sidecars' admission rows, which a prefix rule's subject is matched against; nil holds none
	rows map[Id]*bridge.SidecarRow
	// the installed pin's version, 0 for 1
	pinVersion uint64
}

func (self *evsTestConfig) Pin() *bridge.AuthPin {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return &bridge.AuthPin{Version: max(1, self.pinVersion), Chain: evsTestBytes("auth chain", 32)}
}

// Installs a newer pin, as a follow of the authorization log does.
func (self *evsTestConfig) setPin(version uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.pinVersion = version
}
func (self *evsTestConfig) At(pin *bridge.AuthPin) (GkmAuthView, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.atErr != nil {
		return nil, self.atErr
	}
	if self.offChainFrom != 0 && self.offChainFrom <= pin.GetVersion() {
		return nil, fmt.Errorf("a pin off this chain: %w", ErrConfigPinOffChain)
	}
	if self.aheadFrom != 0 && self.aheadFrom <= pin.GetVersion() {
		return nil, fmt.Errorf("a pin past this log's end: %w", ErrConfigPinAhead)
	}
	if pin.GetVersion() < self.retainedFrom {
		return nil, fmt.Errorf("a pin before the window: %w", ErrGkmAuthNotRetained)
	}
	if state, ok := self.states[pin.GetVersion()]; ok {
		return state, nil
	}
	return self, nil
}
func (self *evsTestConfig) OnChain(pin *bridge.AuthPin) bool { return true }
func (self *evsTestConfig) IdentityKey(sidecarId Id) []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.identityKeys[sidecarId]
}
func (self *evsTestConfig) Repo(repoId Id) *protocol.AclRepo { return self.repo }
func (self *evsTestConfig) RepoReaders(repoId Id) []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.readers)
}
func (self *evsTestConfig) RepoWriters(repoId Id) []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.writers)
}
func (self *evsTestConfig) RepoReadersAt(repoId Id, at time.Time) []Id {
	return self.RepoReaders(repoId)
}
func (self *evsTestConfig) SidecarRow(sidecarId Id) *bridge.SidecarRow {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.rows[sidecarId]
}
func (self *evsTestConfig) Member(memberId Id) *bridge.MemberRow              { return nil }
func (self *evsTestConfig) Delegations() []*bridge.DelegationRow              { return nil }
func (self *evsTestConfig) ReposGrantedToAtoms(atoms []Id, at time.Time) []Id { return nil }
func (self *evsTestConfig) CascadeVoids(signer []byte, at uint64) bool        { return false }

// A gkm client that holds every generation of the world's repo.
type evsTestReadGkm struct {
	gkmRefusingClient
	newest uint64
}

func (self *evsTestReadGkm) CurrentRepoKey(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	return evsTestRepoKey(repoId, self.newest), nil
}
func (self *evsTestReadGkm) RepoKey(ctx context.Context, repoId Id, generation uint64) (*EvsRepoKey, error) {
	return evsTestRepoKey(repoId, generation), nil
}

// One committed push.
type evsTestCommit struct {
	statement []byte
	parsed    *EvsStatement
	built     *EvsBuiltPush
	chain     [sha256.Size]byte
}

// One path version.
type evsTestVersion struct {
	entryBytes    []byte
	commitVersion uint64
	pushId        []byte
}

// One path's state.
type evsTestPath struct {
	versions map[uint64]*evsTestVersion
	newest   uint64
	removal  *protocol.EvsRemovalMarker
	// every removal the path took, by its path version, each life's end, which a read by number answers below it
	removals map[uint64]*protocol.EvsRemovalMarker
	// a directory's folded rows, each with the epoch it is sealed in as its epoch field, 0 for 1
	rows []*protocol.EvsName
	// the epoch whose idx/ holds its entry, 0 for 1
	home uint64
}

// What a test asks a push to change.
type evsTestChange struct {
	path string
	// nil removes
	content []byte
	// written to a segment rather than inline
	segment bool
	// that segment stands among the push's new objects, as a writer lists what it uploaded, so a mirror asks for it
	introduced bool
	// a directory whose delta names these children, which the same push creates. "name/" is a directory's row, any other a
	// file's
	children []string
	// format 2: changes the file's entry version before it is signed, which then builds as a format-2 push
	format2 func(entry *protocol.EvsEntryVersion)
	// keyed in a slot of its own, as a record-class repo keys every chain (§11.6's object key row): the slot the push
	// introduces, holding the file's object key at index 0, which the world serves until a test empties it
	slotId *Id
	// the record of file fileId that holds content, in a segment the test sealed (segmentRecords)
	locator *protocol.EvsLocator
	fileId  Id
}

// The world.
type evsTestWorld struct {
	t          testing.TB
	repoId     Id
	refId      Id
	signer     *evsTestSigner
	config     *evsTestConfig
	gkm        *evsTestReadGkm
	generation uint64

	stateLock sync.Mutex
	commits   []*evsTestCommit
	paths     map[string]*evsTestPath
	segments  map[string][]byte
	// how many statements a read serves after its pin before it answers behind
	window int
	// lies
	omitVersion    uint64
	serveVersion   map[string]uint64
	missingObjects bool
	// serve no push's record, as for one evs evacuated
	noRecords bool
	// the versions whose push record a read is not served
	missingRecords map[uint64]bool
	// a path is answered with its entry alone, its chain's ranges only to a request that names them, as evs serves them
	entriesAlone bool
	// format 2, as evs serves versionless content: a path here answers a version that is no longer its newest
	// `collected` and that version's segments missing; a staged id is served only beside a path whose served version
	// names it; and beforeRead sees each read request before it is served, with no lock held
	collectedPaths map[string]bool
	collectedIds   map[string]bool
	stagedIds      map[string]bool
	// a segment is served whole for any range of it, as evs sends a small one
	wholeSegments bool
	beforeRead    func(read *protocol.EvsReadRequest)
	mutatePath    func(reply *protocol.EvsReadPathReply)
	// a directory that stands is served for every number, as evs serves one
	directoriesUnnumbered bool
	headOverride          *protocol.EvsHeadSummary
	headOnlyExact         bool
	// for how long the store says it has taken the network's writes, nil as an older store that says nothing
	takesWrites func() time.Duration
	// Whether a read of the repo's erasure ref answers that nothing was ever erased, and the repo's list of drops that
	// there is none, rather than a refusal.
	nothingErased bool
	// Whether a listing of the repo's refs says that the host takes back what a loss cost it.
	reseeding    bool
	logPageCount int
	reads        int
	// by an entry version's bytes: one a drop took, which every record serves as zeros of the same length (elides)
	elidedEntries map[string]bool
	// every push's record is one that a move or a restore carried in
	carried bool
	// a git-mode world's ref mode, its tree as git would hash it, and the next push's sealed metadata
	mode         protocol.EvsRefMode
	gitState     map[string]EvsGitOid
	nextMetadata []byte
	// the next push's payload sections 15 and 16, a creating push's sealed ref name and base
	nextRefName []byte
	nextBase    *protocol.EvsOverlay
	// a git-mode head's copies of its creating push's sections 15 and 16, whether a DELETE stands, and whether its
	// creation set IMMUTABLE, as the stand-in's commits keep them
	sealedRefName []byte
	base          *protocol.EvsOverlay
	deleted       bool
	immutable     bool
	// the ref is the repo's erasure ref, each push of which is an ERASE of nextErased (erasureRef)
	erasure    bool
	nextErased []*EvsErasedKey
	// a ref a request names that the world never made is made empty on first use, as helper refs an import names
	autoRefs bool
	// the next push's flags, and the new objects it introduces beside its entries' segments
	nextFlags      uint32
	nextNewObjects []*EvsNewObject
	// the next push's DROP body and lists, and by version the token paths whose entry version the world serves as zeros
	// in the push's record, as evs does past a DROP (evs_push_dropped_test.go)
	nextDropBody  []byte
	nextDropLists []byte
	zeroed        map[uint64][]EvsTokenPath
	// other refs of the repo, each a world of its own sharing the repo, keys, signer, config and segments, served by
	// the ref id a request names (otherRef)
	others map[Id]*evsTestWorld
	// the head's current path epoch, 0 for 1: a PATH_EPOCH the world's pushes never made, as a subscription's
	// leases follow it; and the source epochs it lists, newest first
	currentEpoch uint64
	sourceEpochs []uint64
	// every token path a request named, in order: each read path's by epoch, each push's changes, source paths and
	// delta rows (the capture of DESIGN-DETAILS 9.6)
	captured []*evsTestCaptured
	// a version of an epoch the request names no token path in is answered with its statement alone, as evs answers
	// a version it can place by neither leaf place nor token path
	statementAloneUnnamed bool
	// the due the head records, nil for none: its generation, block and due_by_ms
	due *protocol.EvsPathEpoch
	// a removed path answers its removal whatever version a read asks for by number, as evs did before QD-672
	repeatRemoval bool
	// a read by number answers only a version at exactly that number, or a removed path's standing removal at or
	// below it, and nothing below a creation, as evs did before QD-888; or it answers a number the path holds no
	// version at 503, as evs answers a read past its scan bound
	exactNumbers bool
	belowRefused bool
	// the base version the next push names in place of the head's, with that version's chain value: a writer that
	// read an older head, as a file-mode push may (base_version >= v - 63)
	nextBaseVersion uint64
	// the ref is its signer's owned ref, as a record-class stream is, rather than the shared main
	owned bool
	// what sets the push ids of another history of the ref, or of another ref, apart from this one's at the same versions
	pushLabel string
	// the auth version the world's pushes pin, 0 for 1, and the next push's index_epoch, which builds it as format 2
	authVersion    uint64
	nextIndexEpoch uint64
	// the auth chain value the world's pushes pin, nil for the stand-in config's one value: a real log's A_n
	authChain []byte
	// the world's pushes pin the log's Genesis, position 0, as the push that founds a config repo does
	authAtGenesis bool
	// the head's index_epoch, which a CUT the push stand-in commits moves to its version (evsTestPushServer.indexEpochs)
	indexEpoch uint64
	// each slot a push the stand-in committed introduced, by its 16-byte id, until an ERASE names it: what a read
	// naming its id is served, a record-class repo's records being keyed by them
	slots map[string][]byte

	// the type it serves a whole push's record under, a push record's own where unset: a store the repo was re-seeded
	// into keeps it under EVS_BATCH_RESEED
	pushRecordType protocol.EvsBatchRecordType
}

// One token path a request showed evs, by the epoch it named it in, with the current epoch then.
type evsTestCaptured struct {
	epoch     uint64
	tokenPath EvsTokenPath
	current   uint64
	// a row of a delta names only the child's last token
	row bool
}

// The world's current epoch, under stateLock.
func (self *evsTestWorld) currentWithLock() uint64 {
	return max(1, self.currentEpoch)
}

// A row stored in the epoch it is sealed in, 0 for 1.
func evsTestStoredRow(row *protocol.EvsName, epoch uint64) *protocol.EvsName {
	stored := proto.Clone(row).(*protocol.EvsName)
	stored.Epoch = 0
	if 1 < epoch {
		stored.Epoch = epoch
	}
	return stored
}

// A directory's rows as served from a copy in tableEpoch: sealed there untagged, sealed in an older epoch carried.
func evsTestServedRows(rows []*protocol.EvsName, tableEpoch uint64) []*protocol.EvsName {
	served := []*protocol.EvsName{}
	for _, row := range rows {
		copied := proto.Clone(row).(*protocol.EvsName)
		copied.Epoch = max(1, row.GetEpoch())
		if copied.Epoch == tableEpoch {
			copied.Epoch = 0
		}
		served = append(served, copied)
	}
	return served
}

// Cuts the ref over to epoch: the current one listed first among its sources, every entry left where it is.
func (self *evsTestWorld) cutOver(epoch uint64) {
	self.generation = max(self.generation, epoch)
	self.pushPathEpoch(epoch)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sourceEpochs = append([]uint64{self.currentWithLock()}, self.sourceEpochs...)
	self.currentEpoch = epoch
	for _, state := range self.paths {
		if state.home == 0 {
			state.home = 1
		}
	}
}

// Commits a PATH_EPOCH push to epoch on the head, as a mapper's commits, its map's parts standing on no store here:
// the statement that lets every later one declare the new epoch.
func (self *evsTestWorld) pushPathEpoch(epoch uint64) {
	self.t.Helper()
	baseVersion, baseChain := self.head()
	version := baseVersion + 1
	pushId := evsTestId(fmt.Sprint("world path epoch ", version, " ", epoch))
	plan := &EvsPushPlan{
		RepoId: self.repoId, RefId: self.refId, RefKind: protocol.EvsRefKind_EVS_REF_SHARED,
		RefMode: self.mode, PushId: pushId, BaseVersion: baseVersion, BaseChain: baseChain,
		Generation: self.generation, GroupId: evsTestId("world group"), GenerationCommitment: evsTestBytes(fmt.Sprint("commitment ", self.generation), 32),
		PathEpoch: epoch, Auth: &bridge.AuthPin{Version: 1, Chain: evsTestBytes("auth chain", 32)},
		SignerSidecarId: self.signer.sidecarId, ClientId: evsTestId("world client"), TimeMs: 1767225600000 + int64(version),
		Flags: uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH), PathMapSha256: evsTestBytes(fmt.Sprint("map ", epoch), 32),
		MapSourceVersion: baseVersion, MapSourceChain: baseChain[:],
		SealedMetadata: append(evsTestBytes(fmt.Sprint("metadata ", version), 32), evsTestBytes("metadata tail", 16)...),
	}
	if self.owned {
		owner := self.signer.sidecarId
		plan.RefKind, plan.OwnerSidecarId = protocol.EvsRefKind_EVS_REF_OWNED, &owner
	}
	built, err := NewEvsStatementBuilder(self.signer.sign).Build(plan)
	if err != nil {
		self.t.Fatal(err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	chain := EvsChainNext(baseChain, pushId, built.Statement.Sha256)
	self.commits = append(self.commits, &evsTestCommit{statement: built.Statement.Bytes, parsed: built.Statement, built: built, chain: chain})
}

// The copy, finished: every entry moved to the current epoch, every row older than it translated, sealed again under
// the current epoch's keys, and the sources dropped.
func (self *evsTestWorld) copyAll() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	current := self.currentWithLock()
	keys := evsTestKeys(self.t, self.repoId, current)
	for directory, state := range self.paths {
		state.home = current
		for i, row := range state.rows {
			rowEpoch := max(1, row.GetEpoch())
			if rowEpoch == current {
				continue
			}
			for path := range self.paths {
				parent, name := evsSplitParent(path)
				if path == "" || parent != directory || self.tokensAt(path, rowEpoch).Last() != EvsToken(row.GetToken()) {
					continue
				}
				childToken := self.tokensAt(path, current).Last()
				sealed, err := EvsNameSeal(keys.manifest, self.tokensAt(directory, current).Last(), childToken, name)
				if err != nil {
					self.t.Fatal(err)
				}
				state.rows[i] = evsTestStoredRow(&protocol.EvsName{Token: childToken.Bytes(), Kind: row.GetKind(), SealedName: sealed}, current)
			}
		}
	}
	self.sourceEpochs = nil
}

// The token paths captured so far.
func (self *evsTestWorld) capturedTokenPaths() []*evsTestCaptured {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.captured)
}

func newEvsTestWorld(t testing.TB) *evsTestWorld {
	t.Helper()
	return newEvsTestWorldOf(t, evsTestId("world repo"))
}

// The world of the repo repoId, as a test whose verified log names its repos needs it.
func newEvsTestWorldOf(t testing.TB, repoId Id) *evsTestWorld {
	t.Helper()
	signer := newEvsTestSigner("world writer")
	world := &evsTestWorld{
		t:          t,
		repoId:     repoId,
		signer:     signer,
		generation: 1,
		config: &evsTestConfig{
			identityKeys: map[Id][]byte{signer.sidecarId: signer.publicKey()},
			writers:      []Id{signer.sidecarId},
			readers:      []Id{signer.sidecarId},
			repo:         &protocol.AclRepo{RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL},
		},
		gkm:          &evsTestReadGkm{newest: 1},
		paths:        map[string]*evsTestPath{},
		segments:     map[string][]byte{},
		window:       127,
		serveVersion: map[string]uint64{},
		mode:         protocol.EvsRefMode_EVS_REF_FILE,
		gitState:     map[string]EvsGitOid{},
	}
	refKey, err := NewEvsRefKey(evsTestRepoKey(repoId, 1))
	if err != nil {
		t.Fatal(err)
	}
	world.refId, err = EvsRefId(refKey, EvsMainRefName)
	if err != nil {
		t.Fatal(err)
	}
	return world
}

// The head's version and chain.
func (self *evsTestWorld) head() (uint64, [sha256.Size]byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.commits) == 0 {
		return 0, EvsChainStart(self.repoId, self.refId)
	}
	return uint64(len(self.commits)), self.commits[len(self.commits)-1].chain
}

// A path's token path in epoch 1, the root's "" empty.
func (self *evsTestWorld) tokens(path string) EvsTokenPath {
	return self.tokensAt(path, 1)
}

// A path's token path in epoch, the root's "" empty in every epoch.
func (self *evsTestWorld) tokensAt(path string, epoch uint64) EvsTokenPath {
	names := [][]byte{}
	for _, name := range strings.Split(path, "/") {
		if path != "" {
			names = append(names, []byte(name))
		}
	}
	tokenPath, err := EvsPathTokens(evsTestPathKey(self.t, self.repoId, max(1, epoch)), names)
	if err != nil {
		self.t.Fatal(err)
	}
	return tokenPath
}

// A file's entry version, its content in an inline record or a segment of the world's generation.
func (self *evsTestWorld) fileEntry(content []byte, segment bool, version uint64, pushId Id, baseVersion uint64, prev *evsTestVersion) []byte {
	keys := evsTestKeys(self.t, self.repoId, self.generation)
	fileId := NewEvsSlotId()
	oid, err := EvsGitBlobOid(bytes.NewReader(content), int64(len(content)))
	if err != nil {
		self.t.Fatal(err)
	}
	sealedFields, err := EvsSealFields(keys.manifest, &protocol.EvsSealedFields{
		FileId: fileId.Bytes(), Mode: 0o100644, GitOid: oid[:], OidKind: protocol.EvsOidKind_EVS_OID_SHA1, Size: uint64(len(content)),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	header := &EvsRecordHeader{
		RecordId:   NewEvsSlotId(),
		Generation: self.generation,
		Kind:       protocol.EvsRecordKind_EVS_RECORD_CHECKPOINT,
		KeyRefKind: protocol.EvsKeyRefKind_EVS_KEY_REF_CONTAINER,
		OidKind:    protocol.EvsOidKind_EVS_OID_SHA1,
	}
	copy(header.Oid[:], oid[:])
	var locator *protocol.EvsLocator
	if segment {
		locator = self.segmentRecord(keys, fileId, header, content)
	} else {
		inline, _, err := EvsSealInlineRecord(keys.manifest, keys.fek, nil, fileId, header, content)
		if err != nil {
			self.t.Fatal(err)
		}
		locator = &protocol.EvsLocator{Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_INLINE), Inline: inline}
	}
	entry := &protocol.EvsEntryVersion{
		Version: version, PushId: pushId.Bytes(), BaseVersion: baseVersion, TimeMs: 1767225600000 + int64(version),
		Kind: uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE), PaddedSize: EvsPadme(uint64(len(content))),
		SealedFields: sealedFields, Chain: []*protocol.EvsLocator{locator},
	}
	if prev != nil {
		entry.PrevPushId = prev.pushId
		entry.PrevCommitVersion = prev.commitVersion
	}
	entryBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(entry)
	if err != nil {
		self.t.Fatal(err)
	}
	return entryBytes
}

// A file's entry version keyed in a slot of its own, as a record-class repo keys every chain (§11.6's object key row):
// its one checkpoint in a slot-keyed segment of the world's generation, stored, under an object key at index 0 of
// slotId; and the slot's bytes, which the push introduces.
func (self *evsTestWorld) slotFileEntry(content []byte, version uint64, pushId Id, baseVersion uint64, prev *evsTestVersion, slotId Id) ([]byte, []byte) {
	keys := evsTestKeys(self.t, self.repoId, self.generation)
	fileId := NewEvsSlotId()
	oid, err := EvsGitBlobOid(bytes.NewReader(content), int64(len(content)))
	if err != nil {
		self.t.Fatal(err)
	}
	sealedFields, err := EvsSealFields(keys.manifest, &protocol.EvsSealedFields{
		FileId: fileId.Bytes(), Mode: 0o100644, GitOid: oid[:], OidKind: protocol.EvsOidKind_EVS_OID_SHA1, Size: uint64(len(content)),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	objectKey := NewEvsObjectKey()
	header := &EvsRecordHeader{
		RecordId: NewEvsSlotId(), Generation: self.generation, Kind: protocol.EvsRecordKind_EVS_RECORD_CHECKPOINT,
		KeyRefKind: protocol.EvsKeyRefKind_EVS_KEY_REF_SLOT, SlotId: slotId, OidKind: protocol.EvsOidKind_EVS_OID_SHA1,
		BodyLength: uint64(len(content)),
	}
	copy(header.Oid[:], oid[:])
	out := &bytes.Buffer{}
	builder, err := NewEvsSlotKeyedSegmentBuilder(out, keys.manifest)
	if err != nil {
		self.t.Fatal(err)
	}
	writer, err := builder.BeginSlotRecord(keys.manifest, objectKey, fileId, header)
	if err != nil {
		self.t.Fatal(err)
	}
	writer.Write(content)
	if err := writer.Close(); err != nil {
		self.t.Fatal(err)
	}
	summary, err := builder.Finish()
	if err != nil {
		self.t.Fatal(err)
	}
	self.stateLock.Lock()
	self.segments[string(summary.Id[:])] = out.Bytes()
	self.stateLock.Unlock()
	wrapped, err := EvsWrapObjectKey(keys.fek, objectKey)
	if err != nil {
		self.t.Fatal(err)
	}
	slot, err := EvsEncodeSlotObject(&protocol.EvsSlotObject{Keys: []*protocol.EvsSlotKey{{KeyIndex: 0, Generation: self.generation, Wrapped: wrapped}}})
	if err != nil {
		self.t.Fatal(err)
	}
	entry := &protocol.EvsEntryVersion{
		Version: version, PushId: pushId.Bytes(), BaseVersion: baseVersion, TimeMs: 1767225600000 + int64(version),
		Kind: uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE), PaddedSize: EvsPadme(uint64(len(content))),
		SealedFields: sealedFields, SlotIds: [][]byte{slotId.Bytes()},
		Chain: []*protocol.EvsLocator{{
			Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT), Id: summary.Id[:],
			Offset: summary.Places[0].Offset, Length: summary.Places[0].Length,
		}},
	}
	if prev != nil {
		entry.PrevPushId = prev.pushId
		entry.PrevCommitVersion = prev.commitVersion
	}
	entryBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(entry)
	if err != nil {
		self.t.Fatal(err)
	}
	return entryBytes, slot
}

// Files of one push whose records lie in one new segment, stored, as a push seals them: a change a path, holding its
// content.
func (self *evsTestWorld) segmentRecords(paths []string, contents ...string) []*evsTestChange {
	self.t.Helper()
	keys := evsTestKeys(self.t, self.repoId, self.generation)
	out := &bytes.Buffer{}
	builder, err := NewEvsSegmentBuilder(out, keys.manifest, keys.fek)
	if err != nil {
		self.t.Fatal(err)
	}
	changes := []*evsTestChange{}
	for index, content := range contents {
		change := &evsTestChange{path: paths[index], content: []byte(content), fileId: NewEvsSlotId()}
		header := evsTestRecordHeader(protocol.EvsRecordKind_EVS_RECORD_CHECKPOINT, self.generation, change.content)
		header.BodyLength = uint64(len(change.content))
		writer, err := builder.BeginRecord(change.fileId, header)
		if err != nil {
			self.t.Fatal(err)
		}
		writer.Write(change.content)
		if err := writer.Close(); err != nil {
			self.t.Fatal(err)
		}
		changes = append(changes, change)
	}
	summary, err := builder.Finish()
	if err != nil {
		self.t.Fatal(err)
	}
	for index, change := range changes {
		change.locator = &protocol.EvsLocator{
			Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT), Id: summary.Id[:],
			Offset: summary.Places[index].Offset, Length: summary.Places[index].Length,
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.segments[string(summary.Id[:])] = out.Bytes()
	return changes
}

// One record in a new segment of keys' generation, stored, and its locator.
func (self *evsTestWorld) segmentRecord(keys *evsTestGenerationKeys, fileId Id, header *EvsRecordHeader, body []byte) *protocol.EvsLocator {
	out := &bytes.Buffer{}
	builder, err := NewEvsSegmentBuilder(out, keys.manifest, keys.fek)
	if err != nil {
		self.t.Fatal(err)
	}
	header.BodyLength = uint64(len(body))
	writer, err := builder.BeginRecord(fileId, header)
	if err != nil {
		self.t.Fatal(err)
	}
	writer.Write(body)
	if err := writer.Close(); err != nil {
		self.t.Fatal(err)
	}
	summary, err := builder.Finish()
	if err != nil {
		self.t.Fatal(err)
	}
	self.stateLock.Lock()
	self.segments[string(summary.Id[:])] = out.Bytes()
	self.stateLock.Unlock()
	return &protocol.EvsLocator{
		Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT), Id: summary.Id[:],
		Offset: summary.Places[0].Offset, Length: summary.Places[0].Length,
	}
}

// The new-objects item of the segment that holds the one record of the entry version entryBytes.
func (self *evsTestWorld) introducedSegment(entryBytes []byte) *EvsNewObject {
	self.t.Helper()
	entry := &protocol.EvsEntryVersion{}
	if err := proto.Unmarshal(entryBytes, entry); err != nil {
		self.t.Fatal(err)
	}
	if len(entry.GetChain()) != 1 || protocol.EvsLocatorKind(entry.GetChain()[0].GetKind()) != protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT {
		self.t.Fatal("a change with no segment of its own introduces none")
	}
	id := entry.GetChain()[0].GetId()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return &EvsNewObject{
		Kind: protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SEGMENT, Id: bytes.Clone(id), PaddedSize: uint64(len(self.segments[string(id)])), UploadDay: 20454,
	}
}

// Commits one push of changes on the head, as its signer builds it, and answers its version.
func (self *evsTestWorld) push(changes ...*evsTestChange) uint64 {
	self.t.Helper()
	headVersion, headChain := self.head()
	version := headVersion + 1
	baseVersion, baseChain := headVersion, headChain
	self.stateLock.Lock()
	if self.nextBaseVersion != 0 {
		baseVersion, baseChain = self.nextBaseVersion, self.commits[self.nextBaseVersion-1].chain
		self.nextBaseVersion = 0
	}
	self.stateLock.Unlock()
	pushId := evsTestId(fmt.Sprint("world push ", version, " ", self.generation) + self.pushLabel)
	keys := evsTestKeys(self.t, self.repoId, self.generation)
	self.stateLock.Lock()
	current := self.currentWithLock()
	self.stateLock.Unlock()
	plan := &EvsPushPlan{
		RepoId: self.repoId, RefId: self.refId, RefKind: protocol.EvsRefKind_EVS_REF_SHARED,
		RefMode: self.mode, PushId: pushId, BaseVersion: baseVersion, BaseChain: baseChain,
		Generation: self.generation, GroupId: evsTestId("world group"), GenerationCommitment: evsTestBytes(fmt.Sprint("commitment ", self.generation), 32),
		PathEpoch: current, Auth: &bridge.AuthPin{Version: 1, Chain: evsTestBytes("auth chain", 32)},
		SignerSidecarId: self.signer.sidecarId, ClientId: evsTestId("world client"), TimeMs: 1767225600000 + int64(version),
		SealedMetadata: append(evsTestBytes(fmt.Sprint("metadata ", version), 32), evsTestBytes("metadata tail", 16)...),
	}
	if self.nextMetadata != nil {
		plan.SealedMetadata = self.nextMetadata
		self.nextMetadata = nil
	}
	plan.RefName, plan.Base, plan.Flags, plan.NewObjects = self.nextRefName, self.nextBase, self.nextFlags, self.nextNewObjects
	self.nextRefName, self.nextBase, self.nextFlags, self.nextNewObjects = nil, nil, 0, nil
	if self.owned {
		owner := self.signer.sidecarId
		plan.RefKind, plan.OwnerSidecarId = protocol.EvsRefKind_EVS_REF_OWNED, &owner
	}
	if self.erasure {
		plan.RefKind, plan.Flags, plan.Erased = protocol.EvsRefKind_EVS_REF_ERASURE, uint32(protocol.EvsPushFlag_EVS_PUSH_ERASE), self.nextErased
	}
	if self.authVersion != 0 {
		plan.Auth.Version = self.authVersion
	}
	if self.authAtGenesis {
		plan.Auth.Version = 0
	}
	if self.authChain != nil {
		plan.Auth.Chain = bytes.Clone(self.authChain)
	}
	plan.IndexEpoch, self.nextIndexEpoch = self.nextIndexEpoch, 0
	plan.DropBody, plan.DropLists = self.nextDropBody, self.nextDropLists
	self.nextDropBody, self.nextDropLists = nil, nil
	format2 := plan.IndexEpoch != 0 || plan.Flags&uint32(protocol.EvsPushFlag_EVS_PUSH_DROP|protocol.EvsPushFlag_EVS_PUSH_CUT) != 0
	type pending struct {
		key     string
		version uint64
		entry   []byte
		removal *protocol.EvsRemovalMarker
		rows    []*protocol.EvsName
		// a slot-keyed file's slot and its bytes
		slotId   *Id
		slotBody []byte
	}
	pendings := []*pending{}
	for _, change := range changes {
		key := change.path
		self.stateLock.Lock()
		state := self.paths[key]
		self.stateLock.Unlock()
		baseEntryVersion := uint64(0)
		var prev *evsTestVersion
		if state != nil && state.removal == nil {
			baseEntryVersion = state.newest
			prev = state.versions[state.newest]
		}
		entryVersion := baseEntryVersion + 1
		if baseEntryVersion == 0 {
			entryVersion = baseVersion + 1
			if state != nil && state.removal != nil {
				entryVersion = max(baseVersion, state.removal.GetPathVersion()) + 1
			}
		}
		p := &pending{key: key, version: entryVersion}
		switch {
		case change.children != nil:
			table := &protocol.EvsNameTable{}
			parent := self.tokensAt(change.path, current).Last()
			for _, child := range change.children {
				kind := protocol.EvsEntryKind_EVS_ENTRY_FILE
				if name, ok := strings.CutSuffix(child, "/"); ok {
					child, kind = name, protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY
				}
				childPath := child
				if change.path != "" {
					childPath = change.path + "/" + child
				}
				childToken := self.tokensAt(childPath, current).Last()
				sealed, err := EvsNameSeal(keys.manifestOfEpoch(self.t, self.repoId, current), parent, childToken, []byte(child))
				if err != nil {
					self.t.Fatal(err)
				}
				row := &protocol.EvsName{Token: childToken.Bytes(), Kind: uint32(kind), SealedName: sealed}
				table.Names = append(table.Names, row)
				p.rows = append(p.rows, evsTestStoredRow(row, current))
			}
			entry := &protocol.EvsEntryVersion{
				Version: entryVersion, PushId: pushId.Bytes(), BaseVersion: baseVersion, TimeMs: plan.TimeMs,
				Kind: uint32(protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY), Names: table,
			}
			if prev != nil {
				entry.PrevPushId, entry.PrevCommitVersion = prev.pushId, prev.commitVersion
			}
			p.entry, _ = proto.MarshalOptions{Deterministic: true}.Marshal(entry)
		case change.content != nil && change.slotId != nil:
			p.entry, p.slotBody = self.slotFileEntry(change.content, entryVersion, pushId, baseVersion, prev, *change.slotId)
			p.slotId = change.slotId
			if change.introduced {
				plan.NewObjects = append(plan.NewObjects, self.introducedSegment(p.entry))
			}
			plan.NewObjects = append(plan.NewObjects, &EvsNewObject{Kind: protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SLOT, Id: change.slotId.Bytes()})
			plan.SlotBodies = append(plan.SlotBodies, p.slotBody)
		case change.locator != nil:
			p.entry = self.chainEntry(change.content, change.fileId, []*protocol.EvsLocator{change.locator}, pushId, baseVersion, entryVersion)
		case change.content != nil:
			p.entry = self.fileEntry(change.content, change.segment, entryVersion, pushId, baseVersion, prev)
			if change.introduced {
				plan.NewObjects = append(plan.NewObjects, self.introducedSegment(p.entry))
			}
		default:
			if state == nil || state.removal != nil {
				self.t.Fatalf("removing an absent %s", change.path)
			}
			p.version = state.newest + 1
			p.removal = &protocol.EvsRemovalMarker{PushId: pushId.Bytes(), RemovalVersion: version, PathVersion: state.newest + 1}
		}
		if change.content != nil && change.locator == nil && change.format2 != nil {
			entry := &protocol.EvsEntryVersion{}
			if err := proto.Unmarshal(p.entry, entry); err != nil {
				self.t.Fatal(err)
			}
			change.format2(entry)
			p.entry, _ = proto.MarshalOptions{Deterministic: true}.Marshal(entry)
			format2 = true
		}
		plan.Changes = append(plan.Changes, &EvsPlannedChange{
			TokenPath: self.tokensAt(change.path, current), BaseEntryVersion: baseEntryVersion, EntryVersion: p.entry,
		})
		pendings = append(pendings, p)
	}
	build := NewEvsStatementBuilder(self.signer.sign).Build
	if format2 {
		build = NewEvsStatementBuilder(self.signer.sign).BuildFormat2
	}
	built, err := build(plan)
	if err != nil {
		self.t.Fatal(err)
	}
	statement := built.Statement
	chain := EvsChainNext(headChain, pushId, statement.Sha256)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// what this push showed evs
	for _, change := range plan.Changes {
		self.captured = append(self.captured, &evsTestCaptured{epoch: current, tokenPath: change.TokenPath, current: current})
	}
	for _, p := range pendings {
		for _, row := range p.rows {
			self.captured = append(self.captured, &evsTestCaptured{epoch: current, tokenPath: EvsTokenPath{EvsToken(row.GetToken())}, current: current, row: true})
		}
	}
	self.commits = append(self.commits, &evsTestCommit{statement: statement.Bytes, parsed: statement, built: built, chain: chain})
	if len(plan.RefName) != 0 {
		// a creating push, whose name and base every head after it carries
		self.sealedRefName, self.base = plan.RefName, plan.Base
	}
	for _, p := range pendings {
		if p.slotId != nil {
			if self.slots == nil {
				self.slots = map[string][]byte{}
			}
			self.slots[string(p.slotId.Bytes())] = p.slotBody
		}
		state := self.paths[p.key]
		if state == nil {
			state = &evsTestPath{versions: map[uint64]*evsTestVersion{}}
			self.paths[p.key] = state
		}
		state.home = current
		if p.removal != nil {
			state.removal = p.removal
			state.newest = p.version
			if state.removals == nil {
				state.removals = map[uint64]*protocol.EvsRemovalMarker{}
			}
			state.removals[p.version] = p.removal
			continue
		}
		state.removal = nil
		state.versions[p.version] = &evsTestVersion{entryBytes: p.entry, commitVersion: version, pushId: pushId.Bytes()}
		state.newest = p.version
		state.rows = append(state.rows, p.rows...)
	}
	return version
}

// manifest_p, which seals names of path epoch p.
func (self *evsTestGenerationKeys) manifestOfEpoch(t testing.TB, repoId Id, epoch uint64) *EvsManifestKey {
	return evsTestKeys(t, repoId, epoch).manifest
}

// The head summary a read answers.
func (self *evsTestWorld) headSummaryWithLock() *protocol.EvsHeadSummary {
	if self.headOverride != nil {
		return self.headOverride
	}
	head := &protocol.EvsHeadSummary{
		RefId: self.refId.Bytes(), RefKind: protocol.EvsRefKind_EVS_REF_SHARED, RefMode: self.mode,
		GroupId: evsTestId("world group").Bytes(), Generation: self.generation,
		PathEpoch:     &protocol.EvsPathEpoch{Current: max(1, self.currentEpoch)},
		SealedRefName: self.sealedRefName, Base: self.base, Deleted: self.deleted, IndexEpoch: self.indexEpoch,
	}
	for _, source := range self.sourceEpochs {
		head.PathEpoch.Sources = append(head.PathEpoch.Sources, &protocol.EvsEpochSource{Epoch: source})
	}
	if self.owned {
		head.RefKind, head.OwnerSidecarId = protocol.EvsRefKind_EVS_REF_OWNED, self.signer.sidecarId.Bytes()
	}
	if self.erasure {
		head.RefKind = protocol.EvsRefKind_EVS_REF_ERASURE
	}
	if self.due != nil {
		head.PathEpoch.DueGeneration, head.PathEpoch.DueBlocksCreation = self.due.GetDueGeneration(), self.due.GetDueBlocksCreation()
		head.PathEpoch.DueByMs, head.PathEpoch.BlockUntilMs = self.due.GetDueByMs(), self.due.GetBlockUntilMs()
	}
	if len(self.commits) == 0 {
		chain := EvsChainStart(self.repoId, self.refId)
		head.Chain = chain[:]
		return head
	}
	last := self.commits[len(self.commits)-1]
	head.Version = uint64(len(self.commits))
	head.Chain = last.chain[:]
	head.PushId = last.parsed.Push.GetPushId()
	return head
}

// The index of tokenPath in a push's change tree, false when the push did not change it.
func evsTestTreePosition(tree *EvsChangeTree, tokenPath EvsTokenPath) (int, int, bool) {
	return tree.position(tokenPath)
}

// What the statement at version, its list under changes_root, gives a reader to show it left tokenPath alone, as evs
// does: the adjacent leaves around the path and around each prefix its covering prefixes reach, or, for a strict
// prefix it changed by a delta, that delta's inclusion proof in present (QD-681). The path's own change and a
// prefix's removal get nothing.
func evsTestAbsences(tree *EvsChangeTree, changedPrefixes []EvsTokenPath, version uint64, tokenPath EvsTokenPath) []*protocol.EvsAbsenceProof {
	absences := []*protocol.EvsAbsenceProof{}
	for _, absentPath := range EvsAbsencePaths(changedPrefixes, tokenPath) {
		absence, err := tree.AbsenceProof(absentPath)
		if err != nil {
			part, index, present := tree.position(absentPath)
			if !present || len(tokenPath) <= len(absentPath) {
				continue
			}
			change, _, err := parseEvsChangeLeaf(tree.runs[part].leaves[index])
			if err != nil || len(change.GetEntrySha256()) == 0 {
				continue
			}
			proofs, err := tree.InclusionProof(part, index)
			if err != nil {
				continue
			}
			absence = &protocol.EvsAbsenceProof{TokenPath: absentPath.Components(), Present: proofs}
		}
		absence.Version = version
		absences = append(absences, absence)
	}
	return absences
}

// What pathReplyWithLock answers a read below a number under belowRefused, which the read answers 503 UNAVAILABLE.
var errEvsTestBelowRefused = errors.New("a read by number past the scan bound")

// The reply for one path at its newest version, or version, with the proofs a reader needs from pin on: named holds
// the token path the request names in each epoch, the current one's among them, and each statement's change is found
// under the path's token path in that statement's epoch (see the file header).
func (self *evsTestWorld) pathReplyWithLock(named map[uint64]EvsTokenPath, version uint64, pin uint64) (*protocol.EvsReadPathReply, []*protocol.EvsLocator, error) {
	current := self.currentWithLock()
	tokenPath := named[current]
	var key string
	var state *evsTestPath
	for path, candidate := range self.paths {
		if self.tokensAt(path, current).Equal(tokenPath) {
			key, state = path, candidate
		}
	}
	entryEpoch := uint64(0)
	if state != nil {
		home := max(1, state.home)
		if home != current {
			// a source's copy, found only by the token path the request names in its epoch; the root, which has no
			// token, in every listed source
			sourceNamed, ok := named[home]
			switch {
			case !slices.Contains(self.sourceEpochs, home):
				state = nil
			case key == "":
				entryEpoch = home
			case !ok || !sourceNamed.Equal(self.tokensAt(key, home)):
				state = nil
			default:
				entryEpoch = home
			}
		}
	}
	// the path's token path in each later statement's epoch, as the request names it, nil for none
	namedAt := func(later uint64) EvsTokenPath {
		tokenPath, ok := named[max(1, self.commits[later-1].parsed.Push.GetPathEpoch())]
		if !ok {
			return nil
		}
		return tokenPath
	}
	// a statement's own epoch's token path of the path
	tokenPathAt := func(commitVersion uint64) EvsTokenPath {
		return self.tokensAt(key, self.commits[commitVersion-1].parsed.Push.GetPathEpoch())
	}
	reply := &protocol.EvsReadPathReply{TokenPath: tokenPath.Components(), EntryEpoch: entryEpoch}
	if state == nil && self.base != nil {
		// an overlay's path it holds no version of: its base, which the reader reads instead (§11.7)
		reply.Base = self.base
		return reply, nil, nil
	}
	if state == nil {
		// never written: absent, with the proofs that no later statement's change list holds it
		for later := uint64(1); later <= uint64(len(self.commits)); later += 1 {
			tree := self.commits[later-1].built.ChangeTree
			laterPath := namedAt(later)
			if tree == nil || laterPath == nil {
				continue
			}
			reply.Absences = append(reply.Absences, evsTestAbsences(tree, self.commits[later-1].parsed.ChangedPrefixes, later, laterPath)...)
		}
		if self.mutatePath != nil {
			self.mutatePath(reply)
		}
		return reply, nil, nil
	}
	commitVersion := uint64(0)
	var locators []*protocol.EvsLocator
	if served, ok := self.serveVersion[key]; ok && version == 0 {
		version = served
	}
	if newest := state.versions[state.newest]; self.directoriesUnnumbered && state.removal == nil && newest != nil {
		entry := &protocol.EvsEntryVersion{}
		proto.Unmarshal(newest.entryBytes, entry)
		if entry.GetKind() == uint32(protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY) {
			version = 0
		}
	}
	var removal *protocol.EvsRemovalMarker
	switch {
	case state.removal != nil && (version == 0 || self.repeatRemoval):
		removal = state.removal
	case version != 0:
		// by number (§11.9's reply row; owner decision 380): the path's newest version or removal at or below it, a
		// removal ending each earlier life, as evsservice's belowVersion answers
		number := uint64(0)
		var numbered *protocol.EvsRemovalMarker
		for held := range state.versions {
			if held <= version && number < held {
				number, numbered = held, nil
			}
		}
		for held, marker := range state.removals {
			if held <= version && number < held {
				number, numbered = held, marker
			}
		}
		exact := numbered == nil && number == version
		standingRemoval := numbered != nil && numbered == state.removal
		newestFile := numbered == nil && state.removal == nil && number == state.newest
		switch {
		case self.exactNumbers && !exact && !standingRemoval:
			// as evs answered before QD-888
			return reply, nil, nil
		case self.belowRefused && !exact && !standingRemoval && !newestFile:
			return nil, nil, errEvsTestBelowRefused
		case number == 0:
			// nothing at or below the number, as below a first creation at max(b, m) + 1: the path with no version,
			// which a reader takes as absent there
			return reply, nil, nil
		}
		removal, version = numbered, number
	}
	if removal != nil {
		reply.Removal = removal
		commitVersion = removal.GetRemovalVersion()
	} else {
		if version == 0 {
			version = state.newest
		}
		held := state.versions[version]
		if held == nil {
			return nil, nil, fmt.Errorf("no such version")
		}
		reply.Version = &protocol.EvsIndexVersion{PushId: held.pushId, CommitVersion: held.commitVersion, EntryVersion: held.entryBytes}
		commitVersion = held.commitVersion
		entry := &protocol.EvsEntryVersion{}
		proto.Unmarshal(held.entryBytes, entry)
		locators = entry.GetChain()
		if self.collectedPaths[key] && entry.GetVersioning() != 0 && (version != state.newest || state.removal != nil) {
			reply.State = protocol.EvsReadPathState_EVS_READ_PATH_COLLECTED
			if self.collectedIds == nil {
				self.collectedIds = map[string]bool{}
			}
			for _, locator := range locators {
				if len(locator.GetId()) != 0 {
					self.collectedIds[string(locator.GetId())] = true
				}
			}
			locators = nil
		}
		if entry.GetKind() == uint32(protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY) {
			reply.Names = &protocol.EvsNameTable{Names: evsTestServedRows(state.rows, max(1, state.home))}
			reply.NamesThrough = held.commitVersion
		}
	}
	commit := self.commits[commitVersion-1]
	if _, ok := named[max(1, commit.parsed.Push.GetPathEpoch())]; !ok && self.statementAloneUnnamed {
		// a version or removal evs cannot place in its statement for this request: the statement alone
		alone := &protocol.EvsReadPathReply{TokenPath: tokenPath.Components(), Statement: commit.statement}
		if self.mutatePath != nil {
			self.mutatePath(alone)
		}
		return alone, nil, nil
	}
	if commitVersion <= pin {
		reply.Statement = commit.statement
	}
	if commit.built.ChangeTree != nil {
		part, index, present := evsTestTreePosition(commit.built.ChangeTree, tokenPathAt(commitVersion))
		if !present && reply.Removal == nil {
			return nil, nil, fmt.Errorf("the path is not in its push")
		}
		if present {
			proofs, err := commit.built.ChangeTree.InclusionProof(part, index)
			if err != nil {
				return nil, nil, err
			}
			reply.Proof = proofs
		}
	}
	for later := commitVersion + 1; later <= uint64(len(self.commits)); later += 1 {
		tree := self.commits[later-1].built.ChangeTree
		laterPath := namedAt(later)
		if tree == nil || laterPath == nil {
			continue
		}
		reply.Absences = append(reply.Absences, evsTestAbsences(tree, self.commits[later-1].parsed.ChangedPrefixes, later, laterPath)...)
	}
	if self.mutatePath != nil {
		self.mutatePath(reply)
	}
	return reply, locators, nil
}

// Serves POST .../read, GET .../log and GET .../refs.
func (self *evsTestWorld) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.Method == http.MethodGet && strings.HasSuffix(request.URL.Path, "/refs") {
		self.serveRefs(writer, request)
		return
	}
	if other := self.otherOf(request); other != nil {
		other.ServeHTTP(writer, request)
		return
	}
	if request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/read") {
		self.stateLock.Lock()
		beforeRead := self.beforeRead
		self.stateLock.Unlock()
		if beforeRead != nil {
			body, _ := io.ReadAll(request.Body)
			request.Body = io.NopCloser(bytes.NewReader(body))
			read := &protocol.EvsReadRequest{}
			if err := proto.Unmarshal(body, read); err == nil {
				beforeRead(read)
			}
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch {
	case request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/read"):
		body, _ := io.ReadAll(request.Body)
		read := &protocol.EvsReadRequest{}
		err := proto.Unmarshal(body, read)
		// the ask for an import that would explain a head below its pin reads no head
		if !read.GetImported() {
			self.reads += 1
		}
		if erasureRefId := EvsErasureRefId(self.repoId); err == nil && self.nothingErased && bytes.Equal(read.GetRefId(), erasureRefId.Bytes()) {
			chain := EvsChainStart(self.repoId, erasureRefId)
			writer.WriteHeader(http.StatusOK)
			for _, frame := range []*protocol.EvsReadFrame{{Head: &protocol.EvsHeadSummary{RefId: erasureRefId.Bytes(),
				RefKind: protocol.EvsRefKind_EVS_REF_ERASURE, RefMode: protocol.EvsRefMode_EVS_REF_FILE, Chain: chain[:]}}, {End: true}} {
				encoded, err := EncodeEvsReadFrame(frame)
				if err != nil {
					self.t.Error(err)
					return
				}
				writer.Write(encoded)
			}
			return
		}
		if err != nil || !bytes.Equal(read.GetRefId(), self.refId.Bytes()) {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		summary := self.headSummaryWithLock()
		if self.headOnlyExact && read.GetFresh() && len(read.GetPaths()) == 0 {
			summary = proto.Clone(summary).(*protocol.EvsHeadSummary)
			summary.SupportsExactHead = true
		}
		frames := []*protocol.EvsReadFrame{{Head: summary}}
		if self.takesWrites != nil && read.GetFresh() {
			frames[0].TakesWritesMs = uint64(max(1, self.takesWrites().Milliseconds()))
		}
		head := uint64(len(self.commits))
		first := read.GetPinVersion() + 1
		if self.window < int(head)-int(read.GetPinVersion()) {
			first = head - uint64(self.window) + 1
			frames = append(frames, &protocol.EvsReadFrame{Behind: read.GetPinVersion() + 1})
		}
		for version := first; version <= head; version += 1 {
			if version == self.omitVersion {
				continue
			}
			frames = append(frames, &protocol.EvsReadFrame{Statement: &protocol.EvsReadStatement{Version: version, Statement: self.commits[version-1].statement}})
		}
		locators := []*protocol.EvsLocator{}
		namedStaged := map[string]bool{}
		for _, path := range read.GetPaths() {
			named := map[uint64]EvsTokenPath{}
			var first EvsTokenPath
			for _, sourcePath := range path.GetTokenPaths() {
				tokenPath, err := ParseEvsChangedTokenPath(sourcePath.GetTokenPath())
				if err != nil {
					writer.WriteHeader(http.StatusBadRequest)
					return
				}
				named[sourcePath.GetEpoch()] = tokenPath
				if first == nil {
					first = tokenPath
				}
				self.captured = append(self.captured, &evsTestCaptured{epoch: sourcePath.GetEpoch(), tokenPath: tokenPath, current: self.currentWithLock()})
			}
			if _, ok := named[self.currentWithLock()]; !ok {
				frames = append(frames, &protocol.EvsReadFrame{Path: &protocol.EvsReadPathReply{TokenPath: first.Components(), StaleEpoch: true}})
				continue
			}
			reply, pathLocators, err := self.pathReplyWithLock(named, path.GetVersion(), read.GetPinVersion())
			if errors.Is(err, errEvsTestBelowRefused) {
				evsTestRefuse(writer, &evsTestRefusal{status: http.StatusServiceUnavailable, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE}})
				return
			}
			if err != nil {
				writer.WriteHeader(http.StatusNotFound)
				return
			}
			frames = append(frames, &protocol.EvsReadFrame{Path: reply})
			if !self.entriesAlone {
				locators = append(locators, pathLocators...)
			}
			for _, locator := range pathLocators {
				if locator.GetStaged() {
					namedStaged[string(locator.GetId())] = true
				}
			}
		}
		for _, readPush := range read.GetPushes() {
			if record, ok := self.pushRecordWithLock(readPush.GetPushId(), readPush.GetVersion(), readPush.GetPart()); ok && !self.noRecords {
				// a record past 1 MiB spans frames, each the next slice at its own offset
				for at := 0; at == 0 || at < len(record); at += 1024 * 1024 {
					frames = append(frames, &protocol.EvsReadFrame{Object: &protocol.EvsReadObject{
						Kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_BATCH_RECORD, Id: readPush.GetPushId(), Number: uint64(readPush.GetPart()),
						Offset: uint32(at), Body: record[at:min(len(record), at+1024*1024)],
					}})
				}
			}
		}
		for _, readRange := range read.GetRanges() {
			locators = append(locators, &protocol.EvsLocator{Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT), Id: readRange.GetSegmentId(), Offset: readRange.GetOffset(), Length: readRange.GetLength()})
		}
		if read.GetImported() {
			// the word that the repo came by none, as evs gives it
			frames = append(frames, evsTestImportedFrame(self.repoId, nil))
		}
		for _, locator := range locators {
			if protocol.EvsLocatorKind(locator.GetKind()) != protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT {
				continue
			}
			segment, ok := self.segments[string(locator.GetId())]
			if self.collectedIds[string(locator.GetId())] || (self.stagedIds[string(locator.GetId())] && !namedStaged[string(locator.GetId())]) {
				ok = false
			}
			if !ok || self.missingObjects {
				frames = append(frames, &protocol.EvsReadFrame{Object: &protocol.EvsReadObject{Kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_SEGMENT, Id: locator.GetId(), Missing: true}})
				continue
			}
			headerByteCount := uint32(evsSegmentKeyedHeaderByteCount)
			if 4 < len(segment) && segment[4] == evsSegmentFormat2 {
				headerByteCount = evsKind5KeyedRecordOffset
			}
			parts := [][2]uint32{{0, headerByteCount}, {locator.GetOffset(), locator.GetLength()}}
			if self.wholeSegments {
				parts = [][2]uint32{{0, uint32(len(segment))}}
			}
			for _, part := range parts {
				// a range past 1 MiB spans frames, each the next slice at its own offset
				for at := part[0]; at < part[0]+part[1]; at += 1024 * 1024 {
					end := min(part[0]+part[1], at+1024*1024)
					frames = append(frames, &protocol.EvsReadFrame{Object: &protocol.EvsReadObject{
						Kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_SEGMENT, Id: locator.GetId(), Offset: at,
						Body: segment[at:end],
					}})
				}
			}
		}
		for _, slotId := range read.GetSlotIds() {
			// a slot the stand-in's pushes introduced and no ERASE named; for any other the reply carries nothing
			if slot, ok := self.slots[string(slotId)]; ok && !self.missingObjects {
				frames = append(frames, &protocol.EvsReadFrame{Object: &protocol.EvsReadObject{Kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_SLOT, Id: slotId, Body: slot}})
			}
		}
		frames = append(frames, &protocol.EvsReadFrame{End: true})
		writer.WriteHeader(http.StatusOK)
		for _, frame := range frames {
			encoded, err := EncodeEvsReadFrame(frame)
			if err != nil {
				self.t.Error(err)
				return
			}
			writer.Write(encoded)
		}
	case request.Method == http.MethodGet && strings.HasSuffix(request.URL.Path, "/log"):
		self.logPageCount += 1
		since, _ := strconv.ParseUint(request.URL.Query().Get("since"), 10, 64)
		reply := &protocol.EvsLogReply{}
		head := uint64(len(self.commits))
		pageSize := uint64(16)
		if limit, err := strconv.ParseUint(request.URL.Query().Get("limit"), 10, 64); err == nil && limit != 0 {
			pageSize = min(pageSize, limit)
		}
		for version := since; version <= head && version < since+pageSize; version += 1 {
			if version == self.omitVersion {
				continue
			}
			reply.Statements = append(reply.Statements, &protocol.EvsReadStatement{Version: version, Statement: self.commits[version-1].statement})
		}
		if since+pageSize <= head {
			reply.NextVersion = since + pageSize
		}
		body, _ := proto.Marshal(reply)
		writer.WriteHeader(http.StatusOK)
		writer.Write(body)
	case request.Method == http.MethodGet && strings.HasSuffix(request.URL.Path, "/drops") && self.nothingErased:
		body, _ := proto.Marshal(&protocol.EvsDropsReply{})
		writer.WriteHeader(http.StatusOK)
		writer.Write(body)
	default:
		writer.WriteHeader(http.StatusNotFound)
	}
}

// A reader of the world: a client whose config and gkm are the world's, on a sealed store.
func (self *evsTestWorld) reader(t *testing.T, readerId Id) *evsTestClient {
	t.Helper()
	test := newEvsTestClient(t, self, newEvsTestStore(t))
	test.client.args.Gkm = self.gkm
	test.client.args.Config = func() GkmAuthView { return self.config }
	identity := &SidecarIdentity{NetworkId: testNetworkId, SidecarId: readerId, ClientId: evsTestId("reader client")}
	test.client.args.Identity = func() *SidecarIdentity { return identity }
	return test
}

// The readers of format 1 alone: one with no format-2 reader, as the ios_extension leg makes every client (NewEvsClient),
// and one whose settings hold it to format 1.
func evsTestFormat1Readers(t *testing.T, world *evsTestWorld) map[string]*evsTestClient {
	t.Helper()
	plain, held := world.reader(t, evsTestId("plain reader")), world.reader(t, evsTestId("format 1 reader"))
	plain.client.format2Reads = nil
	held.client.settings.MaxFormat = 1
	return map[string]*evsTestClient{"no format-2 reader": plain, "MaxFormat 1": held}
}

// The events a test client saw of kind.
func (self *evsTestClient) eventsOf(kind SidecarEventKind) []SidecarEvent {
	events := []SidecarEvent{}
	for _, event := range *self.events {
		if event.Kind == kind {
			events = append(events, event)
		}
	}
	return events
}

// The push record the world serves for a push: its statement and payload as items, or of a push in parts its seal
// record, the statement and an item per part, and for a part that part's record, its statement and the part as items.
func (self *evsTestWorld) pushRecordWithLock(pushId []byte, version uint64, part uint32) ([]byte, bool) {
	if version == 0 || uint64(len(self.commits)) < version || self.missingRecords[version] {
		return nil, false
	}
	commit := self.commits[version-1]
	if !bytes.Equal(commit.parsed.Push.GetPushId(), pushId) {
		return nil, false
	}
	// the batch record as its place holds it
	record := &EvsBatchRecord{
		Type: cmp.Or(self.pushRecordType, protocol.EvsBatchRecordType_EVS_BATCH_PUSH), RepoId: self.repoId, RefId: self.refId, PushId: Id(pushId),
		SignerSidecarId: Id(commit.parsed.Push.GetSignerSidecarId()), TimeMs: commit.parsed.Push.GetTimeMs(),
		Body: evsJoinItems([][]byte{commit.statement, evsTestZeroed(self.t, commit.parsed, commit.built.Payload, self.zeroed[version])}),
	}
	if self.carried {
		record.Type = protocol.EvsBatchRecordType_EVS_BATCH_RESEED
	}
	if part == 0 && 0 < len(commit.built.Parts) {
		places := []*EvsSealPart{}
		for i, partBytes := range commit.built.Parts {
			checked, err := EvsCheckPart(commit.parsed, partBytes)
			if err != nil {
				return nil, false
			}
			places = append(places, &EvsSealPart{
				Place: &protocol.EvsPlace{Minute: uint32(i + 1)}, ChangesRoot: checked.Root,
				FirstTokenPath: checked.FirstTokenPath(), Changeless: !checked.HoldsChanges(),
			})
		}
		record.Type = protocol.EvsBatchRecordType_EVS_BATCH_SEAL
		record.Body = EvsSealRecordBody(commit.statement, places)
	}
	if part != 0 {
		if len(commit.built.Parts) < int(part) {
			return nil, false
		}
		record.Type = protocol.EvsBatchRecordType_EVS_BATCH_PART
		record.Body = EvsPartRecordBody(commit.statement, commit.built.Parts[part-1], nil, version)
	}
	for entry := range self.elidedEntries {
		if at := bytes.Index(record.Body, []byte(entry)); 0 <= at {
			clear(record.Body[at : at+len(entry)])
		}
	}
	return record.encode(), true
}

// Has evs withhold the entry versions of path's versions below through, as it does once a drop that lists them ran, or
// serve them all again where through is 0.
func (self *evsTestWorld) elides(t *testing.T, path string, through uint64) {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.elidedEntries == nil {
		self.elidedEntries = map[string]bool{}
	}
	count := 0
	for version, held := range self.paths[path].versions {
		if held.entryBytes == nil {
			continue
		}
		delete(self.elidedEntries, string(held.entryBytes))
		if version < through {
			self.elidedEntries[string(held.entryBytes)] = true
			count += 1
		}
	}
	if (0 < through) != (0 < count) {
		t.Fatalf("%d entry versions of a path withheld below version %d", count, through)
	}
}

// Another ref of the world's repo by its name, made on first use: a world of its own whose pushes are its ref's,
// sharing the repo, keys, signer, config, gkm and segments, served by the ref id a request names.
func (self *evsTestWorld) otherRef(refName []byte) *evsTestWorld {
	self.t.Helper()
	refKey, err := NewEvsRefKey(evsTestRepoKey(self.repoId, 1))
	if err != nil {
		self.t.Fatal(err)
	}
	refId, err := EvsRefId(refKey, refName)
	if err != nil {
		self.t.Fatal(err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.others == nil {
		self.others = map[Id]*evsTestWorld{}
	}
	if other := self.others[refId]; other != nil {
		return other
	}
	other := &evsTestWorld{
		t: self.t, repoId: self.repoId, refId: refId, signer: self.signer, config: self.config, gkm: self.gkm,
		generation: self.generation, paths: map[string]*evsTestPath{}, segments: self.segments, window: self.window,
		serveVersion: map[string]uint64{}, mode: self.mode, gitState: map[string]EvsGitOid{},
	}
	self.others[refId] = other
	return other
}

// The repo's erasure ref, made on first use as otherRef makes one, its ERASEs signed by signer, a repo admin.
func (self *evsTestWorld) erasureRef(signer *evsTestSigner) *evsTestWorld {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	refId := EvsErasureRefId(self.repoId)
	if other := self.others[refId]; other != nil {
		return other
	}
	if self.others == nil {
		self.others = map[Id]*evsTestWorld{}
	}
	other := &evsTestWorld{
		t: self.t, repoId: self.repoId, refId: refId, signer: signer, config: self.config, gkm: self.gkm,
		generation: self.generation, paths: map[string]*evsTestPath{}, segments: self.segments, window: self.window,
		serveVersion: map[string]uint64{}, mode: protocol.EvsRefMode_EVS_REF_FILE, gitState: map[string]EvsGitOid{},
		erasure: true, pushLabel: " of the erasure ref",
	}
	self.others[refId] = other
	return other
}

// Pushes an ERASE of keys on an erasure ref.
func (self *evsTestWorld) erase(keys ...*EvsErasedKey) uint64 {
	self.t.Helper()
	self.nextErased = keys
	return self.push()
}

// The other ref a request names, nil for the world's own: a read's by its body's ref id, which is left for the
// handler to read again, and a log's by its ref query.
func (self *evsTestWorld) otherOf(request *http.Request) *evsTestWorld {
	self.stateLock.Lock()
	others := self.others
	autoRefs := self.autoRefs
	self.stateLock.Unlock()
	if len(others) == 0 && !autoRefs {
		return nil
	}
	switch {
	case request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/read"):
		body, _ := io.ReadAll(request.Body)
		request.Body = io.NopCloser(bytes.NewReader(body))
		read := &protocol.EvsReadRequest{}
		if proto.Unmarshal(body, read) != nil {
			return nil
		}
		refId, err := IdFromBytes(read.GetRefId())
		if err != nil {
			return nil
		}
		return self.otherOfId(refId)
	case request.Method == http.MethodGet && strings.HasSuffix(request.URL.Path, "/log"):
		for refId, other := range others {
			if request.URL.Query().Get("ref") == evsUrlId(refId) {
				return other
			}
		}
	}
	return nil
}

// The other ref of refId, nil for the world's own; with autoRefs, one the world never saw is made empty, as a ref a
// push will create reads at evs.
func (self *evsTestWorld) otherOfId(refId Id) *evsTestWorld {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if refId == self.refId {
		return nil
	}
	if other := self.others[refId]; other != nil || !self.autoRefs {
		return other
	}
	if self.others == nil {
		self.others = map[Id]*evsTestWorld{}
	}
	other := &evsTestWorld{
		t: self.t, repoId: self.repoId, refId: refId, signer: self.signer, config: self.config, gkm: self.gkm,
		generation: self.generation, paths: map[string]*evsTestPath{}, segments: self.segments, window: self.window,
		serveVersion: map[string]uint64{}, mode: self.mode, gitState: map[string]EvsGitOid{},
	}
	self.others[refId] = other
	return other
}

// GET .../refs (§11.9's listing, EVS1-M6-01): every ref of the repo the world and its others hold a version of, each
// head as a read gives it with its last push's auth pin, a ref with no version absent as a placeholder is.
func (self *evsTestWorld) serveRefs(writer http.ResponseWriter, request *http.Request) {
	worlds := []*evsTestWorld{self}
	self.stateLock.Lock()
	for _, other := range self.others {
		worlds = append(worlds, other)
	}
	if self.reseeding {
		writer.Header().Set(EvsRefsReseedHeader, EvsRefsReseedOn)
	}
	self.stateLock.Unlock()
	reply := &protocol.EvsRefsReply{All: true}
	for _, world := range worlds {
		world.stateLock.Lock()
		if 0 < len(world.commits) {
			head := proto.Clone(world.headSummaryWithLock()).(*protocol.EvsHeadSummary)
			head.Auth = world.commits[len(world.commits)-1].parsed.Push.GetAuth()
			reply.Refs = append(reply.Refs, head)
		}
		world.stateLock.Unlock()
	}
	query := request.URL.Query()
	if query.Has(EvsMigrationRefsAfterParameter) {
		reply.Format = 1
		after := query.Get(EvsMigrationRefsAfterParameter)
		limit, _ := strconv.Atoi(query.Get("limit"))
		slices.SortFunc(reply.Refs, func(a, b *protocol.EvsHeadSummary) int {
			return bytes.Compare(a.GetRefId(), b.GetRefId())
		})
		reply.Refs = slices.DeleteFunc(reply.Refs, func(ref *protocol.EvsHeadSummary) bool {
			return evsUrlId(Id(ref.GetRefId())) <= after
		})
		next := EvsMigrationRefsEnd
		if 0 < limit && limit < len(reply.Refs) {
			next = evsUrlId(Id(reply.Refs[limit-1].GetRefId()))
			reply.Refs = reply.Refs[:limit]
		}
		reply.All = after == "" && next == EvsMigrationRefsEnd
		for i, ref := range reply.Refs {
			reply.Refs[i] = &protocol.EvsHeadSummary{RefId: ref.GetRefId(), Version: ref.GetVersion(), Chain: ref.GetChain()}
		}
		writer.Header().Set(EvsMigrationRefsNextHeader, next)
	}
	body, _ := proto.Marshal(reply)
	writer.WriteHeader(http.StatusOK)
	writer.Write(body)
}

// Bytes no other test file shares, with nothing a delta could shorten but its own base: the read working-set test's
// files (evs_read_working_set_test.go), and content other tests borrow on every leg, js among them, where that test,
// which needs a disk and a child process, does not build.
func evsReadWorkingSetContent(label string, byteCount int) []byte {
	content := make([]byte, byteCount)
	rand.NewChaCha8(sha256.Sum256([]byte("evs read working set " + label))).Read(content)
	return content
}
