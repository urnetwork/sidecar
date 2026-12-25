// A push's statement (§11.6, §11.8): a Signed EvsPush, purpose evs-push, by the §5 identity key, at most
// StatementMaxByteCount as signed, 4,334 B (1 KiB's room beside the identity key's 3,373-byte double signature; owner
// decision 821), so log pages hold statements and the head's window names each one's hash. Its changes ride inline
// while the signed statement stays within it; past that it states changes_root, change_count and changed_prefixes
// (token paths of at most 512 B in all, covering every change) and the change list moves to the payload, sorted
// strictly by token path, each part of a push in parts a contiguous run and the root over the parts' roots (D-EVS-20).
// A statement over it is refused, never trimmed.
//
// Everything that hashes a statement or checks its signature reads its bytes as received, never a re-marshal (§22.6):
// EvsStatement keeps them, and C_v, the window's prefix and statement_sha256 come from them.
//
// EvsStatementBuilder is the client's half: from what a push carries it builds the statement and its payload, or its
// parts when the push passes 1 MiB or 1,024 entry writes, and signs through the caller's identity key. The sections no
// change carries spill into the parts' room beside the changes, and what still does not fit goes in changeless parts
// after them (DESIGN-DETAILS 8.2.2's parts row), which carry no changes_root and are no leaf of the statement's root;
// a push with no change past 1 MiB is every part changeless, under the root of zero parts with changes, a count of 0
// and no prefix (QD-658). Each part is encoded once the next is laid out, and a builder that spills (spillingTo, every
// push's buildPush makes) writes it to a blob then and reads a DROP's lists on disk a part's slice at a time, so it
// holds no push's parts together (owner decision 815). ParseEvsStatement is evs's and readers' half, holding a
// statement to format 1's shape before any check that needs the head.
//
// A push in parts carries its new slots' bodies, payload section 7, whole in its seal request, outside every hash, and
// in none of its parts (QD-819; question push-record-no-slot-bodies-part-slot-bodies): section 7 never spills, and
// EvsBuiltPush.SlotBodies holds it for the seal. A push whose bodies pass the seal's bound
// (EvsFormatSettings.SealSlotBodiesMaxByteCount) is ErrEvsSlotBodiesTooLarge before anything is signed, which the
// writer splits into pushes each within it (evs_write_split.go). A one-part push keeps them in its payload (QD-806).
//
// Format 2 (EVS-FORMAT.md's format 2 chapter) parses through ParseEvsStatementFormat2 and builds through BuildFormat2,
// which take flags 256 DROP and 512 CUT and fields 33 and 34: a DROP sets flag 256 alone and drop_sha256 over its
// body, and its body and lists ride as payload sections 9 and 10 (evs_drop_payload.go). Its index_epoch is any push's:
// the head's when it carries §11.14's index rewrites, which 5d holds to it as any push writing an index file
// (QD-1078), else 0.
//
// On every leg. Package-level functions are safe for concurrent use, and so is an EvsStatementBuilder whose sign
// function is.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The purpose an EvsPush is signed under (§6.11).
const evsPushPurpose = "evs-push"

// What a one-part push's payload passing 1 MiB tells the builder: build parts instead.
var errEvsPayloadTooLarge = errors.New("evs payload past 1 MiB")

// A push in parts whose slot bodies, section 7 whole, pass the bound its seal request carries them within (QD-819):
// refused before anything is signed, and split by the writer into pushes each within it (evs_write_split.go).
var ErrEvsSlotBodiesTooLarge = errors.New("evs: slot bodies past a seal's bound")

// The flag bits format 1 writes, and format 2's, which it refuses as needing that format.
const (
	evsFormat1PushFlags = uint32(protocol.EvsPushFlag_EVS_PUSH_FORCE) | uint32(protocol.EvsPushFlag_EVS_PUSH_DELETE) |
		uint32(protocol.EvsPushFlag_EVS_PUSH_BASE) | uint32(protocol.EvsPushFlag_EVS_PUSH_IMMUTABLE) |
		uint32(protocol.EvsPushFlag_EVS_PUSH_CONSUME) | uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) |
		uint32(protocol.EvsPushFlag_EVS_PUSH_ERASE) | uint32(protocol.EvsPushFlag_EVS_PUSH_CLOSURE) |
		uint32(protocol.EvsPushFlag_EVS_PUSH_EXACT_HEAD)
	evsFormat2PushFlags = uint32(protocol.EvsPushFlag_EVS_PUSH_DROP) | uint32(protocol.EvsPushFlag_EVS_PUSH_CUT) |
		uint32(protocol.EvsPushFlag_EVS_PUSH_COMPLETION)
	// A completion ERASE's flags: ERASE with COMPLETION and no other (§11.12's push row; QD-1137).
	evsCompletionPushFlags = uint32(protocol.EvsPushFlag_EVS_PUSH_ERASE) | uint32(protocol.EvsPushFlag_EVS_PUSH_COMPLETION)
)

// A Signed EvsPush as received, held to format 1's shape: its bytes and their hash, the Signed wrapper, the push, its
// inline changes checked in order, and its covering prefixes.
type EvsStatement struct {
	Bytes           []byte
	Sha256          [sha256.Size]byte
	Signed          *bridge.Signed
	Push            *protocol.EvsPush
	Changes         []*EvsCheckedChange
	ChangedPrefixes []EvsTokenPath

	// The verifier checks the moved chain in place of the statement's source authorization pin.
	movedUnjudged bool
}

// A field that must be 16 bytes.
func checkEvsId(name string, value []byte) error {
	if len(value) != 16 {
		return fmt.Errorf("%w: %s of %d bytes", ErrEvsPushInvalid, name, len(value))
	}
	return nil
}

// A hash field: 32 bytes, or none when allowed.
func checkEvsHash(name string, value []byte, optional bool) error {
	if (optional && len(value) == 0) || len(value) == sha256.Size {
		return nil
	}
	return fmt.Errorf("%w: %s of %d bytes", ErrEvsPushInvalid, name, len(value))
}

// A statement's bytes as received, held to format 1's shape: at most StatementMaxByteCount; a Signed EvsPush by an
// identity key, signer_id its signer_sidecar_id; its ids, chains and pins of their widths; a ref kind and mode format
// 1 has; only format 1's flags, format 2's and its fields being ErrEvsFormatUnsupported; each hash present only where
// its flag or list is; changes inline and strictly sorted, or under changes_root with a count and covering prefixes of
// at most 512 B; a part count of 0 or 2 to 1,024 with parts_sha256 beside it. The signature is Verify's.
func ParseEvsStatement(statementBytes []byte) (*EvsStatement, error) {
	return parseEvsStatement(statementBytes, false)
}

// A statement's bytes held to format 2's shape: format 1's, with flag 256 DROP, alone, and drop_sha256 present
// exactly when it is, and flag 512 CUT and index_epoch taken, a DROP's among them, since its index rewrites name the
// head's (QD-1078). What a CUT's and an index push's index_epoch must equal is 5d's, which needs the head.
func ParseEvsStatementFormat2(statementBytes []byte) (*EvsStatement, error) {
	return parseEvsStatement(statementBytes, true)
}

// A statement's bytes held to its format's shape.
func parseEvsStatement(statementBytes []byte, format2 bool) (*EvsStatement, error) {
	if DefaultEvsFormatSettings().StatementMaxByteCount < len(statementBytes) {
		return nil, fmt.Errorf("%w: a statement of %d bytes, past %d", ErrEvsPushInvalid, len(statementBytes), DefaultEvsFormatSettings().StatementMaxByteCount)
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(statementBytes, signed); err != nil {
		return nil, fmt.Errorf("%w: a statement that does not parse", ErrEvsPushInvalid)
	}
	if signed.GetType() != uint32(bridge.SignedType_SIGNED_EVS_PUSH) || len(signed.GetSignature()) == 0 ||
		len(signed.GetKeyId()) != 0 || signed.GetWebauthn() != nil {
		return nil, fmt.Errorf("%w: not an identity key's EvsPush", ErrEvsPushInvalid)
	}
	push := &protocol.EvsPush{}
	if err := proto.Unmarshal(signed.GetBody(), push); err != nil {
		return nil, fmt.Errorf("%w: a push that does not parse", ErrEvsPushInvalid)
	}
	statement := &EvsStatement{Bytes: statementBytes, Sha256: sha256.Sum256(statementBytes), Signed: signed, Push: push}
	if err := statement.checkShape(format2); err != nil {
		return nil, err
	}
	return statement, nil
}

// The push's shape: format 1's, or with format2 format 2's.
func (self *EvsStatement) checkShape(format2 bool) error {
	push := self.Push
	for name, value := range map[string][]byte{
		"repo_id": push.GetRepoId(), "ref_id": push.GetRefId(), "push_id": push.GetPushId(),
		"signer_sidecar_id": push.GetSignerSidecarId(), "client_id": push.GetClientId(), "group_id": push.GetGroupId(),
	} {
		if err := checkEvsId(name, value); err != nil {
			return err
		}
	}
	if len(push.GetOwnerSidecarId()) != 0 {
		if err := checkEvsId("owner_sidecar_id", push.GetOwnerSidecarId()); err != nil {
			return err
		}
	}
	if !bytes.Equal(self.Signed.GetSignerId(), push.GetSignerSidecarId()) {
		return fmt.Errorf("%w: signed by another than its signer_sidecar_id", ErrEvsPushInvalid)
	}
	for name, value := range map[string][]byte{
		"base_chain": push.GetBaseChain(), "generation_commitment": push.GetGenerationCommitment(),
		"auth chain": push.GetAuth().GetChain(),
	} {
		if err := checkEvsHash(name, value, false); err != nil {
			return err
		}
	}
	// the genesis pin {0, A_0} is a config repo's first push's alone, which base 1 names and so precedes (QD-081 #4):
	// the shape holds it to a ref's first push, evs's gate and readers' states to the config repo's
	if (push.GetAuth().GetVersion() == 0 && push.GetBaseVersion() != 0) || push.GetGeneration() == 0 || push.GetPathEpoch() == 0 || push.GetTimeMs() <= 0 {
		return fmt.Errorf("%w: a pin, generation, path epoch or time missing", ErrEvsPushInvalid)
	}
	if push.GetRefKind() == 0 || uint32(protocol.EvsRefKind_EVS_REF_ERASURE) < push.GetRefKind() ||
		push.GetRefMode() == 0 || uint32(protocol.EvsRefMode_EVS_REF_FILE) < push.GetRefMode() {
		return fmt.Errorf("%w: ref kind %d or mode %d", ErrEvsPushInvalid, push.GetRefKind(), push.GetRefMode())
	}
	flags := push.GetFlags()
	knownFlags := evsFormat1PushFlags
	if !format2 && (flags&evsFormat2PushFlags != 0 || len(push.GetDropSha256()) != 0 || push.GetIndexEpoch() != 0) {
		return fmt.Errorf("%w: DROP, CUT, COMPLETION or their fields", ErrEvsFormatUnsupported)
	}
	if format2 {
		knownFlags |= evsFormat2PushFlags
		drop := flags&uint32(protocol.EvsPushFlag_EVS_PUSH_DROP) != 0
		if err := checkEvsHash("drop_sha256", push.GetDropSha256(), true); err != nil {
			return err
		}
		if drop != (len(push.GetDropSha256()) != 0) {
			return fmt.Errorf("%w: drop_sha256 without flag 256, or flag 256 without it", ErrEvsPushInvalid)
		}
		if drop && flags != uint32(protocol.EvsPushFlag_EVS_PUSH_DROP) {
			return fmt.Errorf("%w: a DROP with other flags", ErrEvsPushInvalid)
		}
		if flags&uint32(protocol.EvsPushFlag_EVS_PUSH_COMPLETION) != 0 && flags != evsCompletionPushFlags {
			return fmt.Errorf("%w: COMPLETION without ERASE, or with another flag", ErrEvsPushInvalid)
		}
	}
	if flags&^knownFlags != 0 {
		return fmt.Errorf("%w: flags %#x", ErrEvsPushInvalid, flags)
	}
	hasFlag := func(flag protocol.EvsPushFlag) bool {
		return flags&uint32(flag) != 0
	}
	if hasFlag(protocol.EvsPushFlag_EVS_PUSH_EXACT_HEAD) && protocol.EvsRefMode(push.GetRefMode()) != protocol.EvsRefMode_EVS_REF_FILE {
		return fmt.Errorf("%w: exact head requires file mode", ErrEvsPushInvalid)
	}
	for name, value := range map[string][]byte{
		"sealed_metadata_sha256": push.GetSealedMetadataSha256(), "new_objects_sha256": push.GetNewObjectsSha256(),
		"erased_sha256": push.GetErasedSha256(), "path_tail_sha256": push.GetPathTailSha256(),
		"source_paths_sha256": push.GetSourcePathsSha256(), "changes_root": push.GetChangesRoot(),
		"parts_sha256": push.GetPartsSha256(), "path_map_sha256": push.GetPathMapSha256(),
		"map_source_chain": push.GetMapSourceChain(),
	} {
		if err := checkEvsHash(name, value, true); err != nil {
			return err
		}
	}
	pathEpoch := hasFlag(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH)
	if pathEpoch != (len(push.GetPathMapSha256()) != 0) || pathEpoch != (len(push.GetMapSourceChain()) != 0) ||
		(!pathEpoch && (push.GetMapSourceVersion() != 0 || len(push.GetPathTailSha256()) != 0)) {
		return fmt.Errorf("%w: a path map's fields without PATH_EPOCH, or PATH_EPOCH without them", ErrEvsPushInvalid)
	}
	if len(push.GetErasedSha256()) != 0 && !hasFlag(protocol.EvsPushFlag_EVS_PUSH_ERASE) && !hasFlag(protocol.EvsPushFlag_EVS_PUSH_CLOSURE) {
		return fmt.Errorf("%w: an erased list without ERASE or CLOSURE", ErrEvsPushInvalid)
	}
	if push.GetConsumedThrough() != 0 && !hasFlag(protocol.EvsPushFlag_EVS_PUSH_CONSUME) {
		return fmt.Errorf("%w: consumed_through without CONSUME", ErrEvsPushInvalid)
	}
	partCount := push.GetPartCount()
	if partCount != 0 && (partCount < evsMinPartCount || EvsMaxPartCount < partCount) {
		return fmt.Errorf("%w: a part count of %d", ErrEvsPushInvalid, partCount)
	}
	if (partCount != 0) != (len(push.GetPartsSha256()) != 0) || (partCount != 0 && len(push.GetChangesRoot()) == 0) {
		return fmt.Errorf("%w: parts without parts_sha256 or changes_root", ErrEvsPushInvalid)
	}
	prefixByteCount := 0
	for _, prefix := range push.GetChangedPrefixes() {
		tokenPath, err := ParseEvsTokenPath(prefix.GetToken())
		if err != nil {
			return err
		}
		prefixByteCount += len(tokenPath) * EvsTokenByteCount
		self.ChangedPrefixes = append(self.ChangedPrefixes, tokenPath)
	}
	if DefaultEvsFormatSettings().ChangedPrefixesMaxByteCount < prefixByteCount {
		return fmt.Errorf("%w: changed_prefixes of %d bytes", ErrEvsPushInvalid, prefixByteCount)
	}
	if len(push.GetChangesRoot()) != 0 {
		emptyRoot := sha256.Sum256(nil)
		switch {
		case len(push.GetChanges()) != 0:
			return fmt.Errorf("%w: changes_root beside inline changes", ErrEvsPushInvalid)
		case push.GetChangeCount() == 0 && len(push.GetChangedPrefixes()) == 0 && partCount != 0 &&
			bytes.Equal(push.GetChangesRoot(), emptyRoot[:]):
			// a push in parts with no change, every part changeless: the root of zero parts with changes and no
			// prefix (QD-658)
		case push.GetChangeCount() == 0 || len(push.GetChangedPrefixes()) == 0:
			return fmt.Errorf("%w: changes_root without a count or prefixes", ErrEvsPushInvalid)
		}
		return nil
	}
	if push.GetChangeCount() != 0 || len(push.GetChangedPrefixes()) != 0 {
		return fmt.Errorf("%w: a count or prefixes beside inline changes", ErrEvsPushInvalid)
	}
	var previous EvsTokenPath
	for _, change := range push.GetChanges() {
		tokenPath, err := checkEvsChange(change)
		if err != nil {
			return err
		}
		if previous != nil && 0 <= previous.Compare(tokenPath) {
			return fmt.Errorf("%w: inline changes not in strictly ascending token path order", ErrEvsPushInvalid)
		}
		previous = tokenPath
		self.Changes = append(self.Changes, &EvsCheckedChange{Change: change, TokenPath: tokenPath})
	}
	return nil
}

// Checks the signature over the statement's received bytes by identityPublicKey, the Ed25519 key §5's binding gives
// its signer (§11.8's 5b).
func (self *EvsStatement) Verify(identityPublicKey []byte) error {
	return bridge.VerifySigned(self.Signed, evsPushPurpose, bridge.SignedType_SIGNED_EVS_PUSH, bridge.SignedKeyAlgSigning, identityPublicKey)
}

// Signs as this sidecar's identity key, in Sidecar.Sign's shape, as GkmSignFunction does.
type EvsSignFunction func(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error)

// One change a push carries: its path, the version it is based on (0 creates), its new entry version's bytes (nil
// removes the path), and the EvsSourcePath encodings 11.6's read rule names for it while sources stand.
type EvsPlannedChange struct {
	// Format 2: what the staged segments its entry version names take of the push's or its part's staged bytes, each
	// one's length and bytes, which ride outside the payload and count against its 1 MiB all the same
	// (plan-EVS2-small-readings#13); 0 for a change that stages nothing.
	StagedByteCount  int
	TokenPath        EvsTokenPath
	BaseEntryVersion uint64
	EntryVersion     []byte
	SourcePaths      [][]byte
}

// What a push states and carries before it is built and signed. Every field the statement names comes from here;
// the builder computes the changes' hashes and order, the change list's place, the parts, and every section hash.
type EvsPushPlan struct {
	RepoId               Id
	RefId                Id
	RefKind              protocol.EvsRefKind
	RefMode              protocol.EvsRefMode
	OwnerSidecarId       *Id
	PushId               Id
	BaseVersion          uint64
	BaseChain            [sha256.Size]byte
	Generation           uint64
	GroupId              Id
	GenerationCommitment []byte
	PathEpoch            uint64
	Auth                 *bridge.AuthPin
	SignerSidecarId      Id
	ClientId             Id
	TimeMs               int64
	Flags                uint32
	PathMapSha256        []byte
	MapSourceVersion     uint64
	MapSourceChain       []byte
	ConsumedThrough      uint64
	Changes              []*EvsPlannedChange
	// whether the head lists sources, so the payload carries a source-paths item per change
	SourcesStand   bool
	SealedMetadata []byte
	NewObjects     []*EvsNewObject
	// each new segment's upload receipt as a part's record keeps it, its bytes by the segment's id: a part's record holds
	// the receipts of the new segments its changes name, each once, and the first part's those no change names
	// (evs_push.go), so buildParts leaves them room beside the part. nil for a push with no upload
	ReceiptByteCounts map[string]int
	// one per new slot, in its new-objects item's order: its EvsSlotObject bytes
	SlotBodies [][]byte
	Erased     []*EvsErasedKey
	// a PATH_EPOCH push's tail: each EvsPathMove's bytes
	TailMoves [][]byte
	ReuseList []*EvsReuse
	// a creating push's payload sections 15 and 16 (DESIGN-DETAILS 8.2.2): its sealed ref name (EvsSealRefName) and an
	// overlay's base, which the sealed metadata repeats under the signature
	RefName []byte
	Base    *protocol.EvsOverlay
	// format 2, a DROP's: its EvsDropHistory bytes, section 9, which drop_sha256 is set over, and its lists, section 10
	// (EvsBuildDropLists)
	DropBody  []byte
	DropLists []byte
	// format 2, a DROP's lists on disk in place of DropLists, which the builder reads a part's slice at a time
	DropListsSource EvsDropListsSource
	// format 2, a CUT's and an index push's: the head's index_epoch the push was built at (§11.8's 5d), 0 for a
	// head that holds none and for every other push
	IndexEpoch uint64
}

// A push built and signed: its statement as signed, and its payload for one part or its parts for several, with the
// trees its change list makes, nil while the list is inline.
type EvsBuiltPush struct {
	Statement *EvsStatement
	Payload   []byte
	// The parts in part order. A builder that spills its parts (spillingTo) keeps each in a blob as it is built,
	// holding one nil here for each, so no push's parts are in memory together (owner decision 815): Part reads either,
	// PartSource streams either, and Close takes the blobs away.
	Parts      [][]byte
	ChangeTree *EvsChangeTree
	// A push in parts' slot bodies, payload section 7 whole (an item per new slot, in its new-objects item's order),
	// which its seal request carries outside every hash and no part does (QD-819); nil for a one-part push, whose
	// payload carries them, and for a push with no new slot.
	SlotBodies []byte

	// a spilling builder's parts, each a blob in its budget
	partStore  SidecarStore
	partBudget *BlobBudget
	partBlobs  []*Blob
}

// A DROP's lists, section 10, on disk: what a builder reads a part's slice at a time in place of a plan's DropLists
// (owner decision 815). Open answers them from their start, each time it is called.
type EvsDropListsSource interface {
	ByteCount() int64
	Open() (io.ReadCloser, error)
}

// The bytes of part index, from Parts or read whole from its blob, at most a part's 1 MiB; ErrBlobClosed once Close
// took it. Safe for concurrent use.
func (self *EvsBuiltPush) Part(index int) ([]byte, error) {
	if self.partBlobs == nil {
		return self.Parts[index], nil
	}
	blob := self.partBlobs[index]
	partBytes := make([]byte, blob.Size())
	if _, err := blob.ReadAt(partBytes, 0); err != nil && !(errors.Is(err, io.EOF) && blob.Size() == 0) {
		return nil, err
	}
	return partBytes, nil
}

// Part index as a source a post streams from (owner decision 815): its blob, read failing with ErrBlobClosed once
// Close took it, or its bytes held. Safe for concurrent use.
func (self *EvsBuiltPush) PartSource(index int) BlobSource {
	if self.partBlobs == nil {
		return bytes.NewReader(self.Parts[index])
	}
	return self.partBlobs[index]
}

// Keeps the next part: in Parts, or in a blob for a spilling builder.
func (self *EvsBuiltPush) keepPart(partBytes []byte) error {
	if self.partStore == nil {
		self.Parts = append(self.Parts, partBytes)
		return nil
	}
	blob, err := CopyToBlob(self.partStore, self.partBudget, bytes.NewReader(partBytes), -1)
	if err != nil {
		return err
	}
	self.Parts = append(self.Parts, nil)
	self.partBlobs = append(self.partBlobs, blob)
	return nil
}

// Reads a spilling builder's parts back into Parts and closes their blobs, for a caller that holds the push past its
// send (evs_config_writer_ref.go).
func (self *EvsBuiltPush) hold() error {
	for index := range self.partBlobs {
		partBytes, err := self.Part(index)
		if err != nil {
			return err
		}
		self.Parts[index] = partBytes
	}
	self.Close()
	self.partBlobs = nil
	return nil
}

// Takes away a spilling builder's blobs, which Part and PartSource then fail to read. Nothing for parts held in
// memory. Safe to call again, and on nil.
func (self *EvsBuiltPush) Close() {
	if self == nil {
		return
	}
	for _, blob := range self.partBlobs {
		blob.Close()
	}
}

// Builds pushes' statements and payloads and signs them through sign, within format's bounds.
type EvsStatementBuilder struct {
	sign   EvsSignFunction
	format *EvsFormatSettings
	// where a push's parts go as each is built, nil to hold them in memory, and the push's budget
	spill       SidecarStore
	spillBudget *BlobBudget
}

// The builder, its pushes' parts written to blobs in store past budget as each is built rather than held together
// (owner decision 815: writers build parts in blobs).
func (self *EvsStatementBuilder) spillingTo(store SidecarStore, budget *BlobBudget) *EvsStatementBuilder {
	self.spill, self.spillBudget = store, budget
	return self
}

// A builder signing through sign, which signs as the sidecar's identity key, within the protocol's bounds.
func NewEvsStatementBuilder(sign EvsSignFunction) *EvsStatementBuilder {
	return &EvsStatementBuilder{sign: sign, format: DefaultEvsFormatSettings()}
}

// A planned change as the push carries it: its message and its leaf bytes.
type evsBuildChange struct {
	planned *EvsPlannedChange
	message *protocol.EvsChange
	leaf    []byte
	// its source paths as one item
	sourceItem []byte
}

// The statement's fields that do not depend on where the change list goes.
func (self *EvsPushPlan) basePush() *protocol.EvsPush {
	push := &protocol.EvsPush{
		RepoId: self.RepoId.Bytes(), RefId: self.RefId.Bytes(), RefKind: uint32(self.RefKind),
		PushId: self.PushId.Bytes(), BaseVersion: self.BaseVersion, BaseChain: bytes.Clone(self.BaseChain[:]),
		Generation: self.Generation, PathEpoch: self.PathEpoch, Auth: self.Auth,
		SignerSidecarId: self.SignerSidecarId.Bytes(), ClientId: self.ClientId.Bytes(), TimeMs: self.TimeMs,
		Flags: self.Flags, PathMapSha256: self.PathMapSha256, RefMode: uint32(self.RefMode),
		GroupId: self.GroupId.Bytes(), GenerationCommitment: self.GenerationCommitment,
		MapSourceVersion: self.MapSourceVersion, MapSourceChain: self.MapSourceChain,
		ConsumedThrough: self.ConsumedThrough, IndexEpoch: self.IndexEpoch,
	}
	if self.OwnerSidecarId != nil {
		push.OwnerSidecarId = self.OwnerSidecarId.Bytes()
	}
	return push
}

// The size the statement will have once signed by an identity key: its body, a 16-byte signer and the double
// signature's 3,373 bytes (§6.9).
func evsSignedStatementSize(push *protocol.EvsPush) int {
	return proto.Size(&bridge.Signed{
		Body: make([]byte, proto.Size(push)), SignerId: make([]byte, 16), Signature: make([]byte, bridge.SigningSignatureByteCount),
		Type: uint32(bridge.SignedType_SIGNED_EVS_PUSH),
	})
}

// Covering prefixes of paths cut to depth components, with any a shorter one holds dropped, and their token bytes.
func evsCoveringPrefixes(paths []EvsTokenPath, depth int) ([]EvsTokenPath, int) {
	cut := make([]EvsTokenPath, 0, len(paths))
	for _, tokenPath := range paths {
		cut = append(cut, tokenPath[:min(depth, len(tokenPath))])
	}
	slices.SortFunc(cut, EvsTokenPath.Compare)
	cover := []EvsTokenPath{}
	byteCount := 0
	for _, prefix := range cut {
		if 0 < len(cover) && prefix.HasPrefix(cover[len(cover)-1]) {
			continue
		}
		cover = append(cover, prefix)
		byteCount += len(prefix) * EvsTokenByteCount
	}
	return cover, byteCount
}

// Puts the change list under changes_root with count, choosing the deepest covering prefixes within 512 B that keep
// the signed statement within StatementMaxByteCount.
func evsStateChangeRoot(push *protocol.EvsPush, root [sha256.Size]byte, changeCount int, paths []EvsTokenPath) error {
	push.Changes = nil
	push.ChangesRoot = bytes.Clone(root[:])
	push.ChangeCount = uint32(changeCount)
	for depth := EvsTokenPathMaxLength; 0 <= depth; depth -= 1 {
		cover, byteCount := evsCoveringPrefixes(paths, depth)
		if DefaultEvsFormatSettings().ChangedPrefixesMaxByteCount < byteCount {
			continue
		}
		push.ChangedPrefixes = make([]*protocol.EvsTokenPath, len(cover))
		for i, prefix := range cover {
			push.ChangedPrefixes[i] = prefix.Proto()
		}
		if evsSignedStatementSize(push) <= DefaultEvsFormatSettings().StatementMaxByteCount {
			return nil
		}
	}
	return fmt.Errorf("%w: no statement within %d bytes", ErrEvsPushInvalid, DefaultEvsFormatSettings().StatementMaxByteCount)
}

// Builds the push plan describes and signs its statement: its changes inline if the signed statement stays within
// StatementMaxByteCount, else under changes_root; one payload while it stays within 1 MiB and 1,024 entry writes,
// else parts.
func (self *EvsStatementBuilder) Build(plan *EvsPushPlan) (*EvsBuiltPush, error) {
	if plan.Flags&evsFormat2PushFlags != 0 || len(plan.DropBody) != 0 || len(plan.DropLists) != 0 || plan.DropListsSource != nil || plan.IndexEpoch != 0 {
		return nil, fmt.Errorf("%w: DROP, CUT or an index_epoch", ErrEvsFormatUnsupported)
	}
	return self.build(plan, false)
}

// Builds a format-2 push as Build builds a format-1 one, a DROP's body and lists among its sections, drop_sha256 set
// over its body, and its statement parsed back as format 2. Its staged bytes are the caller's (EvsEncodeStaged), which
// a part's bound must count beside the part (plan-EVS2-small-readings#13). A DROP in parts is laid out as DESIGN-DETAILS
// 10.2.5 has it (buildParts); a DROP whose body or lists pass one DROP push's bounds is ErrEvsDropTooLarge before
// anything is signed, which the client's drop engine cuts at lineage boundaries.
func (self *EvsStatementBuilder) BuildFormat2(plan *EvsPushPlan) (*EvsBuiltPush, error) {
	if len(plan.DropBody) != 0 {
		if self.format.DropMaxBodyByteCount < len(plan.DropBody) {
			return nil, fmt.Errorf("%w: a body of %d bytes", ErrEvsDropTooLarge, len(plan.DropBody))
		}
		if listsByteCount := evsPlanDropListsByteCount(plan); int64(self.format.DropMaxListedCount*sha256.Size) < listsByteCount {
			return nil, fmt.Errorf("%w: lists of %d bytes", ErrEvsDropTooLarge, listsByteCount)
		}
	}
	return self.build(plan, true)
}

// The length of a plan's DROP lists, in memory or on disk.
func evsPlanDropListsByteCount(plan *EvsPushPlan) int64 {
	if plan.DropListsSource != nil {
		return plan.DropListsSource.ByteCount()
	}
	return int64(len(plan.DropLists))
}

// Builds a push of either format.
func (self *EvsStatementBuilder) build(plan *EvsPushPlan, format2 bool) (*EvsBuiltPush, error) {
	changes := make([]*evsBuildChange, 0, len(plan.Changes))
	entryWriteCount := 0
	for _, planned := range plan.Changes {
		// the empty path is the root, which the payload's checks hold to a directory's delta
		if EvsTokenPathMaxLength < len(planned.TokenPath) {
			return nil, fmt.Errorf("%w: a change of %d components", ErrEvsTokenInvalid, len(planned.TokenPath))
		}
		if planned.EntryVersion == nil && planned.BaseEntryVersion == 0 {
			return nil, fmt.Errorf("%w: a removal of a path it names absent", ErrEvsPushInvalid)
		}
		message := &protocol.EvsChange{TokenPath: planned.TokenPath.Components(), BaseEntryVersion: planned.BaseEntryVersion}
		if planned.EntryVersion != nil {
			digest := sha256.Sum256(planned.EntryVersion)
			message.EntrySha256 = digest[:]
			entryWriteCount += 1
		}
		leaf, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
		if err != nil {
			return nil, fmt.Errorf("evs: change: %w", err)
		}
		changes = append(changes, &evsBuildChange{planned: planned, message: message, leaf: leaf, sourceItem: evsJoinItems(planned.SourcePaths)})
	}
	slices.SortFunc(changes, func(a *evsBuildChange, b *evsBuildChange) int {
		return a.planned.TokenPath.Compare(b.planned.TokenPath)
	})
	for i := 1; i < len(changes); i++ {
		if changes[i-1].planned.TokenPath.Equal(changes[i].planned.TokenPath) {
			return nil, fmt.Errorf("%w: a path changed twice", ErrEvsPushInvalid)
		}
	}

	// the sections no change carries, as a one-part payload holds them
	common := &EvsPayload{}
	common.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_SEALED_METADATA, plan.SealedMetadata)
	newObjectItems := [][]byte{}
	for _, object := range plan.NewObjects {
		newObjectItems = append(newObjectItems, object.encode())
	}
	common.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_NEW_OBJECTS, evsJoinItems(newObjectItems))
	common.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_SLOT_BODIES, evsJoinItems(plan.SlotBodies))
	erasedItems := [][]byte{}
	for _, erased := range plan.Erased {
		erasedItems = append(erasedItems, binary.BigEndian.AppendUint16(erased.SlotId.Bytes(), erased.KeyIndex))
	}
	common.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_ERASED_LIST, evsJoinItems(erasedItems))
	common.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_DROP_BODY, plan.DropBody)
	common.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_DROP_LISTS, plan.DropLists)
	// lists on disk within a payload's bound read whole, as a plan's DropLists, for a one-part push; past it they go
	// to the parts a slice at a time, where no one-part payload could hold them (owner decision 815)
	var lists EvsDropListsSource
	if plan.DropListsSource != nil {
		if int64(self.format.PayloadMaxByteCount) < plan.DropListsSource.ByteCount() {
			lists = plan.DropListsSource
		} else {
			listsBytes, err := evsReadDropLists(plan.DropListsSource)
			if err != nil {
				return nil, err
			}
			common.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_DROP_LISTS, listsBytes)
		}
	}
	common.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_TAIL_MOVES, evsJoinItems(plan.TailMoves))
	reuseItems := [][]byte{}
	for _, reuse := range plan.ReuseList {
		reuseItems = append(reuseItems, reuse.encode())
	}
	common.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_REUSE_LIST, evsJoinItems(reuseItems))
	common.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_REF_NAME, plan.RefName)
	if plan.Base != nil {
		baseBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(plan.Base)
		if err != nil {
			return nil, fmt.Errorf("evs: overlay base: %w", err)
		}
		common.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_OVERLAY_BASE, baseBytes)
	}

	push := plan.basePush()
	statePayloadHashes := func(sources []byte) {
		hashOf := func(sectionBytes []byte) []byte {
			if len(sectionBytes) == 0 {
				return nil
			}
			digest := sha256.Sum256(sectionBytes)
			return digest[:]
		}
		push.SealedMetadataSha256 = hashOf(common.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_SEALED_METADATA))
		push.NewObjectsSha256 = hashOf(common.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_NEW_OBJECTS))
		push.ErasedSha256 = hashOf(common.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_ERASED_LIST))
		push.PathTailSha256 = hashOf(common.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_TAIL_MOVES))
		push.SourcePathsSha256 = hashOf(sources)
		push.DropSha256 = hashOf(common.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_DROP_BODY))
	}
	sourcesSection := []byte{}
	if plan.SourcesStand {
		sourceItems := make([][]byte, len(changes))
		for i, change := range changes {
			sourceItems[i] = change.sourceItem
		}
		sourcesSection = evsJoinItems(sourceItems)
	}
	statePayloadHashes(sourcesSection)

	// sections that alone pass a payload's bound go to parts with no payload encoded to find it (owner decision 815)
	if entryWriteCount <= self.format.PartMaxEntryWriteCount && lists == nil && evsPayloadSectionsByteCount(common) <= self.format.PayloadMaxByteCount {
		built, err := self.buildOnePart(push, changes, common, sourcesSection, format2)
		if err == nil || !errors.Is(err, errEvsPayloadTooLarge) {
			return built, err
		}
	}
	return self.buildParts(push, changes, common, sourcesSection, lists, plan.ReceiptByteCounts, format2)
}

// What a payload's sections take with their headers: no more than any payload holding them takes.
func evsPayloadSectionsByteCount(payload *EvsPayload) int {
	byteCount := 0
	for _, sectionBytes := range payload.sections {
		if len(sectionBytes) != 0 {
			byteCount += evsPayloadSectionHeaderByteCount + len(sectionBytes)
		}
	}
	return byteCount
}

// A DROP's lists on disk read whole, for a one-part payload that holds them within its bound.
func evsReadDropLists(source EvsDropListsSource) ([]byte, error) {
	reader, err := source.Open()
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	listsBytes := make([]byte, source.ByteCount())
	if _, err := io.ReadFull(reader, listsBytes); err != nil {
		return nil, fmt.Errorf("%w: a DROP's lists cut short: %w", ErrEvsPushInvalid, err)
	}
	return listsBytes, nil
}

// A one-part push: its payload with the change list and proofs, refused as errEvsPayloadTooLarge past 1 MiB, so the
// caller goes to parts; then inline instead if the signed statement stays within StatementMaxByteCount. A payload
// within 1 MiB whose record, the statement beside it, is past it goes to parts the same way: evs appends the two as
// one record, and no batch holds one over 1 MiB (§11.8's batches).
func (self *EvsStatementBuilder) buildOnePart(push *protocol.EvsPush, changes []*evsBuildChange, common *EvsPayload, sourcesSection []byte, format2 bool) (*EvsBuiltPush, error) {
	payload := &EvsPayload{sections: common.sections}
	entryVersions := [][]byte{}
	leaves := make([][]byte, len(changes))
	paths := make([]EvsTokenPath, len(changes))
	for i, change := range changes {
		leaves[i] = change.leaf
		paths[i] = change.planned.TokenPath
		if change.planned.EntryVersion != nil {
			entryVersions = append(entryVersions, change.planned.EntryVersion)
		}
	}
	payload.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_ENTRY_VERSIONS, evsJoinItems(entryVersions))
	payload.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_SOURCE_PATHS, sourcesSection)
	tree, err := NewEvsChangeTree(leaves)
	if err != nil {
		return nil, err
	}
	proofs, err := evsEntryProofs(tree, 0, changes)
	if err != nil {
		return nil, err
	}
	listed := &EvsPayload{sections: payload.sections}
	listed.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_CHANGE_LIST, evsJoinItems(leaves))
	listed.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_MERKLE_PROOFS, evsJoinItems(proofs))
	listedBytes := listed.Encode()
	// the staged bytes ride beside the payload and count with it: their count, then each change's
	stagedByteCount := 0
	for _, change := range changes {
		stagedByteCount += change.planned.StagedByteCount
	}
	if 0 < stagedByteCount {
		stagedByteCount += 4
	}
	if self.format.PayloadMaxByteCount < len(listedBytes)+stagedByteCount {
		return nil, errEvsPayloadTooLarge
	}

	push.Changes = make([]*protocol.EvsChange, len(changes))
	for i, change := range changes {
		push.Changes[i] = change.message
	}
	built := &EvsBuiltPush{Payload: payload.Encode()}
	if self.format.StatementMaxByteCount < evsSignedStatementSize(push) {
		if err := evsStateChangeRoot(push, tree.Root(), len(changes), paths); err != nil {
			return nil, err
		}
		built.Payload = listedBytes
		built.ChangeTree = tree
	}
	// the record keeps no slot body (QD-806), and its tail the staged bytes
	recordByteCount := evsBatchPushFramingByteCount + evsSignedStatementSize(push) + len(built.Payload) + stagedByteCount -
		len(common.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_SLOT_BODIES))
	if EvsBatchMaxRecordByteCount < recordByteCount {
		return nil, errEvsPayloadTooLarge
	}
	statement, err := self.signStatementOf(push, format2)
	if err != nil {
		return nil, err
	}
	built.Statement = statement
	return built, nil
}

// Each entry-writing change's Merkle proof to its tree's root, in change order, as section 14 holds them: changes are
// the part's, part its index in tree.
func evsEntryProofs(tree *EvsChangeTree, part int, changes []*evsBuildChange) ([][]byte, error) {
	proofs := [][]byte{}
	for index, change := range changes {
		if change.planned.EntryVersion == nil {
			continue
		}
		proof, err := tree.InclusionProof(part, index)
		if err != nil {
			return nil, err
		}
		proofBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(proof[0])
		if err != nil {
			return nil, fmt.Errorf("evs: proof: %w", err)
		}
		proofs = append(proofs, proofBytes)
	}
	return proofs, nil
}

// A bound on what one change adds to a part: its leaf twice, as a change and in its proof, its entry version, its
// source paths, and a path of pathLength hashes, with framing; and the staged segments its entry version names, which
// ride beside the part under their own count.
func evsChangePartByteCount(change *evsBuildChange, pathLength int) int {
	byteCount := 2*len(change.leaf) + len(change.planned.EntryVersion) + len(change.sourceItem) + pathLength*(sha256.Size+2) + 32
	if 0 < change.planned.StagedByteCount {
		byteCount += change.planned.StagedByteCount + 4
	}
	return byteCount
}

// What one part of a push in parts carries before it is encoded.
type evsBuildPart struct {
	changes   []*evsBuildChange
	byteCount int
	metadata  []byte
	sections  *EvsPayload
	// the new segments its changes name, whose receipts its record holds
	segmentIds map[string]bool
	// what its record holds beside its statement and its bytes: those receipts and its changes' staged bytes, both
	// counted in byteCount too
	besideByteCount int
}

// The ids of the segments an entry version's chain names that an upload's receipt may stand for: its kind-1 locators'
// and its unstaged kind-5 ones'. A staged segment rides its part and has none.
func evsEntrySegmentIds(entryBytes []byte) []string {
	if entryBytes == nil {
		return nil
	}
	entry := &protocol.EvsEntryVersion{}
	if err := proto.Unmarshal(entryBytes, entry); err != nil {
		return nil
	}
	segmentIds := []string{}
	for _, locator := range entry.GetChain() {
		switch protocol.EvsLocatorKind(locator.GetKind()) {
		case protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT:
			segmentIds = append(segmentIds, string(locator.GetId()))
		case protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT:
			if !locator.GetStaged() {
				segmentIds = append(segmentIds, string(locator.GetId()))
			}
		}
	}
	return segmentIds
}

// The sections no change carries, in the order they spill into the parts' room. Section 7, the slot bodies, is not
// among them: its seal request carries it whole (QD-819).
var evsSpilledSections = []protocol.EvsPayloadSection{
	protocol.EvsPayloadSection_EVS_PAYLOAD_SEALED_METADATA, protocol.EvsPayloadSection_EVS_PAYLOAD_NEW_OBJECTS,
	protocol.EvsPayloadSection_EVS_PAYLOAD_ERASED_LIST,
	protocol.EvsPayloadSection_EVS_PAYLOAD_DROP_BODY, protocol.EvsPayloadSection_EVS_PAYLOAD_DROP_LISTS,
	protocol.EvsPayloadSection_EVS_PAYLOAD_TAIL_MOVES, protocol.EvsPayloadSection_EVS_PAYLOAD_REUSE_LIST,
	protocol.EvsPayloadSection_EVS_PAYLOAD_REF_NAME, protocol.EvsPayloadSection_EVS_PAYLOAD_OVERLAY_BASE,
}

// A push in parts: changes split into contiguous runs within 1,024 entry writes and 1 MiB, each with its entry
// versions, source paths and proofs to its own root; then the sealed metadata and the other sections spread over the
// parts' room in order, each slice anywhere, and what is left over in changeless parts after them (DESIGN-DETAILS
// 8.2.2's parts row). A push with no change past 1 MiB, a tag over a long unheld history or an update whose tip tree
// stands, is every part changeless, its statement the root of zero parts with changes, a count of 0 and no prefix
// (QD-658).
//
// The slot bodies, section 7, go to the seal request whole and to no part (QD-819): past the seal's bound the push is
// ErrEvsSlotBodiesTooLarge, before anything is laid out or signed.
//
// A DROP lays out as DESIGN-DETAILS 10.2.5 has it: part 1 takes section 9, its body, whole, its run of changes cut to
// leave it room (a first part with no change when the DROP has none); section 10's values fill each part's room
// left in part order from part 1 on, a value never split; then parts with no change take at most
// DropListPartValueCount values each until the lists end.
//
// Each part is encoded as soon as a next one is sure to follow, before the next takes its slices, the first held back
// while it may yet be the only one; its slices go once its sections are encoded, and a spilling builder writes it to
// the store then. Lists on disk are read a part's slice at a time, so such a builder holds one part's slices or their
// encoding, never a second part's beside them (owner decision 815).
//
// evs appends each part beside the push's statement and the part's receipts as one record of at most 1 MiB, so a
// part's room is what the record leaves it, at a statement's bound, since the statement is signed last: a part filled
// to its own 1 MiB would be refused at every retry, and the push never commit.
func (self *EvsStatementBuilder) buildParts(push *protocol.EvsPush, changes []*evsBuildChange, common *EvsPayload, sourcesSection []byte, lists EvsDropListsSource, receiptByteCounts map[string]int, format2 bool) (*EvsBuiltPush, error) {
	format := self.format
	slotBodies := common.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_SLOT_BODIES)
	if format.SealSlotBodiesMaxByteCount < len(slotBodies) {
		return nil, fmt.Errorf("%w: %d bytes of slot bodies, past %d", ErrEvsSlotBodiesTooLarge, len(slotBodies), format.SealSlotBodiesMaxByteCount)
	}
	dropBody := common.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_DROP_BODY)
	// the room part 1 keeps for the body, whole (10.2.5's step 2)
	dropReserve := 0
	if len(dropBody) != 0 {
		dropReserve = len(dropBody) + evsPayloadSectionHeaderByteCount
	}
	// the new segments each change names, and the receipts no change's segment has, which the first part's record holds
	changeSegmentIds := make([][]string, len(changes))
	looseReceiptByteCount := 0
	if 0 < len(receiptByteCounts) {
		named := map[string]bool{}
		for i, change := range changes {
			for _, segmentId := range evsEntrySegmentIds(change.planned.EntryVersion) {
				if _, ok := receiptByteCounts[segmentId]; ok {
					changeSegmentIds[i] = append(changeSegmentIds[i], segmentId)
					named[segmentId] = true
				}
			}
		}
		for segmentId, byteCount := range receiptByteCounts {
			if !named[segmentId] {
				looseReceiptByteCount += byteCount + evsBatchItemLengthByteCount
			}
		}
	}
	// what change i's receipts add to a record that holds those of the segments in held
	receiptsPast := func(held map[string]bool, i int) int {
		byteCount := 0
		counted := map[string]bool{}
		for _, segmentId := range changeSegmentIds[i] {
			if !held[segmentId] && !counted[segmentId] {
				counted[segmentId] = true
				byteCount += receiptByteCounts[segmentId] + evsBatchItemLengthByteCount
			}
		}
		return byteCount
	}
	recordRoom := EvsBatchMaxRecordByteCount - evsBatchPushFramingByteCount - format.StatementMaxByteCount
	partRoom := func(index int) int {
		room := min(format.PartMaxByteCount, recordRoom) - format.PartFieldsByteCount
		if index == 0 {
			room -= dropReserve + looseReceiptByteCount
		}
		return room
	}
	pathLength := bits.Len(uint(len(changes)))
	parts := []*evsBuildPart{}
	if 0 < len(changes) {
		parts = append(parts, &evsBuildPart{sections: &EvsPayload{}})
	}
	entryWrites := 0
	for i, change := range changes {
		changeByteCount := evsChangePartByteCount(change, pathLength)
		current := parts[len(parts)-1]
		receiptByteCount := receiptsPast(current.segmentIds, i)
		writes := 0
		if change.planned.EntryVersion != nil {
			writes = 1
		}
		if 0 < len(current.changes) && (format.PartMaxEntryWriteCount < entryWrites+writes || partRoom(len(parts)-1) < current.byteCount+changeByteCount+receiptByteCount) {
			current = &evsBuildPart{sections: &EvsPayload{}}
			parts = append(parts, current)
			entryWrites = 0
			receiptByteCount = receiptsPast(nil, i)
		}
		current.changes = append(current.changes, change)
		current.byteCount += changeByteCount + receiptByteCount
		current.besideByteCount += receiptByteCount
		if 0 < change.planned.StagedByteCount {
			current.besideByteCount += change.planned.StagedByteCount + evsBatchItemLengthByteCount
		}
		for _, segmentId := range changeSegmentIds[i] {
			if current.segmentIds == nil {
				current.segmentIds = map[string]bool{}
			}
			current.segmentIds[segmentId] = true
		}
		entryWrites += writes
	}
	if EvsMaxPartCount < len(parts) {
		return nil, fmt.Errorf("%w: %d parts", ErrEvsPushInvalid, len(parts))
	}
	changefulCount := len(parts)
	partLeaves := make([][][]byte, changefulCount)
	for i, part := range parts {
		for _, change := range part.changes {
			partLeaves[i] = append(partLeaves[i], change.leaf)
		}
	}
	tree, err := NewEvsPartedChangeTree(partLeaves)
	if err != nil {
		return nil, err
	}

	// spill the sections no change carries into the parts' room, in section order, then into changeless parts
	type evsSpilledSection struct {
		sectionType protocol.EvsPayloadSection
		remaining   []byte
		// lists on disk: their reader and how much of them is left
		source     io.Reader
		sourceLeft int64
	}
	// what is left of a section
	leftOf := func(pending *evsSpilledSection) int64 {
		if pending.source != nil {
			return pending.sourceLeft
		}
		return int64(len(pending.remaining))
	}
	// the section's next take bytes
	takeOf := func(pending *evsSpilledSection, take int) ([]byte, error) {
		if pending.source == nil {
			slice := pending.remaining[:take]
			pending.remaining = pending.remaining[take:]
			return slice, nil
		}
		slice := make([]byte, take)
		if _, err := io.ReadFull(pending.source, slice); err != nil {
			return nil, fmt.Errorf("%w: a DROP's lists cut short: %w", ErrEvsPushInvalid, err)
		}
		pending.sourceLeft -= int64(take)
		return slice, nil
	}
	spill := []*evsSpilledSection{}
	for _, sectionType := range evsSpilledSections {
		if sectionType == protocol.EvsPayloadSection_EVS_PAYLOAD_DROP_BODY {
			// part 1's, whole, below
			continue
		}
		if sectionType == protocol.EvsPayloadSection_EVS_PAYLOAD_DROP_LISTS && lists != nil {
			if 0 < lists.ByteCount() {
				source, err := lists.Open()
				if err != nil {
					return nil, err
				}
				defer source.Close()
				spill = append(spill, &evsSpilledSection{sectionType: sectionType, source: source, sourceLeft: lists.ByteCount()})
			}
			continue
		}
		if sectionBytes := common.Section(sectionType); len(sectionBytes) != 0 {
			spill = append(spill, &evsSpilledSection{sectionType: sectionType, remaining: sectionBytes})
		}
	}
	setSlice := func(part *evsBuildPart, sectionType protocol.EvsPayloadSection, slice []byte) {
		if sectionType == protocol.EvsPayloadSection_EVS_PAYLOAD_SEALED_METADATA {
			part.metadata = slice
		} else {
			part.sections.SetSection(sectionType, slice)
		}
	}
	fill := func(part *evsBuildPart, room int) error {
		for _, pending := range spill {
			if room <= evsPayloadSectionHeaderByteCount || leftOf(pending) == 0 {
				continue
			}
			take := int(min(leftOf(pending), int64(room-evsPayloadSectionHeaderByteCount)))
			if pending.sectionType == protocol.EvsPayloadSection_EVS_PAYLOAD_DROP_LISTS {
				// whole values, and at most DropListPartValueCount in a part with no change (10.2.5's step 3)
				if len(part.changes) == 0 {
					take = min(take, format.DropListPartValueCount*sha256.Size)
				}
				take -= take % sha256.Size
				if take == 0 {
					continue
				}
			}
			slice, err := takeOf(pending, take)
			if err != nil {
				return err
			}
			setSlice(part, pending.sectionType, slice)
			room -= take + evsPayloadSectionHeaderByteCount
		}
		return nil
	}
	left := func() bool {
		return slices.ContainsFunc(spill, func(pending *evsSpilledSection) bool { return 0 < leftOf(pending) })
	}
	if len(dropBody) != 0 {
		// section 9 rides whole in part 1, which a DROP with no change makes changeless (10.2.5's steps 2 and 4)
		if len(parts) == 0 {
			parts = append(parts, &evsBuildPart{sections: &EvsPayload{}})
		}
		parts[0].sections.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_DROP_BODY, dropBody)
	}

	built := &EvsBuiltPush{ChangeTree: tree}
	if 0 < len(slotBodies) {
		built.SlotBodies = bytes.Clone(slotBodies)
	}
	if self.spill != nil {
		built.partStore, built.partBudget, built.partBlobs = self.spill, self.spillBudget, []*Blob{}
	}
	// a built push that fails takes its spilled parts with it
	failed := func(err error) (*EvsBuiltPush, error) {
		built.Close()
		return nil, err
	}
	partHashes := []byte{}
	paths := make([]EvsTokenPath, 0, len(changes))
	encoded := 0
	// encodes the next part laid out, which then lets its slices go
	encode := func() error {
		i := encoded
		part := parts[i]
		message := &protocol.EvsPushPart{PushId: push.GetPushId(), Part: uint32(i + 1), SealedMetadata: part.metadata}
		if i < changefulCount {
			partRoot, _ := tree.PartRoot(i)
			message.ChangesRoot = partRoot[:]
		}
		sourceItems := [][]byte{}
		for _, change := range part.changes {
			message.Changes = append(message.Changes, change.message)
			paths = append(paths, change.planned.TokenPath)
			sourceItems = append(sourceItems, change.sourceItem)
			if change.planned.EntryVersion != nil {
				message.EntryVersions = append(message.EntryVersions, change.planned.EntryVersion)
			}
		}
		if i < changefulCount {
			proofs, err := evsEntryProofs(tree, i, part.changes)
			if err != nil {
				return err
			}
			if 0 < len(sourcesSection) {
				part.sections.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_SOURCE_PATHS, evsJoinItems(sourceItems))
			}
			part.sections.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_MERKLE_PROOFS, evsJoinItems(proofs))
		}
		message.Sections = part.sections.Encode()
		// the part's slices go once their encoding holds them, before the part is marshaled beside it
		part.metadata, part.sections = nil, nil
		partBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
		if err != nil {
			return fmt.Errorf("evs: part: %w", err)
		}
		if format.PartMaxByteCount < len(partBytes) {
			return fmt.Errorf("%w: part %d of %d bytes", ErrEvsPushInvalid, i+1, len(partBytes))
		}
		besideByteCount := part.besideByteCount
		if i == 0 {
			besideByteCount += looseReceiptByteCount
		}
		if recordRoom < len(partBytes)+besideByteCount {
			// one change past a record's room: no part holds it, and evs would refuse the part at every retry
			return fmt.Errorf("%w: part %d of %d bytes with %d beside it, past what a record holds", ErrEvsPushInvalid, i+1, len(partBytes), besideByteCount)
		}
		digest := sha256.Sum256(partBytes)
		partHashes = append(partHashes, digest[:]...)
		if err := built.keepPart(partBytes); err != nil {
			return err
		}
		encoded += 1
		return nil
	}
	for i, part := range parts {
		// the part before this one is not the only one: encoded before this one takes its slices
		if 0 < i {
			if err := encode(); err != nil {
				return failed(err)
			}
		}
		if err := fill(part, partRoom(i)-part.byteCount); err != nil {
			return failed(err)
		}
	}
	for left() {
		if EvsMaxPartCount <= len(parts) {
			return failed(fmt.Errorf("%w: more than %d parts", ErrEvsPushInvalid, EvsMaxPartCount))
		}
		// what is left makes another part, so every part laid out is not the only one: each is encoded before the
		// next takes its slices
		for encoded < len(parts) {
			if err := encode(); err != nil {
				return failed(err)
			}
		}
		changeless := &evsBuildPart{sections: &EvsPayload{}}
		if err := fill(changeless, partRoom(len(parts))); err != nil {
			return failed(err)
		}
		parts = append(parts, changeless)
	}
	if len(parts) < evsMinPartCount {
		// one change, or none, and every section fitting in one part in a push past 1 MiB, by the proofs' room: the
		// last slice's tail goes to a changeless part, which a slice may split anywhere to do
		first := parts[0]
		var last protocol.EvsPayloadSection
		for _, sectionType := range evsSpilledSections {
			if sectionType == protocol.EvsPayloadSection_EVS_PAYLOAD_SEALED_METADATA && 0 < len(first.metadata) ||
				0 < len(first.sections.Section(sectionType)) {
				last = sectionType
			}
		}
		if last == protocol.EvsPayloadSection_EVS_PAYLOAD_SECTION_UNSPECIFIED || last == protocol.EvsPayloadSection_EVS_PAYLOAD_DROP_BODY {
			// a DROP's body never splits (10.2.5), and a DROP with lists has them after it
			return failed(fmt.Errorf("%w: a push in parts with one change and nothing to put beside it", ErrEvsPushInvalid))
		}
		slice := first.metadata
		if last != protocol.EvsPayloadSection_EVS_PAYLOAD_SEALED_METADATA {
			slice = first.sections.Section(last)
		}
		half := len(slice) / 2
		if last == protocol.EvsPayloadSection_EVS_PAYLOAD_DROP_LISTS {
			// a value never split
			half -= half % sha256.Size
		}
		changeless := &evsBuildPart{sections: &EvsPayload{}}
		setSlice(changeless, last, slice[half:])
		if half == 0 {
			setSlice(first, last, nil)
		} else {
			setSlice(first, last, slice[:half])
		}
		parts = append(parts, changeless)
	}
	for encoded < len(parts) {
		if err := encode(); err != nil {
			return failed(err)
		}
	}
	push.PartCount = uint32(len(parts))
	partsDigest := sha256.Sum256(partHashes)
	push.PartsSha256 = partsDigest[:]
	if len(changes) == 0 {
		root := tree.Root()
		push.Changes, push.ChangesRoot, push.ChangeCount, push.ChangedPrefixes = nil, bytes.Clone(root[:]), 0, nil
	} else if err := evsStateChangeRoot(push, tree.Root(), len(changes), paths); err != nil {
		return failed(err)
	}
	statement, err := self.signStatementOf(push, format2)
	if err != nil {
		return failed(err)
	}
	built.Statement = statement
	return built, nil
}

// Signs push as an EvsPush and parses the result back as evs will, refusing one past StatementMaxByteCount.
func (self *EvsStatementBuilder) signStatement(push *protocol.EvsPush) (*EvsStatement, error) {
	return self.signStatementOf(push, false)
}

// Signs push as signStatement does, parsing it back as its format.
func (self *EvsStatementBuilder) signStatementOf(push *protocol.EvsPush, format2 bool) (*EvsStatement, error) {
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(push)
	if err != nil {
		return nil, fmt.Errorf("evs: push: %w", err)
	}
	signed, err := self.sign(evsPushPurpose, bridge.SignedType_SIGNED_EVS_PUSH, body, nil)
	if err != nil {
		return nil, err
	}
	statementBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return nil, fmt.Errorf("evs: statement: %w", err)
	}
	return parseEvsStatement(statementBytes, format2)
}
