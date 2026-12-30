// A push's payload and §11.6's checks row, one codec for the client that builds a push, evs that checks it at 5b, and
// readers that replay it. A payload is sections of type u8 | length u32 | bytes, ascending, each at most once and
// absent when empty (plan-EVS1-format-bytes#7); a section's repeated items are u32 length | bytes, but for part
// hashes, which are bare 32 B values; each *_sha256 field of the statement hashes its section's bytes as received.
// EVS-FORMAT.md's payload table gives every section.
//
// The checks run over a statement already parsed (ParseEvsStatement) and the payload's received bytes, and touch no
// store: each entry version hashes to its change's entry_sha256, the change list matches changes_root and change_count
// and is strictly sorted by token path, changed_prefixes cover it, each listed section matches its statement hash,
// and every item parses to what format 1 writes. What needs the head or the store (5a and 5c to 5h) is evs's. A push
// in parts is checked part by part as each arrives (EvsCheckPart), and whole at its seal (EvsCheckSeal), which joins
// the parts' slices, with the seal request's slot bodies as section 7, into the one-part payload they spell; a seal
// takes its parts one at a time (evsSealChecker), and a reader's may put the changes and source paths in blobs rather
// than the payload (evs_change_spool.go; owner decision 815).
//
// An inline record travels only inside its entry version's kind-2 locator, as the locator's inline bytes, so
// entry_sha256 covers it and a push carries it once (QD-735; question evs1-m2-01-inline-record-home). A kind-2
// locator names no id, offset or length. Section 3 and EvsPushPart.inline_records stay empty in format 1, held for
// kind 3's push-payload range (§11.6's kinds row): a payload, a part, or a part's sections carrying either is
// refused as INVALID. EvsPushPlan has no field for one, so a writer cannot put an inline record anywhere but its
// locator.
//
// Sections 15 and 16, a creating push's sealed ref name and overlay base, are DESIGN-DETAILS 8.2.2's on question
// evs1-m2-01-ref-creation-fields's option 1: held here to their shape, and to the pushes that may carry them at 5c,
// which needs the head. A part may hold no change when it holds a slice of a section that did not fit beside the
// changes (8.2.2's parts row): such parts come after every part with a change, carry no changes_root and are no leaf
// of the statement's root. Format 2's DROP sections and staged segments are refused as FORMAT_UNSUPPORTED.
//
// Section 7, the new slots' bodies, rides to evs and no further (QD-806; question
// record-slot-104-push-record-slot-bodies): evs writes each body to its slot at step 6 and keeps the push's record
// with the section emptied (EvsRecordPayload), so the slot object is the one stored copy of every key and a committed
// ERASE leaves the keys it destroyed in no record a reader can fetch. No hash covers the section, so the record still
// verifies. A push's checks (EvsCheckPayload and the rest) hold section 7 to the new slots, one body each; a stored
// record's (EvsCheckRecordPayload, EvsCheckStoredPayload) take it absent, and check one a record still carries as a
// push's are checked. A push in parts carries its bodies whole in its seal request, outside every hash, and in none
// of its parts (QD-819; question push-record-no-slot-bodies-part-slot-bodies): a part whose sections hold section 7 is
// INVALID wherever it is read, as it arrives or as a record keeps it; a seal's checks (EvsCheckSeal,
// EvsCheckSealFormat2) join the request's bodies as the payload's section 7, within the format's
// SealSlotBodiesMaxByteCount, and hold them to the new slots as a one-part push's; and a sealed push read back from
// its records (EvsCheckRecordSeal, EvsCheckStoredSeal) takes section 7 absent, so no stored, served or mirrored part
// holds a key an ERASE destroyed.
//
// Format 2 (EVS-FORMAT.md's format 2 chapter) runs the same checks through EvsCheckPayloadFormat2, EvsCheckPartFormat2
// and EvsCheckSealFormat2, which take what format 1 refuses as needing format 2: versioning 1 and 2, kind-5 and staged
// locators, staged new objects with their staged bytes, which each must match (evs_staged.go), and versionless
// receipts. Its DROP sections are evs_drop_payload.go's. Whether a version may cite what it names is §11.7's citation
// rule, EvsCheckCitation's, which needs the versions step 4 reads.
//
// On every leg. Package-level functions are safe for concurrent use.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The payload's fixed layouts: a section's header, the highest section type, and each new-objects and erased item's
// size. Its bounds (§11.6's and §11.8's payload, part and statement bounds) are EvsFormatSettings'.
const (
	evsPayloadSectionHeaderByteCount = 5
	evsPayloadMaxSectionType         = 16
	evsNewSegmentItemByteCount       = 1 + 32 + 8 + 4
	evsNewSlotItemByteCount          = 1 + 16 + 8 + 4
	evsErasedItemByteCount           = 16 + 2
)

// The sections that ride in an EvsPushPart's own fields, never in its sections: entry versions, sealed metadata,
// inline records and the change list. Format 1 carries no inline records at all, in either place (QD-735).
var evsPartFieldSections = []protocol.EvsPayloadSection{
	protocol.EvsPayloadSection_EVS_PAYLOAD_ENTRY_VERSIONS, protocol.EvsPayloadSection_EVS_PAYLOAD_SEALED_METADATA,
	protocol.EvsPayloadSection_EVS_PAYLOAD_INLINE_RECORDS, protocol.EvsPayloadSection_EVS_PAYLOAD_CHANGE_LIST,
}

// A payload's sections by type, each as received.
type EvsPayload struct {
	sections [evsPayloadMaxSectionType + 1][]byte
}

// The sections of a payload's bytes: ascending types 1 to 16, each once and none empty, nothing after the last.
// Format 2's DROP sections are ErrEvsFormatUnsupported.
func ParseEvsPayload(payloadBytes []byte) (*EvsPayload, error) {
	return parseEvsPayload(payloadBytes, false)
}

// The sections of a stored payload's bytes in either format, a format-2 DROP's sections taken: what a reader of
// format-2 records parses with, as evacuation does to list what a kept record introduced (format-1 data is valid
// format 2).
func ParseEvsPayloadFormat2(payloadBytes []byte) (*EvsPayload, error) {
	return parseEvsPayload(payloadBytes, true)
}

// The sections of a payload's bytes as ParseEvsPayload reads them, a format-2 payload's DROP sections taken.
func parseEvsPayload(payloadBytes []byte, format2 bool) (*EvsPayload, error) {
	payload := &EvsPayload{}
	last := 0
	for at := 0; at < len(payloadBytes); {
		if len(payloadBytes)-at < evsPayloadSectionHeaderByteCount {
			return nil, fmt.Errorf("%w: a section header cut short", ErrEvsPushInvalid)
		}
		sectionType := int(payloadBytes[at])
		length := int(binary.BigEndian.Uint32(payloadBytes[at+1 : at+5]))
		at += evsPayloadSectionHeaderByteCount
		if sectionType <= last || evsPayloadMaxSectionType < sectionType {
			return nil, fmt.Errorf("%w: section %d after %d", ErrEvsPushInvalid, sectionType, last)
		}
		if length == 0 || len(payloadBytes)-at < length {
			return nil, fmt.Errorf("%w: section %d of %d bytes", ErrEvsPushInvalid, sectionType, length)
		}
		switch protocol.EvsPayloadSection(sectionType) {
		case protocol.EvsPayloadSection_EVS_PAYLOAD_DROP_BODY, protocol.EvsPayloadSection_EVS_PAYLOAD_DROP_LISTS:
			if !format2 {
				return nil, fmt.Errorf("%w: a DROP section", ErrEvsFormatUnsupported)
			}
		}
		payload.sections[sectionType] = payloadBytes[at : at+length]
		at += length
		last = sectionType
	}
	return payload, nil
}

// A section's bytes, nil when absent.
func (self *EvsPayload) Section(sectionType protocol.EvsPayloadSection) []byte {
	if sectionType <= 0 || evsPayloadMaxSectionType < sectionType {
		return nil
	}
	return self.sections[sectionType]
}

// Sets a section, absent when sectionBytes is empty.
func (self *EvsPayload) SetSection(sectionType protocol.EvsPayloadSection, sectionBytes []byte) {
	if 0 < sectionType && sectionType <= evsPayloadMaxSectionType {
		self.sections[sectionType] = sectionBytes
	}
}

// A one-part push's payload as its batch record keeps it (QD-806): the payload as received, either format's
// sections, with section 7, the new slots' bodies, taken out and every other section's bytes as they came, so the
// statement's hashes hold over it as over the payload received. A payload with no section 7 comes back as it is.
func EvsRecordPayload(payloadBytes []byte) ([]byte, error) {
	payload, err := parseEvsPayload(payloadBytes, true)
	if err != nil {
		return nil, err
	}
	if len(payload.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_SLOT_BODIES)) == 0 {
		return payloadBytes, nil
	}
	payload.SetSection(protocol.EvsPayloadSection_EVS_PAYLOAD_SLOT_BODIES, nil)
	return payload.Encode(), nil
}

// The payload's bytes, sections ascending.
func (self *EvsPayload) Encode() []byte {
	encoded := []byte{}
	for sectionType, sectionBytes := range self.sections {
		if len(sectionBytes) == 0 {
			continue
		}
		encoded = append(encoded, byte(sectionType))
		encoded = binary.BigEndian.AppendUint32(encoded, uint32(len(sectionBytes)))
		encoded = append(encoded, sectionBytes...)
	}
	return encoded
}

// A section's items, each u32 length | bytes, nothing after the last.
func EvsPayloadItems(sectionBytes []byte) ([][]byte, error) {
	items := [][]byte{}
	err := walkEvsPayloadItems(sectionBytes, func(item []byte) error {
		items = append(items, item)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return items, nil
}

// Visits items in order without building a slice of headers for the whole section.
func walkEvsPayloadItems(section []byte, visit func([]byte) error) error {
	for len(section) != 0 {
		if len(section) < 4 {
			return fmt.Errorf("%w: an item's length cut short", ErrEvsPushInvalid)
		}
		length := binary.BigEndian.Uint32(section[:4])
		section = section[4:]
		if uint64(len(section)) < uint64(length) {
			return fmt.Errorf("%w: an item of %d bytes past its section", ErrEvsPushInvalid, length)
		}
		if err := visit(section[:length]); err != nil {
			return err
		}
		section = section[length:]
	}
	return nil
}

// items as a section: each u32 length | bytes.
func evsJoinItems(items [][]byte) []byte {
	joined := []byte{}
	for _, item := range items {
		joined = binary.BigEndian.AppendUint32(joined, uint32(len(item)))
		joined = append(joined, item...)
	}
	return joined
}

// A segment or slot a push introduces (§11.6's payload row).
type EvsNewObject struct {
	Kind protocol.EvsNewObjectKind
	// a segment's 32 B id or a slot's 16 B
	Id         []byte
	PaddedSize uint64
	// days since the Unix epoch of its receipt's upload, 0 for a slot
	UploadDay uint32
}

// kind u8 | id | padded_size u64 | upload_day u32.
func (self *EvsNewObject) encode() []byte {
	encoded := append([]byte{byte(self.Kind)}, self.Id...)
	encoded = binary.BigEndian.AppendUint64(encoded, self.PaddedSize)
	return binary.BigEndian.AppendUint32(encoded, self.UploadDay)
}

// One new-objects item held to format 1: a segment of a Padmé size within 8 MiB uploaded on a day, or a slot.
// Format 2's staged segment is ErrEvsFormatUnsupported.
func decodeEvsNewObject(item []byte) (*EvsNewObject, error) {
	return decodeEvsNewObjectOf(item, false)
}

// One new-objects item as decodeEvsNewObject holds it, format 2 adding a staged segment: a 32 B id, a Padmé size of
// at most 16 KiB that holds a kind-5 header and a record header, and upload day 0.
func decodeEvsNewObjectOf(item []byte, format2 bool) (*EvsNewObject, error) {
	if len(item) == 0 {
		return nil, fmt.Errorf("%w: an empty new-objects item", ErrEvsPushInvalid)
	}
	kind := protocol.EvsNewObjectKind(item[0])
	switch kind {
	case protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SEGMENT:
		if len(item) != evsNewSegmentItemByteCount {
			return nil, fmt.Errorf("%w: a segment item of %d bytes", ErrEvsPushInvalid, len(item))
		}
	case protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SLOT:
		if len(item) != evsNewSlotItemByteCount {
			return nil, fmt.Errorf("%w: a slot item of %d bytes", ErrEvsPushInvalid, len(item))
		}
	case protocol.EvsNewObjectKind_EVS_NEW_OBJECT_STAGED_SEGMENT:
		if !format2 {
			return nil, fmt.Errorf("%w: a staged segment", ErrEvsFormatUnsupported)
		}
		if len(item) != evsNewSegmentItemByteCount {
			return nil, fmt.Errorf("%w: a staged item of %d bytes", ErrEvsPushInvalid, len(item))
		}
	default:
		return nil, fmt.Errorf("%w: new object kind %d", ErrEvsPushInvalid, kind)
	}
	idLength := len(item) - 1 - 8 - 4
	object := &EvsNewObject{
		Kind:       kind,
		Id:         bytes.Clone(item[1 : 1+idLength]),
		PaddedSize: binary.BigEndian.Uint64(item[1+idLength : 9+idLength]),
		UploadDay:  binary.BigEndian.Uint32(item[9+idLength:]),
	}
	switch kind {
	case protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SEGMENT:
		if !EvsIsPadme(object.PaddedSize) || EvsSegmentMaxByteCount < object.PaddedSize || object.UploadDay == 0 {
			return nil, fmt.Errorf("%w: a segment of %d bytes on day %d", ErrEvsPushInvalid, object.PaddedSize, object.UploadDay)
		}
	case protocol.EvsNewObjectKind_EVS_NEW_OBJECT_STAGED_SEGMENT:
		if !EvsIsPadme(object.PaddedSize) || EvsStagedSegmentMaxByteCount < object.PaddedSize ||
			object.PaddedSize < EvsKind5SegmentHeaderByteCount+EvsRecordHeaderByteCount || object.UploadDay != 0 {
			return nil, fmt.Errorf("%w: a staged segment of %d bytes on day %d", ErrEvsPushInvalid, object.PaddedSize, object.UploadDay)
		}
	default:
		if object.PaddedSize != 0 || object.UploadDay != 0 {
			return nil, fmt.Errorf("%w: a slot with a size or day", ErrEvsPushInvalid)
		}
	}
	return object, nil
}

// A new-objects section's items, each held to its shape in either format: what a stored record's payload or a part's
// sections list as new, which evacuation reads to index a kept record's segments and to delete a dead record's
// slots (§11.13's resolve and index rows).
func EvsDecodeNewObjects(sectionBytes []byte) ([]*EvsNewObject, error) {
	items, err := EvsPayloadItems(sectionBytes)
	if err != nil {
		return nil, err
	}
	objects := make([]*EvsNewObject, 0, len(items))
	for _, item := range items {
		object, err := decodeEvsNewObjectOf(item, true)
		if err != nil {
			return nil, err
		}
		objects = append(objects, object)
	}
	return objects, nil
}

// A key an ERASE or CLOSURE names (§11.12).
type EvsErasedKey struct {
	SlotId   Id
	KeyIndex uint16
}

// A committed version whose segments a new version cites (§11.8's 5h), which the reuse list points evs at.
type EvsReuse struct {
	RefId        Id
	EntryVersion uint64
	TokenPath    EvsTokenPath
}

// ref_id 16 | entry version u64 | its token path.
func (self *EvsReuse) encode() []byte {
	encoded := append(self.RefId.Bytes(), make([]byte, 0, 8)...)
	encoded = binary.BigEndian.AppendUint64(encoded, self.EntryVersion)
	return append(encoded, self.TokenPath.Bytes()...)
}

// One reuse item.
func decodeEvsReuse(item []byte) (*EvsReuse, error) {
	if len(item) < 16+8+EvsTokenByteCount || (len(item)-24)%EvsTokenByteCount != 0 {
		return nil, fmt.Errorf("%w: a reuse item of %d bytes", ErrEvsPushInvalid, len(item))
	}
	components := [][]byte{}
	for at := 24; at < len(item); at += EvsTokenByteCount {
		components = append(components, item[at:at+EvsTokenByteCount])
	}
	tokenPath, err := ParseEvsChangedTokenPath(components)
	if err != nil {
		return nil, err
	}
	if len(tokenPath) == 0 {
		return nil, fmt.Errorf("%w: a reuse of the root", ErrEvsPushInvalid)
	}
	return &EvsReuse{RefId: Id(item[0:16]), EntryVersion: binary.BigEndian.Uint64(item[16:24]), TokenPath: tokenPath}, nil
}

// A change of a push as checked: its message, its leaf as listed (nil when the list is inline), its path, its entry
// version as received (nil for a removal) and its source paths' encodings.
type EvsCheckedChange struct {
	Change       *protocol.EvsChange
	Leaf         []byte
	TokenPath    EvsTokenPath
	EntryVersion []byte
	SourcePaths  [][]byte
	// Its entry version came as zeros, as the store sends one a drop took (evsPayloadCheck.elided): EntryVersion is
	// nil, and only a DROP on the ref makes that no alarm (evs_push_dropped.go, evs_drop_elided.go). In a record a store
	// reads back of its own, EntryVersion is what stands in for it (evs_elided_entry.go).
	Elided bool
}

// Whether it writes an entry version, rather than removing the path.
func (self *EvsCheckedChange) WritesEntry() bool {
	return len(self.Change.GetEntrySha256()) != 0
}

// What the checks found, for the steps after them: the changes in their order and each section's items.
type EvsCheckedPayload struct {
	Changes        []*EvsCheckedChange
	SealedMetadata []byte
	NewObjects     []*EvsNewObject
	// a push's new slots' bodies, one per slot item in order; nil from a record that keeps none (QD-806), whose
	// slots' keys a reader takes from slot reads alone
	SlotBodies [][]byte
	Erased     []*EvsErasedKey
	TailMoves  [][]byte
	// the tail's section where its moves were checked and not listed (EvsCheckMappedRecordPayload); eachTailMove reads either
	tailSection []byte
	ReuseList   []*EvsReuse
	// a creating push's section 15, its sealed ref name as received, and section 16, its overlay base (DESIGN-DETAILS
	// 8.2.2); nil when absent
	RefName []byte
	Base    *protocol.EvsOverlay
	// a change creating a path, or a directory delta adding a name: the window's bit 0
	CreatesPath bool
	// format 2: the staged segments, one per kind-2 new-objects item and in that order
	Staged []*EvsStagedSegment
	// format 2: a DROP's body and lists, as EvsCheckDropPayload checked them; nil for any other push
	Drop *EvsCheckedDrop
}

// Each change's token path, for the window's digest.
func (self *EvsCheckedPayload) ChangedPaths() []EvsTokenPath {
	paths := make([]EvsTokenPath, len(self.Changes))
	for i, change := range self.Changes {
		paths[i] = change.TokenPath
	}
	return paths
}

// One change message held to format 1: a path, a base, and an entry hash of 32 bytes or none.
func checkEvsChange(change *protocol.EvsChange) (EvsTokenPath, error) {
	tokenPath, err := ParseEvsChangedTokenPath(change.GetTokenPath())
	if err != nil {
		return nil, err
	}
	if entryHash := change.GetEntrySha256(); len(entryHash) != 0 && len(entryHash) != sha256.Size {
		return nil, fmt.Errorf("%w: an entry hash of %d bytes", ErrEvsPushInvalid, len(entryHash))
	}
	return tokenPath, nil
}

// An entry version held to format 1 for its push: written by this push at its base, a file with sealed fields and a
// chain of segment or inline locators, or a directory with neither.
// Format 2's versioning, kind-5 locators and staged segments are ErrEvsFormatUnsupported; locator kinds 3 and 4 and
// any layout but 0 are reserved, so refused. Whether it adds a name, for the window's bit 0.
func checkEvsEntryVersion(entryBytes []byte, push *protocol.EvsPush) (bool, error) {
	return checkEvsEntryVersionOf(entryBytes, push, false)
}

// An entry version as checkEvsEntryVersion holds it, format 2 adding versioning 1 and 2 on a file, past 2 malformed,
// and kind-5 and staged locators. Which versions may carry which locators is EvsCheckCitation's, answering 409.
func checkEvsEntryVersionOf(entryBytes []byte, push *protocol.EvsPush, format2 bool) (bool, error) {
	entry := &protocol.EvsEntryVersion{}
	if err := proto.Unmarshal(entryBytes, entry); err != nil {
		return false, fmt.Errorf("%w: an entry version that does not parse", ErrEvsPushInvalid)
	}
	if entry.GetVersioning() != 0 {
		if !format2 {
			return false, fmt.Errorf("%w: versioning %d", ErrEvsFormatUnsupported, entry.GetVersioning())
		}
		if uint32(protocol.EvsVersioning_EVS_VERSIONING_INDEX) < entry.GetVersioning() ||
			entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE) {
			return false, fmt.Errorf("%w: versioning %d on kind %d", ErrEvsPushInvalid, entry.GetVersioning(), entry.GetKind())
		}
	}
	// the version rule is 5g's, which answers 409 on the head it reads, so it is not checked here
	if !bytes.Equal(entry.GetPushId(), push.GetPushId()) || entry.GetBaseVersion() != push.GetBaseVersion() {
		return false, fmt.Errorf("%w: an entry version of another push or base", ErrEvsPushInvalid)
	}
	for _, slotId := range entry.GetSlotIds() {
		if len(slotId) != 16 {
			return false, fmt.Errorf("%w: a slot id of %d bytes", ErrEvsPushInvalid, len(slotId))
		}
	}
	if entry.GetLayout() != 0 {
		return false, fmt.Errorf("%w: directory layout %d is reserved", ErrEvsPushInvalid, entry.GetLayout())
	}
	switch protocol.EvsEntryKind(entry.GetKind()) {
	case protocol.EvsEntryKind_EVS_ENTRY_FILE:
		// an empty chain is a gitlink's, mode 160000, which only a reader can tell from the sealed fields
		// (DESIGN-DETAILS 8.2.2's gitlink row): evs takes it on any file
		if len(entry.GetSealedFields()) == 0 || entry.GetNames() != nil {
			return false, fmt.Errorf("%w: a file without sealed fields, or with names", ErrEvsPushInvalid)
		}
		for _, locator := range entry.GetChain() {
			if err := checkEvsLocatorOf(locator, format2); err != nil {
				return false, err
			}
		}
		return false, nil
	case protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY:
		if len(entry.GetSealedFields()) != 0 || len(entry.GetChain()) != 0 {
			return false, fmt.Errorf("%w: a directory with sealed fields or a chain", ErrEvsPushInvalid)
		}
		for _, row := range entry.GetNames().GetNames() {
			epoch := max(1, push.GetPathEpoch())
			if row.GetEpoch() != 0 {
				epoch = row.GetEpoch()
			}
			if _, err := EvsRowGeneration(row, epoch, push.GetGeneration()); err != nil {
				return false, fmt.Errorf("%w: %w", ErrEvsPushInvalid, err)
			}
		}
		return 0 < len(entry.GetNames().GetNames()), nil
	default:
		return false, fmt.Errorf("%w: entry kind %d", ErrEvsPushInvalid, entry.GetKind())
	}
}

// A locator format 1 writes: a segment by its 32 B id and a record's place in it, or a record inline of at most
// 16 KiB, the record itself and nothing else, since an inline record rides only in its locator (QD-735): a kind-2
// locator naming an id, an offset or a length points at bytes it does not hold.
func checkEvsLocator(locator *protocol.EvsLocator) error {
	return checkEvsLocatorOf(locator, false)
}

// A locator as checkEvsLocator holds it, format 2 adding kind 5, a versionless segment by its 32 B id and the place
// of its one record after the kind-5 header, staged only on kind 5 and then within 16 KiB.
func checkEvsLocatorOf(locator *protocol.EvsLocator, format2 bool) error {
	if locator.GetStaged() {
		if !format2 {
			return fmt.Errorf("%w: a staged locator", ErrEvsFormatUnsupported)
		}
		if protocol.EvsLocatorKind(locator.GetKind()) != protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT ||
			EvsStagedSegmentMaxByteCount < uint64(locator.GetOffset())+uint64(locator.GetLength()) {
			return fmt.Errorf("%w: a staged locator out of shape", ErrEvsPushInvalid)
		}
	}
	switch protocol.EvsLocatorKind(locator.GetKind()) {
	case protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT:
		if len(locator.GetId()) != sha256.Size || len(locator.GetInline()) != 0 ||
			uint64(locator.GetLength()) < EvsRecordByteCount(0) ||
			EvsSegmentMaxByteCount < uint64(locator.GetOffset())+uint64(locator.GetLength()) {
			return fmt.Errorf("%w: a segment locator out of shape", ErrEvsPushInvalid)
		}
	case protocol.EvsLocatorKind_EVS_LOCATOR_INLINE:
		if len(locator.GetInline()) == 0 || EvsInlineMaxByteCount < len(locator.GetInline()) || len(locator.GetId()) != 0 ||
			locator.GetOffset() != 0 || locator.GetLength() != 0 {
			return fmt.Errorf("%w: an inline locator out of shape", ErrEvsPushInvalid)
		}
	case protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT:
		if !format2 {
			return fmt.Errorf("%w: a versionless segment's locator", ErrEvsFormatUnsupported)
		}
		if len(locator.GetId()) != sha256.Size || len(locator.GetInline()) != 0 ||
			uint64(locator.GetOffset()) < EvsKind5SegmentHeaderByteCount ||
			uint64(locator.GetLength()) < EvsRecordByteCount(0) ||
			EvsSegmentMaxByteCount < uint64(locator.GetOffset())+uint64(locator.GetLength()) {
			return fmt.Errorf("%w: a versionless segment locator out of shape", ErrEvsPushInvalid)
		}
	default:
		return fmt.Errorf("%w: locator kind %d is reserved", ErrEvsPushInvalid, locator.GetKind())
	}
	return nil
}

// Whether every change lies under a covering prefix.
func evsPrefixesCover(changedPrefixes []EvsTokenPath, changes []*EvsCheckedChange) bool {
	for _, change := range changes {
		covered := false
		for _, prefix := range changedPrefixes {
			if change.TokenPath.HasPrefix(prefix) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

// A hashed section matches its statement field: present exactly when the field is set, and hashing to it.
func checkEvsHashedSection(name string, sectionBytes []byte, statementHash []byte) error {
	digest := sha256.Sum256(sectionBytes)
	return checkEvsHashedSectionDigest(name, int64(len(sectionBytes)), digest[:], statementHash)
}

// checkEvsHashedSection over a section's length and SHA-256, for one held where it streamed to (evsChangeSpool).
func checkEvsHashedSectionDigest(name string, byteCount int64, digest []byte, statementHash []byte) error {
	if len(statementHash) == 0 {
		if byteCount != 0 {
			return fmt.Errorf("%w: %s with no hash in the statement", ErrEvsPushInvalid, name)
		}
		return nil
	}
	if byteCount == 0 || !bytes.Equal(digest, statementHash) {
		return fmt.Errorf("%w: %s does not match its hash", ErrEvsPushInvalid, name)
	}
	return nil
}

// Attaches entry versions, in change order, to the changes writing one, each hashing to its change's entry_sha256.
func attachEvsEntryVersions(push *protocol.EvsPush, changes []*EvsCheckedChange, entryVersions [][]byte) (bool, error) {
	return attachEvsEntryVersionsOf(push, changes, entryVersions, false, false)
}

// Attaches entry versions as attachEvsEntryVersions does, of either format; elided as evsPayloadCheck.elided says.
func attachEvsEntryVersionsOf(push *protocol.EvsPush, changes []*EvsCheckedChange, entryVersions [][]byte, format2 bool, elided bool) (bool, error) {
	createsPath := false
	next := 0
	for _, change := range changes {
		if !change.WritesEntry() {
			if change.Change.GetBaseEntryVersion() == 0 {
				return false, fmt.Errorf("%w: a removal of a path it names absent", ErrEvsPushInvalid)
			}
			if len(change.TokenPath) == 0 {
				return false, fmt.Errorf("%w: a removal of the root", ErrEvsPushInvalid)
			}
			continue
		}
		if len(entryVersions) <= next {
			return false, fmt.Errorf("%w: fewer entry versions than writes", ErrEvsPushInvalid)
		}
		entryBytes := entryVersions[next]
		next += 1
		digest := sha256.Sum256(entryBytes)
		if !bytes.Equal(digest[:], change.Change.GetEntrySha256()) {
			// a directory's delta holds no inline content, so the root is never elided
			if elided && 0 < len(change.TokenPath) && 0 < len(entryBytes) && len(bytes.Trim(entryBytes, "\x00")) == 0 {
				createsPath = createsPath || change.Change.GetBaseEntryVersion() == 0
				change.EntryVersion, change.Elided = nil, true
				continue
			}
			return false, fmt.Errorf("%w: an entry version that does not hash to its change's entry_sha256", ErrEvsPushInvalid)
		}
		addsName, err := checkEvsEntryVersionOf(entryBytes, push, format2)
		if err != nil {
			return false, err
		}
		if len(change.TokenPath) == 0 && !evsEntryVersionIsDirectory(entryBytes) {
			return false, fmt.Errorf("%w: the root written as anything but a directory's delta", ErrEvsPushInvalid)
		}
		change.EntryVersion, change.Elided = entryBytes, false
		if change.Change.GetBaseEntryVersion() == 0 || addsName {
			createsPath = true
		}
	}
	if next != len(entryVersions) {
		return false, fmt.Errorf("%w: more entry versions than writes", ErrEvsPushInvalid)
	}
	return createsPath, nil
}

// Whether entry version bytes, already held to their shape, are a directory's: what the root's change must be.
func evsEntryVersionIsDirectory(entryBytes []byte) bool {
	entry := &protocol.EvsEntryVersion{}
	return proto.Unmarshal(entryBytes, entry) == nil && entry.GetKind() == uint32(protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY)
}

// The sections past the change list, checked against the statement, into checked: sealed metadata, new objects and
// their slot bodies, the erased list, tail moves, source paths (an item per change), the reuse list, and each entry
// version's Merkle proof when the change list is not inline. partRoots gives each change's root and its tree's size
// for the proofs: the statement's for one part, its part's for several. Of either format: format 2 takes staged
// new-objects items. A DROP's sections are the callers', through evsCheckDropSlices. stored reads them as a record
// keeps them, whose section 7 may be absent beside new slots (QD-806, QD-819), SlotBodies then nil.
func checkEvsSectionsOf(statement *EvsStatement, payload *EvsPayload, checked *EvsCheckedPayload, partRoots func(change int) ([]byte, uint64), format2 bool, stored bool, checkTail func([]byte) error) error {
	if err := checkEvsSectionsWith(statement, payload, checked, format2, stored, nil, checkTail); err != nil {
		return err
	}
	proofBytes := payload.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_MERKLE_PROOFS)
	if len(statement.Push.GetChangesRoot()) == 0 {
		if len(proofBytes) != 0 {
			return fmt.Errorf("%w: Merkle proofs beside an inline change list", ErrEvsPushInvalid)
		}
		return nil
	}
	proofItems, err := EvsPayloadItems(proofBytes)
	if err != nil {
		return err
	}
	next := 0
	for i, change := range checked.Changes {
		if !change.WritesEntry() {
			continue
		}
		if len(proofItems) <= next {
			return fmt.Errorf("%w: an entry version with no Merkle proof", ErrEvsPushInvalid)
		}
		root, size := partRoots(i)
		if err := checkEvsEntryProof(proofItems[next], change, root, size); err != nil {
			return err
		}
		next += 1
	}
	if next != len(proofItems) {
		return fmt.Errorf("%w: more Merkle proofs than entry versions", ErrEvsPushInvalid)
	}
	return nil
}

// One entry version's Merkle proof item against its change: the leaf it lists, the size of the change's tree, and its
// path to that tree's root.
func checkEvsEntryProof(proofItem []byte, change *EvsCheckedChange, root []byte, size uint64) error {
	proof := &protocol.EvsMerkleProof{}
	if err := proto.Unmarshal(proofItem, proof); err != nil {
		return fmt.Errorf("%w: a Merkle proof that does not parse", ErrEvsPushInvalid)
	}
	if !bytes.Equal(proof.GetLeaf(), change.Leaf) || proof.GetSize() != size {
		return fmt.Errorf("%w: a Merkle proof of another change or tree", ErrEvsPushInvalid)
	}
	return EvsVerifyMerkleProof(root, proof)
}

// A seal checks section 14 proofs as parts arrive. A disk-backed change spool checks section 6
// through sources. A streaming copy checks the tail section through checkTail. With neither callback
// the ordinary payload checks retain the source paths and tail items for their caller.
func checkEvsSectionsWith(statement *EvsStatement, payload *EvsPayload, checked *EvsCheckedPayload, format2 bool, stored bool, sources func() error, checkTail func([]byte) error) error {
	push := statement.Push
	if len(payload.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_INLINE_RECORDS)) != 0 {
		return fmt.Errorf("%w: inline records in the payload, which format 1 carries only in their locators (QD-735)", ErrEvsPushInvalid)
	}
	sealedMetadata := payload.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_SEALED_METADATA)
	if err := checkEvsHashedSection("sealed metadata", sealedMetadata, push.GetSealedMetadataSha256()); err != nil {
		return err
	}
	checked.SealedMetadata = sealedMetadata

	newObjectsBytes := payload.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_NEW_OBJECTS)
	if err := checkEvsHashedSection("the new-objects list", newObjectsBytes, push.GetNewObjectsSha256()); err != nil {
		return err
	}
	newObjectItems, err := EvsPayloadItems(newObjectsBytes)
	if err != nil {
		return err
	}
	slotCount := 0
	for _, item := range newObjectItems {
		object, err := decodeEvsNewObjectOf(item, format2)
		if err != nil {
			return err
		}
		if object.Kind == protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SLOT {
			slotCount += 1
		}
		checked.NewObjects = append(checked.NewObjects, object)
	}
	slotBodyBytes := payload.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_SLOT_BODIES)
	if !stored || len(slotBodyBytes) != 0 {
		// a record keeps none (QD-806), and one it still holds is held to the new slots as a push's are
		slotBodies, err := EvsPayloadItems(slotBodyBytes)
		if err != nil {
			return err
		}
		if len(slotBodies) != slotCount {
			return fmt.Errorf("%w: %d slot bodies for %d new slots", ErrEvsPushInvalid, len(slotBodies), slotCount)
		}
		for _, slotBody := range slotBodies {
			slot, err := EvsDecodeSlotObject(slotBody)
			if err != nil {
				return fmt.Errorf("%w: %w", ErrEvsPushInvalid, err)
			}
			if len(slot.GetKeys()) == 0 {
				return fmt.Errorf("%w: a new slot with no key", ErrEvsPushInvalid)
			}
		}
		checked.SlotBodies = slotBodies
	}

	erasedBytes := payload.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_ERASED_LIST)
	if err := checkEvsHashedSection("the erased list", erasedBytes, push.GetErasedSha256()); err != nil {
		return err
	}
	erasedItems, err := EvsPayloadItems(erasedBytes)
	if err != nil {
		return err
	}
	slotMaxKeyCount := DefaultEvsFormatSettings().SlotMaxKeyCount
	for _, item := range erasedItems {
		if len(item) != evsErasedItemByteCount || slotMaxKeyCount <= int(binary.BigEndian.Uint16(item[16:18])) {
			return fmt.Errorf("%w: an erased item out of shape", ErrEvsPushInvalid)
		}
		checked.Erased = append(checked.Erased, &EvsErasedKey{SlotId: Id(item[0:16]), KeyIndex: binary.BigEndian.Uint16(item[16:18])})
	}

	tailBytes := payload.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_TAIL_MOVES)
	if err := checkEvsHashedSection("the tail's moves", tailBytes, push.GetPathTailSha256()); err != nil {
		return err
	}
	if checkTail != nil {
		if err := checkTail(tailBytes); err != nil {
			return err
		}
	} else {
		tailItems, err := EvsPayloadItems(tailBytes)
		if err != nil {
			return err
		}
		for _, item := range tailItems {
			move := &protocol.EvsPathMove{}
			if err := proto.Unmarshal(item, move); err != nil {
				return fmt.Errorf("%w: a tail move that does not parse", ErrEvsPushInvalid)
			}
			if err := checkEvsPathMove(move, push.GetPathEpoch()); err != nil {
				return err
			}
		}
		checked.TailMoves = tailItems
	}

	if sources == nil {
		sources = func() error {
			return checkEvsSourcePathsSection(push, payload.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_SOURCE_PATHS), checked.Changes)
		}
	}
	if err := sources(); err != nil {
		return err
	}

	if refName := payload.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_REF_NAME); len(refName) != 0 {
		if len(refName) <= evsSealOverhead || EvsSealedRefNameMaxByteCount < len(refName) {
			return fmt.Errorf("%w: a sealed ref name of %d bytes", ErrEvsPushInvalid, len(refName))
		}
		checked.RefName = refName
	}
	if baseBytes := payload.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_OVERLAY_BASE); len(baseBytes) != 0 {
		base := &protocol.EvsOverlay{}
		if err := proto.Unmarshal(baseBytes, base); err != nil {
			return fmt.Errorf("%w: an overlay base that does not parse", ErrEvsPushInvalid)
		}
		if len(base.GetRefId()) != 16 || base.GetVersion() == 0 || bytes.Equal(base.GetRefId(), push.GetRefId()) {
			return fmt.Errorf("%w: an overlay base of another shape, or of the ref itself", ErrEvsPushInvalid)
		}
		checked.Base = base
	}

	reuseItems, err := EvsPayloadItems(payload.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_REUSE_LIST))
	if err != nil {
		return err
	}
	for _, item := range reuseItems {
		reuse, err := decodeEvsReuse(item)
		if err != nil {
			return err
		}
		checked.ReuseList = append(checked.ReuseList, reuse)
	}
	return nil
}

// Section 6 over changes, the source paths: its hash, then an item per change, each change's source paths held to it
// and kept on it.
func checkEvsSourcePathsSection(push *protocol.EvsPush, sourceBytes []byte, changes []*EvsCheckedChange) error {
	if err := checkEvsHashedSection("the source paths", sourceBytes, push.GetSourcePathsSha256()); err != nil {
		return err
	}
	if len(sourceBytes) == 0 {
		return nil
	}
	sourceItems, err := EvsPayloadItems(sourceBytes)
	if err != nil {
		return err
	}
	if len(sourceItems) != len(changes) {
		return fmt.Errorf("%w: %d source path items for %d changes", ErrEvsPushInvalid, len(sourceItems), len(changes))
	}
	for i, item := range sourceItems {
		sourcePaths, err := checkEvsSourcePathItem(push, item, changes[i].TokenPath)
		if err != nil {
			return err
		}
		changes[i].SourcePaths = sourcePaths
	}
	return nil
}

// One change's item of section 6: its source paths, each of an older epoch than the push's and the root exactly where
// the change's path is.
func checkEvsSourcePathItem(push *protocol.EvsPush, item []byte, tokenPath EvsTokenPath) ([][]byte, error) {
	sourcePaths, err := EvsPayloadItems(item)
	if err != nil {
		return nil, err
	}
	for _, encoded := range sourcePaths {
		sourcePath := &protocol.EvsSourcePath{}
		if err := proto.Unmarshal(encoded, sourcePath); err != nil {
			return nil, fmt.Errorf("%w: a source path that does not parse", ErrEvsPushInvalid)
		}
		if sourcePath.GetEpoch() == 0 || push.GetPathEpoch() <= sourcePath.GetEpoch() {
			return nil, fmt.Errorf("%w: a source path of epoch %d", ErrEvsPushInvalid, sourcePath.GetEpoch())
		}
		sourceTokenPath, err := ParseEvsChangedTokenPath(sourcePath.GetTokenPath())
		if err != nil {
			return nil, err
		}
		if (len(sourceTokenPath) == 0) != (len(tokenPath) == 0) {
			// the root's source path is the root, in every epoch, and no other path's is
			return nil, fmt.Errorf("%w: a source path of the root for another path, or another for the root", ErrEvsPushInvalid)
		}
	}
	return sourcePaths, nil
}

// A path move held to format 1: a new token path, sources of older epochs each with a token path, and a sealed
// name.
func checkEvsPathMove(move *protocol.EvsPathMove, pathEpoch uint64) error {
	newPath, err := ParseEvsChangedTokenPath(move.GetNewTokenPath())
	if err != nil {
		return err
	}
	// the root's move has an empty path in each epoch and no sealed name, and every other move a name (DESIGN-DETAILS
	// 9.2.8)
	if (len(newPath) == 0) != (len(move.GetSealedName()) == 0) {
		return fmt.Errorf("%w: a move with no sealed name, or the root's with one", ErrEvsPushInvalid)
	}
	for _, source := range move.GetSources() {
		if source.GetEpoch() == 0 || pathEpoch <= source.GetEpoch() {
			return fmt.Errorf("%w: a move's source of epoch %d", ErrEvsPushInvalid, source.GetEpoch())
		}
		sourcePath, err := ParseEvsChangedTokenPath(source.GetTokenPath())
		if err != nil {
			return err
		}
		if (len(sourcePath) == 0) != (len(newPath) == 0) {
			return fmt.Errorf("%w: a move between the root and another path", ErrEvsPushInvalid)
		}
	}
	return nil
}

// §11.6's checks row over a one-part push: its statement, already parsed, and its payload's bytes as received. The
// change list is the statement's own, or under changes_root in section 4; every section matches its statement
// hash; nothing the statement does not state rides along.
func EvsCheckPayload(statement *EvsStatement, payloadBytes []byte) (*EvsCheckedPayload, error) {
	return evsCheckPayloadOf(statement, payloadBytes, &evsPayloadCheck{})
}

// A committed one-part push's payload as its batch record holds it and evs serves it, held to format 1:
// EvsCheckPayload's checks with section 7, the slot bodies a record does not keep (QD-806), taken absent and its
// SlotBodies nil. A reader takes keys from slot reads alone, so nothing it reads is lost with the section; a section 7
// a record still carries is held to the new slots as a push's is.
func EvsCheckRecordPayload(statement *EvsStatement, payloadBytes []byte) (*EvsCheckedPayload, error) {
	return evsCheckPayloadOf(statement, payloadBytes, &evsPayloadCheck{stored: true})
}

// EvsCheckPayload's checks over a format-2 one-part push and its staged bytes as received, which ride outside every
// hash: format 2's values taken, a DROP's sections checked, and the staged segments matched to the kind-2 new-objects
// items, one each and in order (§11.6's checks row, EVS-FORMAT.md).
func EvsCheckPayloadFormat2(statement *EvsStatement, payloadBytes []byte, stagedBytes []byte) (*EvsCheckedPayload, error) {
	checked, err := evsCheckPayloadOf(statement, payloadBytes, &evsPayloadCheck{format2: true})
	if err != nil {
		return nil, err
	}
	segments, err := EvsDecodeStaged(stagedBytes)
	if err != nil {
		return nil, err
	}
	if checked.Staged, err = evsMatchStaged(statement.Push, checked.NewObjects, segments); err != nil {
		return nil, err
	}
	return checked, nil
}

// A committed one-part push's payload as its batch record stores it, of either format: EvsCheckPayloadFormat2's
// checks without the staged bytes, which ride outside every hash and outside a format-1 record. What evs reads back
// to serve: format-1 data is valid format 2, and an instance serves a format-2 push's stored entries as they are,
// judging none of format 2's values (§11.6's format row, FS-72). Its section 7 is taken absent, as
// EvsCheckRecordPayload takes it (QD-806). An entry version stored as zeros, as a re-seed or a move brings one a DROP
// took, is Elided with an entry standing in for it (evs_elided_entry.go): a push that is not evs's own record yet must
// have each held to a DROP.
func EvsCheckStoredPayload(statement *EvsStatement, payloadBytes []byte) (*EvsCheckedPayload, error) {
	checked, err := evsCheckPayloadOf(statement, payloadBytes, &evsPayloadCheck{format2: true, stored: true, elided: true})
	if err != nil {
		return nil, err
	}
	if err := evsStandInElided(statement, checked.Changes); err != nil {
		return nil, err
	}
	return checked, nil
}

// Which bytes a one-part push's checks are over.
type evsPayloadCheck struct {
	format2 bool
	// a record as kept, in place of a push as received
	stored bool
	// A record as evs serves it to a reader that takes no entry version of it, or that holds each such to a DROP
	// (evs_push_dropped.go). The store sends one that a drop took, and that holds inline content, as zeros of its
	// length (DESIGN §11.9's serve row): its change then stands Elided, without an EntryVersion, where any other that
	// does not hash to its change is refused.
	elided    bool
	checkTail func([]byte) error
}

// A one-part push's checks, of either format, over a push as received or, stored, a record as kept. Every check that does
// not read an elided entry holds, and the caller holds each to a DROP (EvsCheckedChange.Elided).
func evsCheckPayloadOf(statement *EvsStatement, payloadBytes []byte, check *evsPayloadCheck) (*EvsCheckedPayload, error) {
	format2 := check.format2
	push := statement.Push
	if push.GetPartCount() != 0 {
		return nil, fmt.Errorf("%w: a push in parts has no one-part payload", ErrEvsPushInvalid)
	}
	if DefaultEvsFormatSettings().PayloadMaxByteCount < len(payloadBytes) {
		return nil, fmt.Errorf("%w: a payload of %d bytes", ErrEvsPushInvalid, len(payloadBytes))
	}
	payload, err := parseEvsPayload(payloadBytes, format2)
	if err != nil {
		return nil, err
	}
	if len(payload.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_PART_HASHES)) != 0 {
		return nil, fmt.Errorf("%w: part hashes in a one-part push", ErrEvsPushInvalid)
	}
	checked := &EvsCheckedPayload{}
	changeListBytes := payload.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_CHANGE_LIST)
	var root []byte
	if len(push.GetChangesRoot()) == 0 {
		if len(changeListBytes) != 0 {
			return nil, fmt.Errorf("%w: a change list beside inline changes", ErrEvsPushInvalid)
		}
		checked.Changes = statement.Changes
	} else {
		leaves, err := EvsPayloadItems(changeListBytes)
		if err != nil {
			return nil, err
		}
		if uint64(len(leaves)) != uint64(push.GetChangeCount()) {
			return nil, fmt.Errorf("%w: %d changes listed, %d signed", ErrEvsPushInvalid, len(leaves), push.GetChangeCount())
		}
		tree, err := NewEvsChangeTree(leaves)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrEvsPushInvalid, err)
		}
		treeRoot := tree.Root()
		if !bytes.Equal(treeRoot[:], push.GetChangesRoot()) {
			return nil, fmt.Errorf("%w: the change list does not match changes_root", ErrEvsPushInvalid)
		}
		root = treeRoot[:]
		for _, leaf := range leaves {
			change, tokenPath, err := parseEvsChangeLeaf(leaf)
			if err != nil {
				return nil, fmt.Errorf("%w: %w", ErrEvsPushInvalid, err)
			}
			if _, err := checkEvsChange(change); err != nil {
				return nil, err
			}
			checked.Changes = append(checked.Changes, &EvsCheckedChange{Change: change, Leaf: leaf, TokenPath: tokenPath})
		}
		if !evsPrefixesCover(statement.ChangedPrefixes, checked.Changes) {
			return nil, fmt.Errorf("%w: changed_prefixes do not cover every change", ErrEvsPushInvalid)
		}
	}
	entryVersions, err := EvsPayloadItems(payload.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_ENTRY_VERSIONS))
	if err != nil {
		return nil, err
	}
	if DefaultEvsFormatSettings().PartMaxEntryWriteCount < len(entryVersions) {
		return nil, fmt.Errorf("%w: %d entry writes in one part", ErrEvsPushInvalid, len(entryVersions))
	}
	if checked.CreatesPath, err = attachEvsEntryVersionsOf(push, checked.Changes, entryVersions, format2, check.elided); err != nil {
		return nil, err
	}
	changeCount := uint64(len(checked.Changes))
	if err := checkEvsSectionsOf(statement, payload, checked, func(int) ([]byte, uint64) { return root, changeCount }, format2, check.stored, check.checkTail); err != nil {
		return nil, err
	}
	if format2 {
		lists := [][]byte{payload.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_DROP_LISTS)}
		if checked.Drop, err = evsCheckDropSlices(statement, payload.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_DROP_BODY), lists); err != nil {
			return nil, err
		}
	}
	return checked, nil
}

// An EvsPushPart's message and its changes' bytes as listed, which its Merkle leaves are; a re-marshal could differ.
func parseEvsPushPart(partBytes []byte) (*protocol.EvsPushPart, [][]byte, error) {
	part := &protocol.EvsPushPart{}
	if err := proto.Unmarshal(partBytes, part); err != nil {
		return nil, nil, fmt.Errorf("%w: a part that does not parse", ErrEvsPushInvalid)
	}
	leaves := [][]byte{}
	for rest := partBytes; 0 < len(rest); {
		number, wireType, n := protowire.ConsumeTag(rest)
		if n < 0 {
			return nil, nil, fmt.Errorf("%w: a part's field tag", ErrEvsPushInvalid)
		}
		rest = rest[n:]
		if number == 3 && wireType == protowire.BytesType {
			value, n := protowire.ConsumeBytes(rest)
			if n < 0 {
				return nil, nil, fmt.Errorf("%w: a part's change", ErrEvsPushInvalid)
			}
			leaves = append(leaves, value)
			rest = rest[n:]
			continue
		}
		n = protowire.ConsumeFieldValue(number, wireType, rest)
		if n < 0 {
			return nil, nil, fmt.Errorf("%w: a part's field", ErrEvsPushInvalid)
		}
		rest = rest[n:]
	}
	return part, leaves, nil
}

// One part as checked when it arrives: its number, its changes with their entry versions, its root, and its slices
// of sealed metadata and of the other sections, which only the seal can join and check.
type EvsCheckedPart struct {
	Part        uint32
	Changes     []*EvsCheckedChange
	Root        [sha256.Size]byte
	Sha256      [sha256.Size]byte
	CreatesPath bool
	// format 2: its staged segments, each checked alone; the seal matches them to the new-objects items
	Staged       []*EvsStagedSegment
	metadata     []byte
	sections     *EvsPayload
	changeLeaves [][]byte
}

// A part of statement's push as it arrives (§11.8's parts row): at most 1 MiB and 1,024 entry writes, of this push
// and a part number it has, its changes non-empty and strictly sorted, each entry version hashing to its change,
// changes_root over its changes, and its sections slice framed as a payload holding no section its fields carry and
// no slot body, which the seal request carries (QD-819).
func EvsCheckPart(statement *EvsStatement, partBytes []byte) (*EvsCheckedPart, error) {
	return evsCheckPartOf(statement, partBytes, false, false)
}

// EvsCheckPart's checks over a part of a format-2 push and its staged bytes as received: format 2's values taken, and
// each staged segment a kind-5 segment of this repo naming this push within 16 KiB. Which items they are is the
// seal's, which reads every part.
func EvsCheckPartFormat2(statement *EvsStatement, partBytes []byte, stagedBytes []byte) (*EvsCheckedPart, error) {
	checked, err := evsCheckPartOf(statement, partBytes, true, false)
	if err != nil {
		return nil, err
	}
	segments, err := EvsDecodeStaged(stagedBytes)
	if err != nil {
		return nil, err
	}
	for _, segment := range segments {
		staged, err := EvsStagedSegmentOf(segment, Id(statement.Push.GetRepoId()), Id(statement.Push.GetPushId()))
		if err != nil {
			return nil, err
		}
		checked.Staged = append(checked.Staged, staged)
	}
	return checked, nil
}

// A committed push's part as its batch record stores it, of either format, as EvsCheckStoredPayload reads a one-part
// push's, its zeroed entry versions too: a part holding a slot body is INVALID here too, since no part carries one
// (QD-819).
func EvsCheckStoredPart(statement *EvsStatement, partBytes []byte) (*EvsCheckedPart, error) {
	checked, err := evsCheckPartOf(statement, partBytes, true, true)
	if err != nil {
		return nil, err
	}
	if err := evsStandInElided(statement, checked.Changes); err != nil {
		return nil, err
	}
	return checked, nil
}

// A part's checks, of either format; elided as evsPayloadCheck.elided says.
func evsCheckPartOf(statement *EvsStatement, partBytes []byte, format2 bool, elided bool) (*EvsCheckedPart, error) {
	push := statement.Push
	if push.GetPartCount() == 0 {
		return nil, fmt.Errorf("%w: a part of a one-part push", ErrEvsPushInvalid)
	}
	if DefaultEvsFormatSettings().PartMaxByteCount < len(partBytes) {
		return nil, fmt.Errorf("%w: a part of %d bytes", ErrEvsPushInvalid, len(partBytes))
	}
	part, leaves, err := parseEvsPushPart(partBytes)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(part.GetPushId(), push.GetPushId()) || part.GetPart() == 0 || push.GetPartCount() < part.GetPart() {
		return nil, fmt.Errorf("%w: part %d of another push or past its count", ErrEvsPushInvalid, part.GetPart())
	}
	if len(part.GetInlineRecords()) != 0 {
		return nil, fmt.Errorf("%w: inline records in a part, which format 1 carries only in their locators (QD-735)", ErrEvsPushInvalid)
	}
	var root [sha256.Size]byte
	if len(leaves) == 0 {
		// a changeless part (DESIGN-DETAILS 8.2.2's parts row): a slice and nothing else, under no changes_root, which
		// the seal holds to come after every part with a change
		if len(part.GetChangesRoot()) != 0 || len(part.GetEntryVersions()) != 0 ||
			(len(part.GetSealedMetadata()) == 0 && len(part.GetSections()) == 0) {
			return nil, fmt.Errorf("%w: a part with no change that holds no slice, or names a root or an entry", ErrEvsPushInvalid)
		}
	} else {
		tree, err := NewEvsChangeTree(leaves)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrEvsPushInvalid, err)
		}
		root = tree.Root()
		if !bytes.Equal(part.GetChangesRoot(), root[:]) {
			return nil, fmt.Errorf("%w: the part's changes_root is not over its changes", ErrEvsPushInvalid)
		}
	}
	checked := &EvsCheckedPart{
		Part: part.GetPart(), Root: root, Sha256: sha256.Sum256(partBytes), metadata: part.GetSealedMetadata(),
		changeLeaves: leaves,
	}
	for _, leaf := range leaves {
		change, tokenPath, err := parseEvsChangeLeaf(leaf)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrEvsPushInvalid, err)
		}
		if _, err := checkEvsChange(change); err != nil {
			return nil, err
		}
		checked.Changes = append(checked.Changes, &EvsCheckedChange{Change: change, Leaf: leaf, TokenPath: tokenPath})
	}
	if DefaultEvsFormatSettings().PartMaxEntryWriteCount < len(part.GetEntryVersions()) {
		return nil, fmt.Errorf("%w: %d entry writes in a part", ErrEvsPushInvalid, len(part.GetEntryVersions()))
	}
	if checked.CreatesPath, err = attachEvsEntryVersionsOf(push, checked.Changes, part.GetEntryVersions(), format2, elided); err != nil {
		return nil, err
	}
	sections, err := parseEvsPayload(part.GetSections(), format2)
	if err != nil {
		return nil, err
	}
	for _, sectionType := range evsPartFieldSections {
		if len(sections.Section(sectionType)) != 0 {
			return nil, fmt.Errorf("%w: section %d in a part's sections", ErrEvsPushInvalid, sectionType)
		}
	}
	if len(sections.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_PART_HASHES)) != 0 {
		return nil, fmt.Errorf("%w: part hashes inside a part", ErrEvsPushInvalid)
	}
	if len(sections.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_SLOT_BODIES)) != 0 {
		// the seal request carries them, so no part record keeps a key an ERASE may destroy (QD-819)
		return nil, fmt.Errorf("%w: slot bodies inside a part, which its seal carries", ErrEvsPushInvalid)
	}
	checked.sections = sections
	return checked, nil
}

// Whether the part holds a change: a changeless part holds only slices (DESIGN-DETAILS 8.2.2's parts row).
func (self *EvsCheckedPart) HoldsChanges() bool {
	return 0 < len(self.Changes)
}

// The first change's token path, which a seal record keeps per part; nil for a changeless part.
func (self *EvsCheckedPart) FirstTokenPath() EvsTokenPath {
	if !self.HoldsChanges() {
		return nil
	}
	return self.Changes[0].TokenPath
}

// §11.8's seal over every part of statement's push, in part order, as their records hold them, and slotBodies, the
// seal request's section 7 whole (QD-819): each part checks, none holding a slot body, parts_sha256 binds them, their
// changes ascend strictly across parts, changes_root is over the parts' roots and change_count their total,
// changed_prefixes cover every change, and the parts' slices joined in order, slotBodies as section 7, are a one-part
// payload whose sections match their hashes, each entry version's proof reaching its part's root. slotBodies are held
// to the new slots as a one-part push's section 7 is, one body each, within the format's SealSlotBodiesMaxByteCount.
func EvsCheckSeal(statement *EvsStatement, parts [][]byte, slotBodies []byte) (*EvsCheckedPayload, []*EvsCheckedPart, error) {
	return evsCheckSealOf(statement, parts, nil, slotBodies, false, false)
}

// EvsCheckSeal's checks over every part of a format-2 push and each part's staged bytes, in part order as their
// records hold them, with the seal request's slotBodies: format 2's values taken, a DROP's sections checked over the
// parts' slices, and the staged segments, joined in part order, matched to the joined new-objects list's kind-2
// items, one each and in order.
func EvsCheckSealFormat2(statement *EvsStatement, parts [][]byte, partStaged [][]byte, slotBodies []byte) (*EvsCheckedPayload, []*EvsCheckedPart, error) {
	if len(partStaged) != len(parts) {
		return nil, nil, fmt.Errorf("%w: staged bytes for %d of %d parts", ErrEvsPushInvalid, len(partStaged), len(parts))
	}
	return evsCheckSealOf(statement, parts, partStaged, slotBodies, true, false)
}

// A push in parts read back from its parts as their records keep them, held to format 1: EvsCheckSeal's checks with
// section 7 taken absent and the payload's SlotBodies nil, since no part carries a slot body and the seal's record
// keeps none (QD-819), as EvsCheckRecordPayload reads a one-part push's record. What a re-seed of a push in parts
// checks, its slots coming last by their own calls.
func EvsCheckRecordSeal(statement *EvsStatement, parts [][]byte) (*EvsCheckedPayload, []*EvsCheckedPart, error) {
	return evsCheckSealOf(statement, parts, nil, nil, false, true)
}

// A committed push's seal over its parts as their records store them, of either format, as EvsCheckStoredPayload
// reads a one-part push's: EvsCheckSealFormat2's checks without the staged bytes, which ride outside every hash and
// outside packs and parcels, so a fold or a reader takes back what step 7 committed and judges none of format 2's
// values (§11.6's format row). Section 7 is taken absent and SlotBodies nil: the seal request carried the bodies, no
// part does and no record keeps them (QD-806, QD-819), so a reader takes each key from a slot read alone. Its zeroed
// entry versions are as EvsCheckStoredPayload's, and parts_sha256, which covers what was sent, is then not checked.
func EvsCheckStoredSeal(statement *EvsStatement, parts [][]byte) (*EvsCheckedPayload, []*EvsCheckedPart, error) {
	checked, checkedParts, err := evsCheckSealOf(statement, parts, nil, nil, true, true)
	if err != nil {
		return nil, nil, err
	}
	// the payload's changes are the parts' own
	if err := evsStandInElided(statement, checked.Changes); err != nil {
		return nil, nil, err
	}
	return checked, checkedParts, nil
}

// A seal's checks, of either format; format 2 with no staged bytes is a stored seal's (EvsCheckStoredSeal), which
// matches none. A record seal's (EvsCheckRecordSeal, EvsCheckStoredSeal) takes section 7 absent; any other's is
// slotBodies, the seal request's. The parts go through an evsSealChecker in part order, as a reader's go one at a time.
func evsCheckSealOf(statement *EvsStatement, parts [][]byte, partStaged [][]byte, slotBodies []byte, format2 bool, record bool) (*EvsCheckedPayload, []*EvsCheckedPart, error) {
	check, err := newEvsSealChecker(statement, len(parts), slotBodies, format2, partStaged != nil, record, true, nil)
	if err != nil {
		return nil, nil, err
	}
	check.elided = format2 && record
	for i, partBytes := range parts {
		var stagedBytes []byte
		if partStaged != nil {
			stagedBytes = partStaged[i]
		}
		if err := check.add(partBytes, stagedBytes); err != nil {
			return nil, nil, err
		}
	}
	return check.finish()
}

// §11.8's seal over a push's parts added one at a time in part order, so a reader holds one part at a time (owner
// decision 815): each part checked as it is added, as the whole seal checks every part first, and past it only what
// the joined payload keeps: its hash, its root, its changes and its slices of the sections the payload keeps. Section
// 14's Merkle proofs are checked as each arrives against its change, one that comes before its change, or a change
// before its proof, held until the other does, and section 10's DROP lists stream through the list checker, so
// neither is held. finish runs the rest of the seal's checks in the whole seal's order, so it answers what
// evsCheckSealOf answers on the same parts: parts_sha256, changes_root and change_count, changed_prefixes, a DROP's
// body whole in part 1, the sections, the proofs, the DROP and the staged segments. A checker that keeps no checked
// part clones each change's leaf, so no part's bytes outlive its add; one given a spool puts each change and the
// source paths' slices there instead of in the payload, for a reader that walks them (owner decision 815's answer:
// stream changes). Spent once add or finish answers an error. Not safe for concurrent use.
type evsSealChecker struct {
	statement  *EvsStatement
	format2    bool
	record     bool
	stored     bool
	slotBodies []byte
	partCount  int
	keepParts  bool
	// A stored seal's parts as evs serves them to a reader that takes a dropped entry version as elided
	// (evsPayloadCheck.elided), and whether a part held one. Its bytes are then not the ones parts_sha256 covers: the
	// change list, every other entry version and every section still hash to the statement's own fields: what that hash
	// binds beside the entries is bound as a one-part push's is, by changes_root, which each change's entry hash is under,
	// and the sections' own hashes.
	elided      bool
	holdsElided bool
	// where the changes and section 6's slices go, nil for the payload
	spool *evsChangeSpool

	added        int
	checkedParts []*EvsCheckedPart
	partHashes   hash.Hash
	changeless   bool
	// the parts that hold changes: each one's root and its change count; the last change's token path, and the first
	// break of the strict order across parts, which the tree of every part refuses
	partRoots     [][]byte
	partSizes     []uint64
	lastTokenPath EvsTokenPath
	orderErr      error
	changeCount   int
	// every change under a changed prefix, and (format 2) a DROP's body whole in part 1 and in no other
	covered bool
	placed  bool

	checked        *EvsCheckedPayload
	joined         *EvsPayload
	metadata       []byte
	stagedSegments [][]byte
	proofs         evsSealProofs
	drop           evsSealDrop
}

// A seal's checker over partCount parts: evsCheckSealOf's arguments, staged for a format-2 seal as received, whose
// parts come with their staged bytes, keepParts for its answer's checked parts, which a reader leaves out, and the
// spool its changes go to, nil for the payload's Changes.
func newEvsSealChecker(statement *EvsStatement, partCount int, slotBodies []byte, format2 bool, staged bool, record bool, keepParts bool, spool *evsChangeSpool) (*evsSealChecker, error) {
	push := statement.Push
	if push.GetPartCount() == 0 || uint32(partCount) != push.GetPartCount() {
		return nil, fmt.Errorf("%w: %d parts for a count of %d", ErrEvsPushInvalid, partCount, push.GetPartCount())
	}
	if record && len(slotBodies) != 0 {
		return nil, fmt.Errorf("%w: slot bodies beside a sealed push's records, which keep none", ErrEvsPushInvalid)
	}
	if DefaultEvsFormatSettings().SealSlotBodiesMaxByteCount < len(slotBodies) {
		// on the received length, before any part is read (QD-819)
		return nil, fmt.Errorf("%w: slot bodies of %d bytes, past a seal's bound", ErrEvsPushInvalid, len(slotBodies))
	}
	return &evsSealChecker{
		statement: statement, format2: format2, record: record, stored: format2 && !staged, slotBodies: slotBodies,
		partCount: partCount, keepParts: keepParts, spool: spool, partHashes: sha256.New(), covered: true, placed: true,
		checked: &EvsCheckedPayload{}, joined: &EvsPayload{}, metadata: []byte{}, stagedSegments: [][]byte{},
	}, nil
}

// The next part, with its staged bytes for a seal as received: its own checks, then what the seal keeps of it.
func (self *evsSealChecker) add(partBytes []byte, stagedBytes []byte) error {
	statement := self.statement
	push := statement.Push
	index := self.added
	if self.partCount <= index {
		return fmt.Errorf("%w: %d parts for a count of %d", ErrEvsPushInvalid, index+1, push.GetPartCount())
	}
	var checkedPart *EvsCheckedPart
	var err error
	switch {
	case self.stored, self.record && self.elided:
		checkedPart, err = evsCheckPartOf(statement, partBytes, self.format2, self.elided)
	case self.format2:
		checkedPart, err = EvsCheckPartFormat2(statement, partBytes, stagedBytes)
	default:
		checkedPart, err = EvsCheckPart(statement, partBytes)
	}
	if err != nil {
		return err
	}
	if checkedPart.Part != uint32(index+1) {
		return fmt.Errorf("%w: part %d where %d belongs", ErrEvsPushInvalid, checkedPart.Part, index+1)
	}
	self.added += 1
	self.partHashes.Write(checkedPart.Sha256[:])
	switch {
	case !checkedPart.HoldsChanges():
		self.changeless = true
	case self.changeless:
		return fmt.Errorf("%w: part %d holds a change after a part with none", ErrEvsPushInvalid, index+1)
	default:
		// the order NewEvsPartedChangeTree holds across parts, each part's own held by its checks
		if self.orderErr == nil && self.lastTokenPath != nil && 0 <= self.lastTokenPath.Compare(checkedPart.Changes[0].TokenPath) {
			self.orderErr = fmt.Errorf("%w: %w", ErrEvsPushInvalid, fmt.Errorf("%w: changes not in strictly ascending token path order", ErrEvsMerkleInvalid))
		}
		self.lastTokenPath = checkedPart.Changes[len(checkedPart.Changes)-1].TokenPath
		self.partRoots = append(self.partRoots, bytes.Clone(checkedPart.Root[:]))
		self.partSizes = append(self.partSizes, uint64(len(checkedPart.Changes)))
	}
	if self.keepParts {
		self.checkedParts = append(self.checkedParts, checkedPart)
	}
	for _, change := range checkedPart.Changes {
		self.holdsElided = self.holdsElided || change.Elided
		if !self.keepParts {
			// the leaf alone, never the part it was sliced from
			change.Leaf = bytes.Clone(change.Leaf)
		}
		if change.WritesEntry() {
			self.proofs.changes = append(self.proofs.changes, &evsSealProofChange{leaf: change.Leaf, part: len(self.partRoots) - 1})
		}
		self.covered = self.covered && evsPrefixesCover(statement.ChangedPrefixes, []*EvsCheckedChange{change})
		self.changeCount += 1
		if self.spool != nil {
			if err := self.spool.addChange(change); err != nil {
				return err
			}
			continue
		}
		self.checked.Changes = append(self.checked.Changes, change)
	}
	self.checked.CreatesPath = self.checked.CreatesPath || checkedPart.CreatesPath
	self.metadata = append(self.metadata, checkedPart.metadata...)
	for sectionType, slice := range checkedPart.sections.sections {
		switch protocol.EvsPayloadSection(sectionType) {
		case protocol.EvsPayloadSection_EVS_PAYLOAD_MERKLE_PROOFS, protocol.EvsPayloadSection_EVS_PAYLOAD_DROP_BODY,
			protocol.EvsPayloadSection_EVS_PAYLOAD_DROP_LISTS:
			// checked as they come, below
			continue
		case protocol.EvsPayloadSection_EVS_PAYLOAD_SOURCE_PATHS:
			if self.spool != nil {
				if err := self.spool.addSources(slice); err != nil {
					return err
				}
				continue
			}
		}
		if len(slice) != 0 {
			self.joined.sections[sectionType] = append(self.joined.sections[sectionType], slice...)
		}
	}
	for _, staged := range checkedPart.Staged {
		self.stagedSegments = append(self.stagedSegments, staged.Bytes)
	}
	if self.format2 {
		// a DROP's body rides whole in part 1 (DESIGN-DETAILS 10.2.5), so a head reader and the fence read it there
		bodySlice := checkedPart.sections.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_DROP_BODY)
		if push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_DROP) != 0 && (index == 0) != (len(bodySlice) != 0) {
			self.placed = false
		}
		self.drop.add(push, index, bodySlice, checkedPart.sections.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_DROP_LISTS))
	}
	self.proofs.write(self, checkedPart.sections.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_MERKLE_PROOFS))
	return nil
}

// The seal's checks past every part's own, in the whole seal's order, and the payload they spell with the checked
// parts kept. A spool's changes are walked from it after (evsChangeSpool.each), the payload's Changes nil.
func (self *evsSealChecker) finish() (*EvsCheckedPayload, []*EvsCheckedPart, error) {
	statement := self.statement
	push := statement.Push
	if self.added != self.partCount {
		return nil, nil, fmt.Errorf("%w: %d parts for a count of %d", ErrEvsPushInvalid, self.added, push.GetPartCount())
	}
	if !self.holdsElided && !bytes.Equal(self.partHashes.Sum(nil), push.GetPartsSha256()) {
		return nil, nil, fmt.Errorf("%w: the parts do not match parts_sha256", ErrEvsPushInvalid)
	}
	if self.orderErr != nil {
		return nil, nil, self.orderErr
	}
	// the root over the roots of the parts with changes, SHA-256 of no bytes where none holds one (QD-658)
	treeRoot := NewEvsMerkleTree(self.partRoots).Root()
	if !bytes.Equal(treeRoot[:], push.GetChangesRoot()) || uint64(self.changeCount) != uint64(push.GetChangeCount()) {
		return nil, nil, fmt.Errorf("%w: the parts do not match changes_root and change_count", ErrEvsPushInvalid)
	}
	if !self.covered {
		return nil, nil, fmt.Errorf("%w: changed_prefixes do not cover every change", ErrEvsPushInvalid)
	}
	if self.format2 && !self.placed {
		return nil, nil, fmt.Errorf("%w: a DROP in parts whose body is not whole in part 1", ErrEvsPushInvalid)
	}
	self.joined.sections[protocol.EvsPayloadSection_EVS_PAYLOAD_SEALED_METADATA] = self.metadata
	// section 7 is the seal request's, whole, since no part holds a slice of it (QD-819); a record seal's is absent
	self.joined.sections[protocol.EvsPayloadSection_EVS_PAYLOAD_SLOT_BODIES] = self.slotBodies
	var sources func() error
	if self.spool != nil {
		sources = func() error {
			return self.spool.checkSources(push)
		}
	}
	if err := checkEvsSectionsWith(statement, self.joined, self.checked, self.format2, self.record, sources, nil); err != nil {
		return nil, nil, err
	}
	if err := self.proofs.result(push); err != nil {
		return nil, nil, err
	}
	if !self.format2 {
		return self.checked, self.checkedParts, nil
	}
	var err error
	if self.checked.Drop, err = self.drop.result(push); err != nil {
		return nil, nil, err
	}
	if self.stored {
		return self.checked, self.checkedParts, nil
	}
	if self.checked.Staged, err = evsMatchStaged(push, self.checked.NewObjects, self.stagedSegments); err != nil {
		return nil, nil, err
	}
	return self.checked, self.checkedParts, nil
}

// An entry-writing change a proof is matched to: its leaf, and the part, among those with changes, it is in.
type evsSealProofChange struct {
	leaf []byte
	part int
}

// Section 14 as a seal's parts bring its slices (checkEvsSectionsOf's proofs): its items framed as EvsPayloadItems
// frames the joined section, each checked against its entry-writing change, the item and the change in order, once
// both are in, and what the joined section's checks answer first: an item cut short, then the first item that fails,
// then a count that differs.
type evsSealProofs struct {
	// any proof byte, which an inline change list may not carry
	any bool
	// the item being read: its length's bytes until all four are in, then its own
	header []byte
	inItem bool
	length uint64
	item   []byte
	// the items whole and the entry-writing changes not yet matched, each in order
	pending [][]byte
	changes []*evsSealProofChange
	failure error
}

// Takes a part's slice of section 14, once the part's changes are in.
func (self *evsSealProofs) write(check *evsSealChecker, slice []byte) {
	if len(slice) == 0 {
		self.match(check)
		return
	}
	self.any = true
	if len(check.statement.Push.GetChangesRoot()) == 0 {
		// refused whole at finish, so never framed
		return
	}
	for 0 < len(slice) {
		if !self.inItem {
			take := min(4-len(self.header), len(slice))
			self.header = append(self.header, slice[:take]...)
			slice = slice[take:]
			if len(self.header) < 4 {
				continue
			}
			self.length = uint64(binary.BigEndian.Uint32(self.header))
			self.header = self.header[:0]
			self.inItem = true
			self.item = nil
		}
		take := min(self.length-uint64(len(self.item)), uint64(len(slice)))
		self.item = append(self.item, slice[:take]...)
		slice = slice[take:]
		if uint64(len(self.item)) == self.length {
			self.pending = append(self.pending, self.item)
			self.item, self.inItem = nil, false
		}
	}
	self.match(check)
}

// Checks each item held against the next entry-writing change held; after a failure the two are only paired off.
func (self *evsSealProofs) match(check *evsSealChecker) {
	for 0 < len(self.pending) && 0 < len(self.changes) {
		change := self.changes[0]
		if self.failure == nil {
			self.failure = checkEvsEntryProof(self.pending[0], &EvsCheckedChange{Leaf: change.leaf}, check.partRoots[change.part], check.partSizes[change.part])
		}
		self.pending[0], self.changes[0] = nil, nil
		self.pending, self.changes = self.pending[1:], self.changes[1:]
	}
}

// What the joined section's checks answer, every part added.
func (self *evsSealProofs) result(push *protocol.EvsPush) error {
	if len(push.GetChangesRoot()) == 0 {
		if self.any {
			return fmt.Errorf("%w: Merkle proofs beside an inline change list", ErrEvsPushInvalid)
		}
		return nil
	}
	switch {
	case 0 < len(self.header):
		return fmt.Errorf("%w: an item's length cut short", ErrEvsPushInvalid)
	case self.inItem:
		return fmt.Errorf("%w: an item of %d bytes past its section", ErrEvsPushInvalid, self.length)
	case self.failure != nil:
		return self.failure
	case 0 < len(self.changes):
		return fmt.Errorf("%w: an entry version with no Merkle proof", ErrEvsPushInvalid)
	case 0 < len(self.pending):
		return fmt.Errorf("%w: more Merkle proofs than entry versions", ErrEvsPushInvalid)
	}
	return nil
}

// A format-2 seal's DROP sections as its parts bring their slices (evsCheckDropSlices over them): part 1's body checked
// once it is in, then each part's slice of the lists through the list checker, which holds one value at a time; what
// it found answers at finish, where the body stood whole in part 1, which the seal checks first.
type evsSealDrop struct {
	anyBody  bool
	anyLists bool
	body     []byte
	history  *protocol.EvsDropHistory
	checker  *evsDropListChecker
	failure  error
}

// Takes part index's slices of sections 9 and 10.
func (self *evsSealDrop) add(push *protocol.EvsPush, index int, body []byte, lists []byte) {
	self.anyBody = self.anyBody || len(body) != 0
	self.anyLists = self.anyLists || len(lists) != 0
	if push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_DROP) == 0 || self.failure != nil {
		return
	}
	if index == 0 {
		format := DefaultEvsFormatSettings()
		self.body = bytes.Clone(body)
		if self.history, self.failure = evsCheckDropBody(format, push, self.body); self.failure != nil {
			return
		}
		if self.history.GetAction() != evsDropActionCancel {
			if self.checker, self.failure = newEvsDropListChecker(format, self.history.GetPaths()); self.failure != nil {
				return
			}
		}
	}
	if len(lists) == 0 {
		return
	}
	if self.checker == nil {
		self.failure = fmt.Errorf("%w: a cancel carrying lists", ErrEvsPushInvalid)
		return
	}
	self.failure = self.checker.write(lists)
}

// The DROP the slices spell, as evsCheckDropSlices answers them.
func (self *evsSealDrop) result(push *protocol.EvsPush) (*EvsCheckedDrop, error) {
	if push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_DROP) == 0 {
		if self.anyBody {
			return nil, fmt.Errorf("%w: a DROP body without flag 256", ErrEvsPushInvalid)
		}
		if self.anyLists {
			return nil, fmt.Errorf("%w: DROP lists without flag 256", ErrEvsPushInvalid)
		}
		return nil, nil
	}
	if self.failure != nil {
		return nil, self.failure
	}
	if self.checker != nil {
		if err := self.checker.close(); err != nil {
			return nil, err
		}
	}
	return &EvsCheckedDrop{Body: self.body, History: self.history}, nil
}

// An upload receipt's bytes as a push carries one back (§11.13), held to its shape: a repo and uploader id, a 32 B
// segment id, a Padmé size within 8 MiB, an upload time and a 16 B MAC. The MAC itself is evs's to check with its
// receipt keys (EVSB-M2-09); format 2's versionless receipt is ErrEvsFormatUnsupported.
func DecodeEvsUploadReceipt(receiptBytes []byte) (*protocol.EvsUploadReceipt, error) {
	return decodeEvsUploadReceiptOf(receiptBytes, false)
}

// A receipt held to its shape as DecodeEvsUploadReceipt holds it, format 2 taking a versionless one: its segment's
// header is a kind-5 header naming the receipt's push, and the MAC covers the mark (§11.13's receipt row).
func DecodeEvsUploadReceiptFormat2(receiptBytes []byte) (*protocol.EvsUploadReceipt, error) {
	return decodeEvsUploadReceiptOf(receiptBytes, true)
}

// A receipt's shape, of either format.
func decodeEvsUploadReceiptOf(receiptBytes []byte, format2 bool) (*protocol.EvsUploadReceipt, error) {
	receipt := &protocol.EvsUploadReceipt{}
	if err := proto.Unmarshal(receiptBytes, receipt); err != nil {
		return nil, fmt.Errorf("%w: a receipt that does not parse", ErrEvsPushInvalid)
	}
	if receipt.GetVersionless() && !format2 {
		return nil, fmt.Errorf("%w: a versionless receipt", ErrEvsFormatUnsupported)
	}
	if len(receipt.GetRepoId()) != 16 || len(receipt.GetUploaderSidecarId()) != 16 || len(receipt.GetSegmentId()) != sha256.Size ||
		len(receipt.GetMac()) != 16 || receipt.GetUploadMs() <= 0 ||
		!EvsIsPadme(receipt.GetPaddedSize()) || EvsSegmentMaxByteCount < receipt.GetPaddedSize() {
		return nil, fmt.Errorf("%w: a receipt out of shape", ErrEvsPushInvalid)
	}
	return receipt, nil
}

// A Signed EvsPathMap part's bytes held to its shape (§11.6's map row): at most 8 MiB, an identity key's statement of
// type SIGNED_EVS_PATH_MAP, for a repo and ref, a new epoch past 1, a part within its count of at most 1,024, a source
// head, and moves each with a new token path, sources of older epochs and a sealed name. Its signature is the
// caller's to check, and the moves' order across parts the copy's (DESIGN-DETAILS 9.2.6).
func ParseEvsPathMap(signedBytes []byte) (*bridge.Signed, *protocol.EvsPathMap, error) {
	if DefaultEvsFormatSettings().PathMapMaxByteCount < len(signedBytes) {
		return nil, nil, fmt.Errorf("%w: a map part of %d bytes", ErrEvsPushInvalid, len(signedBytes))
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil || signed.GetType() != uint32(bridge.SignedType_SIGNED_EVS_PATH_MAP) {
		return nil, nil, fmt.Errorf("%w: not a signed path map", ErrEvsPushInvalid)
	}
	pathMap := &protocol.EvsPathMap{}
	if err := proto.Unmarshal(signed.GetBody(), pathMap); err != nil {
		return nil, nil, fmt.Errorf("%w: a path map that does not parse", ErrEvsPushInvalid)
	}
	if len(pathMap.GetRepoId()) != 16 || len(pathMap.GetRefId()) != 16 || pathMap.GetPathEpoch() < 2 ||
		pathMap.GetPart() == 0 || pathMap.GetParts() < pathMap.GetPart() || uint32(DefaultEvsFormatSettings().PathMapMaxPartCount) < pathMap.GetParts() ||
		len(pathMap.GetSourceChain()) != sha256.Size {
		return nil, nil, fmt.Errorf("%w: a path map out of shape", ErrEvsPushInvalid)
	}
	for _, move := range pathMap.GetMoves() {
		if err := checkEvsPathMove(move, pathMap.GetPathEpoch()); err != nil {
			return nil, nil, err
		}
	}
	return signed, pathMap, nil
}
