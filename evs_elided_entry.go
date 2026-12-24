// What a store keeps of an entry version it never held (DESIGN §11.9's serve row, §11.13's re-seed row; EVS2-M10-22): a
// push re-seeded or moved after a DROP took a version of it comes with that version's entry as zeros of its length. The
// store takes such a push where a DROP of the ref proves the zeros (evsservice/reseed_dropped.go), keeps the record as it
// came and serves it so. What it reads of its own record (EvsCheckStoredPayload, EvsCheckStoredPart, EvsCheckStoredSeal)
// then stands an entry in for the zeros, so its fold, its reads and its drop job go on:
//
//	version   what the statement alone says it is (evsElidedVersion), and the push that wrote it
//	chain     one inline locator, for the inline content that was zeroed, holding none and naming the change's
//	          entry_sha256 in its id, which no inline locator of a push does. A read that finds the version dropped
//	          answers it with no entry, as it does any dropped version holding inline content
//	rest      absent: which segments and slots the version named is gone with its entry
//
// The stand-in is the store's own, never served as an entry version: its bytes do not hash to the change's entry_sha256.
//
// Safe for concurrent use: every function works on its arguments alone.

package sidecar

import (
	"crypto/sha256"
	"fmt"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The version an elided change wrote, as its statement alone tells it: one past the change's base; a creation names no
// base, so one past the head its push read, the least §11.7's versions row lets it be. A creation past a removal its
// push had not read fails the push's own checks, and an overlay, whose bases lie elsewhere, takes no DROP.
func evsElidedVersion(statement *EvsStatement, change *EvsCheckedChange) uint64 {
	if base := change.Change.GetBaseEntryVersion(); base != 0 {
		return base + 1
	}
	return statement.Push.GetBaseVersion() + 1
}

// Gives each elided change of a stored push the entry that stands in for it.
func evsStandInElided(statement *EvsStatement, changes []*EvsCheckedChange) error {
	for _, change := range changes {
		if !change.Elided {
			continue
		}
		entryBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EvsEntryVersion{
			Version: evsElidedVersion(statement, change),
			PushId:  statement.Push.GetPushId(),
			Kind:    uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE),
			Chain: []*protocol.EvsLocator{{
				Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_INLINE), Id: change.Change.GetEntrySha256(),
			}},
		})
		if err != nil {
			return err
		}
		change.EntryVersion = entryBytes
	}
	return nil
}

// The entry_sha256 of the entry version entry stands in for, false for any other entry.
func EvsElidedEntrySha256(entry *protocol.EvsEntryVersion) ([sha256.Size]byte, bool) {
	if len(entry.GetChain()) != 1 {
		return [sha256.Size]byte{}, false
	}
	locator := entry.GetChain()[0]
	if locator.GetKind() != uint32(protocol.EvsLocatorKind_EVS_LOCATOR_INLINE) || len(locator.GetInline()) != 0 || len(locator.GetId()) != sha256.Size {
		return [sha256.Size]byte{}, false
	}
	return [sha256.Size]byte(locator.GetId()), true
}

// The entry version fields within payload, a one-part push's whole payload or a part's bytes, in the order of its
// writes, sharing its bytes: only these may be cleared to elide one, since equal bytes may belong to a kept entry, the
// statement or another field.
func EvsEntryVersionItems(payload []byte, part bool) ([][]byte, error) {
	if !part {
		sections, err := ParseEvsPayloadFormat2(payload)
		if err != nil {
			return nil, err
		}
		return EvsPayloadItems(sections.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_ENTRY_VERSIONS))
	}
	entries := [][]byte{}
	for rest := payload; 0 < len(rest); {
		number, wireType, tagSize := protowire.ConsumeTag(rest)
		if tagSize < 0 {
			return nil, fmt.Errorf("%w: a part's field", ErrEvsPushInvalid)
		}
		rest = rest[tagSize:]
		if number == 4 && wireType == protowire.BytesType { // EvsPushPart.entry_versions
			entry, size := protowire.ConsumeBytes(rest)
			if size < 0 {
				return nil, fmt.Errorf("%w: a part's entry version", ErrEvsPushInvalid)
			}
			entries = append(entries, entry)
			rest = rest[size:]
			continue
		}
		size := protowire.ConsumeFieldValue(number, wireType, rest)
		if size < 0 {
			return nil, fmt.Errorf("%w: a part's field", ErrEvsPushInvalid)
		}
		rest = rest[size:]
	}
	return entries, nil
}
