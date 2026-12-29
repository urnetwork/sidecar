// The keychain records that a build from before 2026-12-27 left of a repo. Three of them held more then, for the group
// keys that never ran and are gone (owner decision 1598), under the version byte they have today:
//
//	pins      version | group_id | u64 | u16 length | field | u16 length | field | u64 generation | u16 length | commitment
//	sync      version | flags | u64 | u64 | u64 forked_generation, with flag 4 for a fork of the generation
//	pending   version | u32 length | [group_id | RK_1 | request] | u16 count
//
// A device that is updated goes on with the keys it holds, so each is read for what it still says, and the next write
// leaves today's form. No earlier record reads as one of today's: a pins record is told by its whole length, a sync
// record by its size, and a pending record by the length it states of itself.

package sidecar

import (
	"bytes"
	"encoding/binary"
)

const (
	gkmEarlierSyncRecordByteCount = 1 + 1 + 8 + 8 + 8
	// The flags of an earlier sync record. A fork of an epoch stops sealing for good, so its record stays unread.
	gkmEarlierSyncEpochFork      = 1 << 1
	gkmEarlierSyncGenerationFork = 1 << 2
)

// An earlier pins record's group, generation and commitment, and whether encoded is one.
func earlierGkmRepoPins(encoded []byte) (*gkmRepoPins, bool) {
	const headByteCount = 1 + gkmIdByteCount + 8
	if len(encoded) < headByteCount || encoded[0] != gkmRecordVersion {
		return nil, false
	}
	groupId, err := IdFromBytes(encoded[1 : 1+gkmIdByteCount])
	if err != nil {
		return nil, false
	}
	rest := encoded[headByteCount:]
	field := func() ([]byte, bool) {
		if len(rest) < 2 || len(rest)-2 < int(binary.BigEndian.Uint16(rest)) {
			return nil, false
		}
		end := 2 + int(binary.BigEndian.Uint16(rest))
		taken := rest[2:end]
		rest = rest[end:]
		return taken, true
	}
	for range 2 {
		if _, ok := field(); !ok {
			return nil, false
		}
	}
	if len(rest) < 8 {
		return nil, false
	}
	pins := &gkmRepoPins{groupId: groupId, generation: binary.BigEndian.Uint64(rest)}
	rest = rest[8:]
	commitment, ok := field()
	if !ok || len(rest) != 0 {
		return nil, false
	}
	pins.commitment = bytes.Clone(commitment)
	return pins, true
}

// An earlier sync record's fork, and whether encoded is one.
func earlierGkmSyncRecord(encoded []byte) (*gkmSyncRecord, bool) {
	if len(encoded) != gkmEarlierSyncRecordByteCount || encoded[0] != gkmRecordVersion || encoded[1]&gkmEarlierSyncEpochFork != 0 {
		return nil, false
	}
	return &gkmSyncRecord{
		generationFork:   encoded[1]&gkmEarlierSyncGenerationFork != 0,
		forkedGeneration: binary.BigEndian.Uint64(encoded[18:]),
	}, true
}

// An earlier pending record's draft, in the form that today's record holds after its version, and whether encoded is one.
func earlierGkmPendingCreate(encoded []byte) ([]byte, bool) {
	const aroundByteCount = 1 + 4 + 2
	if len(encoded) < aroundByteCount || encoded[0] != gkmRecordVersion {
		return nil, false
	}
	end := len(encoded) - 2
	if uint64(binary.BigEndian.Uint32(encoded[1:])) != uint64(end-5) || binary.BigEndian.Uint16(encoded[end:]) != 0 {
		return nil, false
	}
	return encoded[5:end], true
}
