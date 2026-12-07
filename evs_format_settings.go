// evs's format limits (§11.6, §11.7, §11.8; EVS-FORMAT.md; DESIGN-DETAILS 10.2.2): what a statement, a payload, a
// part, a path map and a DROP hold at most, and how a builder lays a DROP out in parts. They are the protocol's
// values, and changing one is a protocol change that no deployment makes on one side alone, so the client's builder,
// evs's checks and every reader read this one object and its defaults stay here (QD-702). The codecs that take no
// instance yet read DefaultEvsFormatSettings() where they need a value; threading each side's own instance through
// them is the review phase's settings sweep (QD-706). Identifiers and fixed layouts stay constants beside their
// formats: section types and their header, the new-objects items' sizes, flag bits, actions and boundaries.
//
// On every leg. A fresh value each call, sharing nothing mutable.

package sidecar

import (
	"time"
)

// evs's format limits. See the file header.
type EvsFormatSettings struct {
	// A signed statement, as received: 4,334 B, format 1's 1,024 B (§11.6) grown by exactly what the identity key's
	// signature grew, 64 B to its 3,373-byte double signature and a byte of length (owner decision 821), so a
	// statement's own fields keep the room they had. A statement past it is refused, never trimmed.
	StatementMaxByteCount int
	// A log page, log/<repo>/<ref>/<n>, as built and as read: 290 KiB (§11.8's objects and size rows under owner
	// decision 821), its 64 versions' 64 B window entries and Signed EvsPush statements with C at both ends. 64
	// statements at StatementMaxByteCount, each with its tag and length, take 277,568 B of it, so every page a writer
	// builds fits, and a page past it is a fault (EVS-FORMAT.md's EvsLogPage).
	LogPageMaxByteCount int
	// How far an ordinary file-mode push's signed base can precede the head it commits on (§11.8).
	FileBaseMaxLag uint64
	// The paths one read names: 64 (§11.9's request row), past which a writer or a mirror reads in batches.
	ReadMaxPathCount int
	// A one-part push's payload: 1 MiB, past which a push goes in parts (§11.8's parts row).
	PayloadMaxByteCount int
	// One part of a push in parts, as sent: 1 MiB.
	PartMaxByteCount int
	// The entry writes one part, or a one-part push, carries: 1,024.
	PartMaxEntryWriteCount int
	// A push in parts' slot bodies, payload section 7 whole as its seal request carries them outside every hash and
	// no part does: a part's 1 MiB (QD-819). evs refuses a seal past it as INVALID, and a builder refuses to build one
	// (ErrEvsSlotBodiesTooLarge), which the writer splits into pushes each within it (evs_write_split.go).
	SealSlotBodiesMaxByteCount int
	// changed_prefixes' token bytes in all: 512 B (D-EVS-20).
	ChangedPrefixesMaxByteCount int
	// The room a builder keeps in each part for its fixed fields and their framing, past its changes and slices:
	// 4 KiB. A builder's margin, not a bound evs checks.
	PartFieldsByteCount int
	// A path map's part, signed: 8 MiB; and a map's parts: 1,024 (§11.6's EvsPathMap; DESIGN-DETAILS 9.2.2).
	PathMapMaxByteCount int
	PathMapMaxPartCount int
	// The ids a record's purge list names at most, past which it is marked instead: 2,048 (§11.13's purge row).
	PurgeListMaxIdCount int
	// A slot/ object's keys, 64, each key_index below it, and its bytes as encoded, 8 KiB (§11.8's slot/ row): a
	// slot of 64 record slot rows, 104 B each, fits (RECORD.md section 5.7; QD-739), and a deposit's HPKE keys of
	// 1,168 B fit a few.
	SlotMaxKeyCount  int
	SlotMaxByteCount int
	// A DROP's paths: 1 to 1,024 (§11.7's action row).
	DropMaxPathCount int
	// A DROP path's listed versions, and a DROP's listed versions over all its paths: 1,048,576, 2^20 (QD-700), so
	// section 10 is at most 32 MiB; past either, 409 DROP_LIST.
	DropMaxListedCount int
	// A DROP's body, EvsDropHistory's bytes: 262,144 B (QD-700), checked on the received length before any hashing;
	// past it, INVALID.
	DropMaxBodyByteCount int
	// A drop's window: not_before_ms is time_ms plus this, or time_ms with now (owner decision 183): 7 days.
	DropWindow time.Duration
	// The listed values a builder puts in a part that holds no change: 32,000, 1,024,000 B (DESIGN-DETAILS 10.2.5). A
	// checker takes a slice cut anywhere.
	DropListPartValueCount int
	// The DROP bodies one read request names as held, held_drops, at most: 64 (DESIGN-DETAILS 10.2.2).
	HeldDropMaxCount int
	// §11.9's streams row: the owned streams one POST .../read {refs} names, 64, and the most its framed reply holds,
	// 4 MiB, past which a stream answers more with its next version (EVS1-M6-01).
	ReadStreamMaxRefCount  int
	ReadStreamMaxByteCount int64
	// The overlays a git-mode ref's base chain holds at most: 16, past which a chain is refused (evsservice's
	// overlay chains; DESIGN-DETAILS 8.2.4).
	OverlayMaxDepth int
	// One read reply frame, as encoded: 1 MiB + 64 KiB, an object's 1 MiB slice (EvsReadObject spans frames past it)
	// with room for its fields, a path with its proofs, or a statement (plan-EVS1-format-bytes#8). evs writes none
	// past it and a reader refuses one, so evs cannot make a reader buffer more.
	ReadFrameMaxByteCount int
	// The deltas one path's reply carries, a frame each after its path frame (QD-662): 255, a head window's entries,
	// since each delta is a window version past names_through. A reader refuses a path past it.
	ReadPathDeltaMaxCount int
	// A Signed EvsReseed, as a repo admin files it, evs keeps it at reseed/<repo>/<ref> and a read reply carries it:
	// 4 KiB (§11.13's re-seed row; QD-725). evs refuses one past it and a reader refuses a reply carrying one.
	ReseedStatementMaxByteCount int
	// The epochs one read names a path in, one token path an epoch, which evs matches by the epoch field: 8
	// (DESIGN-DETAILS 9.2.2's EvsReadPath). evs refuses a path naming more.
	ReadPathMaxEpochCount int
	// §11.10's lease row: the token prefixes one lease request names, 16. evs refuses a request naming more, and the
	// client's Subscribe refuses more paths before it sends anything.
	SubscriptionMaxPrefixCount int
	// §11.6's commit row: the source epochs a head lists at most, 3, a PATH_EPOCH committing only while fewer stand;
	// and the ones a batched epoch waits while, 2, which every epoch is (QD-1046), so no third is taken. The client's
	// status, alarm and mapper wait by the same values.
	PathEpochMaxSourceCount        int
	PathEpochBatchedMaxSourceCount int
	// §11.6's due row: a batched due falls due this long after the first commit crossing it, 24 h, and a client
	// counts a REMOVE generation no head records as due this long after it first held it.
	PathEpochBatchedDelay time.Duration
	// §11.6's map row: a PATH_EPOCH commits only on map parts each uploaded under this long ago, 24 h.
	PathMapMaxAge time.Duration
	// §11.6's block row: a mapper may stop creation on a ref only this long past due_by_ms, 10 min, for at most
	// PathEpochBlockMaxDuration, 2 min, and at most once each PathEpochBlockInterval, 10 min.
	PathEpochBlockAfterDue    time.Duration
	PathEpochBlockMaxDuration time.Duration
	PathEpochBlockInterval    time.Duration
}

// The protocol's values, the only source of their defaults.
func DefaultEvsFormatSettings() *EvsFormatSettings {
	return &EvsFormatSettings{
		StatementMaxByteCount:       4334,
		LogPageMaxByteCount:         290 * 1024,
		FileBaseMaxLag:              63,
		ReadMaxPathCount:            64,
		PayloadMaxByteCount:         1024 * 1024,
		PartMaxByteCount:            1024 * 1024,
		PartMaxEntryWriteCount:      1024,
		SealSlotBodiesMaxByteCount:  1024 * 1024,
		ChangedPrefixesMaxByteCount: 512,
		PartFieldsByteCount:         4 * 1024,
		PathMapMaxByteCount:         8 * 1024 * 1024,
		PathMapMaxPartCount:         1024,
		PurgeListMaxIdCount:         2048,
		SlotMaxKeyCount:             64,
		SlotMaxByteCount:            8 * 1024,
		DropMaxPathCount:            1024,
		DropMaxListedCount:          1024 * 1024,
		DropMaxBodyByteCount:        256 * 1024,
		DropWindow:                  7 * 24 * time.Hour,
		DropListPartValueCount:      32000,
		HeldDropMaxCount:            64,
		ReadStreamMaxRefCount:       64,
		ReadStreamMaxByteCount:      4 * 1024 * 1024,
		OverlayMaxDepth:             16,
		ReadFrameMaxByteCount:       1024*1024 + 64*1024,
		ReadPathDeltaMaxCount:       255,
		ReseedStatementMaxByteCount: 4 * 1024,

		ReadPathMaxEpochCount:          8,
		SubscriptionMaxPrefixCount:     16,
		PathEpochMaxSourceCount:        3,
		PathEpochBatchedMaxSourceCount: 2,
		PathEpochBatchedDelay:          24 * time.Hour,
		PathMapMaxAge:                  24 * time.Hour,
		PathEpochBlockAfterDue:         10 * time.Minute,
		PathEpochBlockMaxDuration:      2 * time.Minute,
		PathEpochBlockInterval:         10 * time.Minute,
	}
}

// The window in milliseconds, as not_before_ms counts it.
func (self *EvsFormatSettings) DropWindowMs() int64 {
	return self.DropWindow.Milliseconds()
}
