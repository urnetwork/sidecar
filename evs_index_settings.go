//go:build !ios_extension

// The index format's limits (protocol/INDEX-FORMAT.md; DESIGN-DETAILS 11.2.1 and 1.2.1): extractor 1's bounds, which
// make it one pass in fixed memory, how a text is cut into documents, what a writer's files hold, how a merge lays out
// a partition's shards, and the times every index builder and the roll-up's lock keep. They are format bytes and
// protocol values, and changing one is another format or extractor, so no device sets them on its own; this one object
// holds them and its defaults stay here (QD-702).
// Every function that extracts, plans a head or reads a slot reads the instance it is given; a view carries the one it
// was loaded with. It links on every leg the slot codec does, all but ios_extension, and imports nothing.

package sidecar

import (
	"time"
)

// What extractor 1 holds at most, and how it cuts a text into documents.
type IndexFormatSettings struct {
	// A logical header line, and the joined values of one field name, past which bytes are dropped: 16,384 B (H4, H6;
	// QD-691).
	HeaderMaxByteCount int
	// The longest multipart delimiter line, and the longest blank run inside a quoted-printable soft line break:
	// 1,024 B (B1, T3; QD-691). A longer one is text.
	LineWindowByteCount int
	// The multipart levels entered: 16 (M2). A multipart deeper gives nothing.
	MimeMaxDepth int
	// A document's share of its source's text: 1,048,576 B (D4).
	ChunkByteCount int
	// What a document repeats of the next, so a query of up to this across a boundary is found: 256 B (D4).
	OverlapByteCount int
	// The bytes that decide text or binary: 8,000, git's (S2).
	SniffByteCount int
	// A file's title, cut on a code point: 80 B (S4).
	TitleMaxByteCount int
	// A slot, its header and entries: 16,208 B, so its record is 16 KiB with 11.6's 160 B header and one 16 B frame
	// tag inside it (SlotMax).
	SlotMaxByteCount int
	// An entry in a slot: 8,192 B; a full entry past it is a large entry (EntryMax).
	SlotEntryMaxByteCount int
	// A large entry, header and entry: 1,048,576 B (LargeMax).
	LargeMaxByteCount int
	// A push's encoded entries past which they go straight into the bucket's shards, a merge inside the push:
	// 262,144 B (DirectBytes).
	PushDirectByteCount int
	// Slots a writer holds in a bucket before it must merge: 8 (RingSlots).
	RingSlotCount int
	// Two adjacent shards of a partition that come to fewer bytes than this before their pads become one under the
	// lower n, where the two as one shard also encode within the shard's cap: 524,288 B (ShardJoin; QD-775). It decides
	// a merge's and a roll-up's bytes, so every device lays out alike.
	ShardJoinByteCount int
	// What D6's shard test counts, beside a document's row, dictionary entries and lists, for the magic, the header
	// and its length, the doc_key, the version and the time of a shard holding that document alone: 128 B (ShardLone;
	// DESIGN-DETAILS 11.2.3; QD-760). Format 1 needs at most 95 B there, so a kept document's lone shard encodes at
	// least 33 B under the cap whoever writes it and when, which is what a merge's take needs of a new shard.
	ShardLoneByteCount int
	// A bucket's sealed slots and unabsorbed large entries, in plaintext bytes, at which a merge is due: 131,072 B
	// (MergeBytes).
	MergeDueByteCount int
	// A roll-up lock's term, from the taking push's signed time: 30 min (LockTerm). Its holder renews it at half the
	// term while it works.
	LockTerm time.Duration
	// How far past a held lock's until_ms a taker's signed time must be before the lock is free to take: 10 min
	// (LockGrace), evs's bound on a push's time, so two honest runners never both hold it.
	LockGrace time.Duration
	// From an index push's signed time, taken before its first read, to the last moment it may be sent, on the
	// monotonic and the wall clock both: 5 min (IndexPushLife; R5). A push past it is built again, never sent. A push
	// in parts (11.8) lives 25 min, which its builder adds when parts land.
	PushLife time.Duration
	// The block a one-pass extraction reads a file in: 32 KiB. A tunable, not a format byte: every value gives the same
	// documents, and it bounds what a read holds.
	ExtractReadByteCount int
	// A decoded mail text block held for sign-in masking: 4 KiB. One more block decides links crossing the cut. An
	// unterminated link exceeding both blocks is withheld through its delimiter (QD-1702).
	MailMaskWindowByteCount int
	// The low bits of a run card's version that hold the stream version of its run's newest source entry, the index
	// epoch its push names above them: 32 (DESIGN-DETAILS 15.2.8 and 15.2.11; QD-779). A CUT lists a card through its
	// epoch at epoch * 2^32 + 2^32 - 1 (SEARCH-M10-16). Between 1 and 63.
	CardVersionBitCount int
}

// DESIGN-DETAILS 11.2.1's and 1.2.1's values, the only source of their defaults. A fresh value each call, sharing nothing
// mutable with any other.
func DefaultIndexFormatSettings() *IndexFormatSettings {
	return &IndexFormatSettings{
		HeaderMaxByteCount:      16 * 1024,
		LineWindowByteCount:     1024,
		MimeMaxDepth:            16,
		ChunkByteCount:          1024 * 1024,
		OverlapByteCount:        256,
		SniffByteCount:          8000,
		TitleMaxByteCount:       80,
		SlotMaxByteCount:        16208,
		SlotEntryMaxByteCount:   8 * 1024,
		LargeMaxByteCount:       1024 * 1024,
		PushDirectByteCount:     256 * 1024,
		RingSlotCount:           8,
		ShardJoinByteCount:      512 * 1024,
		ShardLoneByteCount:      128,
		MergeDueByteCount:       128 * 1024,
		LockTerm:                30 * time.Minute,
		LockGrace:               10 * time.Minute,
		PushLife:                5 * time.Minute,
		ExtractReadByteCount:    32 * 1024,
		MailMaskWindowByteCount: 4 * 1024,
		CardVersionBitCount:     32,
	}
}
