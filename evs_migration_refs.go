//go:build !ios_extension

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A compact page holds 128 ref IDs, versions and 32-byte chains, plus the reply fields.
const evsMigrationRefsReplyMaxByteCount = 16 * 1024

const (
	evsMigrationListedRefs = "replay/listed-refs"
	evsMigrationCopiedRefs = "replay/copied-refs"
	// what a source that still takes pushes said just before it was listed (syncOpenMigration)
	evsMigrationSettledRefs = "replay/settled-refs"
	evsMigrationRefRowSize  = len(Id{}) + 8 + sha256.Size
)

// The same bound governs a page of remote heads and a batch of local directory entries.
func (self *EvsMirror) migrationRefPageCount() int {
	limit := self.client.settings.MigrationRefPageCount
	if limit <= 0 || EvsMigrationRefsPageMaxCount < limit {
		limit = EvsMigrationRefsPageMaxCount
	}
	return limit
}

// Counts all individually committed refs, including those of interrupted rounds and older drivers that
// predate the inventory. The migration owns this namespace. Never fall back to listing the whole directory.
func (self *EvsMirror) countMigrationRefs(ctx context.Context) (int, error) {
	counter, ok := self.store.store.(sidecarFlatFileCounter)
	if !ok {
		return 0, fmt.Errorf("%w: no bounded count of mirrored refs", ErrSidecarStoreFailed)
	}
	return counter.CountFlatFiles(ctx, evsMirrorRefDirectory, self.migrationRefPageCount())
}

// Visits the source's committed ref heads in ID order, holding one reply page at a time.
func (self *EvsMirror) visitMigrationRefs(ctx context.Context, visit func(ref EvsMirrorRef) error) error {
	limit := self.migrationRefPageCount()
	after := ""
	var format uint32
	for {
		reply, next, err := self.migrationRefsPage(ctx, after, limit)
		if err != nil {
			return err
		}
		if after != "" && reply.GetFormat() != format {
			// A push can raise the format while the source is still accepting writes.
			return fmt.Errorf("%w: repository format changed during migration listing", ErrEvsReadStale)
		}
		format = reply.GetFormat()
		for _, head := range reply.GetRefs() {
			if head.GetVersion() == 0 {
				// Version zero carries no committed history.
				continue
			}
			ref := EvsMirrorRef{RefId: Id(head.GetRefId()), Version: head.GetVersion(), Chain: [sha256.Size]byte(head.GetChain())}
			if err := visit(ref); err != nil {
				return err
			}
		}
		if next == EvsMigrationRefsEnd {
			return nil
		}
		after = next
	}
}

// Reads one ordered page. A holder that does not implement pagination leaves the header out; close its reply
// before reading any of the legacy inventory.
func (self *EvsMirror) migrationRefsPage(ctx context.Context, after string, limit int) (*protocol.EvsRefsReply, string, error) {
	call := &evsCall{
		route:  "GET /evs/v1/repos/{repo_id}/refs",
		method: http.MethodGet,
		path: "/evs/v1/repos/" + evsUrlId(self.repoId) + "/refs?" + EvsMigrationRefsAfterParameter + "=" + after +
			"&limit=" + strconv.Itoa(limit),
		repoId:      self.repoId,
		role:        evsScopeRead,
		retry:       true,
		readRefusal: readEvsMigrationRefsRefusal,
	}
	next := ""
	var data []byte
	err := self.client.http.sendRead(ctx, call, func(response *evsHttpResponse) error {
		cursors := response.Header.Values(EvsMigrationRefsNextHeader)
		if len(cursors) != 1 {
			return fmt.Errorf("%w: no unique migration ref page cursor", ErrEvsReplyInvalid)
		}
		next = cursors[0]
		if next != EvsMigrationRefsEnd {
			id, err := ParseId(next)
			if err != nil || evsUrlId(id) != next || next <= after {
				return fmt.Errorf("%w: a migration ref page that does not move forward", ErrEvsReplyInvalid)
			}
		}
		var err error
		data, err = readEvsResponseBody(response.Body, call.route, min(evsMigrationRefsReplyMaxByteCount, self.client.settings.ReplyMaxByteCount))
		return err
	})
	if err != nil {
		return nil, "", err
	}
	if err := checkMigrationRefsWire(data, limit); err != nil {
		return nil, "", err
	}
	reply := &protocol.EvsRefsReply{}
	if err := proto.Unmarshal(data, reply); err != nil {
		return nil, "", fmt.Errorf("%w: malformed migration ref page", ErrEvsReplyInvalid)
	}
	if reply.GetFormat() != EvsRepoFormat1 && reply.GetFormat() != EvsRepoFormat2 {
		return nil, "", fmt.Errorf("%w: invalid migration ref format", ErrEvsReplyInvalid)
	}
	if reply.GetFormat() == 2 && self.client.format2Reader() == nil {
		return nil, "", fmt.Errorf("%w: a format-2 repo's mirror needs the format-2 reader", ErrEvsFormatUnsupported)
	}
	if reply.GetAll() != (after == "" && next == EvsMigrationRefsEnd) {
		return nil, "", fmt.Errorf("%w: a migration ref page's all flag disagrees with its cursor", ErrEvsReplyInvalid)
	}
	for _, ref := range reply.GetRefs() {
		id, err := IdFromBytes(ref.GetRefId())
		if err != nil || len(ref.GetChain()) != sha256.Size {
			return nil, "", fmt.Errorf("%w: an invalid migration ref identity or chain", ErrEvsReplyInvalid)
		}
		key := evsUrlId(id)
		if key <= after || (next != EvsMigrationRefsEnd && next < key) {
			return nil, "", fmt.Errorf("%w: a migration ref outside its ordered page", ErrEvsReplyInvalid)
		}
		if ref.GetVersion() == 0 && [sha256.Size]byte(ref.GetChain()) != EvsChainStart(self.repoId, id) {
			return nil, "", fmt.Errorf("%w: a migration ref with an invalid initial chain", ErrEvsReplyInvalid)
		}
		after = key
	}
	if len(reply.GetRefs()) == limit && next != EvsMigrationRefsEnd && next != after {
		return nil, "", fmt.Errorf("%w: a full migration ref page skipped a head", ErrEvsReplyInvalid)
	}
	return reply, next, nil
}

// The refs guard returns a code, a retry interval, a destination mode or one spent-network quota. Keep
// even an untrusted refusal inside the page bound. An interrupted or oversized body supplies no evidence
// beyond its HTTP status and headers, even if the prefix parses as a complete MOVED reply.
func readEvsMigrationRefsRefusal(response *http.Response, maxByteCount int64) ([]byte, error) {
	body, more, err := readSidecarApiBody(response.Body, min(maxByteCount, evsMigrationRefsReplyMaxByteCount))
	if more {
		return nil, fmt.Errorf("%w: oversized migration ref refusal: %w", ErrEvsReplyInvalid, evsErrorOfAnswer(response, nil))
	}
	if err == nil && response.ContentLength > 0 && response.ContentLength != int64(len(body)) {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return nil, storeTransportFailure{
			error: fmt.Errorf("%w: interrupted migration ref refusal: %w", ErrEvsReplyInvalid, evsErrorOfAnswer(response, nil)),
			cause: err,
		}
	}
	if !evsMigrationRefusalFields(body, false) {
		// A proxy error page and any other foreign body retain the ordinary status-only handling.
		return nil, nil
	}
	return body, nil
}

// A ref listing cannot produce a path conflict. Reject repeated paths and nested fields outside the
// one quota before the general decoder can allocate them. Keep the scalar outcome and format fields.
func evsMigrationRefusalFields(data []byte, quota bool) bool {
	var seen uint16
	for len(data) > 0 {
		field, kind, n := protowire.ConsumeTag(data)
		if n < 0 || field < 1 || field > 10 || seen&(1<<field) != 0 {
			return false
		}
		seen |= 1 << field
		data = data[n:]
		switch kind {
		case protowire.VarintType:
			if quota {
				if field < 2 || field > 5 {
					return false
				}
			} else if field != 2 && field != 4 && field != 6 && field != 7 && field != 10 {
				return false
			}
			// Only quota.limit and quota.used are 64-bit. Do not narrow a longer code into MOVED.
			var value uint64
			value, n = protowire.ConsumeVarint(data)
			if n < 0 || value > math.MaxUint32 && !(quota && (field == 2 || field == 3)) {
				return false
			}
		case protowire.BytesType:
			// EvsRefusalReply.quota and EvsQuotaRefusal.limit_key.
			if quota && field != 1 || !quota && field != 8 {
				return false
			}
			var value []byte
			value, n = protowire.ConsumeBytes(data)
			if n < 0 || !quota && !evsMigrationRefusalFields(value, true) {
				return false
			}
		default:
			return false
		}
		data = data[n:]
	}
	return true
}

// Limits the number and shape of the compact wire rows before the protobuf decoder allocates them.
func checkMigrationRefsWire(data []byte, limit int) error {
	var seen uint8
	for len(data) != 0 {
		number, wireType, tag := protowire.ConsumeTag(data)
		if tag < 0 || (number == 3 && wireType != protowire.BytesType) || (number != 3 && wireType != protowire.VarintType) {
			return fmt.Errorf("%w: malformed migration ref page", ErrEvsReplyInvalid)
		}
		data = data[tag:]
		if number != 3 { // EvsRefsReply.refs is the only nested message.
			// Only format and all accompany the rows. Reject repeated or overflowing scalar fields
			// before decoding can discard a conflicting value.
			value, size := protowire.ConsumeVarint(data)
			if size < 0 || (number != 1 && number != 4) || seen&(1<<number) != 0 ||
				number == 1 && value > EvsRepoFormat2 || number == 4 && value > 1 {
				return fmt.Errorf("%w: malformed migration ref page", ErrEvsReplyInvalid)
			}
			seen |= 1 << number
			data = data[size:]
			continue
		}
		limit--
		row, read := protowire.ConsumeBytes(data)
		// One ID, version and chain require at most 63 wire bytes, including field tags and lengths.
		if limit < 0 || read < 0 || 63 < len(row) {
			return fmt.Errorf("%w: a migration ref page exceeds its row limit", ErrEvsReplyInvalid)
		}
		data = data[read:]
		var fields uint8
		for len(row) != 0 {
			field, wireType, tag := protowire.ConsumeTag(row)
			if tag < 0 || (field == 2 && wireType != protowire.VarintType) ||
				((field == 1 || field == 3) && wireType != protowire.BytesType) || 3 < field || fields&(1<<field) != 0 {
				return fmt.Errorf("%w: malformed migration ref row", ErrEvsReplyInvalid)
			}
			fields |= 1 << field
			size := protowire.ConsumeFieldValue(field, wireType, row[tag:])
			if size < 0 {
				return fmt.Errorf("%w: malformed migration ref row", ErrEvsReplyInvalid)
			}
			row = row[tag+size:]
		}
	}
	return nil
}

// Seals an ordered capture of the listing that a round copies.
func (self *EvsMirror) captureMigrationRefs(ctx context.Context) error {
	return self.captureMigrationRefsAs(ctx, evsMigrationListedRefs)
}

// Seals an ordered capture of the listing under name. A ref already copied cannot vanish or regress on the next round.
func (self *EvsMirror) captureMigrationRefsAs(ctx context.Context, name string) error {
	store := self.store.store
	localCount, err := self.countMigrationRefs(ctx)
	if err != nil {
		return err
	}
	previous, err := store.Open(evsMigrationCopiedRefs)
	if err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
		return err
	}
	var held EvsMirrorRef
	var more bool
	if previous != nil {
		defer previous.Close()
		if held, more, err = readEvsMigrationRef(previous); err != nil {
			return err
		}
	}
	writer, err := store.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	matched := 0
	err = self.visitMigrationRefs(ctx, func(ref EvsMirrorRef) error {
		// Source IDs are strictly increasing. Each successful point read accounts for exactly one local
		// file, even if a crash after RaiseRef left the last published inventory one round behind.
		if localCount != 0 {
			local, ok, err := self.store.Ref(ref.RefId)
			if err != nil {
				return err
			}
			if ok {
				if ref.Version < local.Version || ref.Version == local.Version && ref.Chain != local.Chain {
					return fmt.Errorf("%w: source ref %s differs from the copied prefix", ErrEvsMirrorHeadLower, ref.RefId)
				}
				matched++
			}
		}
		if more && held.RefId.Cmp(ref.RefId) <= 0 {
			if held.RefId != ref.RefId || ref.Version < held.Version || (ref.Version == held.Version && ref.Chain != held.Chain) {
				return fmt.Errorf("%w: source ref %s differs from the verified inventory", ErrEvsMirrorHeadLower, held.RefId)
			}
			var err error
			if held, more, err = readEvsMigrationRef(previous); err != nil {
				return err
			}
		}
		var row [evsMigrationRefRowSize]byte
		copy(row[:len(Id{})], ref.RefId[:])
		binary.BigEndian.PutUint64(row[len(Id{}):], ref.Version)
		copy(row[len(Id{})+8:], ref.Chain[:])
		_, err := writer.Write(row[:])
		return err
	})
	if err != nil {
		return err
	}
	if more {
		return fmt.Errorf("%w: the source omitted verified ref %s", ErrEvsMirrorHeadLower, held.RefId)
	}
	if matched != localCount {
		return fmt.Errorf("%w: source accounted for %d of %d mirrored refs", ErrEvsMirrorHeadLower, matched, localCount)
	}
	return writer.Commit()
}

// Reads one fixed-width sealed row or reaches the exact end of the inventory.
func readEvsMigrationRef(reader io.Reader) (EvsMirrorRef, bool, error) {
	var row [evsMigrationRefRowSize]byte
	if _, err := io.ReadFull(reader, row[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return EvsMirrorRef{}, false, nil
		}
		return EvsMirrorRef{}, false, err
	}
	ref := EvsMirrorRef{
		RefId: Id(row[:len(Id{})]), Version: binary.BigEndian.Uint64(row[len(Id{}):]), Chain: [sha256.Size]byte(row[len(Id{})+8:]),
	}
	if ref.Version == 0 {
		return EvsMirrorRef{}, false, fmt.Errorf("%w: a migration inventory row without committed history", ErrSidecarStoreFailed)
	}
	return ref, true, nil
}

// Walks the sealed refs in ref ID order. The file is published only when the entire listing or copy finishes.
func (self *EvsMirrorStore) visitMigrationRefInventory(ctx context.Context, name string, visit func(EvsMirrorRef) error) error {
	reader, err := self.store.Open(name)
	if err != nil {
		return err
	}
	defer reader.Close()
	var previous EvsMirrorRef
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		ref, ok, err := readEvsMigrationRef(reader)
		if !ok || err != nil {
			return err
		}
		if previous.Version != 0 && ref.RefId.Cmp(previous.RefId) <= 0 {
			return fmt.Errorf("%w: a migration inventory out of order", ErrSidecarStoreFailed)
		}
		if err := visit(ref); err != nil {
			return err
		}
		previous = ref
	}
}

// Visits the erasure ref before the other refs so earlier ERASEs govern slot copies and replay.
func (self *EvsMirrorStore) visitMigrationRefsErasureFirst(ctx context.Context, name string, visit func(EvsMirrorRef) error) error {
	erasureId := EvsErasureRefId(self.repoId)
	var erasure EvsMirrorRef
	if err := self.visitMigrationRefInventory(ctx, name, func(ref EvsMirrorRef) error {
		if ref.RefId == erasureId {
			erasure = ref
		}
		return nil
	}); err != nil {
		return err
	}
	if erasure.Version != 0 {
		if err := visit(erasure); err != nil {
			return err
		}
	}
	return self.visitMigrationRefInventory(ctx, name, func(ref EvsMirrorRef) error {
		if ref.RefId == erasureId {
			return nil
		}
		return visit(ref)
	})
}

// Publishes exactly the listing whose complete histories the mirror just copied.
func (self *EvsMirrorStore) publishMigrationRefInventory() error {
	reader, err := self.store.Open(evsMigrationListedRefs)
	if err != nil {
		return err
	}
	defer reader.Close()
	writer, err := self.store.Create(evsMigrationCopiedRefs)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := io.Copy(writer, reader); err != nil {
		return err
	}
	return writer.Commit()
}
