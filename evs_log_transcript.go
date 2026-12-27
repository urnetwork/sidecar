// Private GET .../log transcripts on all legs. A catch-up can discover a gap at its last statement, and a
// config reader must place the log on the pinned chain before judging any writer. Keep the exact bytes in a
// sealed Blob between those passes. No reader shares this scratch with another request or a later process.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/urnetwork/sidecar/protocol"
)

// A head has its own window to continue a cached page. A range asks for the next version.
// Config additionally requires strict order before its first chain placement.
type evsLogReadMode int

const (
	evsLogRange evsLogReadMode = iota
	evsLogHead
	evsLogConfig
)

// One transcript's scratch store. Removal is idempotent. Retry once per chunk, including when
// BlobWriter.Abort drops a partial write without returning a cleanup error.
type evsLogScratchStore struct {
	SidecarStore
	removeFailed bool
}

// The owner closes the blob after its last reader. Abort and close never run concurrently.
func (self *evsLogScratchStore) Remove(name string) error {
	if err := self.SidecarStore.Remove(name); err != nil {
		if err := self.SidecarStore.Remove(name); err != nil {
			self.removeFailed = true
			return err
		}
	}
	return nil
}

// Report cleanup trouble separately from the verified result. A removal cannot undo a durable
// pin. The network's normal startup sweep also covers abandoned sealed scratch chunks.
func (self *EvsClient) closeLogTranscript(blob *Blob) {
	if err := blob.Close(); err != nil {
		self.log.Warningf("[evs]could not remove all sealed log scratch chunks")
	}
}

// One write pass in the client's sealed store. Flush only complete ranges. The caller closes a
// returned blob after its last pass. An abort reports any removal failure once for the entire range.
func (self *EvsClient) spoolLog(ctx context.Context, repoId Id, refId Id, since uint64, limits evsLogPageLimits, mode evsLogReadMode) (*Blob, bool, error) {
	scratch := &evsLogScratchStore{SidecarStore: blobStoreOf(self.args.Store)}
	writer := NewBlobWriter(scratch, NewBlobBudget(0))
	defer func() {
		writer.Abort()
		if scratch.removeFailed {
			self.log.Warningf("[evs]could not remove all partial log scratch chunks")
		}
	}()
	write := func(statement *protocol.EvsReadStatement) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		data := statement.GetStatement()
		if len(data) == 0 || DefaultEvsFormatSettings().StatementMaxByteCount < len(data) {
			return ErrEvsReplyInvalid
		}
		var header [12]byte
		binary.BigEndian.PutUint64(header[:8], statement.GetVersion())
		binary.BigEndian.PutUint32(header[8:], uint32(len(data)))
		if _, err := writer.Write(header[:]); err != nil {
			return err
		}
		_, err := writer.Write(data)
		return err
	}
	gap, err := self.visitLogPages(ctx, repoId, refId, since, limits, mode, write)
	if err != nil || gap {
		return nil, gap, err
	}
	blob, err := writer.Blob()
	return blob, false, err
}

// Fetch a range without deciding its signatures until the whole range fits. A full-result head
// keeps its received wire slices. Private readers write the same rows to sealed scratch.
func (self *EvsClient) visitLogPages(ctx context.Context, repoId Id, refId Id, since uint64, limits evsLogPageLimits, mode evsLogReadMode, visit func(*protocol.EvsReadStatement) error) (bool, error) {
	expected := since
	for since <= limits.through {
		if limits.remaining != nil && *limits.remaining <= 0 {
			return true, nil
		}
		reply, gap, err := self.http.logPage(ctx, repoId, refId, since, limits)
		if err != nil || gap {
			return gap, err
		}
		page := reply.GetStatements()
		if len(page) == 0 {
			break
		}
		for _, statement := range page {
			if mode == evsLogConfig && statement.GetVersion() != expected {
				return false, fmt.Errorf("%w: the log holds version %d where %d was due", ErrEvsChainBroken, statement.GetVersion(), expected)
			}
			if err := visit(statement); err != nil {
				return false, err
			}
			expected++
		}
		next := reply.GetNextVersion()
		if next == 0 {
			end := page[len(page)-1].GetVersion()
			if mode == evsLogHead || limits.through <= end {
				break
			}
			next = end + 1
		}
		if next <= since {
			return false, fmt.Errorf("%w: a log page that does not move forward", ErrEvsReplyInvalid)
		}
		since = next
	}
	return false, nil
}

// One sequential pass over the wire slices of a complete head or a private sealed transcript.
// Each version still reaches the verifier explicitly, including duplicates and out-of-order rows.
type evsLogCursor struct {
	held   []*protocol.EvsReadStatement
	reader *BlobReader
	left   int64
}

// A public head already owes the caller every received statement. Preserve the original slices.
func (self *evsLogCursor) keep(statement *protocol.EvsReadStatement) error {
	self.held = append(self.held, statement)
	return nil
}

// Starts at the first statement. Close the reader at the end of the pass, including early returns.
func newEvsLogCursor(blob *Blob) *evsLogCursor {
	return &evsLogCursor{reader: blob.Reader(), left: blob.Size()}
}

// Returns a nil statement only at a clean end. Check both framing bounds before allocating.
func (self *evsLogCursor) next(ctx context.Context) (*protocol.EvsReadStatement, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if 0 < len(self.held) {
		read := self.held[0]
		self.held[0] = nil
		self.held = self.held[1:]
		return read, nil
	}
	if self.left == 0 {
		return nil, nil
	}
	var header [12]byte
	if _, err := io.ReadFull(self.reader, header[:]); err != nil {
		return nil, fmt.Errorf("%w: a statement header: %w", ErrSidecarStoreFailed, err)
	}
	self.left -= int64(len(header))
	size := int64(binary.BigEndian.Uint32(header[8:]))
	if size == 0 || self.left < size || int64(DefaultEvsFormatSettings().StatementMaxByteCount) < size {
		return nil, fmt.Errorf("%w: a statement length", ErrSidecarStoreFailed)
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(self.reader, data); err != nil {
		return nil, fmt.Errorf("%w: a statement: %w", ErrSidecarStoreFailed, err)
	}
	self.left -= size
	return &protocol.EvsReadStatement{Version: binary.BigEndian.Uint64(header[:8]), Statement: data}, nil
}

// The per-version evidence that remains after a config pin. No parsed push or signature is held
// during payload replay except for the batch currently being opened and any subscriber's changes.
type evsLogPlacement struct {
	version uint64
	digest  [sha256.Size]byte
	chain   [sha256.Size]byte
}

// Capture just the version and both digests, independently of any subscriber still holding the push.
func evsLogPlacementOf(placed *EvsVerifiedStatement) evsLogPlacement {
	return evsLogPlacement{version: placed.Version, digest: placed.Statement.Sha256, chain: placed.Chain}
}

// Read back the exact statement placed on the chain in the first config pass.
func (self *evsLogCursor) restore(ctx context.Context, placed evsLogPlacement) (*EvsVerifiedStatement, error) {
	read, err := self.next(ctx)
	if err != nil {
		return nil, err
	}
	if read == nil || read.GetVersion() != placed.version || sha256.Sum256(read.GetStatement()) != placed.digest {
		return nil, fmt.Errorf("%w: the statement at version %d changed", ErrSidecarStoreFailed, placed.version)
	}
	full, err := ParseEvsStatement(read.GetStatement())
	if err != nil {
		return nil, fmt.Errorf("%w: reading back version %d: %w", ErrSidecarStoreFailed, placed.version, err)
	}
	return &EvsVerifiedStatement{Version: placed.version, Chain: placed.chain, Statement: full}, nil
}

// Keep both signed forms for public results. A private file read needs exact bytes for DROP
// proofs, alarms and holder caching. A pin or delivery needs only the checked push and changes.
type evsWalkRetention int

const (
	evsKeepEnvelopes evsWalkRetention = iota
	evsKeepWire
	evsKeepChanges
)

// This parse belongs to this walk. The signed bytes from the caller's own window stay untouched.
func (self evsWalkRetention) apply(statement *EvsStatement, version uint64, wireVersion uint64) {
	switch self {
	case evsKeepWire:
		statement.Signed = nil
		if wireVersion != 0 && wireVersion != version {
			statement.Bytes = nil
		}
	case evsKeepChanges:
		statement.Signed, statement.Bytes = nil, nil
	}
}

// Input to the common walk. The zero value retains the complete verified statement.
type evsWalkInput struct {
	memory      []*protocol.EvsReadStatement
	fromVersion uint64
	cursor      *evsLogCursor
	ctx         context.Context
	retain      evsWalkRetention
	// A private single-version reply needs wire bytes only for this commit. Zero keeps every one.
	wireVersion uint64
	// When checking previously placed config statements, stop at their end and confirm each digest.
	placed []*EvsVerifiedStatement
	// what the reader's own walk of the statements before fromVersion left, nil for a walk that knows none of them
	before *evsWalkBefore
	// the caller asks whether the log goes on from its chain, so a history that does not is an answer and no alarm; a
	// statement that fails its own checks still is one
	asks bool
	err  error
}

// Feeds the shared verifier in order. A store error stays a store error, never a signature refusal.
func (self *evsWalkInput) each(yield func(int, *protocol.EvsReadStatement) bool) {
	if self.cursor == nil {
		for i, read := range self.memory {
			if !yield(i, read) {
				return
			}
		}
		return
	}
	for index := 0; self.placed == nil || index < len(self.placed); index++ {
		read, err := self.cursor.next(self.ctx)
		if err != nil {
			self.err = err
			return
		}
		if self.placed != nil {
			expected := self.placed[index]
			if read == nil || read.GetVersion() != expected.Version || sha256.Sum256(read.GetStatement()) != expected.Statement.Sha256 {
				self.err = fmt.Errorf("%w: the statement at version %d changed", ErrSidecarStoreFailed, expected.Version)
				return
			}
		}
		if read == nil {
			// Continue only with the window past the last page, as the head reader does.
			last := self.fromVersion + uint64(index)
			for i, statement := range self.memory {
				if last < statement.GetVersion() {
					if !yield(index+i, statement) {
						return
					}
					last = statement.GetVersion()
				}
			}
			return
		}
		if !yield(index, read) {
			return
		}
	}
}
