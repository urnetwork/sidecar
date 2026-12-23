//go:build !ios_extension

// A direct writer needs the fresh signed head, each surviving entry and the highest path counter.
// It can stream both passes of the historical replay. The first checks every payload and learns later
// BASE removals. The second opens surviving files in their original version and change order. Neither
// pass holds the transcript in memory. The ordinary pin trail and the directory replay still apply.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/urnetwork/sidecar/protocol"
)

// One private, sealed scratch transcript. No other reader or restart consumes it.
type recordWriterHistory struct {
	replay       *recordStreamReplay
	statements   *Blob
	movedThrough uint64
	changes      *BlobWriter
	saved        *Blob
	reader       *evsSpooledChanges
}

// Release both transcripts, including a change spill interrupted before its final chunk.
func (self *recordWriterHistory) close() {
	if self.statements != nil {
		self.statements.Close()
	}
	if self.reader != nil {
		self.reader.close()
	}
	if self.saved != nil {
		self.saved.Close()
	}
	if self.changes != nil {
		self.changes.Abort()
	}
}

// Carry the preceding push and every possible FILE base across page boundaries. Verifying each page as an
// independent walk would miss a change of owner, a falling fence, or a dishonest base in the preceding page.
func (self *recordWriterHistory) verify(ctx context.Context, streams *RecordEvsStreams, head *EvsVerifiedHead, writerId Id) (*recordStreamWalk, error) {
	client := streams.client
	verifier := client.verifier
	boundary := client.MovedBoundary(head.RepoId, head.RefId)
	if boundary != nil {
		self.movedThrough = boundary.Version
	}
	if self.replay == nil || head.Version < self.replay.through {
		self.replay = newRecordStreamReplay(head.RepoId, head.RefId)
	}
	chain := EvsChainStart(head.RepoId, head.RefId)
	trail := newEvsWalkTrail(head.ask)
	trail.start(0, chain)
	lag := DefaultEvsFormatSettings().FileBaseMaxLag + 1
	bases := make([][sha256.Size]byte, lag)
	bases[0] = chain
	var version uint64
	baseOf := func(base uint64) ([sha256.Size]byte, bool) {
		return bases[base%lag], base <= version && version-base < lag
	}
	var previous *protocol.EvsPush
	pageCount, replyLimit := verifier.movedFoldPageCount(), verifier.movedFoldReplyByteCount()
	wire, err := writeBlob(streams.store, NewBlobBudget(0), func(out *BlobWriter) error {
		for version < head.Version {
			through := version + min(head.Version-version, pageCount)
			page, err := client.readLogWithin(ctx, head.RepoId, head.RefId, version+1, through, replyLimit)
			if err != nil {
				return recordEvsRefusal(err)
			}
			for _, read := range page {
				if err := ctx.Err(); err != nil {
					return err
				}
				next := version + 1
				if read.GetVersion() != next || next > through {
					return fmt.Errorf("%w: unexpected writer statement at %d", ErrEvsChainBroken, read.GetVersion())
				}
				statement, err := verifier.verifyWalked(ctx, read.GetStatement(), head.RepoId, head.RefId, next, boundary)
				if err != nil {
					if !errors.Is(err, ErrEvsFormatUnsupported) && !errors.Is(err, ErrEvsNoConfig) &&
						!errors.Is(err, ErrGkmAuthAhead) && !errors.Is(err, ErrGkmAuthNotRetained) {
						client.alarm(head.RepoId, head.RefId, SidecarEvsAlarmTamper, "", evsSignerOf(read.GetStatement()))
					}
					return recordEvsRefusal(err)
				}
				pushId, _ := IdFromBytes(statement.Push.GetPushId())
				candidate := EvsChainNext(chain, pushId, statement.Sha256)
				verified := &EvsVerifiedStatement{Version: next, Statement: statement, Chain: candidate}
				if err := evsMovedChainCheck(boundary, next, candidate); err != nil {
					client.alarm(head.RepoId, head.RefId, SidecarEvsAlarmTamper, "", nil)
					return err
				}
				if err := evsCheckWalkStep(previous, verified, boundary != nil && version <= boundary.Version, baseOf); err != nil {
					client.alarm(head.RepoId, head.RefId, SidecarEvsAlarmVersionRule, "", nil)
					return err
				}
				if _, err := out.Write(binary.BigEndian.AppendUint32(nil, uint32(len(statement.Bytes)))); err != nil {
					return err
				}
				if _, err := out.Write(statement.Bytes); err != nil {
					return err
				}
				if self.replay.through == next && self.replay.chain != candidate {
					self.replay = newRecordStreamReplay(head.RepoId, head.RefId)
				}
				trail.add([]*EvsVerifiedStatement{verified})
				version, chain, previous = next, candidate, statement.Push
				bases[version%lag] = chain
			}
			if version != through {
				return fmt.Errorf("%w: writer history stops at %d before %d", ErrEvsChainBroken, version, through)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	self.statements = wire
	if boundary != nil && version != 0 && version < boundary.Version {
		if err := verifier.vouchMovedChain(ctx, boundary, version, chain); err != nil {
			return nil, recordEvsRefusal(err)
		}
	}
	if err := recordCheckStreamHead(head, writerId, previous, chain); err != nil {
		return nil, err
	}
	if _, err := client.http.endpointFor(ctx); err != nil {
		return nil, err
	}
	// Use the normal in-flight pin judgment. Only chains from the asked pin on are needed for it.
	if err := verifier.Pin(trail.head(head)); err != nil {
		return nil, err
	}
	// a later read goes on from here, the chains a push after the head may be based on with it (record_evs_walk.go)
	before := &evsWalkBefore{}
	for base := version - min(version, lag-1); base <= version; base += 1 {
		before.chains = append(before.chains, bases[base%lag])
	}
	if previous != nil {
		before.push = evsWalkPushOf(previous)
	}
	walk := &recordStreamWalk{version: version, before: before, boundary: boundary, reseeds: head.ask.reseeds}
	self.changes = NewBlobWriter(streams.store, NewBlobBudget(0))
	return walk, nil
}

// Read the exact bytes verified above. Check framing and the final chain on each pass. The moved flag
// belongs to the verified history and cannot be inferred again from a possibly changed live endpoint.
func (self *recordWriterHistory) walk(ctx context.Context, head *EvsVerifiedHead) func(func(*EvsVerifiedStatement, error) bool) {
	return func(yield func(*EvsVerifiedStatement, error) bool) {
		if self == nil {
			for _, statement := range head.Statements {
				if !yield(statement, nil) {
					return
				}
			}
			return
		}
		reader := newEvsItemReader(self.statements)
		defer reader.close()
		chain := EvsChainStart(head.RepoId, head.RefId)
		for index := range head.Version {
			if err := ctx.Err(); err != nil {
				yield(nil, err)
				return
			}
			data, ok, err := reader.next(true)
			if err != nil {
				yield(nil, err)
				return
			}
			if !ok {
				yield(nil, ErrSidecarStoreFailed)
				return
			}
			parsed, err := ParseEvsStatementFormat2(data)
			if err != nil {
				yield(nil, err)
				return
			}
			version := index + 1
			parsed.movedUnjudged = version <= self.movedThrough
			pushId, _ := IdFromBytes(parsed.Push.GetPushId())
			chain = EvsChainNext(chain, pushId, parsed.Sha256)
			if !yield(&EvsVerifiedStatement{Version: version, Statement: parsed, Chain: chain}, nil) {
				return
			}
		}
		if reader.left != 0 || chain != head.Chain {
			yield(nil, ErrSidecarStoreFailed)
		}
	}
}

// The writer only needs the checked changes. The public stream read still returns each version's slots and bodies.
func (self *recordWriterHistory) keepChanges(payload *EvsCheckedPayload) error {
	if _, err := self.changes.Write(binary.BigEndian.AppendUint32(nil, uint32(len(payload.Changes)))); err != nil {
		return err
	}
	for _, change := range payload.Changes {
		if err := writeEvsSpooledChange(self.changes, change); err != nil {
			return err
		}
	}
	return nil
}

// Seal the first pass and rewind its checked changes for the entry pass.
func (self *recordWriterHistory) openChanges() error {
	saved, err := self.changes.Blob()
	if err != nil {
		return err
	}
	self.saved = saved
	self.reader = newEvsSpooledChanges(saved)
	return nil
}

// Read the checked changes of one non-BASE version in statement order.
func (self *recordWriterHistory) nextChanges() (*EvsCheckedPayload, error) {
	var header [4]byte
	if _, err := io.ReadFull(self.reader.reader, header[:]); err != nil {
		return nil, evsChangeSpoolFailed(err)
	}
	self.reader.left -= int64(len(header))
	count := binary.BigEndian.Uint32(header[:])
	// Even an empty leaf and empty version have two length fields.
	if self.reader.left < int64(count)*8 {
		return nil, ErrSidecarStoreFailed
	}
	payload := &EvsCheckedPayload{}
	for range count {
		change, err := self.reader.next()
		if err != nil {
			return nil, err
		}
		payload.Changes = append(payload.Changes, change)
	}
	return payload, nil
}

// The last signed push must describe this writer's canonical FILE ref and agree with the fresh head.
func recordCheckStreamHead(head *EvsVerifiedHead, writerSidecarId Id, push *protocol.EvsPush, chain [sha256.Size]byte) error {
	if push != nil {
		if protocol.EvsRefKind(push.GetRefKind()) != protocol.EvsRefKind_EVS_REF_OWNED ||
			protocol.EvsRefMode(push.GetRefMode()) != protocol.EvsRefMode_EVS_REF_FILE ||
			!bytes.Equal(push.GetOwnerSidecarId(), writerSidecarId[:]) {
			return fmt.Errorf("%w: the signed ref is not the writer's record stream", ErrEvsStatementRefused)
		}
		if head.Head.GetRefKind() != protocol.EvsRefKind(push.GetRefKind()) ||
			head.Head.GetRefMode() != protocol.EvsRefMode(push.GetRefMode()) ||
			!bytes.Equal(head.Head.GetOwnerSidecarId(), push.GetOwnerSidecarId()) {
			return fmt.Errorf("%w: the record stream head disagrees with its signed owner or mode", ErrEvsReplyInvalid)
		}
	}
	if head.Chain != chain {
		return fmt.Errorf("%w: the record stream does not chain to the fresh head", ErrEvsChainBroken)
	}
	return nil
}
