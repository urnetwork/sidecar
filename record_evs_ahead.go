//go:build !ios_extension

// A stream whose head this device can't judge yet (record_evs.go's Streams and its reader's read in parts).
//
// A statement counts by the config state at its pin, so a stream stops at the first push pinned past what this device's
// log has reached. A read waits for the log, as every reader does (EvsVerifier.awaitPin). Where the log does not get
// there, one push would hold back the whole vault: a phone that was away for a month reads the newer config only once
// another device of its person brings it the key, and until then it would open none of the chats it holds.
//
//	part     the history from its first statement through the last one before that push, each statement verified as any
//	         walk's. The rest is chained as evs served it, from there through the version pinned to the head, so a part
//	         lies on the history its head ends. It is a page (evs_pin_walk.go): it raises the pin to its end where that
//	         stands above it, and below the pin nothing. A history that doesn't chain gives none
//	told     Streams answers the part's version, 0 where nothing of the stream is judged yet, and Ahead. RecordReader
//	         reads that far, and its log then isn't whole, so whatever needs the whole log waits. ReadStream, a merge
//	         stream's read and a writer's own recovery have no way to say so, and refuse as before
//	once     one look waits once: the streams after the first that is ahead are judged by the state as it stands. The
//	         reads that follow at the same head and state take the part the look made, and no wait of their own
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/sha256"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// The history of head, a fresh head held to the pin its read asked at, through the last statement before the first one
// pinned past this device's config state (the file header's part row).
func (self *EvsVerifier) walkJudged(ctx context.Context, head *EvsVerifiedHead) (*EvsVerifiedHead, error) {
	state, err := self.config()
	if err != nil {
		return nil, err
	}
	statements, err := self.client.readLog(ctx, head.RepoId, head.RefId, 1, head.Version)
	if err != nil {
		return nil, err
	}
	through, throughChain, err := evsJudgedThrough(head, statements, state.Pin().GetVersion(), self.client.MovedBoundary(head.RepoId, head.RefId))
	if err != nil {
		return nil, err
	}
	start := EvsChainStart(head.RepoId, head.RefId)
	walked, err := self.walk(ctx, head.RepoId, head.RefId, 0, start, statements[:through], through)
	if err != nil {
		return nil, err
	}
	return &EvsVerifiedHead{
		RepoId: head.RepoId, RefId: head.RefId, Head: head.Head, Version: through, Chain: throughChain,
		Statements: walked, ask: head.ask, fromChain: start, page: through < head.Version,
	}, nil
}

// The version the first of statements pinned past configVersion follows, and C there: head's own where none is. A moved
// statement is judged by its EvsMoved, not at its pin. The statements must be head's whole history and pass the pin it
// was asked at.
func evsJudgedThrough(head *EvsVerifiedHead, statements []*protocol.EvsReadStatement, configVersion uint64, boundary *EvsMovedBoundary) (uint64, [sha256.Size]byte, error) {
	broken := func(what string) (uint64, [sha256.Size]byte, error) {
		return 0, [sha256.Size]byte{}, fmt.Errorf("%w: %s", ErrEvsChainBroken, what)
	}
	if uint64(len(statements)) != head.Version {
		return broken("the log stops short of the head")
	}
	chain := EvsChainStart(head.RepoId, head.RefId)
	through, throughChain, ahead := uint64(0), chain, false
	for i, read := range statements {
		version := uint64(i) + 1
		if read.GetVersion() != version {
			return broken("the log skips a version")
		}
		statement, err := ParseEvsStatementFormat2(read.GetStatement())
		if err != nil {
			return 0, [sha256.Size]byte{}, err
		}
		pushId, err := IdFromBytes(statement.Push.GetPushId())
		if err != nil {
			return broken("a statement with no push id")
		}
		chain = EvsChainNext(chain, pushId, statement.Sha256)
		if pin := head.ask.pin; pin != nil && pin.Version == version && pin.Chain != chain {
			return broken("the log doesn't pass the pin")
		}
		moved := boundary != nil && version <= boundary.Version
		ahead = ahead || !moved && configVersion < statement.Push.GetAuth().GetVersion()
		if !ahead {
			through, throughChain = version, chain
		}
	}
	if chain != head.Chain {
		return broken("the statements do not chain to the head")
	}
	return through, throughChain, nil
}

// streamHead where the walk to head met a push pinned past this device's config state: the stream's part, pinned, and
// the walk that reached it, both kept for the reads that follow at head and state.
func (self *RecordEvsStreams) judgedStreamHead(ctx context.Context, key recordStreamKey, head *EvsVerifiedHead, state recordStreamWalkState) (*EvsVerifiedHead, *recordStreamWalk, error) {
	part, err := self.client.verifier.walkJudged(ctx, head)
	if err != nil {
		return nil, nil, recordEvsRefusal(err)
	}
	walk := newRecordStreamWalk(part, nil, state.moved)
	if err := recordCheckStreamHead(part, key.writerSidecarId, walk.before.push, walk.chain()); err != nil {
		return nil, nil, err
	}
	if part.Version != 0 {
		if err := self.client.verifier.Pin(part); err != nil {
			return nil, nil, err
		}
		self.keepStreamWalk(key, walk)
	}
	if part.page {
		self.keepFoundWalk(key, &recordStreamFoundWalk{version: head.Version, chain: head.Chain, state: state, statements: part.Statements, part: part, partWalk: walk})
	}
	return part, walk, nil
}

// The part kept of the stream key names, where it was made at head and state; nil otherwise. Any number of reads take it.
func (self *RecordEvsStreams) foundPart(key recordStreamKey, head *EvsVerifiedHead, state recordStreamWalkState) (*EvsVerifiedHead, *recordStreamWalk) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	found := self.streamKeyFoundWalks[key]
	if found == nil || found.part == nil || found.version != head.Version || found.chain != head.Chain || !found.state.same(state) {
		return nil, nil
	}
	return found.part, found.partWalk
}

// What a read that must have the whole stream answers for a part of it.
func recordStreamPartRefused(head *EvsVerifiedHead) error {
	return fmt.Errorf("%w: a push after version %d", ErrConfigPinAhead, head.Version)
}
