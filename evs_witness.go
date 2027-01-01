// HeadCheck's ref source (§6.4, §11.8's witness row; owner decision 129, D-TRUST-10): the ref pins an EvsClient holds,
// which §6.4's reconcile engine compares with an admitted peer's, and the forward read that settles a difference.
//
// RefHeads answers from memory, never blocking: the pins of repos the peer reads in this device's newest verified
// state, in a stable order, at most 16 a call, rotating so every pin is compared in turn (HeadCheckMaxListCount).
// CatchUpRef is the act: it reads the ref's statements from this device's pin up to the peer's (GET .../log), checks
// each as a head read does and recomputes C forward (§11.9), and pins the peer's head only if C reaches it. A chain
// that does not extend this pin, or misses the peer's C at its version, is a fork, alarmed and refused; a store that
// did not serve proves nothing. No head is read here, so where a merge moved the ref's history into the store, the walk
// itself asks for the EvsMoved it is judged by (storage_migrate_boundary.go's asked row).
//
// On every leg. Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// RefHeads' place in its rotation, per peer.
type evsWitnessCursors struct {
	peerIdOffsets map[Id]int
}

var _ HeadCheckRefSource = (*EvsClient)(nil)

// The ref pins this device holds for repos the peer reads, at most HeadCheckMaxListCount, rotating. Memory only:
// before the pins have loaded, or with no verified config state, none.
func (self *EvsClient) RefHeads(peerSidecarId Id) []*protocol.RefHead {
	pins := self.pins.loadedPins()
	if len(pins) == 0 || self.args.Config == nil {
		return nil
	}
	state := self.args.Config()
	if state == nil {
		return nil
	}
	readable := map[Id]bool{}
	shared := []*EvsPin{}
	for _, pin := range pins {
		reads, ok := readable[pin.RepoId]
		if !ok {
			reads = slices.Contains(state.RepoReaders(pin.RepoId), peerSidecarId)
			readable[pin.RepoId] = reads
		}
		if reads {
			shared = append(shared, pin)
		}
	}
	if len(shared) == 0 {
		return nil
	}
	offset := func() int {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.witnessCursors.peerIdOffsets == nil {
			self.witnessCursors.peerIdOffsets = map[Id]int{}
		}
		offset := self.witnessCursors.peerIdOffsets[peerSidecarId] % len(shared)
		self.witnessCursors.peerIdOffsets[peerSidecarId] = offset + min(len(shared), HeadCheckMaxListCount)
		return offset
	}()
	heads := []*protocol.RefHead{}
	for i := 0; i < min(len(shared), HeadCheckMaxListCount); i += 1 {
		pin := shared[(offset+i)%len(shared)]
		heads = append(heads, &protocol.RefHead{
			RepoId:  pin.RepoId.Bytes(),
			RefId:   pin.RefId.Bytes(),
			Version: pin.Version,
			Chain:   pin.Chain[:],
		})
	}
	return heads
}

// This device's pin for one ref, with its repo's group, false when it holds none. Memory only.
func (self *EvsClient) RefHead(repoId Id, refId Id) (HeadCheckRef, bool) {
	for _, pin := range self.pins.loadedPins() {
		if pin.RepoId == repoId && pin.RefId == refId {
			return HeadCheckRef{
				Head:    &protocol.RefHead{RepoId: repoId.Bytes(), RefId: refId.Bytes(), Version: pin.Version, Chain: pin.Chain[:]},
				GroupId: pin.GroupId,
			}, true
		}
	}
	return HeadCheckRef{}, false
}

// Reads the ref's statements from this device's pin up to through, checking each and recomputing C, and pins
// through's head once C reaches it (§11.9). Forked when the chain does not reach through's C, or through is below the
// pin with another chain at the pin's version; Unserved when evs did not serve the statements.
func (self *EvsClient) CatchUpRef(ctx context.Context, through *protocol.RefHead) (HeadCheckCatchUp, error) {
	repoId, err := IdFromBytes(through.GetRepoId())
	if err != nil {
		return HeadCheckCatchUpUnserved, fmt.Errorf("%w: a ref head's repo", ErrEvsReplyInvalid)
	}
	refId, err := IdFromBytes(through.GetRefId())
	if err != nil {
		return HeadCheckCatchUpUnserved, fmt.Errorf("%w: a ref head's ref", ErrEvsReplyInvalid)
	}
	throughChain, err := EvsChainFromBytes(through.GetChain())
	if err != nil {
		return HeadCheckCatchUpUnserved, err
	}
	pin, ok, err := self.pins.Pin(repoId, refId)
	if err != nil {
		return HeadCheckCatchUpUnserved, err
	}
	fromVersion := uint64(0)
	fromChain := EvsChainStart(repoId, refId)
	if ok {
		fromVersion, fromChain = pin.Version, pin.Chain
	}
	switch {
	case through.GetVersion() == fromVersion && ok:
		if throughChain != fromChain {
			self.verifier.alarmFork(repoId, refId, pin, through.GetVersion(), throughChain)
			return HeadCheckCatchUpForked, ErrEvsHeadForked
		}
		return HeadCheckCaughtUp, nil
	case through.GetVersion() < fromVersion:
		// the peer is behind: its version is below this pin, which this device holds no chain for
		return HeadCheckCatchUpUnserved, nil
	}
	walked, err := self.verifier.walkRange(ctx, repoId, refId, fromVersion, fromChain, through.GetVersion())
	if err != nil {
		if errors.Is(err, ErrEvsChainBroken) || errors.Is(err, ErrEvsStatementRefused) {
			return HeadCheckCatchUpForked, err
		}
		return HeadCheckCatchUpUnserved, err
	}
	reached := fromChain
	if 0 < len(walked) {
		reached = walked[len(walked)-1].Chain
	}
	if reached != throughChain {
		held := pin
		if held == nil {
			held = &EvsPin{RepoId: repoId, RefId: refId, Chain: fromChain}
		}
		self.verifier.alarmFork(repoId, refId, held, through.GetVersion(), throughChain)
		return HeadCheckCatchUpForked, ErrEvsHeadForked
	}
	raised := &EvsPin{RepoId: repoId, RefId: refId, Version: through.GetVersion(), Chain: [sha256.Size]byte(reached), PinnedAt: self.clock.Now()}
	head := &EvsVerifiedHead{
		RepoId: repoId, RefId: refId, Version: raised.Version, Chain: raised.Chain, FromVersion: fromVersion, Statements: walked,
	}
	if mode := head.signedMode(); mode != nil {
		raised.RefMode = mode.mode
	}
	if evsCacheDestroyed != nil {
		evsCacheDestroyed(self, head)
	}
	if err := self.pins.Raise(raised); err != nil {
		return HeadCheckCatchUpUnserved, err
	}
	// the statements walked pass the pin: the ref's subscriptions raise their changes (evs_subscribe.go's marks row)
	self.subscriber.notePinned(head)
	return HeadCheckCaughtUp, nil
}

// The ref's statements from version since through version through, paging GET .../log.
func (self *EvsClient) readLog(ctx context.Context, repoId Id, refId Id, since uint64, through uint64) ([]*protocol.EvsReadStatement, error) {
	return self.readLogWithin(ctx, repoId, refId, since, through, 0)
}

// Reads a log range. With a reply byte limit, it also asks the service to send only versions in the range.
func (self *EvsClient) readLogWithin(ctx context.Context, repoId Id, refId Id, since uint64, through uint64, replyByteLimit int64) ([]*protocol.EvsReadStatement, error) {
	statements := []*protocol.EvsReadStatement{}
	bounded := 0 < replyByteLimit
	for since <= through {
		reply := &protocol.EvsLogReply{}
		path := "/evs/v1/repos/" + evsUrlId(repoId) + "/log?ref=" + evsUrlId(refId) + "&since=" + strconv.FormatUint(since, 10)
		remaining := through - since + 1
		if bounded {
			if replyByteLimit == 0 {
				return nil, fmt.Errorf("%w: the log range exhausted its reply byte limit", ErrEvsReplyInvalid)
			}
			path += "&limit=" + strconv.FormatUint(remaining, 10)
		}
		call := &evsCall{
			route:  "GET /evs/v1/repos/{repo_id}/log",
			method: http.MethodGet,
			path:   path,
			repoId: repoId,
			role:   evsScopeRead,
			retry:  true,
		}
		readByteCount, err := self.readLogPage(ctx, call, reply, remaining, replyByteLimit)
		if err != nil {
			return nil, err
		}
		replyByteLimit -= readByteCount
		page := reply.GetStatements()
		for index, statement := range page {
			if bounded && statement.GetVersion() != since+uint64(index) {
				return nil, fmt.Errorf("%w: a log page with nonconsecutive versions", ErrEvsChainBroken)
			}
			if through < statement.GetVersion() {
				return statements, nil
			}
			statements = append(statements, statement)
		}
		if len(page) == 0 {
			return statements, nil
		}
		next := reply.GetNextVersion()
		last := page[len(page)-1].GetVersion()
		if bounded && next != 0 && next != last+1 {
			return nil, fmt.Errorf("%w: a log cursor that skips or repeats a version", ErrEvsChainBroken)
		}
		if next == 0 {
			if through <= last {
				return statements, nil
			}
			// The log may stop at its cached head before the newer head we
			// are verifying. Asking for the next version requires EVS to
			// read at least that far or explicitly return an empty page.
			next = last + 1
		}
		if next <= since {
			return nil, fmt.Errorf("%w: a log page that does not move forward", ErrEvsReplyInvalid)
		}
		since = next
	}
	return statements, nil
}

// A bounded page limits both its wire bytes and the number of statement objects the decoder can allocate.
func (self *EvsClient) readLogPage(ctx context.Context, call *evsCall, reply *protocol.EvsLogReply, remaining uint64, replyByteLimit int64) (int64, error) {
	if replyByteLimit == 0 {
		return 0, self.http.callMessage(ctx, call, reply)
	}
	body, err := self.http.do(ctx, call, min(replyByteLimit, self.settings.ReplyMaxByteCount))
	if err != nil {
		return 0, err
	}
	for fields := body; len(fields) != 0; {
		number, _, byteCount := protowire.ConsumeField(fields)
		if byteCount < 0 {
			return 0, fmt.Errorf("%w: malformed log page", ErrEvsReplyInvalid)
		}
		if number == 1 { // EvsLogReply.statements.
			if remaining == 0 {
				return 0, fmt.Errorf("%w: too many statements in a log page", ErrEvsReplyInvalid)
			}
			remaining--
		}
		fields = fields[byteCount:]
	}
	if err := proto.Unmarshal(body, reply); err != nil {
		return 0, fmt.Errorf("%w: malformed log page", ErrEvsReplyInvalid)
	}
	return int64(len(body)), nil
}
