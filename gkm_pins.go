// A repo's pin as the rest of a sidecar reads it (KEYS-M2-23; R8, I-16, D-PROTO-14, D-TRUST-10; DESIGN-DETAILS 6.2.6):
// the generation pin (group_id, g, C_g), which the group flows move forward and nothing moves back, compared here with
// every value another source shows.
//
//	same position   the same value, else a fork
//	higher          the lower side reads gen?since= up to it, checking the chain; a chain that does not extend its own
//	                pin, or does not reach the value shown, is a fork
//	lower           a generation this device still holds is compared by its C_g, a conflict being a fork
//	rollback        gkm serving nothing at this device's own pin, a newest generation below it, is a fork
//
// A fork raises head_alarm with both values, is reported to HeadStopState (ReportFork), and stops sealing in the
// repo here until the chain extends the pin it was seen at: EnsureWritable refuses with ErrGkmForked. Rotations and
// catch-up never stop for it (owner decision 129). Every sync, seal and peer's head meets a standing fork
// again, which stays refused and is alarmed once (§6.4's alarms row): another value, or one off a pin that moved since,
// is a fork of its own, at most GkmSettings.HeadForkAlarmCount at one pin.
//
// GkmGroupClient is §6.4's HeadCheckGenSource. Its reads answer from memory, as HeadCheck's seam asks: the pins of
// every repo held, which LoadHeads reads once and every pin's move keeps current. GenHeads names the repos both peers
// read, in group id order so the transport rotates through them, 16 a round.
//
// Beside the pins a repo keeps one more keychain record of this file's, <repo_id>/sync: the pin a fork was seen at.
//
// A reading: comparing a GenHead of another group of the repo, a re-formed one, along the GroupForm chain is
// KEYS-M2-25's; until it lands such a head is not compared.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Sealing in the repo is stopped at a forked pin, until the chain extends it (6.2.6).
var ErrGkmForked = errors.New("gkm: sealing stopped at a forked pin")

// What a pin shown from elsewhere came to against this device's.
type GkmPinStanding int

const (
	// The same position and the same value, or a lower generation this device holds with the same C_g.
	GkmPinAgrees GkmPinStanding = iota + 1
	// A lower position this device keeps nothing to compare with: the other side's to catch up.
	GkmPinBehind
	// Above this device's pin: it catches up, and the chain it reads must extend its own.
	GkmPinAhead
	// A conflict at a position this device holds: a fork, alarmed and reported.
	GkmPinForked
	// A repo or group this device holds no pin of: nothing to compare.
	GkmPinUnheld
)

const gkmSyncRecordByteCount = 1 + 1 + 8

// A repo's sync record: the generation a fork was seen at, where one was. Sealing resumes once the pin passes it.
type gkmSyncRecord struct {
	generationFork   bool
	forkedGeneration uint64
}

// version | forked | u64 forked_generation.
func (self *gkmSyncRecord) encode() []byte {
	forked := byte(0)
	if self.generationFork {
		forked = 1
	}
	return binary.BigEndian.AppendUint64([]byte{gkmRecordVersion, forked}, self.forkedGeneration)
}

// A sync record's fields, an earlier build's too (gkm_records_earlier.go).
func decodeGkmSyncRecord(encoded []byte) (*gkmSyncRecord, error) {
	if record, earlier := earlierGkmSyncRecord(encoded); earlier {
		return record, nil
	}
	if len(encoded) != gkmSyncRecordByteCount || encoded[0] != gkmRecordVersion || 1 < encoded[1] {
		return nil, fmt.Errorf("%w: a sync record", ErrGkmMalformed)
	}
	return &gkmSyncRecord{generationFork: encoded[1] == 1, forkedGeneration: binary.BigEndian.Uint64(encoded[2:])}, nil
}

// The repo's sync record, empty for none.
func (self *GkmGroupClient) syncRecord(repoId Id) (*gkmSyncRecord, error) {
	encoded, err := self.getRecord(gkmRepoRecordName(repoId, "sync"))
	if errors.Is(err, ErrGkmKeyMissing) {
		return &gkmSyncRecord{}, nil
	}
	if err != nil {
		return nil, err
	}
	return decodeGkmSyncRecord(encoded)
}

// Changes the repo's sync record by edit.
func (self *GkmGroupClient) editSyncRecord(repoId Id, edit func(record *gkmSyncRecord)) error {
	record, err := self.syncRecord(repoId)
	if err != nil {
		return err
	}
	edit(record)
	return self.args.Secrets.Put(gkmRepoRecordName(repoId, "sync"), record.encode())
}

// Whether this process holds the network's state (GkmGroupClientArgs.HoldsState).
func (self *GkmGroupClient) holdsState() bool {
	return self.args.HoldsState == nil || self.args.HoldsState()
}

// advancePins' hook, after the keychain took the new pins: memory follows, and a fork's stop ends once the chain
// has extended the pin it was seen at.
func (self *GkmGroupClient) pinsMoved(repoId Id, stored *gkmRepoPins, next *gkmRepoPins) {
	kept := *next
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.repoIdHeads[repoId] = &kept
	}()
	if next.generation <= stored.generation {
		return
	}
	record, err := self.syncRecord(repoId)
	if err != nil || !record.generationFork || next.generation <= record.forkedGeneration {
		return
	}
	if err := self.args.Secrets.Delete(gkmRepoRecordName(repoId, "sync")); err != nil && self.log.V(1).Enabled() {
		self.log.Infof("[gkm]a fork's stop was not lifted: %v", err)
	}
}

// Reads every held repo's pins into memory: what GenHeads answers from. Run once when the client starts and at each
// resync; every pin's move keeps it current between, and one that moves while this reads stays. A repo whose pins don't
// read is in the error, and memory keeps what it had of it.
func (self *GkmGroupClient) LoadHeads() error {
	repoIdPins := map[Id]*gkmRepoPins{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for repoId, head := range self.repoIdHeads {
			repoIdPins[repoId] = head
		}
	}()
	repoIds, err := self.heldRepoIds()
	if err != nil {
		return err
	}
	repoIdHeads := map[Id]*gkmRepoPins{}
	unread := map[Id]bool{}
	errs := []error{}
	for _, repoId := range repoIds {
		pins, err := self.repoPins(repoId)
		if errors.Is(err, ErrGkmKeyMissing) {
			continue
		}
		if err != nil {
			unread[repoId] = true
			errs = append(errs, fmt.Errorf("repo %s: %w", repoId, err))
			continue
		}
		repoIdHeads[repoId] = pins
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for repoId, head := range self.repoIdHeads {
		if unread[repoId] || head != repoIdPins[repoId] {
			repoIdHeads[repoId] = head
		}
	}
	self.repoIdHeads = repoIdHeads
	return errors.Join(errs...)
}

// The longest pause between two tries of loadHeadsAgain.
const gkmHeadsRetryTimeout = time.Minute

// LoadHeads after a start at which the keychain didn't read, as while it is locked: again after RecoveryRetryInterval, each
// pause twice as long as the last up to gkmHeadsRetryTimeout, until it read once. A resync comes only once an hour.
func (self *GkmGroupClient) loadHeadsAgain(ctx context.Context) {
	delay := self.settings.RecoveryRetryInterval
	for {
		if self.wait(ctx, delay) != nil {
			return
		}
		var err error
		if !self.runHintItem(ctx, func() { err = self.LoadHeads() }) || err == nil {
			return
		}
		self.logFlowError("heads", err)
		delay = min(max(2*delay, time.Second), gkmHeadsRetryTimeout)
	}
}

// A snapshot of the heads memory holds, in group id order, with the newest state.
func (self *GkmGroupClient) heads() (GkmAuthView, []Id, []*gkmRepoPins) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	repoIds := []Id{}
	for repoId := range self.repoIdHeads {
		repoIds = append(repoIds, repoId)
	}
	slices.SortFunc(repoIds, func(a Id, b Id) int {
		return cmp.Or(bytes.Compare(self.repoIdHeads[a].groupId[:], self.repoIdHeads[b].groupId[:]), bytes.Compare(a[:], b[:]))
	})
	heads := []*gkmRepoPins{}
	for _, repoId := range repoIds {
		heads = append(heads, self.repoIdHeads[repoId])
	}
	return self.state, repoIds, heads
}

// A generation pin in HeadCheck's form, nil for a repo this device holds no generation of.
func (self *gkmRepoPins) genHead() *protocol.GenHead {
	if self.generation == 0 || len(self.commitment) == 0 {
		return nil
	}
	return &protocol.GenHead{GroupId: self.groupId.Bytes(), Generation: self.generation, Commitment: bytes.Clone(self.commitment)}
}

var _ HeadCheckGenSource = (*GkmGroupClient)(nil)

// The generation pins of the repos the peer also reads, by a grant or under a live Delegation, in group id order.
// From memory.
func (self *GkmGroupClient) GenHeads(peerSidecarId Id) []*protocol.GenHead {
	state, repoIds, heads := self.heads()
	genHeads := []*protocol.GenHead{}
	if state == nil {
		return genHeads
	}
	now := self.clock.Now()
	for index, head := range heads {
		genHead := head.genHead()
		if genHead == nil {
			continue
		}
		repoId := repoIds[index]
		if _, reads := gkmFindId(state.RepoReadersAt(repoId, now), peerSidecarId); reads || GkmCovered(state, peerSidecarId, repoId, now) {
			genHeads = append(genHeads, genHead)
		}
	}
	return genHeads
}

// This device's generation pin for one group. From memory.
func (self *GkmGroupClient) GenHead(groupId Id) (*protocol.GenHead, bool) {
	_, _, heads := self.heads()
	for _, head := range heads {
		if head.groupId == groupId {
			genHead := head.genHead()
			return genHead, genHead != nil
		}
	}
	return nil, false
}

// A fork at one of the repo's pins: head_alarm with both values, once while it stands, HeadStopState told unless the
// caller's own engine reports it, and sealing stopped here until the chain extends the pin. Returns ErrGkmAuthOffChain
// for the caller to answer with.
func (self *GkmGroupClient) pinForked(repoId Id, pins *gkmRepoPins, kind HeadForkKind, local proto.Message, remote proto.Message, peerId *Id, report bool, detail string) error {
	encode := func(message proto.Message) []byte {
		if message == nil {
			return nil
		}
		encoded, _ := proto.MarshalOptions{Deterministic: true}.Marshal(message)
		return encoded
	}
	localBytes, remoteBytes := encode(local), encode(remote)
	alarm := &GkmAlarm{
		Kind: GkmAlarmHead, RepoId: repoId, GroupId: pins.groupId, Generation: pins.generation,
		Reason: GkmRefusalFork, Detail: fmt.Sprintf("%s: local %x remote %x", detail, localBytes, remoteBytes),
	}
	if peerId != nil {
		alarm.SidecarId = *peerId
	}
	if self.forks.raises(gkmForkPin(repoId, pins, kind, localBytes), evsForkHead{chain: sha256.Sum256(remoteBytes)}, self.settings.HeadForkAlarmCount) {
		self.alarm(alarm)
	}
	err := self.editSyncRecord(repoId, func(record *gkmSyncRecord) {
		record.generationFork = true
		record.forkedGeneration = max(record.forkedGeneration, pins.generation)
	})
	if report && self.args.ReportFork != nil {
		self.args.ReportFork(HeadFork{Kind: kind, GroupId: pins.groupId, Local: localBytes, Remote: remoteBytes, PeerId: peerId})
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("%w: %s", ErrGkmAuthOffChain, detail)
}

// Where a repo's pin of kind stands, with what this device holds against the value shown there: what a fork is alarmed
// against once.
func gkmForkPin(repoId Id, pins *gkmRepoPins, kind HeadForkKind, localBytes []byte) evsForkPin {
	return evsForkPin{
		repoId: repoId, refId: pins.groupId,
		head: evsForkHead{version: pins.generation, chain: sha256.Sum256(append([]byte{byte(kind)}, localBytes...))},
	}
}

// ErrGkmForked while a fork stops sealing in the repo.
func (self *GkmGroupClient) sealStopped(repoId Id) error {
	record, err := self.syncRecord(repoId)
	if err != nil {
		return err
	}
	if record.generationFork {
		return fmt.Errorf("%w: generation %d", ErrGkmForked, record.forkedGeneration)
	}
	return nil
}

// Compares a generation pin another source shows for the repo, a head's (§11.8), a push's or a peer's, with this
// device's. A conflict at a generation it holds is a fork: alarmed, reported and sealing stopped. peerId names the
// peer that showed it, nil for a pin a store served.
func (self *GkmGroupClient) ObserveGenHead(repoId Id, head *protocol.GenHead, peerId *Id) (GkmPinStanding, error) {
	if head == nil || len(head.GetCommitment()) != gkmCommitmentByteCount {
		return 0, fmt.Errorf("%w: a generation pin", ErrGkmMalformed)
	}
	pins, err := self.repoPins(repoId)
	if errors.Is(err, ErrGkmKeyMissing) {
		return GkmPinUnheld, nil
	}
	if err != nil {
		return 0, err
	}
	if pins.generation == 0 {
		return GkmPinUnheld, nil
	}
	if !bytes.Equal(head.GetGroupId(), pins.groupId.Bytes()) {
		// the group this device's adopted re-form replaced compares (g, C_g) along the form, whose ladder carries
		// every C_k (gkm_reform.go); any other is a group this device never met, which a sync resolves by the
		// repo's newest form, so nothing is compared
		form, err := self.adoptedForm(repoId)
		if err != nil {
			return 0, err
		}
		if form == nil || form.groupId != pins.groupId || !bytes.Equal(head.GetGroupId(), form.previousGroupId.Bytes()) {
			return GkmPinUnheld, nil
		}
	}
	if pins.generation < head.GetGeneration() {
		return GkmPinAhead, nil
	}
	commitment := pins.commitment
	if head.GetGeneration() < pins.generation {
		held, err := self.heldGeneration(repoId, head.GetGeneration())
		if errors.Is(err, ErrGkmKeyMissing) {
			return GkmPinBehind, nil
		}
		if err != nil {
			return 0, err
		}
		commitment = held.generation.Rotate.GetCommitment()
	}
	if bytes.Equal(commitment, head.GetCommitment()) {
		return GkmPinAgrees, nil
	}
	local := &protocol.GenHead{GroupId: pins.groupId.Bytes(), Generation: head.GetGeneration(), Commitment: commitment}
	err = self.pinForked(repoId, pins, HeadForkGen, local, head, peerId, true, "a second commitment at a generation this device holds")
	if errors.Is(err, ErrGkmAuthOffChain) {
		return GkmPinForked, nil
	}
	return GkmPinForked, err
}

// §6.4's forward read of gen/ from this device's pin up to a peer's: each statement verified and judged as any
// claim is, each link held to its parent's commitment. HeadCheckCaughtUp when the chain reaches the peer's pin,
// HeadCheckCatchUpForked when it does not extend this device's or holds another commitment there, which is alarmed
// here and stops sealing, and HeadCheckCatchUpUnserved when gkm served too little to say. The engine that asked
// reports a fork with its peer, so this reports none to HeadStopState itself.
func (self *GkmGroupClient) CatchUpGen(ctx context.Context, through *protocol.GenHead) (HeadCheckCatchUp, error) {
	groupId, err := IdFromBytes(through.GetGroupId())
	if err != nil || len(through.GetCommitment()) != gkmCommitmentByteCount {
		return HeadCheckCatchUpUnserved, fmt.Errorf("%w: a generation pin", ErrGkmMalformed)
	}
	repoId, ok := self.heldRepoOfGroup(groupId)
	if !ok {
		return HeadCheckCatchUpUnserved, nil
	}
	manager := self.manager(repoId)
	manager.flowLock.Lock()
	defer manager.flowLock.Unlock()
	state, err := self.currentState()
	if err != nil {
		return HeadCheckCatchUpUnserved, err
	}
	if err := manager.refreshGenerationsInFlow(ctx, state); err != nil {
		if errors.Is(err, ErrGkmAuthOffChain) && !errors.Is(err, errGkmOtherLog) {
			return HeadCheckCatchUpForked, nil
		}
		return HeadCheckCatchUpUnserved, err
	}
	pins, err := self.repoPins(repoId)
	if err != nil {
		return HeadCheckCatchUpUnserved, err
	}
	if pins.generation < through.GetGeneration() {
		return HeadCheckCatchUpUnserved, nil
	}
	held, err := self.heldGeneration(repoId, through.GetGeneration())
	if errors.Is(err, ErrGkmKeyMissing) {
		return HeadCheckCatchUpUnserved, nil
	}
	if err != nil {
		return HeadCheckCatchUpUnserved, err
	}
	if bytes.Equal(held.generation.Rotate.GetCommitment(), through.GetCommitment()) {
		return HeadCheckCaughtUp, nil
	}
	local := &protocol.GenHead{GroupId: groupId.Bytes(), Generation: through.GetGeneration(), Commitment: held.generation.Rotate.GetCommitment()}
	err = self.pinForked(repoId, pins, HeadForkGen, local, through, nil, false, "the gen/ chain does not reach the peer's pin")
	if errors.Is(err, ErrGkmAuthOffChain) {
		err = nil
	}
	return HeadCheckCatchUpForked, err
}
