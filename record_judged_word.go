// What a device says of the entries it judged itself, for the devices that come after it (owner decision 1125; RECORD.md
// section 5.5's old pin row). A device that starts keeps no state for an old pin, and what a removed device signed is
// then unchecked (record_unchecked.go). Another of the member's devices was there: it judged those entries at the states
// it held. So once a device of its member is removed, it writes the vault's membership entry of that removal with
// judged_heads: for each writer that has no right there any more and an entry that the removed device wrote or took in,
// the {seq, leaf} up to which it judged every entry of the writer's chain.
//
//	written  From this device's own judgements alone, never on another's word nor over an entry that is unchecked or
//	         vouched. Once for a writer: what this device said in the vault it does not say again. A removal from
//	         before this device was admitted waits until it is JudgedWordAge old.
//	read     While the entry's writer stands in the vault, a device of its owner that writes there. Every entry of the
//	         chain at or below the leaf is then judged in full. The leaf not on the chain, or two devices naming other
//	         leaves at one seq, make every word on that chain count for nothing, with chain_fork naming the writer and
//	         each device whose word it contradicts. A seq the whole log does not hold makes that word alone count for
//	         nothing, with chain_gap. A compromise revocation refuses the entries it reaches before any word is asked,
//	         and a word that names one of them says nothing and raises nothing.
//
// This device neither pins nor keeps as judged what it takes on a word, so it is asked again at each start and falls with
// the device that gave it. In a run that took it, it stays taken. A word on what two generations of removed devices
// left goes with the last device that judged them itself. An attacker who holds a standing device of the member and a
// removed one's key can give a word for what that key signs now: the vault is open to a standing device as it is.
// Every leg.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Format: the chains one entry names.
const recordJudgedHeadCount = 64

// One chain a device's entry says it judged.
type recordJudgedWord struct {
	// the device whose entry it is
	deviceId Id
	head     RecordChainHead
}

// What contradicts or is missing for a word: the alarm that names its chain's writer and its device.
type recordWordFinding struct {
	reason   SidecarRecordAlarm
	writerId Id
	deviceId Id
}

// Reads the words among the log's entries since the last call, by the writer they are about.
func (self *recordReadLog) readWordsWithLock() {
	for ; self.wordCursor < len(self.ordered); self.wordCursor += 1 {
		entry := self.ordered[self.wordCursor]
		if entry.Kind() != RecordKindMembership || entry.State != RecordEntryLive || entry.BodyInvalid || entry.Body == nil {
			continue
		}
		body := &protocol.MembershipBody{}
		if proto.Unmarshal(entry.Body, body) != nil || body.GetEvent() != recordMembershipEvents[SidecarEventMemberRemoved] {
			continue
		}
		deviceId := recordIdOf(entry.Header.Header.GetWriterSidecarId())
		for _, head := range body.GetJudgedHeads() {
			writerId := recordIdOf(head.GetWriterSidecarId())
			if writerId == deviceId || head.GetSeq() == 0 || len(head.GetLeaf()) != sha256.Size {
				continue
			}
			if self.writerWords == nil {
				self.writerWords = map[Id][]recordJudgedWord{}
			}
			self.writerWords[writerId] = append(self.writerWords[writerId], recordJudgedWord{
				deviceId: deviceId, head: RecordChainHead{Seq: head.GetSeq(), Leaf: [sha256.Size]byte(head.GetLeaf())},
			})
		}
	}
}

// Asks the words of the devices that stand in the vault now, setting how far up each chain they judge, and answers what
// contradicts one, each once a run. complete is whether this sync read every stream to its head.
func (self *recordReadLog) takeWordsWithLock(auth RecordAuthView, complete bool) []*recordWordFinding {
	self.readWordsWithLock()
	findings := []*recordWordFinding{}
	for writerId, words := range self.writerWords {
		standing := slices.DeleteFunc(slices.Clone(words), func(word recordJudgedWord) bool {
			memberId, ok := auth.Member(word.deviceId)
			if !ok || !auth.Writes(self.logId, word.deviceId) {
				return true
			}
			vaultId, ok := auth.Vault(memberId)
			return !ok || vaultId != self.logId
		})
		chain := self.writerChains[writerId]
		if chain == nil {
			chain = newRecordReadChain()
		}
		seq, contradicted, missing := chain.judgeWords(standing)
		if _, compromised := auth.CompromisedSince(writerId); compromised || !complete {
			missing = nil
		}
		chain.wordSeq = seq
		for reason, deviceIds := range map[SidecarRecordAlarm][]Id{
			SidecarRecordAlarmChainFork: contradicted, SidecarRecordAlarmChainGap: missing,
		} {
			for _, deviceId := range deviceIds {
				finding := recordWordFinding{reason: reason, writerId: writerId, deviceId: deviceId}
				if self.wordFindings[finding] {
					continue
				}
				if self.wordFindings == nil {
					self.wordFindings = map[recordWordFinding]bool{}
				}
				self.wordFindings[finding] = true
				findings = append(findings, &finding)
			}
		}
	}
	slices.SortFunc(findings, func(a *recordWordFinding, b *recordWordFinding) int {
		if n := a.writerId.Cmp(b.writerId); n != 0 {
			return n
		}
		if n := a.deviceId.Cmp(b.deviceId); n != 0 {
			return n
		}
		return cmp.Compare(a.reason, b.reason)
	})
	return findings
}

// How far up the chain words judge it, 0 where any contradicts it or another, the devices of those that do, and the
// devices of those that name a seq the chain does not hold from seq 1 on.
func (self *recordReadChain) judgeWords(words []recordJudgedWord) (seq uint64, contradicted []Id, missing []Id) {
	seqLeafs := map[uint64][sha256.Size]byte{}
	disputed := map[uint64]bool{}
	for _, word := range words {
		leaf, held := self.seqLeafs[word.head.Seq]
		named, other := seqLeafs[word.head.Seq]
		if held && leaf != word.head.Leaf || !held && other && named != word.head.Leaf {
			disputed[word.head.Seq] = true
		}
		seqLeafs[word.head.Seq] = word.head.Leaf
	}
	add := func(deviceIds []Id, deviceId Id) []Id {
		if slices.Contains(deviceIds, deviceId) {
			return deviceIds
		}
		return append(deviceIds, deviceId)
	}
	for _, word := range words {
		switch leaf, held := self.seqLeafs[word.head.Seq]; {
		case held && leaf != word.head.Leaf, !held && disputed[word.head.Seq]:
			contradicted = add(contradicted, word.deviceId)
		case !held || self.head < word.head.Seq:
			missing = add(missing, word.deviceId)
		default:
			seq = max(seq, word.head.Seq)
		}
	}
	if len(contradicted) != 0 {
		seq = 0
	}
	return seq, contradicted, missing
}

// The chains of logId to give a word on for removedId, in writer order: each writer without a right there now that
// removedId is, or whose entry its stream holds, as far as this reader judged every entry itself. False where the last
// sync did not read the whole log.
func (self *RecordReader) judgedHeads(auth RecordAuthView, logId Id, removedId Id) ([]*protocol.RecordJudgedHead, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[logId]
	if log == nil || !log.complete {
		return nil, false
	}
	writerIds := []Id{removedId}
	for _, push := range log.streamPushes[removedId] {
		for _, leaf := range push.Leaves {
			entry, held := log.leafWithLock(leaf.Leaf)
			if !held || recordIdOf(entry.Header.Header.GetLogId()) != logId {
				continue
			}
			if writerId := recordIdOf(entry.Header.Header.GetWriterSidecarId()); !slices.Contains(writerIds, writerId) {
				writerIds = append(writerIds, writerId)
			}
		}
	}
	slices.SortFunc(writerIds, Id.Cmp)
	heads := []*protocol.RecordJudgedHead{}
	for _, writerId := range writerIds {
		chain := log.writerChains[writerId]
		if chain == nil || auth.Writes(logId, writerId) || auth.Deposits(logId, writerId) {
			continue
		}
		head := chain.judgedHead()
		if since, compromised := auth.CompromisedSince(writerId); compromised {
			head = log.headBeforeWithLock(writerId, chain, head, since)
		}
		if head.Seq != 0 {
			heads = append(heads, &protocol.RecordJudgedHead{WriterSidecarId: writerId.Bytes(), Seq: head.Seq, Leaf: bytes.Clone(head.Leaf[:])})
		}
	}
	return heads, true
}

// The head below the writer's first entry at a policy_version a compromise revocation reaches, which this run may have
// read before it.
func (self *recordReadLog) headBeforeWithLock(writerId Id, chain *recordReadChain, head RecordChainHead, since uint64) RecordChainHead {
	seq := head.Seq
	for _, entry := range self.shownWithLock() {
		header := entry.Header.Header
		if recordIdOf(header.GetWriterSidecarId()) == writerId && since <= header.GetPolicyVersion() && 0 < header.GetSeq() {
			seq = min(seq, header.GetSeq()-1)
		}
	}
	return RecordChainHead{Seq: seq, Leaf: chain.seqLeafs[seq]}
}

// The writers the vault already holds deviceId's word on.
func (self *RecordReader) wordWriters(logId Id, deviceId Id) map[Id]bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	writerIds := map[Id]bool{}
	log := self.logs[logId]
	if log == nil {
		return writerIds
	}
	for _, entry := range log.ordered {
		if entry.Kind() != RecordKindMembership || entry.Body == nil || recordIdOf(entry.Header.Header.GetWriterSidecarId()) != deviceId {
			continue
		}
		body := &protocol.MembershipBody{}
		if proto.Unmarshal(entry.Body, body) != nil {
			continue
		}
		for _, head := range body.GetJudgedHeads() {
			writerIds[recordIdOf(head.GetWriterSidecarId())] = true
		}
	}
	return writerIds
}

// Gives this device's word for each removed device of its member that has none from it yet (the file header). Every
// pass asks the state again, and one that has nothing left to say costs no sync.
func (self *RecordAccounting) giveWords(ctx context.Context) error {
	auth := self.writer.auth()
	deviceId := self.writer.sidecarId
	rows, ok := auth.(recordRemovedDevices)
	if !ok {
		return nil
	}
	memberId, ok := auth.Member(deviceId)
	if !ok {
		return nil
	}
	route, err := recordVaultRoute(auth, deviceId)
	if err != nil || route.deposit {
		return nil
	}
	admittedAt, admittedMillis := rows.deviceAdmitted(deviceId)
	age := time.Duration(self.writer.clock.Now().UnixMilli()-admittedMillis) * time.Millisecond
	for _, removed := range rows.removedDevices(memberId) {
		if removed.sidecarId == deviceId || self.wordGiven(removed.sidecarId) || removed.revokedAt < admittedAt && age < self.writer.settings.JudgedWordAge {
			continue
		}
		if err := self.reader.Sync(ctx, route.logId); err != nil {
			return err
		}
		heads, complete := self.reader.judgedHeads(auth, route.logId, removed.sidecarId)
		if !complete {
			return nil
		}
		held := self.reader.wordWriters(route.logId, deviceId)
		heads = slices.DeleteFunc(heads, func(head *protocol.RecordJudgedHead) bool {
			writerId := recordIdOf(head.GetWriterSidecarId())
			return held[writerId] || self.wordGivenOn(writerId)
		})
		for chunk := range slices.Chunk(heads, recordJudgedHeadCount) {
			if _, err := self.writer.Append(&RecordDraft{
				Kind: RecordKindMembership, Source: RecordSourceObserved, NoSession: true,
				Body: &protocol.MembershipBody{
					Event:    recordMembershipEvents[SidecarEventMemberRemoved],
					MemberId: memberId.Bytes(), SidecarId: removed.sidecarId.Bytes(),
					AuthPosition: removed.revokedAt, Reason: removed.reason, JudgedHeads: chunk,
				},
			}); err != nil {
				return fmt.Errorf("the word on removed device %s: %w", removed.sidecarId, err)
			}
			self.noteWordGivenOn(chunk)
		}
		self.noteWordGiven(removed.sidecarId)
	}
	return nil
}

// Whether this run has nothing more to say of the removed device.
func (self *RecordAccounting) wordGiven(removedId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.wordsGiven[removedId]
}

// Whether this run gave a word on the writer.
func (self *RecordAccounting) wordGivenOn(writerId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.wordWriters[writerId]
}

// Records the writers that a word was given on.
func (self *RecordAccounting) noteWordGivenOn(heads []*protocol.RecordJudgedHead) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.wordWriters == nil {
		self.wordWriters = map[Id]bool{}
	}
	for _, head := range heads {
		self.wordWriters[recordIdOf(head.GetWriterSidecarId())] = true
	}
}

// Records that there is nothing more to say of the removed device.
func (self *RecordAccounting) noteWordGiven(removedId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.wordsGiven == nil {
		self.wordsGiven = map[Id]bool{}
	}
	self.wordsGiven[removedId] = true
}
