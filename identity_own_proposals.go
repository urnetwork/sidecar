// The acts a person signed on this device that wait for others (§7.9's several row; owner decision 110): each
// AuthorityProposal this device proposed or cosigned, whatever statement it carries, from its place in the log until it
// takes effect or can no longer. A proposal in the log is not its act: a lost device stays admitted until the k-th
// signature, which may never come, so the person is told that it waits, for whom and until when, and then how it ended.
//
//	opens    where the proposal's post lands, and again, the same item, at the entry this device reads: an item of kind
//	         proposal in the approvals, waiting, which takes no decision. A Worker's removal (§7.10) opens a silent one,
//	         since the cleanup's own item answers for it
//	shows    who signed, whose signature still counts and how many it takes, read from the newest verified state at each
//	         read of the approvals, and its not_after
//	ends     effective at the entry whose effect is the proposed statement; vetoed at a veto; lapsed once the log passed
//	         its not_after, or this device read the log after that time and found it open; refused where its post was
//	         refused later than the act, or every verifier refused its entry. A device that was away while the log was
//	         folded reads the end from what the statement did, and where that does not show says that it is closed
//	tells    the approvals event at the end, and the item stays until the person dismisses it. One that answered another
//	         item and did not take effect has the person asked again (askAgain)
//	direct   a revocation, a removal, a change of the Owners and Admins or a naming of the network's storage holder that
//	         waits for nobody, answers no item, and was refused or lapsed after its act said that its post goes again: an
//	         item of the same kind, unless another signature did it meanwhile. A naming signs the end of the holder before
//	         beside it, and brings nothing without: each of the two is told where it did not land
//	unread   a statement whose time ended before its post was answered may be in the log all the same, where another
//	         member may have completed it. Its item says so until this device read the log to its end, and then how it
//	         ended; that it is closed, where the log grew past what its state remembers since the statement was signed
//	bounds   an ended item keeps no statement, SidecarAlarmSettings.EndedProposalMaxCount of them stay listed, and one
//	         taken away leaves the record once its statement can come back in no entry and no post's answer

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The approvals' kind of an act this device's person signed that waits for others' signatures, or waited.
const SidecarApprovalProposal = "proposal"

// How a proposal stands, SidecarProposalStanding.Outcome's values.
const (
	SidecarProposalWaiting   = "waiting"
	SidecarProposalEffective = "effective"
	// not_after passed before enough members signed
	SidecarProposalLapsed = "lapsed"
	SidecarProposalVetoed = "vetoed"
	// the log or its verifiers refused the proposal itself
	SidecarProposalRefused = "refused"
	// no longer open, and this device was away and cannot read which of the others it was
	SidecarProposalClosed = "closed"
)

// How a person reads the time an act lapses at.
const sidecarProposalTimeFormat = "2006-01-02 15:04 UTC"

// An act that waits for others, or how it ended.
type SidecarProposalStanding struct {
	Outcome string
	// When it lapses unless enough members signed.
	NotAfter time.Time
	// The entry it ended at, 0 for none.
	EndedAt uint64
	// While it waits, from the newest verified state: the members whose signatures count so far, those whose device may
	// still sign, and how many more it takes. Empty and 0 where this device cannot read them.
	SignedBy []Id
	WaitsFor []Id
	Missing  int
	// All of it in words, for a person.
	Text string
}

// One such act as the alarm record holds it, inside its item.
type sidecarOwnProposal struct {
	// the proposed statement, its StatementHeader's nonce included, which no other statement repeats; gone once it ended
	StatementType uint32 `json:"statement_type"`
	Statement     []byte `json:"statement,omitempty"`
	NotAfterMs    int64  `json:"not_after_ms"`
	// the entry of this device's own signature, 0 for one that never landed
	SignedAt uint64 `json:"signed_at,omitempty"`
	// what the statement is about, as this device named it when it was signed
	Name string `json:"name,omitempty"`
	// shown to nobody: another item answers for it
	Silent bool `json:"silent,omitempty"`
	// the question it answered, if any, was asked again as its statement was dropped (askAgainAfter)
	Asked bool `json:"asked,omitempty"`
	// it was to end the hold of the item's device on the network's storage, the second statement of another's naming
	Leaves bool `json:"leaves,omitempty"`
	// empty while it waits
	Outcome string `json:"outcome,omitempty"`
	EndedAt uint64 `json:"ended_at,omitempty"`
}

// How far an open or closed proposal came, by one verified state.
type SidecarProposalProgress struct {
	// why and where it closed, 0 while open
	Closed   ConfigProposalClose
	ClosedAt uint64
	SignedBy []Id
	WaitsFor []Id
	Missing  int
}

// What an authority answers of a proposal's signers. Optional beside SidecarAuthority: without it a proposal's end is
// read from the entries alone, and nobody is named.
type SidecarProposalProgressAuthority interface {
	// Nil for a proposal the newest state does not hold; false before this authority read any state.
	ProposalProgress(proposalId []byte) (*SidecarProposalProgress, bool)
}

var _ SidecarProposalProgressAuthority = (*ConfigAuthority)(nil)

// Where a statement took its place in the log. Optional beside SidecarAuthority: without it a statement whose post got
// no answer is found by its entry alone.
type SidecarStatementAuthority interface {
	// The position of the applied statement statementId among the entries the newest state remembers (§7.9's replay
	// row), false for none.
	StatementPosition(statementId []byte) (uint64, bool)
	// Whether StatementPosition knows every statement applied from the time at on: a log that grew past the replay row's
	// entries since then may have taken one and forgotten it.
	RemembersStatementsSince(at time.Time) bool
}

var _ SidecarStatementAuthority = (*ConfigAuthority)(nil)

// The kind's row in identity_approvals.go's table: nothing to decide while it waits, and the notice taken away once it
// ended.
func init() {
	registerSidecarApprovalKind(SidecarApprovalProposal, &sidecarApprovalKind{
		decisions: []string{SidecarDecisionDeny},
		eligible: func(self *Sidecar, authority SidecarAuthority, item *sidecarApprovalRecord) []string {
			if item.Proposal == nil || item.Proposal.Outcome == "" {
				return []string{}
			}
			return []string{SidecarDecisionDeny}
		},
		decide: func(ctx context.Context, self *Sidecar, authority SidecarAuthority, item *sidecarApprovalRecord, decision string, origin SidecarActOrigin, check SidecarPresenceCheck) error {
			// the person read how it ended
			return nil
		},
		entryApplied: func(self *Sidecar, authority SidecarAuthority, entry *SidecarAuthorityEntry) {
			self.applyOwnProposalEntry(authority, entry)
		},
	})
}

// See SidecarProposalProgressAuthority.
func (self *ConfigAuthority) ProposalProgress(proposalId []byte) (*SidecarProposalProgress, bool) {
	state := self.client.State()
	if state == nil {
		return nil, false
	}
	return state.proposalProgress(proposalId), true
}

// See SidecarStatementAuthority.
func (self *ConfigAuthority) StatementPosition(statementId []byte) (uint64, bool) {
	state := self.client.State()
	if state == nil || len(statementId) != sha256.Size {
		return 0, false
	}
	return state.ringFind(state.n+1, [sha256.Size]byte(statementId))
}

// See SidecarStatementAuthority.
func (self *ConfigAuthority) RemembersStatementsSince(at time.Time) bool {
	log := self.client.configLog.Load()
	return log != nil && log.remembersStatementsSince(at.UnixMilli())
}

// See SidecarProposalProgressAuthority, by this state: k of n members but the act's targets for an authority statement
// (countedMember), and one more Owner's or Admin's device for an agents' enclave (configCheckCosign).
func (self *ConfigState) proposalProgress(proposalId []byte) *SidecarProposalProgress {
	if len(proposalId) != sha256.Size {
		return nil
	}
	proposal := self.proposals[[sha256.Size]byte(proposalId)]
	if proposal == nil {
		return nil
	}
	progress := &SidecarProposalProgress{Closed: proposal.closed, ClosedAt: proposal.closedAt}
	if proposal.closedAt != 0 {
		return progress
	}
	targets, _ := configStatementTargets(self, proposal.statement)
	signers := proposal.statement.signers
	enclave := bridge.ProposalKind(proposal.row.GetKind()) == bridge.ProposalKind_PROPOSAL_KIND_ENCLAVE
	progress.SignedBy = self.countedAt(signers, targets, self.timeMs)
	k, _ := self.Threshold()
	if enclave {
		k = len(progress.SignedBy) + 1
	}
	progress.Missing = max(k-len(progress.SignedBy), 1)
	for _, sidecarId := range self.SidecarIds() {
		memberId, counts := self.countedMember(ConfigSigner{Kind: ConfigSignerSidecar, SidecarId: sidecarId}, targets, self.timeMs)
		if !counts || slices.Contains(progress.WaitsFor, memberId) || sidecarSignedBy(signers, sidecarId) ||
			!enclave && slices.Contains(progress.SignedBy, memberId) {
			continue
		}
		progress.WaitsFor = append(progress.WaitsFor, memberId)
	}
	slices.SortFunc(progress.WaitsFor, func(a Id, b Id) int { return bytes.Compare(a.Bytes(), b.Bytes()) })
	return progress
}

// The device or the member a statement is about, nil for one about neither.
func sidecarStatementSubject(signedType bridge.SignedType, statement []byte) (sidecarId *Id, memberId *Id) {
	idOf := func(idBytes []byte) *Id {
		if id, err := IdFromBytes(idBytes); err == nil {
			return &id
		}
		return nil
	}
	switch signedType {
	case bridge.SignedType_SIGNED_SIDECAR_REVOKE:
		if revoke := (&bridge.SidecarRevoke{}); proto.Unmarshal(statement, revoke) == nil {
			return idOf(revoke.GetSidecarId()), nil
		}
	case bridge.SignedType_SIGNED_SIDECAR_ADMIT:
		if admit := (&protocol.SidecarAdmit{}); proto.Unmarshal(statement, admit) == nil {
			return idOf(admit.GetSidecarId()), nil
		}
	case bridge.SignedType_SIGNED_MEMBER_REVOKE:
		if revoke := (&bridge.MemberRevoke{}); proto.Unmarshal(statement, revoke) == nil {
			return nil, idOf(revoke.GetMemberId())
		}
	case bridge.SignedType_SIGNED_MEMBER_ADMIT:
		if admit := (&protocol.MemberAdmit{}); proto.Unmarshal(statement, admit) == nil {
			return nil, idOf(admit.GetMemberId())
		}
	case bridge.SignedType_SIGNED_INDEXER_SET:
		if set := (&protocol.IndexerSet{}); proto.Unmarshal(statement, set) == nil && set.GetStore() {
			return idOf(set.GetSidecarId()), nil
		}
	}
	return nil, nil
}

// The item, waiting, of the proposal proposalId, which proposes statement and was carried at position.
func (self *Sidecar) ownProposalItem(proposalId []byte, signedType bridge.SignedType, statement []byte, notAfterMs int64, position uint64) *sidecarApprovalRecord {
	sidecarId, memberId := sidecarStatementSubject(signedType, statement)
	name := ""
	if sidecarId != nil {
		name = self.storageHolderConfigName(*sidecarId)
	} else if memberId != nil {
		name = self.proposalMemberNames()[*memberId]
	}
	silent := false
	if revoke := (&bridge.SidecarRevoke{}); signedType == bridge.SignedType_SIGNED_SIDECAR_REVOKE && proto.Unmarshal(statement, revoke) == nil {
		silent = revoke.GetReason() == bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED
	}
	return &sidecarApprovalRecord{
		ItemId: sidecarApprovalItemId(SidecarApprovalProposal, proposalId, 0), Kind: SidecarApprovalProposal,
		SidecarId: sidecarId, MemberId: memberId, ProposalId: hex.EncodeToString(proposalId), Position: position,
		RaisedAtMs: self.clock.Now().UnixMilli(), Decided: silent,
		Proposal: &sidecarOwnProposal{StatementType: uint32(signedType), Statement: bytes.Clone(statement), NotAfterMs: notAfterMs, SignedAt: position,
			Name: name, Silent: silent},
	}
}

// The item of a Signed AuthorityProposal, waiting, nil for any other statement.
func (self *Sidecar) ownProposalItemOf(signed *bridge.Signed, position uint64) *sidecarApprovalRecord {
	proposal := &protocol.AuthorityProposal{}
	if bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL || proto.Unmarshal(signed.GetBody(), proposal) != nil {
		return nil
	}
	proposalId := bridge.SignedBytesSha256(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, signed.GetBody())
	return self.ownProposalItem(proposalId[:], bridge.SignedType(proposal.GetStatementType()), proposal.GetStatement(),
		proposal.GetHeader().GetNotAfterMs(), position)
}

// How a statement this device signed ended its way to the log: in it at pin, or, for a nil pin, refused or lapsed and
// dropped. A proposal that landed waits for others from here on. One dropped by a later post than its act's, which told
// nobody, is told; the act itself answers for its first post.
func (self *Sidecar) ownProposalPosted(pending *sidecarPendingStatement, pin *bridge.AuthPin) {
	signed := &bridge.Signed{}
	if proto.Unmarshal(pending.signed, signed) != nil || pin == nil && !pending.stored {
		return
	}
	item := self.ownProposalItemOf(signed, pin.GetVersion())
	if item == nil {
		return
	}
	if pin == nil {
		self.tellDropped(pending, item)
		return
	}
	if _, err := self.openOwnProposal(item); err != nil {
		self.log.Warningf("[identity]a proposal that waits for others was not recorded: %s", err)
	}
}

// Tells the person of a revocation, a removal, a change of the Owners and Admins or a naming of the network's storage
// holder that they signed as no answer to an approval, whose act said that its post goes again: it was refused or lapsed,
// so it never took effect.
func (self *Sidecar) ownActDropped(pending *sidecarPendingStatement) {
	signed := &bridge.Signed{}
	if !pending.stored || proto.Unmarshal(pending.signed, signed) != nil {
		return
	}
	signedType := bridge.SignedType(signed.GetType())
	var leaves *Id
	switch signedType {
	case bridge.SignedType_SIGNED_SIDECAR_REVOKE, bridge.SignedType_SIGNED_MEMBER_REVOKE, bridge.SignedType_SIGNED_ADMIN_SET:
	default:
		if leaves = self.storeHolderEndedBy(pending); leaves == nil && !pending.namesStore() {
			return
		}
	}
	id := bridge.SignedBytesSha256(bridge.SignedPurposeAuthority, signedType, signed.GetBody())
	item := self.ownProposalItem(id[:], signedType, signed.GetBody(), pending.notAfterMs, 0)
	// it is no proposal: the id only keeps the item one
	item.ProposalId = ""
	if leaves != nil {
		item.SidecarId, item.Proposal.Leaves, item.Proposal.Name = leaves, true, self.storageHolderConfigName(*leaves)
	}
	self.tellDropped(pending, item)
}

// The holder of the network's storage whose hold pending was to end, the second statement of an act that named another
// device: its naming landed, and moves nothing while that holder's own stands. Nil for any other statement, off Community,
// and once another device holds the storage.
func (self *Sidecar) storeHolderEndedBy(pending *sidecarPendingStatement) *Id {
	set := pending.networkIndexer()
	if set == nil || set.GetStore() || pending.act == nil || pending.act.index == 0 {
		return nil
	}
	if limits, known := self.StorageLimits(); !known || storageLimitsStoreTier(limits) != storageTierCommunity {
		return nil
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return nil
	}
	holder, named := state.StoreIndexer()
	if !named || !bytes.Equal(set.GetSidecarId(), holder.SidecarId.Bytes()) {
		return nil
	}
	return &holder.SidecarId
}

// Records item, a statement whose post got no answer and goes no more, unless what it was to bring holds by another's
// signature: refused, with its event, where the network refused it. One whose time ended may have landed with the answer
// lost, so it is told once the log was read (readLapsedProposals). The question it answered was asked again by now.
func (self *Sidecar) tellDropped(pending *sidecarPendingStatement, item *sidecarApprovalRecord) {
	if holds, _ := sidecarStatementHolds(self.authority(), item); holds {
		return
	}
	item.Proposal.Asked = true
	if self.statementTime().UnixMilli() < pending.notAfterMs {
		item.Proposal.Outcome = SidecarProposalRefused
	}
	opened, err := self.openOwnProposal(item)
	if err != nil {
		self.log.Warningf("[identity]an act that never landed was not recorded: %s", err)
		return
	}
	if opened && item.Proposal.Outcome != "" && !item.Proposal.Silent {
		self.emitEvent(SidecarEvent{Kind: SidecarEventApprovalPending, SidecarId: item.SidecarId, ApprovalId: &item.ItemId})
	}
}

// Keeps item once, however often its proposal is read, and watches its not_after. Answers whether it is new. One whose
// statement was taken for unanswered until its entry came waits from that entry on.
func (self *Sidecar) openOwnProposal(item *sidecarApprovalRecord) (bool, error) {
	opened, err := func() (bool, error) {
		self.alarms.stateLock.Lock()
		defer self.alarms.stateLock.Unlock()
		record, err := self.loadAlarmRecord()
		if err != nil {
			return false, err
		}
		if i := slices.IndexFunc(record.Items, func(held *sidecarApprovalRecord) bool { return held.ItemId == item.ItemId }); 0 <= i {
			held := record.Items[i]
			if held.Position != 0 || item.Position == 0 || held.Proposal == nil || held.Proposal.Outcome != "" {
				return false, nil
			}
			held.Position, held.Proposal.SignedAt = item.Position, item.Proposal.SignedAt
			return false, self.persistAlarmRecord(record)
		}
		record.open(item)
		self.boundOwnProposals(record)
		return true, self.persistAlarmRecord(record)
	}()
	if opened && err == nil {
		self.watchOwnProposals()
	}
	return opened, err
}

// Bounds what record keeps of the acts that ended: no statement; no item taken away, once neither its entry, which a
// follower may deliver again while it is the newest, nor its post's answer can open it anew; and of those still listed
// the newest EndedProposalMaxCount, the acts that took effect going before those that did not. Waiting ones all stay.
func (self *Sidecar) boundOwnProposals(record *sidecarAlarmRecord) {
	nowMs := self.statementTime().UnixMilli()
	listedCount := 0
	for _, item := range record.Items {
		if item.Proposal != nil && item.Proposal.Outcome != "" {
			item.Proposal.Statement = nil
			if !item.Decided {
				listedCount += 1
			}
		}
	}
	for _, effective := range []bool{true, false} {
		for _, item := range record.Items {
			if listedCount <= self.settings.alarmSettings().EndedProposalMaxCount {
				break
			}
			if item.Proposal != nil && item.Proposal.Outcome != "" && !item.Decided && (item.Proposal.Outcome == SidecarProposalEffective) == effective {
				item.Decided, item.Decision = true, "closed"
				listedCount -= 1
			}
		}
	}
	record.Items = slices.DeleteFunc(record.Items, func(item *sidecarApprovalRecord) bool {
		return item.Proposal != nil && item.Proposal.Outcome != "" && item.Decided && item.Proposal.NotAfterMs < nowMs &&
			item.Proposal.SignedAt < record.AppliedThrough
	})
}

// One applied entry: it opens the item of a proposal or a cosign this device signed, and ends those it completes,
// refuses or finds past their time. An entry this record holds already, which a follower delivers again after a restart,
// changes nothing.
func (self *Sidecar) applyOwnProposalEntry(authority SidecarAuthority, entry *SidecarAuthorityEntry) {
	identity := self.currentIdentity()
	if entry == nil || entry.Pin == nil || identity == nil {
		return
	}
	n := entry.Pin.GetVersion()
	fresh, err := func() (bool, error) {
		self.alarms.stateLock.Lock()
		defer self.alarms.stateLock.Unlock()
		record, err := self.loadAlarmRecord()
		// the alarms counted this entry just now, so an earlier one was delivered before
		return err == nil && record.AppliedThrough <= n, err
	}()
	if err != nil {
		self.log.Warningf("[identity]the acts that wait for others were not read: %s", err)
	}
	if !fresh {
		return
	}
	if entry.Landed {
		// what ended them came in no entry here
		self.settleOwnProposals(authority, nil, false)
		return
	}
	if entry.Signed != nil && sidecarSignedBy(entry.Signers, identity.SidecarId) {
		if item := self.ownProposalOfEntry(authority, entry); item != nil {
			if _, err := self.openOwnProposal(item); err != nil {
				self.log.Warningf("[identity]a proposal that waits for others was not recorded: %s", err)
			}
		}
	}
	self.settleOwnProposals(authority, entry, false)
}

// The item of the proposal entry carries or cosigns, nil for any other entry and for a cosign that completed its
// proposal, which told its person so. A proposal its own entry completed is one nobody waited for.
func (self *Sidecar) ownProposalOfEntry(authority SidecarAuthority, entry *SidecarAuthorityEntry) *sidecarApprovalRecord {
	n := entry.Pin.GetVersion()
	if item := self.ownProposalItemOf(entry.Signed, n); item != nil {
		if item.Proposal.tookEffect(entry) {
			item.Decided, item.Proposal.Outcome, item.Proposal.EndedAt = true, SidecarProposalEffective, n
		}
		return item
	}
	cosign := &protocol.AuthorityCosign{}
	proposals, ok := authority.(SidecarAuthorityProposals)
	if !ok || !entry.Applied || bridge.SignedType(entry.Signed.GetType()) != bridge.SignedType_SIGNED_AUTHORITY_COSIGN ||
		proto.Unmarshal(entry.Signed.GetBody(), cosign) != nil {
		return nil
	}
	row := proposals.PendingProposal(cosign.GetProposalId())
	if row == nil {
		return nil
	}
	item := self.ownProposalItem(row.GetProposalId(), bridge.SignedType(row.GetStatementType()), row.GetStatement(), row.GetNotAfterMs(), row.GetProposedAt())
	item.Proposal.SignedAt = n
	return item
}

// Whether the proposed statement took effect at entry.
func (self *sidecarOwnProposal) tookEffect(entry *SidecarAuthorityEntry) bool {
	return slices.ContainsFunc(entry.Effects, func(effect *SidecarAuthorityEffect) bool {
		return uint32(effect.Type) == self.StatementType && bytes.Equal(effect.Body, self.Statement)
	})
}

// Where a waiting item whose post got no answer took its place in the log, 0 while this device knows of none.
func (self *sidecarApprovalRecord) landedAt(authority SidecarAuthority) uint64 {
	statements, ok := authority.(SidecarStatementAuthority)
	if !ok {
		return 0
	}
	statementId, err := hex.DecodeString(self.ProposalId)
	if err != nil {
		return 0
	}
	if self.ProposalId == "" {
		id := bridge.SignedBytesSha256(bridge.SignedPurposeAuthority, bridge.SignedType(self.Proposal.StatementType), self.Proposal.Statement)
		statementId = id[:]
	}
	position, _ := statements.StatementPosition(statementId)
	return position
}

// Whether the log may have taken a waiting item's statement and no longer say so: it was signed at most the longest life
// of a statement before its not_after, and the network signed more since than the state remembers.
func (self *sidecarApprovalRecord) forgotten(authority SidecarAuthority) bool {
	statements, ok := authority.(SidecarStatementAuthority)
	return ok && !statements.RemembersStatementsSince(time.UnixMilli(self.Proposal.NotAfterMs-configStatementMaxLifetimeMs))
}

// How a waiting item stands after entry, or, for nil, by the newest state, read whether that is the log's end by now:
// its outcome, empty while it waits on, and the entry it ended at. item takes its place in the log where its post's
// answer was lost and the state knows it.
func (self *Sidecar) ownProposalOutcome(authority SidecarAuthority, item *sidecarApprovalRecord, entry *SidecarAuthorityEntry, read bool) (string, uint64) {
	proposalId, err := hex.DecodeString(item.ProposalId)
	if err != nil {
		return SidecarProposalClosed, 0
	}
	n, atMs := authority.Pin().GetVersion(), self.statementTime().UnixMilli()
	if entry != nil {
		n, atMs = entry.Pin.GetVersion(), entry.TimeMs
		if item.Proposal.tookEffect(entry) {
			if len(proposalId) == 0 {
				item.Position = n
				return item.landedOutcome(authority)
			}
			return SidecarProposalEffective, n
		}
		if !entry.Applied && entry.Signed != nil && n == item.Position {
			return SidecarProposalRefused, n
		}
	}
	if item.Position == 0 {
		item.Position = item.landedAt(authority)
		switch {
		case item.Position != 0 && len(proposalId) == 0:
			// it waited for nobody
			return item.landedOutcome(authority)
		case item.Position == 0 && entry != nil:
			// a later entry may still be the statement's own
			return "", 0
		}
	}
	over := item.Proposal.NotAfterMs < atMs
	holds, shown := sidecarStatementHolds(authority, item)
	if reader, ok := authority.(SidecarProposalProgressAuthority); ok && item.Position != 0 {
		progress, known := reader.ProposalProgress(proposalId)
		switch {
		case !known:
		case progress == nil:
			if item.Position < n || read && over {
				// closed, and folded into a base while this device was away
				switch {
				case holds:
					return SidecarProposalEffective, 0
				case shown && over:
					return SidecarProposalLapsed, 0
				}
				return SidecarProposalClosed, 0
			}
		case progress.Closed == ConfigProposalCompleted || progress.Closed == ConfigProposalActivated:
			return SidecarProposalEffective, progress.ClosedAt
		case progress.Closed == ConfigProposalVetoed:
			return SidecarProposalVetoed, progress.ClosedAt
		case progress.Closed == ConfigProposalVoided:
			return SidecarProposalRefused, progress.ClosedAt
		}
	}
	switch {
	case !over || entry == nil && !read:
		return "", 0
	case item.Position == 0 && holds:
		return SidecarProposalEffective, 0
	case item.Position == 0 && !shown && item.forgotten(authority):
		return SidecarProposalClosed, 0
	}
	return SidecarProposalLapsed, 0
}

// How an act that waits for nobody stands once the network took it at the item's position, and the entry it ended at. A
// naming of the storage's holder whose time ended went with the end of the holder before (dropFollowUps), and brought
// nothing while that one stands.
func (self *sidecarApprovalRecord) landedOutcome(authority SidecarAuthority) (string, uint64) {
	if bridge.SignedType(self.Proposal.StatementType) == bridge.SignedType_SIGNED_INDEXER_SET && !self.Proposal.Leaves && self.SidecarId != nil {
		if state := configStateOf(authority); state != nil && state.namedBehindStore(*self.SidecarId) {
			return SidecarProposalLapsed, 0
		}
	}
	return SidecarProposalEffective, self.Position
}

// Whether authority's state holds what item's statement was to bring, and whether a state shows that by itself, as it
// does a revoked device and a removed member.
func sidecarStatementHolds(authority SidecarAuthority, item *sidecarApprovalRecord) (holds bool, shown bool) {
	if authority == nil || authority.Pin() == nil {
		// no state was read, and one that is missing names no member
		return false, false
	}
	switch bridge.SignedType(item.Proposal.StatementType) {
	case bridge.SignedType_SIGNED_SIDECAR_REVOKE:
		if item.SidecarId == nil {
			return false, false
		}
		admission := authority.Admission(*item.SidecarId)
		return admission != nil && admission.Row.GetRevokedAt() != 0, admission != nil
	case bridge.SignedType_SIGNED_MEMBER_REVOKE:
		if members, ok := authority.(SidecarMemberAuthority); ok && item.MemberId != nil {
			_, known := members.MemberRole(*item.MemberId)
			return !known, true
		}
	case bridge.SignedType_SIGNED_INDEXER_SET:
		if state := configStateOf(authority); state != nil && item.SidecarId != nil {
			// a device named behind the holder holds nothing yet
			holder, _ := state.StoreIndexer()
			return (holder.SidecarId == *item.SidecarId) != item.Proposal.Leaves, false
		}
		if indexers, ok := authority.(SidecarIndexerAuthority); ok && item.SidecarId != nil && !item.Proposal.Leaves {
			return slices.ContainsFunc(indexers.IndexerDesignations(*item.SidecarId), func(designation SidecarIndexerDesignation) bool {
				return designation.Store
			}), false
		}
	}
	return false, false
}

// Ends the waiting items entry ended, or, for a nil entry, the newest state did, read whether that is the log's end by
// now, and tells their person: the approvals event, and the question they had answered, asked again where the answer did
// not take effect. False where the record did not read or keep what ended, which then waits on.
func (self *Sidecar) settleOwnProposals(authority SidecarAuthority, entry *SidecarAuthorityEntry, read bool) bool {
	waiting, err := self.waitingOwnProposals()
	if err != nil {
		self.log.Warningf("[identity]the acts that wait for others were not read: %s", err)
		return false
	}
	type end struct {
		outcome  string
		at       uint64
		position uint64
	}
	// the verified state is read outside the record's lock, as an entry's alarms read it (applyAlarmEntry)
	ends := map[Id]end{}
	for _, item := range waiting {
		if outcome, at := self.ownProposalOutcome(authority, item, entry, read); outcome != "" {
			ends[item.ItemId] = end{outcome: outcome, at: at, position: item.Position}
		}
	}
	if len(ends) == 0 {
		return true
	}
	ended := []*sidecarApprovalRecord{}
	err = func() error {
		self.alarms.stateLock.Lock()
		defer self.alarms.stateLock.Unlock()
		record, err := self.loadAlarmRecord()
		if err != nil {
			return err
		}
		for _, item := range record.Items {
			if end, ok := ends[item.ItemId]; ok && item.Proposal != nil && item.Proposal.Outcome == "" {
				item.Position, item.Proposal.Outcome, item.Proposal.EndedAt = end.position, end.outcome, end.at
				if item.Proposal.SignedAt == 0 {
					// its own entry may still come here, and must find the item (boundOwnProposals)
					item.Proposal.SignedAt = end.position
				}
				copied, proposal := *item, *item.Proposal
				copied.Proposal = &proposal
				ended = append(ended, &copied)
			}
		}
		self.boundOwnProposals(record)
		return self.persistAlarmRecord(record)
	}()
	if err != nil {
		self.log.Warningf("[identity]the end of an act that waited for others was not recorded: %s", err)
		return false
	}
	for _, item := range ended {
		if !item.Proposal.Silent {
			self.emitEvent(SidecarEvent{Kind: SidecarEventApprovalPending, SidecarId: item.SidecarId, ApprovalId: &item.ItemId})
		}
		// once for one statement: the person may have answered again since, and that answer stands
		if item.Proposal.Outcome != SidecarProposalEffective && !item.Proposal.Asked {
			if _, err := self.askAgain(sidecarSignedAnswerOf(bridge.SignedType(item.Proposal.StatementType), item.Proposal.Statement)); err != nil {
				self.log.Warningf("[identity]a person was not asked again after their act lapsed: %s", err)
			}
		}
	}
	return true
}

// Copies of the items that wait still, silent ones included.
func (self *Sidecar) waitingOwnProposals() ([]*sidecarApprovalRecord, error) {
	self.alarms.stateLock.Lock()
	defer self.alarms.stateLock.Unlock()
	record, err := self.loadAlarmRecord()
	if err != nil {
		return nil, err
	}
	waiting := []*sidecarApprovalRecord{}
	for _, item := range record.Items {
		if item.Proposal != nil && item.Proposal.Outcome == "" {
			copied := *item
			waiting = append(waiting, &copied)
		}
	}
	return waiting, nil
}

// Has the log read once the first waiting act's time is over, since a log nobody writes to brings no entry that says so.
// Replaces the watch that stood.
func (self *Sidecar) watchOwnProposals() {
	waiting, err := self.waitingOwnProposals()
	if err != nil || len(waiting) == 0 || self.ctx == nil {
		return
	}
	first := slices.MinFunc(waiting, func(a *sidecarApprovalRecord, b *sidecarApprovalRecord) int {
		return cmp.Compare(a.Proposal.NotAfterMs, b.Proposal.NotAfterMs)
	})
	self.watchOwnProposalsAfter(time.UnixMilli(first.Proposal.NotAfterMs).Add(self.settings.alarmSettings().ProposalLapseMargin).Sub(self.statementTime()))
}

// The one watch, in place of the one that stood: a read of the log after timeout.
func (self *Sidecar) watchOwnProposalsAfter(timeout time.Duration) {
	stop := self.clock.AfterFunc(max(timeout, 0), func() { go self.readLapsedProposals() })
	self.alarms.stateLock.Lock()
	previous := self.alarms.stopProposals
	self.alarms.stopProposals = stop
	self.alarms.stateLock.Unlock()
	if previous != nil {
		previous()
	}
}

// Reads the log to its end and ends the acts whose time is over. A log out of reach may hold the signature that
// completed one, so nothing is said to have lapsed until it was read: it is read again later, as it is where the record,
// on a full disk or a locked key store, did not take what ended.
func (self *Sidecar) readLapsedProposals() {
	authority := self.authority()
	if authority == nil || self.ctx.Err() != nil {
		// the authority's installation watches again
		return
	}
	retry := self.settings.alarmSettings().ProposalLapseRetryInterval
	// SidecarAuthorityCatchUp, which the page Worker's leg does not name
	if catchUp, ok := authority.(interface {
		CatchUp(ctx context.Context) error
	}); ok {
		ctx, cancel := context.WithCancel(self.ctx)
		stop := self.clock.AfterFunc(retry, cancel)
		err := catchUp.CatchUp(ctx)
		stop()
		cancel()
		if err != nil {
			if self.ctx.Err() == nil {
				self.watchOwnProposalsAfter(retry)
			}
			return
		}
	}
	if !self.settleOwnProposals(authority, nil, true) {
		if self.ctx.Err() == nil {
			self.watchOwnProposalsAfter(retry)
		}
		return
	}
	self.watchOwnProposals()
}

// How item's act stands, for a person to read; nil for an item of another kind.
func (self *Sidecar) proposalStanding(authority SidecarAuthority, item *sidecarApprovalRecord) *SidecarProposalStanding {
	proposal := item.Proposal
	if proposal == nil {
		return nil
	}
	standing := &SidecarProposalStanding{Outcome: proposal.Outcome, NotAfter: time.UnixMilli(proposal.NotAfterMs), EndedAt: proposal.EndedAt}
	if proposal.Outcome == "" {
		standing.Outcome = SidecarProposalWaiting
		if reader, ok := authority.(SidecarProposalProgressAuthority); ok {
			if proposalId, err := hex.DecodeString(item.ProposalId); err == nil {
				if progress, _ := reader.ProposalProgress(proposalId); progress != nil {
					standing.SignedBy, standing.WaitsFor, standing.Missing = progress.SignedBy, progress.WaitsFor, progress.Missing
				}
			}
		}
	}
	standing.Text = self.proposalText(authority, item, standing)
	return standing
}

// standing in words: what the act does, that it waits, for whose signature and until when, or how it ended.
func (self *Sidecar) proposalText(authority SidecarAuthority, item *sidecarApprovalRecord, standing *SidecarProposalStanding) string {
	act, undone := item.proposalAct()
	if holds, _ := sidecarStatementHolds(authority, item); holds {
		undone = "It was done all the same, as the log shows by now."
	}
	suspended := false
	if revokes, ok := authority.(SidecarRevokeAuthority); ok && item.SidecarId != nil {
		suspended = revokes.Suspended(*item.SidecarId)
	}
	notAfter := standing.NotAfter.UTC().Format(sidecarProposalTimeFormat)
	switch standing.Outcome {
	case SidecarProposalWaiting:
		if item.Position == 0 {
			return act + " was signed, and its time ended on " + notAfter + " before the network's answer came. This device has yet to read whether the network took it."
		}
		text := act + " has not taken effect: it waits for "
		switch {
		case standing.Missing == 0:
			text += "another Owner's or Admin's signature"
		case standing.Missing == 1:
			text += "one more Owner's or Admin's signature"
		default:
			text += fmt.Sprintf("%d more Owners' or Admins' signatures", standing.Missing)
		}
		if 0 < len(standing.WaitsFor) {
			names := self.proposalMemberNames()
			signers := make([]string, 0, len(standing.WaitsFor))
			for _, memberId := range standing.WaitsFor {
				if name := names[memberId]; name != "" {
					signers = append(signers, name)
				} else {
					signers = append(signers, "member "+memberId.String())
				}
			}
			text += " (" + strings.Join(signers, ", ") + ")"
		} else if 0 < standing.Missing {
			text += ", which no other member's device can give now"
		}
		text += ": `ur approve " + item.ProposalId + "` on their device."
		if suspended {
			text += " The device is suspended meanwhile."
		}
		if self.statementTime().Before(standing.NotAfter) {
			return text + " It lapses on " + notAfter + "."
		}
		return text + " Its time ended on " + notAfter + ", and this device has yet to read how it ended."
	case SidecarProposalEffective:
		if standing.EndedAt != 0 {
			return fmt.Sprintf("%s took effect, at entry %d.", act, standing.EndedAt)
		}
		return act + " took effect."
	case SidecarProposalLapsed:
		text := act + " lapsed on " + notAfter + " without the signatures it needed. " + undone
		if item.Position == 0 {
			text = act + " lapsed on " + notAfter + " before the network took it. " + undone
		} else if item.ProposalId == "" {
			text = act + " lapsed on " + notAfter + " before the network took all of it. " + undone
		}
		if suspended {
			text += " The device stays suspended."
		}
		return text
	case SidecarProposalVetoed:
		return act + " was vetoed. " + undone
	case SidecarProposalRefused:
		return act + " was refused by the network. " + undone
	}
	return act + " is closed: it took effect or lapsed while this device was away. Look at how things stand before you sign it again."
}

// What item's act is, and what holds where it did not take effect.
func (self *sidecarApprovalRecord) proposalAct() (act string, undone string) {
	named := func(what string, id *Id) string {
		switch {
		case self.Proposal.Name != "":
			return what + " " + self.Proposal.Name
		case id != nil:
			return what + " " + id.String()
		}
		return what
	}
	switch bridge.SignedType(self.Proposal.StatementType) {
	case bridge.SignedType_SIGNED_SIDECAR_REVOKE:
		return "The revocation of " + named("device", self.SidecarId), "The device is not revoked."
	case bridge.SignedType_SIGNED_SIDECAR_ADMIT:
		return "The admission of " + named("device", self.SidecarId), "The device is not admitted."
	case bridge.SignedType_SIGNED_MEMBER_REVOKE:
		return "The removal of " + named("member", self.MemberId), "The member is still in the Team."
	case bridge.SignedType_SIGNED_MEMBER_ADMIT:
		return "The new role of " + named("member", self.MemberId), "The role is unchanged."
	case bridge.SignedType_SIGNED_ADMIN_SET:
		return "The change of the Team's Owners and Admins", "The roles are unchanged."
	case bridge.SignedType_SIGNED_INDEXER_SET:
		if self.SidecarId != nil && self.Proposal.Leaves {
			return "The move of the network's storage away from " + named("device", self.SidecarId), "The storage stays there. Name its next holder again."
		}
		if self.SidecarId != nil {
			return "The naming of " + named("device", self.SidecarId) + " as the holder of the network's storage",
				"The storage stays where the network has it."
		}
	case bridge.SignedType_SIGNED_RECOVERY_BIND, bridge.SignedType_SIGNED_RECOVERY_REBIND:
		return "The new recovery code", "The new code recovers nothing."
	}
	return "A change of the Team's settings", "Nothing changed."
}
