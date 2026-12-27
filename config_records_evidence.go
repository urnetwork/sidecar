// What the base a replay ends at says of a statement the records alone don't decide (config_unrecorded.go), and how its
// rows are held to the state the records give (config_records_replay.go; DESIGN §7.9's check row, owner decision 1174).
//
// The base decides only between two outcomes of a statement that stands in the log with its signatures. Its rows say
// which: its tail verdicts and its replay ring name the statements that took effect among the newest entries, and for an
// older one the row it writes keeps its position. Two kinds leave none: a proposal that closed or ran out since, and an
// enclave's designation that another took over. Those count as taken, and may be missing from the base's rows.

package sidecar

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a base's rows say of a statement.
type configEvidence int

const (
	// nothing either way
	configEvidenceNone configEvidence = iota
	configEvidenceTook
	configEvidenceRefused
)

// The evidence that a statement was taken or refused.
func configEvidenceOf(took bool) configEvidence {
	if took {
		return configEvidenceTook
	}
	return configEvidenceRefused
}

// How many decisions of a base a device keeps, the newest.
const configBaseDecidedMaxCount = 64

// A signed statement of the log whose outcome this device took from a base's rows, since the log alone doesn't give it
// and the base's own settings and access policy say otherwise, or the rows show that it never took effect. An Owner has
// to be able to see one: a removal by the directory's device that a base leaves out, or a device a base counts that no
// setting admits. Its JSON is what ur's control methods answer.
type ConfigBaseDecided struct {
	StatementId []byte `json:"statement_id"`
	// bridge.SignedType
	SignedType uint32 `json:"signed_type"`
	// The statement's position.
	N uint64 `json:"n"`
	// The device that signed it and whose device that is, nil for a recovery key and, the person, for a device with a tag
	// for its owner.
	SignerId       *Id `json:"signer_id,omitempty"`
	SignerMemberId *Id `json:"signer_member_id,omitempty"`
	// The device it acts on and whose device that is, or the person it acts on: what an Owner removes. Nil where the
	// statement names none, and MemberId also for a device with a tag for its owner.
	SidecarId *Id `json:"sidecar_id,omitempty"`
	MemberId  *Id `json:"member_id,omitempty"`
	// Whether the base's rows say that it took effect.
	Took bool `json:"took"`
	// The base, the device that signed it and whose device that is.
	BaseN              uint64 `json:"base_n"`
	BaseSignerId       Id     `json:"base_signer_id"`
	BaseSignerMemberId *Id    `json:"base_signer_member_id,omitempty"`
}

// Whose device it is, as the log so far gives it, else as the base does; nil for none.
func (self *configRecordsReplay) memberOf(sidecarId *Id) *Id {
	for _, state := range []*ConfigState{self.state, self.Folded} {
		if sidecarId == nil || state.sidecars[*sidecarId] == nil {
			continue
		}
		return configIdOrNil(state.sidecars[*sidecarId].GetMemberId())
	}
	return nil
}

// The device and the person a statement acts on, nil for each it names none of.
func (self *configRecordsReplay) subject(statement *configStatement) (*Id, *Id) {
	switch body := statement.body.(type) {
	case *protocol.SidecarAdmit:
		return configIdOrNil(body.GetSidecarId()), configIdOrNil(body.GetMemberId())
	case *protocol.AdmissionConfirm:
		sidecarId := configIdOrNil(body.GetSidecarId())
		return sidecarId, self.memberOf(sidecarId)
	case *bridge.SidecarRevoke:
		sidecarId := configIdOrNil(body.GetSidecarId())
		return sidecarId, self.memberOf(sidecarId)
	case *bridge.MemberRevoke:
		return nil, configIdOrNil(body.GetMemberId())
	}
	return nil, nil
}

// Whether the statement lets something in: the only kind noted where a base counts it, since a removal it counts takes
// nothing an admin couldn't take.
func configStatementGives(statement *configStatement) bool {
	switch configEffective(statement).body.(type) {
	case *protocol.SidecarAdmit, *protocol.AdmissionConfirm, *protocol.Delegation:
		return true
	}
	return false
}

// The statement whose rule wrote the rows: a completed proposal's own.
func configEffective(statement *configStatement) *configStatement {
	if statement.completes != nil {
		return statement.completes
	}
	return statement
}

// Keeps what was decided about one statement judged on the base, holding only the latest ones.
func (self *configRecordsReplay) note(statement *configStatement, took bool) {
	decided := &ConfigBaseDecided{
		StatementId:  bytes.Clone(statement.id[:]),
		SignedType:   uint32(configEffective(statement).signedType),
		N:            statement.n,
		Took:         took,
		BaseN:        self.Base.n,
		BaseSignerId: self.SignerId,
	}
	decided.BaseSignerMemberId = self.memberOf(&self.SignerId)
	decided.SidecarId, decided.MemberId = self.subject(configEffective(statement))
	if signer := statement.signers[0]; signer.Kind == ConfigSignerSidecar {
		signerId := signer.SidecarId
		decided.SignerId, decided.SignerMemberId = &signerId, self.memberOf(&signerId)
	}
	self.decided = append(self.decided, decided)
	if drop := len(self.decided) - configBaseDecidedMaxCount; 0 < drop {
		self.decided = slices.Delete(self.decided, 0, drop)
	}
}

// Takes a statement the base says nothing of: its row may be missing there.
func (self *configRecordsReplay) doubt(statement *configStatement) {
	switch body := statement.body.(type) {
	case *protocol.AuthorityProposal:
		self.doubtedProposals[statement.id] = true
	case *protocol.IndexerSet:
		if enclaveId, err := IdFromBytes(body.GetEnclaveId()); err == nil {
			self.unrecorded.doubted[configIndexerKey{scope: body.GetScope(), enclaveId: enclaveId}] = true
		}
	case *protocol.RepoCreate:
		self.doubtedRepos[configIdOrZero(body.GetRepoId())] = true
	}
}

// Whether the statement, refused here, creates a repo that an earlier one was taken for without the base's word, and the
// base says that this one did. The earlier one was refused then, and its repo leaves next and the state here.
func (self *configRecordsReplay) takesBackRepo(next *configStateBuilder, statement *configStatement) bool {
	if statement == nil {
		return false
	}
	create, ok := statement.body.(*protocol.RepoCreate)
	repoId := configIdOrZero(create.GetRepoId())
	if !ok || !self.doubtedRepos[repoId] || self.evidence(statement) != configEvidenceTook {
		return false
	}
	delete(self.doubtedRepos, repoId)
	aclRows := aclRowsCopy(self.state.aclRows)
	aclRows.Repos = slices.DeleteFunc(slices.Clone(aclRows.Repos), func(repo *protocol.AclRepo) bool { return bytes.Equal(repo.GetRepoId(), create.GetRepoId()) })
	self.state = configCopyState(self.state)
	self.state.aclRows = aclRows
	next.setAclRows(aclRows)
	self.tookBack = true
	return true
}

// Several of a statement's signers may meet a rule that reads the policy, and the row names one: the one the base's
// row names, where it is one of them.
func (self *configRecordsReplay) adoptSigner(statement *configStatement) {
	effective := configEffective(statement)
	if len(effective.signers) < 2 {
		return
	}
	switch body := effective.body.(type) {
	case *protocol.SidecarAdmit:
		row := self.Folded.sidecars[configIdOrZero(body.GetSidecarId())]
		if signer, ok := self.state.signerOfMember(effective.signers, row.GetSponsor()); ok {
			effective.rowSigner = signer
		}
	case *protocol.AdmissionConfirm:
		row := self.Folded.sidecars[configIdOrZero(body.GetSidecarId())]
		for _, confirmation := range row.GetConfirmations() {
			for _, signer := range effective.signers {
				if confirmation.GetAt() == statement.n && bytes.Equal(signer.RowsSigner(), confirmation.GetSigner()) {
					effective.rowSigner = signer
				}
			}
		}
	}
}

// The ID in raw, or the zero ID when raw is none.
func configIdOrZero(raw []byte) Id {
	id, _ := IdFromBytes(raw)
	return id
}

// The ID in raw, or nil when raw is none.
func configIdOrNil(raw []byte) *Id {
	id, err := IdFromBytes(raw)
	if err != nil {
		return nil
	}
	return &id
}

// What the base says came of a statement the state here lets through or not.
func (self *configRecordsReplay) evidence(statement *configStatement) configEvidence {
	if bits, tail := self.tailBits(statement.n); tail {
		return configEvidenceOf(bits != configTailRefused)
	}
	if self.Header.GetFoldedThrough()-statement.n < configStatementWindow {
		_, found := slices.BinarySearchFunc(self.Folded.ring, statement.n, func(entry configRingEntry, n uint64) int { return cmp.Compare(entry.n, n) })
		return configEvidenceOf(found)
	}
	return self.rowEvidence(configEffective(statement), statement.n)
}

// The same from the row the statement writes, for one the ring no longer names. Rows of devices, ordinary Delegations and
// registered keys never leave a base.
func (self *configRecordsReplay) rowEvidence(statement *configStatement, n uint64) configEvidence {
	base := self.Folded
	switch body := statement.body.(type) {
	case *protocol.SidecarAdmit:
		return configEvidenceOf(base.sidecars[configIdOrZero(body.GetSidecarId())].GetAdmittedAt() == n)
	case *protocol.AdmissionConfirm:
		return configEvidenceOf(slices.ContainsFunc(base.sidecars[configIdOrZero(body.GetSidecarId())].GetConfirmations(),
			func(confirmation *bridge.ConfirmationRow) bool { return confirmation.GetAt() == n }))
	case *bridge.SidecarRevoke:
		return configEvidenceOf(self.revokedAt(configIdOrZero(body.GetSidecarId()), body, n))
	case *bridge.MemberRevoke:
		return configEvidenceOf(self.memberRevokedAt(body.GetMemberId(), n))
	case *protocol.Delegation:
		return configEvidenceOf(base.delegations[string(statement.id[:])].GetAt() == n)
	case *protocol.DelegationRevoke:
		row := base.delegations[string(body.GetDelegationId())]
		return configEvidenceOf(row.GetEndedAt() == n || row.GetKeyDroppedAt() == n || self.parkedAt(n))
	case *protocol.KeyRegister:
		return configEvidenceOf(base.keys[string(body.GetKeyId())].GetAt() == n)
	case *protocol.KeyRevoke:
		return configEvidenceOf(base.keys[string(body.GetKeyId())].GetRevokedAt() == n)
	case *protocol.RepoCreate:
		return repoEvidence(base.aclRows.GetRepos(), body.GetRepoId(), n, statement.timeMs)
	case *protocol.IndexerSet:
		key := configIndexerKey{sidecarId: configIdOrZero(body.GetSidecarId()), scope: body.GetScope(), enclaveId: configIdOrZero(body.GetEnclaveId())}
		if merge := body.GetMerge(); merge != nil {
			return configEvidenceOf(base.hostedMergeTook(body, n))
		}
		row, held := base.indexers[key], self.state.indexers[key]
		switch {
		case row.GetAt() == n:
			return configEvidenceTook
		case body.GetRetire() && row != nil && row.GetAt() == held.GetAt():
			return configEvidenceRefused
		case body.GetRetire():
			return configEvidenceTook
		}
	case *protocol.AuthorityProposal:
		if base.proposals[statement.id] != nil {
			return configEvidenceTook
		}
	case *protocol.AuthorityCosign:
		if proposal := base.proposals[[sha256.Size]byte(body.GetProposalId())]; proposal != nil {
			return configEvidenceOf(slices.ContainsFunc(proposal.row.GetSigners(), func(signer *bridge.ProposalSigner) bool { return signer.GetAt() == n }))
		}
	}
	return configEvidenceNone
}

// The same for a repo's creation at n and timeMs: its row never leaves. It keeps the time of the creation until the repo
// first loses a holder, and the creator among its admins until that one is removed or added again.
func repoEvidence(repos []*protocol.AclRepo, repoId []byte, n uint64, timeMs int64) configEvidence {
	i := slices.IndexFunc(repos, func(repo *protocol.AclRepo) bool { return bytes.Equal(repo.GetRepoId(), repoId) })
	switch {
	case i < 0:
		return configEvidenceRefused
	case repos[i].GetHoldersShrunkAt() == 0:
		return configEvidenceOf(repos[i].GetHoldersShrunkTimeMs() == timeMs)
	case slices.ContainsFunc(repos[i].GetAdmins(), func(admin *protocol.AclRepoAdminRow) bool { return admin.GetAt() == n }):
		return configEvidenceTook
	}
	return configEvidenceNone
}

// Whether a cascade that began at n shows in the base's rows.
func (self *configRecordsReplay) parkedAt(n uint64) bool {
	for _, row := range self.Folded.sidecars {
		if slices.ContainsFunc(row.GetCascades(), func(span *bridge.CascadeSpanRow) bool { return span.GetUntil() == n }) {
			return true
		}
	}
	return false
}

// Whether the base's row of a device shows its revocation at n: its position, or for one revoked before, the cascade,
// the stronger reason or the Delegation's dropped key the later one leaves.
func (self *configRecordsReplay) revokedAt(sidecarId Id, revoke *bridge.SidecarRevoke, n uint64) bool {
	row, held := self.Folded.sidecars[sidecarId], self.state.sidecars[sidecarId]
	switch {
	case revoke.GetReason() == bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE:
		return slices.ContainsFunc(row.GetCascades(), func(span *bridge.CascadeSpanRow) bool { return span.GetUntil() == n })
	case held.GetRevokedAt() == 0:
		return row.GetRevokedAt() == n
	}
	return row.GetRevokeReason() == revoke.GetReason() ||
		self.Folded.delegations[string(row.GetDelegationId())].GetKeyDroppedAt() == n
}

// Whether the base's rows show the removal of a member at n, by the directory's device. It revokes each untagged device
// of the member that stands. A member with none is gone from the rows, unless a device of theirs was let in after n.
func (self *configRecordsReplay) memberRevokedAt(memberIdBytes []byte, n uint64) bool {
	memberId := configIdOrZero(memberIdBytes)
	for sidecarId, held := range self.state.sidecars {
		if heldMemberId, untagged := configRowMember(held); untagged && heldMemberId == memberId && held.GetRevokedAt() == 0 {
			return self.Folded.sidecars[sidecarId].GetRevokedAt() == n
		}
	}
	if self.Folded.members[memberId] != nil {
		return false
	}
	for _, row := range self.Folded.sidecars {
		if rowMemberId, untagged := configRowMember(row); untagged && rowMemberId == memberId && n < row.GetAdmittedAt() {
			return false
		}
	}
	return true
}

// Holds the base's rows, at its fold, to the state here: all that the log alone gives (configLogPart), and of the access
// rows the repos, the suspensions and the audit's opt-in.
func (self *configRecordsReplay) checkRows() error {
	held := configGenesisCompileRows(self.state.genesis, self.state.genesisChain)
	if self.state.base != nil {
		held = configCompileLogRows(self.state.logRows())
		held.Delegations = configKeptDelegationRows(held.Delegations, self.baseRetentionPoint())
	}
	// what was taken without the base's word may be missing there
	held.Proposals = slices.DeleteFunc(held.Proposals, func(row *bridge.ProposalRow) bool {
		id := [sha256.Size]byte(row.GetProposalId())
		return self.doubtedProposals[id] && self.Folded.proposals[id] == nil
	})
	held.Indexers = slices.DeleteFunc(held.Indexers, func(row *bridge.IndexerRow) bool {
		key := configIndexerKey{scope: protocol.IndexerScope(row.GetScope()), enclaveId: configIdOrZero(row.GetEnclaveId())}
		return self.unrecorded.doubted[key] && self.Folded.indexers[key] == nil
	})
	part, err := configLogPart(held)
	if err != nil {
		return err
	}
	// the ring also names statements this replay doesn't judge
	for _, row := range self.Rows.GetRing() {
		id, unjudged := self.unjudged[row.GetN()]
		retained := RetainedStatementId(id)
		if unjudged && bytes.Equal(retained[:], row.GetStatementId()) {
			part.Ring = append(part.Ring, row)
		}
	}
	slices.SortFunc(part.Ring, func(a *bridge.RingRow, b *bridge.RingRow) int { return cmp.Compare(a.GetN(), b.GetN()) })
	if err := configCompareLogPart(self.Rows, part); err != nil {
		return err
	}
	aclRows, err := self.keptAclRows()
	if err != nil {
		return err
	}
	return configCompareAclPart(self.Folded.aclRows, aclRows, self.state.genesis)
}

// The retention point of the base being checked, for the state at its fold. The base before it gives that point
// (foldRows): one in its tail where the fold didn't move, as after a changed setting, and else the newest here.
func (self *configRecordsReplay) baseRetentionPoint() uint64 {
	foldedThrough := self.Header.GetFoldedThrough()
	for n := foldedThrough + 1; n < self.Base.n; n += 1 {
		kept := self.entryAt(n)
		if kept == nil {
			break
		}
		if kept.entry.GetKind() == bridge.AuthEntryKindBase {
			return foldedThrough + 1
		}
	}
	return configRetentionPointAt(self.state.base, foldedThrough)
}

// The access rows that the log gives a base which folds through the state here, each person's own repos with the devices
// consented for that person now.
func (self *configRecordsReplay) keptAclRows() (*protocol.AclRows, error) {
	if self.state.base == nil {
		return &protocol.AclRows{}, nil
	}
	acl, err := self.state.Acl()
	if err != nil {
		return nil, err
	}
	kept := aclRowsCopy(configFoldedAclRows(self.state.aclRows, self.baseRetentionPoint(), self.state.timeMs))
	// the entries list them as they come (configAdvanceConsents), and a replay once, here
	kept.Repos, _ = acl.listConsentedOwnerDevices(kept.GetRepos())
	return kept, nil
}

// What a base keeps of the log's access rows, retentionPoint being its own and timeMs the time of the newest entry it
// folds: an admin removed before that point leaves (aclRowsKeptAt), and so does an audit that ended (compileAudit).
func configFoldedAclRows(rows *protocol.AclRows, retentionPoint uint64, timeMs int64) *protocol.AclRows {
	kept := aclRowsKeptAt(rows, retentionPoint)
	if notAfter, ok := aclAuditNotAfter(kept.GetAudit().GetAuditOptIn()); kept.GetAudit() != nil && ok && notAfter <= timeMs {
		kept = aclFoldAuditOptOut(kept)
	}
	return kept
}

// Holds a base's access rows to held, the log's: the repos, the suspensions, and an audit no wider than its opt-in. The
// rest is the policy's, and so is when a repo last lost a holder.
func configCompareAclPart(given *protocol.AclRows, held *protocol.AclRows, genesis *bridge.Genesis) error {
	givenRepos, heldRepos := configLogRepos(given, genesis), configLogRepos(held, genesis)
	for i := range max(len(givenRepos), len(heldRepos)) {
		if i < len(givenRepos) && i < len(heldRepos) && proto.Equal(givenRepos[i], heldRepos[i]) {
			continue
		}
		named := heldRepos
		if i < len(givenRepos) {
			named = givenRepos
		}
		return fmt.Errorf("rows: repo %s is not the log's at the fold", configIdOrZero(named[i].GetRepoId()))
	}
	suspensions := func(rows *protocol.AclRows) []*protocol.AclSuspension {
		sorted := &protocol.AclRows{Suspensions: slices.Clone(rows.GetSuspensions())}
		aclSortRows(sorted)
		return sorted.Suspensions
	}
	if !configRowsEqual(suspensions(given), suspensions(held)) {
		return errors.New("rows: suspensions are not the log's at the fold")
	}
	optIn := &protocol.AuditOptIn{}
	if err := proto.Unmarshal(held.GetAudit().GetAuditOptIn(), optIn); err != nil {
		return fmt.Errorf("rows: the audit's opt-in: %w", err)
	}
	if !bytes.Equal(given.GetAudit().GetAuditOptIn(), held.GetAudit().GetAuditOptIn()) ||
		slices.ContainsFunc(given.GetAudit().GetReaderAtoms(), func(reader []byte) bool {
			return !slices.ContainsFunc(optIn.GetReaderAtoms(), func(named []byte) bool { return bytes.Equal(named, reader) })
		}) {
		return errors.New("rows: the audit is not the log's at the fold")
	}
	return nil
}

// The repos of rows as the log alone gives them, by id: with the consented devices in order, without when each last lost
// a holder, and without the row that such a loss makes for the config repo (configSetShrunkAt).
func configLogRepos(rows *protocol.AclRows, genesis *bridge.Genesis) []*protocol.AclRepo {
	configRepo := &protocol.AclRepo{RepoId: genesis.GetConfigRepoId(), Kind: protocol.RepoKind_REPO_KIND_CONFIG}
	sorted := &protocol.AclRows{}
	for _, repo := range rows.GetRepos() {
		repo = proto.CloneOf(repo)
		repo.HoldersShrunkAt, repo.HoldersShrunkTimeMs = 0, 0
		repo.ConsentedSidecarIds = aclSortBytesList(repo.ConsentedSidecarIds)
		if !proto.Equal(repo, configRepo) {
			sorted.Repos = append(sorted.Repos, repo)
		}
	}
	aclSortRows(sorted)
	return sorted.Repos
}

// The state a base's rows give at its fold, before next applies its tail: what a replay asks.
func configFoldedState(next *configStateBuilder) *ConfigState {
	folded := next.snapshot()
	folded.chains = nil
	return folded
}

// Keeps what starts at bases found decided there, for the change audit and ur doctor: each statement once, the newest
// configBaseDecidedMaxCount.
func (self *ConfigClient) keepDecided(decided []*ConfigBaseDecided) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kept := slices.Clone(self.decided)
	for _, one := range decided {
		if one == nil {
			continue
		}
		i := slices.IndexFunc(kept, func(held *ConfigBaseDecided) bool {
			return bytes.Equal(held.StatementId, one.StatementId) && held.N == one.N
		})
		if 0 <= i {
			kept[i] = one
		} else {
			kept = append(kept, one)
		}
	}
	self.decided = kept[max(len(kept)-configBaseDecidedMaxCount, 0):]
}

// What keepDecided holds, oldest kept first.
func (self *ConfigClient) BaseDecided() []*ConfigBaseDecided {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.decided)
}
