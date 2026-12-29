//go:build !ios_extension

// Record authorization from one published config state and its folded ACL. Live reads sample the device clock once
// per view so expiring grants cannot outlive their expiry between config entries. Historical views use the time
// of the corresponding verified config entry.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The config and its immutable ACL at one point in time.
type configRecordAuth struct {
	state    *ConfigState
	acl      *AclState
	at       time.Time
	logsOnce sync.Once
	logs     RecordLogIds
	// whether a device that administers the Team record by a row stands, asked once a snapshot
	teamRecordKeptOnce sync.Once
	teamRecordKept     bool
}

var _ RecordMergeEntries = (*configRecordAuth)(nil)

// The record's authorization against a published snapshot. An absent snapshot or unusable ACL grants nothing.
func NewRecordAuthView(state *ConfigState) RecordAuthView {
	return newConfigRecordAuth(state, RealClock{}.Now())
}

// Binds a verified state to its evaluation time.
func newConfigRecordAuth(state *ConfigState, at time.Time) RecordAuthView {
	if state == nil {
		return RecordAuthUnavailable{}
	}
	acl, err := state.Acl()
	if err != nil || acl == nil {
		return RecordAuthUnavailable{}
	}
	return &configRecordAuth{state: state, acl: acl, at: at}
}

// The config pin this snapshot verified.
func (self *configRecordAuth) Pin() *bridge.AuthPin {
	return self.state.Pin()
}

// Whether the sidecar's admission is an enclave incarnation's, its capability bit 3 (DESIGN-COMPUTE §11.4): what the
// record's trust rules ask to tell the member's own enclave from another tagged sidecar (D-CTXH-9).
func (self *configRecordAuth) Enclave(sidecarId Id) bool {
	row := self.state.SidecarRow(sidecarId)
	return row != nil && configRowEnclave(row)
}

// The verified snapshot at the complete pin, including the chain value.
func (self *configRecordAuth) At(pin *bridge.AuthPin) (RecordAuthView, error) {
	state, err := self.state.StateAt(pin)
	switch {
	case errors.Is(err, ErrConfigPinAhead):
		return nil, fmt.Errorf("%w: %w", ErrRecordAuthAhead, err)
	case errors.Is(err, ErrConfigPinNotRetained):
		return nil, fmt.Errorf("%w: %w", ErrRecordAuthNotRetained, err)
	case errors.Is(err, ErrConfigPinOffChain):
		return nil, fmt.Errorf("%w: %w", ErrRecordAuthOffChain, err)
	case err != nil:
		return nil, err
	}
	return newConfigRecordAuth(state, time.UnixMilli(state.TimeMs())), nil
}

// A position resolves only to the chain the published state retained.
func (self *configRecordAuth) AtPosition(version uint64) (RecordAuthView, error) {
	if self.state.n < version {
		return nil, ErrRecordAuthAhead
	}
	chain, ok := self.state.chainAt(version)
	if !ok {
		return nil, ErrRecordAuthNotRetained
	}
	return self.At(&bridge.AuthPin{Version: version, Chain: chain[:]})
}

// The first later position at which neither writing nor depositing remained. A position this state does not tell
// answers neither.
func (self *configRecordAuth) RightEnded(repoId Id, sidecarId Id, after uint64) (int64, bool, error) {
	for position := after; position < self.state.n; {
		position++
		view, err := self.AtPosition(position)
		if err != nil {
			return 0, false, err
		}
		if !view.Writes(repoId, sidecarId) && !view.Deposits(repoId, sidecarId) {
			state, ok := view.(*configRecordAuth)
			if !ok {
				return 0, false, ErrRecordAuthNotRetained
			}
			return state.state.TimeMs(), true, nil
		}
	}
	return 0, false, nil
}

// The log's merge entry of the store with this Genesis, an ended one too.
func (self *configRecordAuth) HostedStoreMergeOf(sourceGenesisSha256 [sha256.Size]byte) (ConfigHostedMerge, bool) {
	return self.state.HostedStoreMergeOf(sourceGenesisSha256)
}

// The admitted writer key, including its tombstone.
func (self *configRecordAuth) IdentityKey(sidecarId Id) []byte {
	return bytes.Clone(self.state.IdentityKey(sidecarId))
}

// The member of an admitted untagged device.
func (self *configRecordAuth) Member(sidecarId Id) (Id, bool) {
	return (&configDirectoryAuth{state: self.state}).MemberOf(sidecarId)
}

// See recordApproverDevices: what ConfigSpendState.onceApprovalCapable judges a requester's answers by.
func (self *configRecordAuth) approverMember(sidecarId Id) (Id, bool) {
	sidecar := self.acl.sidecarState(sidecarId)
	if !aclConfigSignerAdmission(sidecar) || sidecar.memberId == (Id{}) {
		return Id{}, false
	}
	return sidecar.memberId, true
}

// See recordPersonAnswerAuth: a device a person answers approvals from, in a vault its owner's, elsewhere a log admin's.
func (self *configRecordAuth) PersonAnswers(repoId Id, sidecarId Id) bool {
	memberId, ok := self.approverMember(sidecarId)
	repo := self.acl.repos[repoId]
	if !ok || repo == nil || repo.deleted {
		return false
	}
	if repo.kind == protocol.RepoKind_REPO_KIND_VAULT {
		return repo.ownerId == memberId
	}
	return self.Admins(repoId, sidecarId)
}

// Whether the sidecar's admission stands at this view's time. Member and Sponsor go on naming whose a revoked or lapsed
// one was, for what it signed; one that is suspended or parked may come back.
func (self *configRecordAuth) WriterStands(sidecarId Id) bool {
	return configAdmissionStands(self.state.SidecarRow(sidecarId), self.at.UnixMilli())
}

// A tagged sidecar's live sponsor.
func (self *configRecordAuth) Sponsor(sidecarId Id) (Id, bool) {
	return self.state.Sponsor(sidecarId)
}

// The owner's device consent and this live vault's own consent row.
func (self *configRecordAuth) Consented(repoId Id, sidecarId Id) bool {
	repo := self.acl.repos[repoId]
	return repo != nil && !repo.deleted && repo.kind == protocol.RepoKind_REPO_KIND_VAULT &&
		repo.consents[sidecarId] && self.acl.ConsentedFor(sidecarId, repo.ownerId)
}

// A live record log's EVS rights, checked by the same ACL as the service exchange.
func (self *configRecordAuth) rights(repoId Id, sidecarId Id) AclEvsRights {
	repo := self.acl.repos[repoId]
	if repo == nil || repo.deleted {
		return 0
	}
	switch repo.kind {
	case protocol.RepoKind_REPO_KIND_VAULT:
		rights := self.acl.EvsAccess(AclSidecarSubject(sidecarId), repoId, AclTokenAudienceEvs, self.at).Rights
		if rights.Has(AclEvsWrite) {
			// a vault's writer, its owner's consented device, writes its own stream, which lands in seq order: the
			// deposit its write implies (QD-1173) is none of the record's, so its chain gap alarms at once
			// (record_pins.go)
			rights &^= AclEvsDeposit
		}
		return rights
	case protocol.RepoKind_REPO_KIND_TEAM_RECORD, protocol.RepoKind_REPO_KIND_DIRECTORY, protocol.RepoKind_REPO_KIND_RECORD:
		return self.acl.EvsAccess(AclSidecarSubject(sidecarId), repoId, AclTokenAudienceEvs, self.at).Rights
	case protocol.RepoKind_REPO_KIND_MAILBOX, protocol.RepoKind_REPO_KIND_SECRET:
		// These venues take read receipts, but are not themselves record logs (§16.8).
		rights := self.acl.EvsAccess(AclSidecarSubject(sidecarId), repoId, AclTokenAudienceEvs, self.at).Rights
		if rights.Has(AclEvsRead|AclEvsDeposit) && !rights.Has(AclEvsWrite) {
			return AclEvsDeposit
		}
	}
	return 0
}

// Whether the subject may read the log.
func (self *configRecordAuth) Reads(repoId Id, sidecarId Id) bool {
	return self.rights(repoId, sidecarId).Has(AclEvsRead)
}

// Whether the subject may write its stream.
func (self *configRecordAuth) Writes(repoId Id, sidecarId Id) bool {
	return self.rights(repoId, sidecarId).Has(AclEvsWrite)
}

// Whether the subject writes the Team record by its member's role alone while a device that a row has administer it
// stands, so that its own entries go there as deposits (recordKeepsStream).
func (self *configRecordAuth) WritesByRole(repoId Id, sidecarId Id) bool {
	repo := self.acl.repos[repoId]
	if repo == nil || repo.deleted || repo.kind != protocol.RepoKind_REPO_KIND_TEAM_RECORD ||
		!self.acl.EvsAccess(AclSidecarSubject(sidecarId), repoId, AclTokenAudienceEvs, self.at).ByRole {
		return false
	}
	self.loadLogs()
	if self.logs.TeamRecordId == nil || *self.logs.TeamRecordId != repoId {
		return self.acl.repoAdministeredByRow(repoId, self.at)
	}
	self.teamRecordKeptOnce.Do(func() {
		self.teamRecordKept = self.acl.repoAdministeredByRow(repoId, self.at)
	})
	return self.teamRecordKept
}

// Whether the live log's access log names the subject as an admin, by its RepoCreate or a RepoAdmin.
func (self *configRecordAuth) AdminsByRow(repoId Id, sidecarId Id) bool {
	repo, sidecar := self.acl.repos[repoId], self.acl.sidecarState(sidecarId)
	return repo != nil && sidecar != nil && repo.administeredBy(sidecar) && self.Admins(repoId, sidecarId)
}

// Whether the subject administers the live log.
func (self *configRecordAuth) Admins(repoId Id, sidecarId Id) bool {
	return self.rights(repoId, sidecarId).Has(AclEvsAdmin)
}

// Whether the subject may deposit.
func (self *configRecordAuth) Deposits(repoId Id, sidecarId Id) bool {
	return self.rights(repoId, sidecarId).Has(AclEvsDeposit)
}

// Read-only credentials and a vault's nonwriting readers may deposit only observed reads.
func (self *configRecordAuth) ReceiptOnly(repoId Id, sidecarId Id) bool {
	rights := self.rights(repoId, sidecarId)
	if !rights.Has(AclEvsDeposit) || rights.Has(AclEvsWrite) {
		return false
	}
	switch self.acl.repos[repoId].kind {
	case protocol.RepoKind_REPO_KIND_MAILBOX, protocol.RepoKind_REPO_KIND_SECRET:
		return true
	case protocol.RepoKind_REPO_KIND_VAULT:
		return rights.Has(AclEvsRead)
	}
	return rights.Has(AclEvsRead) && configRowReadOnly(self.state.SidecarRow(sidecarId))
}

// A compromise span reaching a permanent revocation voids the writer from its start. A later compromise can extend a
// lost revocation backwards. A collateral park that ended before a revocation does not permanently void the writer.
func (self *configRecordAuth) CompromisedSince(sidecarId Id) (uint64, bool) {
	return sidecarRowCompromisedSince(self.state.SidecarRow(sidecarId))
}

// Folds the live record logs once per snapshot. Repo ids break ties in the earliest retained creator rows.
func (self *configRecordAuth) loadLogs() {
	self.logsOnce.Do(func() {
		team := self.state.TeamSettings()
		self.logs = RecordLogIds{Team: team.Team, TeamCost: team.RecordCost}
		earlier := func(repo *protocol.AclRepo, current Id) bool {
			return current == (Id{}) || directoryRepoCreatedAt(repo) < directoryRepoCreatedAt(self.acl.Repo(current))
		}
		for _, id := range self.acl.RepoIds() {
			repo, live := directoryRepoRow(self.acl, id)
			if !live {
				continue
			}
			switch repo.GetKind() {
			case protocol.RepoKind_REPO_KIND_DIRECTORY:
				if self.logs.DirectoryId == nil || earlier(repo, *self.logs.DirectoryId) {
					self.logs.DirectoryId = &id
				}
			case protocol.RepoKind_REPO_KIND_TEAM_RECORD:
				if self.logs.TeamRecordId == nil || earlier(repo, *self.logs.TeamRecordId) {
					self.logs.TeamRecordId = &id
				}
			case protocol.RepoKind_REPO_KIND_RECORD:
				self.logs.LedgerIds = append(self.logs.LedgerIds, id)
			}
		}
	})
}

// The team logs and ledger ids in the published config.
func (self *configRecordAuth) Logs() *RecordLogIds {
	self.loadLogs()
	logs := self.logs
	logs.LedgerIds = slices.Clone(logs.LedgerIds)
	if logs.TeamRecordId != nil {
		id := *logs.TeamRecordId
		logs.TeamRecordId = &id
	}
	if logs.DirectoryId != nil {
		id := *logs.DirectoryId
		logs.DirectoryId = &id
	}
	return &logs
}

// The member's live vault with the earliest creation.
func (self *configRecordAuth) Vault(memberId Id) (Id, bool) {
	id, ok := self.acl.memberVaultIds[memberId]
	return id, ok
}

// Whether the sidecar makes memberId's vault (recordVaultCreator), for a person who asks why there is none yet.
func (self *configRecordAuth) VaultCreator(sidecarId Id, memberId Id) bool {
	return recordVaultCreator(self.acl, sidecarId, memberId)
}

// Whether the sidecar makes memberId's vault: a consented device of the member's that signs for a person (§16.6's
// config_signer), so neither read_only nor suspended.
func recordVaultCreator(acl *AclState, sidecarId Id, memberId Id) bool {
	return acl.ConsentedFor(sidecarId, memberId) && acl.ApprovalCapable(sidecarId)
}

// The audit reader set that requires a second receipt in the team log.
func (self *configRecordAuth) AuditReaders(repoId Id, at time.Time) []Id {
	return self.acl.AuditReaders(repoId, at)
}

// Resolve only an active agents' incarnation with a consented signer
// and the actual read and write rights to the sponsor's own vault.
// The record verifier supplies the historical snapshot at the push.
// The scheduler supplies a fresh view for each operation.
func (self *configRecordAuth) programRunnerVault(runner Id) (Id, Id, bool) {
	if self == nil || runner == (Id{}) {
		return Id{}, Id{}, false
	}
	row := self.state.SidecarRow(runner)
	admission, ok := ConfigRowEnclaveAdmission(row)
	if !ok || !admission.Agents || !self.acl.EvsMember(runner, admission.MemberId, self.at) {
		return Id{}, Id{}, false
	}
	vault, ok := self.Vault(admission.MemberId)
	if !ok || recordIsTeamLog(self, vault) {
		return Id{}, Id{}, false
	}
	return admission.MemberId, vault, true
}
