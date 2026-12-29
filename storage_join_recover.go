//go:build !sidecar_http && !ios_extension

// Recovery by the member's code into a Community network's store (§10.8's Recovery, D-TEAM-37, D-SOCK-17; owner
// decision 816). A member's new device founds an island of its own at its first use, whose log binds no code, so the
// 12 words have nothing to act on there. What they recover is the network's store, on another device:
//
//	find      the join's own steps (storage_join.go): the listeners list, the holder's log read before any admission and
//	          verified, and the person's comparison of the safety number, which names the store the words go to
//	file      RecoverWithCode judges and signs its one statement on that store's log and posts it to the holder, which
//	          takes a recovery-signed statement from a client its store does not admit. The statement stays in the
//	          recovery's record and not among the island's pending ones, whose posts go to the island's log
//	join      once the log admits this device, at once, at an admin's cosign or at the window's end, the join
//	          completes as after any admission, and the store becomes the one in use
//	anchor    the next RecoverWithCode finds the store's log in use and goes on as on any network: the wraps from its
//	          holder, the anchor, then the repos
//
// A store the person has not confirmed, and a device that holds no island, are not this file's: RecoverWithCode then
// answers from the log in use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Gives a recovery the confirmed store, on the builds that join one.
func init() {
	recoveryConfirmedStore = (*Sidecar).storageJoinRecoveryStore
}

// The confirmed store's log as a recovery reads, judges and posts to it. Its verifier is this value's own, so nothing
// of the join's or the island's moves with it.
type storageJoinRecoveryStore struct {
	sidecar *Sidecar
	entry   *SocketListenerInfo

	stateLock sync.Mutex
	log       *ConfigLog
}

var (
	_ sidecarRecoveryStore      = (*storageJoinRecoveryStore)(nil)
	_ SidecarAuthorityProposals = (*storageJoinRecoveryStore)(nil)
	_ SidecarAuthorityRecovery  = (*storageJoinRecoveryStore)(nil)

	_ sidecarRecoveryStandingAuthority = (*storageJoinRecoveryStore)(nil)
)

// The store the person confirmed and that is not in use yet, its log read now; nil for none. island says whether this
// device still uses its own island, whose log is then no answer for a recovery that went to a store.
func (self *Sidecar) storageJoinRecoveryStore(ctx context.Context) (store sidecarRecoveryStore, island bool, err error) {
	if self.StorageMode() != StorageModeIsland {
		return nil, false, nil
	}
	// the store an export brought back to this device is where its person types the words
	if restored, err := self.storageRestoredRecovery(ctx); restored != nil || err != nil {
		return restored, true, err
	}
	join := self.storageJoin()
	join.stateLock.Lock()
	var confirmed *StorageJoinCandidate
	for _, candidate := range join.candidates {
		if candidate.Verified && candidate.Confirmed && !candidate.Declined && (confirmed == nil || candidate.HolderId.Cmp(confirmed.HolderId) < 0) {
			confirmed = candidate
		}
	}
	if confirmed != nil {
		confirmed = confirmed.clone()
	}
	join.stateLock.Unlock()
	if confirmed == nil {
		return nil, true, nil
	}
	opened := &storageJoinRecoveryStore{sidecar: self, entry: &SocketListenerInfo{
		SidecarId: confirmed.HolderId, AppMode: SocketStoreAppModeNetwork, StoreGenesis: slices.Clone(confirmed.GenesisSha256),
	}}
	if err := opened.CatchUp(ctx); err != nil {
		return nil, true, fmt.Errorf("the confirmed store: %w", err)
	}
	return opened, true, nil
}

// Reads the store's log from its first retained entry and verifies it as the join does.
func (self *storageJoinRecoveryStore) CatchUp(ctx context.Context) error {
	networkId := self.sidecar.NetworkId()
	if networkId == nil {
		return ErrSidecarNoIdentity
	}
	settings, device := self.sidecar.storageJoinSettings()
	ctx, cancel := context.WithTimeout(ctx, device.JoinReadTimeout)
	defer cancel()
	verified, err := self.sidecar.storageJoinRead(ctx, *networkId, self.entry, settings, device)
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.log = verified.log
	return nil
}

// Posts a recovery's statement to the store's holder. ErrSidecarActRefused where the holder refused the statement
// itself; any other error leaves what became of it unknown, a lost answer or a holder that is away.
func (self *storageJoinRecoveryStore) postRecovery(ctx context.Context, signed []byte) (*bridge.AuthPin, error) {
	if self.entry.AppMode == SocketStoreAppModeIsland {
		if err := self.sidecar.fileAtRestoredStore(ctx); err != nil {
			return nil, err
		}
	}
	settings, device := self.sidecar.storageJoinSettings()
	ctx, cancel := context.WithTimeout(ctx, device.JoinReadTimeout)
	defer cancel()
	client, closeClient, err := self.sidecar.storageJoinLogClient(self.entry, settings, device)
	if err != nil {
		return nil, err
	}
	defer closeClient()
	pin, err := client.PostConfigDelta(ctx, signed)
	apiErr := &SidecarApiError{}
	if errors.As(err, &apiErr) && !sidecarLogIsElsewhere(err) &&
		(apiErr.Status == http.StatusForbidden || apiErr.Status == http.StatusConflict || apiErr.Status == http.StatusBadRequest) {
		return nil, fmt.Errorf("%w: %w", ErrSidecarActRefused, err)
	}
	return pin, err
}

// The verified state at the newest read.
func (self *storageJoinRecoveryStore) state() *ConfigState {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.log.State()
}

// Judges a signed statement at the newest read's tip, appending nothing.
func (self *storageJoinRecoveryStore) JudgeStatement(signedBytes []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return configJudgeStatement(self.log, signedBytes, self.sidecar.statementTime())
}

// The newest read's tip.
func (self *storageJoinRecoveryStore) Pin() *bridge.AuthPin {
	return self.state().Pin()
}

// A copy of the store's row for the device; nil for one it does not admit.
func (self *storageJoinRecoveryStore) Admission(sidecarId Id) *AclSidecar {
	return configCloneAclSidecar(self.state().Sidecar(sidecarId))
}

// Reads the admission for a hash comparison, a rows-only log holding the key's hash and not the key.
func (self *storageJoinRecoveryStore) admissionForKeyHash(sidecarId Id) *AclSidecar {
	return self.state().admissionForKeyHash(sidecarId)
}

// A copy of the member's recovery binding in the store; nil for none.
func (self *storageJoinRecoveryStore) CurrentBinding(memberId Id) *bridge.RecoveryBindingRow {
	binding := self.state().CurrentBinding(memberId)
	if binding == nil {
		return nil
	}
	return proto.Clone(binding).(*bridge.RecoveryBindingRow)
}

// A copy of the row of a recovery still open in the store; nil for one closed, expired or unknown.
func (self *storageJoinRecoveryStore) PendingProposal(proposalId []byte) *bridge.ProposalRow {
	window, held := self.state().RecoveryWindow(proposalId)
	if !held || window.ClosedAt != 0 || window.Expired {
		return nil
	}
	return proto.Clone(window.Row).(*bridge.ProposalRow)
}

// How a recovery's statement stands at the newest read.
func (self *storageJoinRecoveryStore) recoveryStanding(statementId []byte) (sidecarRecoveryStanding, bool) {
	return self.state().recoveryStanding(statementId), true
}

// A copy of the values the store's log is judged by.
func (self *storageJoinRecoveryStore) Settings() *bridge.ProjectionSettings {
	return proto.Clone(self.state().Settings()).(*bridge.ProjectionSettings)
}

// The Recovery values the store's log is judged by.
func (self *storageJoinRecoveryStore) RecoverySettings() *ConfigRecoverySettings {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.log.RecoverySettings()
}

// The rest of an authority, which no recovery before its admission asks: this device acts on no log it is not in.

// None.
func (self *storageJoinRecoveryStore) MemberDevices(memberId Id) []*AclSidecar {
	return []*AclSidecar{}
}

// Never.
func (self *storageJoinRecoveryStore) Consented(sidecarId Id, memberId Id) bool {
	return false
}

// As the store's own state has it.
func (self *storageJoinRecoveryStore) PresenceRequired(statement *SidecarStatement) bool {
	return self.state().PresenceRequired(statement)
}

// None.
func (self *storageJoinRecoveryStore) LiveKeys(sidecarId Id) []*bridge.KeyRow {
	return []*bridge.KeyRow{}
}

// ErrSidecarActNoAuthority: no revocation is made here.
func (self *storageJoinRecoveryStore) Cascade(targetId Id, sinceN uint64) ([]DeviceRevokeItem, error) {
	return nil, ErrSidecarActNoAuthority
}

// Not known here.
func (self *storageJoinRecoveryStore) ProposedSince(lostAt time.Time) (n uint64, at time.Time, ok bool) {
	return 0, time.Time{}, false
}

// Never calls back, so there is nothing to remove.
func (self *storageJoinRecoveryStore) AddEntryCallback(callback SidecarAuthorityEntryFunction) func() {
	return func() {}
}
