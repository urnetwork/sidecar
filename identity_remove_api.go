// A Community revocation's removal at api (STORAGE-814 T16; §7.10's Community paragraph, owner decision 816's answer
// 15, D-TEAM-38, FS-139's revocation clause, FS-146's mechanism; question storage-plan-remove-client-signed, QD-1568).
//
// On Community the log is in a local store, an island or the network's holder, which applies a revocation only at its
// next config apply and may be away. So the act that signs a revocation also removes the subject's client at api, which
// connect, sockets and the edges read at once:
//
//	keep    in the same act (sidecarAct.Run), before any statement is kept or posted, each SidecarRevoke but reason
//	        `unpaired` (which leaves the device a client, D-ACL-29), each MemberRevoke, and each AuthorityProposal
//	        carrying one of those, gets the core namespace's pending-remove/<statement id> record: version 1, then the
//	        marshalled Signed, the same bytes the config post carries
//	post    each record goes to POST /network/remove-client {signed} at once, ahead of the act's config posts (the
//	        write queue) and whatever the holder's state, since it goes to api and never the store; a record is dropped
//	        once api answers, a removal or a refusal alike, and stays on a lost answer or an unavailable api
//	retry   a record api has not answered goes again every PendingRemoveRetryInterval while the Sidecar runs, and at
//	        each PostPendingStatements, which the daemon runs after a kill, ahead of the pending statements
//
// §7.10's stale revocations (identity_act_stale.go) keep no record: their post re-checks the Worker first and may drop
// them unposted, which a removal at api could not follow. Pro and Team (StorageMode hosted) keep no record: their
// revocation lands at api's own log, as today. Nothing here creates or unwraps a key.
//
// On every leg: root Id, no connect type.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The pending removes' prefix in the core namespace, and their record's version.
const (
	sidecarPendingRemovePrefix  = "pending-remove/"
	sidecarPendingRemoveVersion = 1
)

// One removal at api not yet answered.
type sidecarPendingRemove struct {
	// the statement's id, §7.9's, as its pending/ record names it
	id string
	// the marshalled Signed
	signed []byte
}

// Whether a statement of signedType with body removes a client at api on Community: a SidecarRevoke but `unpaired`, a
// MemberRevoke, or an AuthorityProposal carrying either.
func sidecarRemovesAtApi(signedType bridge.SignedType, body []byte) bool {
	switch signedType {
	case bridge.SignedType_SIGNED_SIDECAR_REVOKE:
		revoke := &bridge.SidecarRevoke{}
		if proto.Unmarshal(body, revoke) != nil {
			return false
		}
		return revoke.GetReason() != bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED
	case bridge.SignedType_SIGNED_MEMBER_REVOKE:
		return true
	case bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL:
		proposal := &protocol.AuthorityProposal{}
		if proto.Unmarshal(body, proposal) != nil {
			return false
		}
		inner := bridge.SignedType(proposal.GetStatementType())
		if inner == bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL {
			return false
		}
		return sidecarRemovesAtApi(inner, proposal.GetStatement())
	}
	return false
}

// Whether this device's revocations remove the client at api: on Community, any mode but hosted.
func (self *Sidecar) removesAtApi() bool {
	mode := self.StorageMode()
	return mode != StorageModeHosted && mode != ""
}

// The act's pending removes, from its statements and their signed bytes in act order: none off Community.
func (self *sidecarAct) pendingRemoves(signedStatements []*sidecarPendingStatement) ([]*sidecarPendingRemove, error) {
	if !self.sidecar.removesAtApi() {
		return nil, nil
	}
	removes := []*sidecarPendingRemove{}
	for index, statement := range self.statements {
		if statement.stale != nil || !sidecarRemovesAtApi(statement.signedType, statement.body) {
			continue
		}
		pending := signedStatements[index]
		id, err := pending.id()
		if err != nil {
			return nil, err
		}
		removes = append(removes, &sidecarPendingRemove{id: id, signed: pending.signed})
	}
	return removes, nil
}

// Keeps a pending remove, before its statement is kept.
func (self *Sidecar) keepPendingRemove(remove *sidecarPendingRemove) error {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return ErrSidecarNoIdentity
	}
	record := make([]byte, 0, 1+len(remove.signed))
	record = append(record, sidecarPendingRemoveVersion)
	return secrets.Put(sidecarPendingRemovePrefix+remove.id, append(record, remove.signed...))
}

// Every pending remove, in id order.
func (self *Sidecar) pendingRemoves() ([]*sidecarPendingRemove, error) {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return nil, ErrSidecarNoIdentity
	}
	names, err := secrets.List(sidecarPendingRemovePrefix)
	if err != nil {
		return nil, err
	}
	removes := []*sidecarPendingRemove{}
	for _, name := range names {
		record, err := secrets.Get(name)
		if errors.Is(err, ErrSidecarStoreAbsent) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if len(record) < 2 || record[0] != sidecarPendingRemoveVersion {
			return nil, fmt.Errorf("%w: a pending remove record", ErrSidecarStoreFailed)
		}
		removes = append(removes, &sidecarPendingRemove{id: strings.TrimPrefix(name, sidecarPendingRemovePrefix), signed: record[1:]})
	}
	return removes, nil
}

// Whether err is an answer of api's, a removal refused in a 200 or any status but one asking to come again: the
// record is done with. A lost answer, a 5xx, a 408 or a 429 is no answer.
func sidecarRemoveAnswered(err error) bool {
	apiErr := &SidecarApiError{}
	if !errors.As(err, &apiErr) {
		return false
	}
	switch {
	case apiErr.Status == http.StatusRequestTimeout, apiErr.Status == http.StatusTooManyRequests, http.StatusInternalServerError <= apiErr.Status:
		return false
	}
	return true
}

// Posts one pending remove to api, dropping it once api answers. An error means api did not answer, and it stays.
func (self *Sidecar) postPendingRemove(ctx context.Context, remove *sidecarPendingRemove) error {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return ErrSidecarNoIdentity
	}
	if self.sidecarApi == nil {
		return ErrStorageStoreUnreachable
	}
	testHookBarrier("identity.remove_api.post.before", remove.id)
	err := self.sidecarApi.RemoveClientSigned(ctx, remove.signed)
	testHookBarrier("identity.remove_api.post.after", remove.id)
	if err != nil && !sidecarRemoveAnswered(err) {
		return err
	}
	if err != nil {
		self.log.Warningf("[identity]api refused the removal of statement %s: %s", remove.id, err)
	}
	return secrets.Delete(sidecarPendingRemovePrefix + remove.id)
}

// Posts every pending remove once, in id order, whatever the holder's state. Answers how many stay, and the first
// error that left one.
func (self *Sidecar) postPendingRemoves(ctx context.Context) (int, error) {
	removes, err := self.pendingRemoves()
	if err != nil {
		return 0, err
	}
	left := 0
	var firstErr error
	for _, remove := range removes {
		if err := self.postPendingRemove(ctx, remove); err != nil {
			left += 1
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return left, firstErr
}

// The retry interval of a pending remove.
func (self *SidecarSettings) pendingRemoveRetryInterval() time.Duration {
	if self.PendingRemoveRetryInterval <= 0 {
		return 30 * time.Second
	}
	return self.PendingRemoveRetryInterval
}

// Posts the pending removes again every retry interval until none stays, or the Sidecar's context ends. On the
// Sidecar's clock, so a test moves it.
func (self *Sidecar) retryPendingRemoves() {
	ctx := self.ctx
	if ctx == nil {
		return
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-self.clock.After(self.settings.pendingRemoveRetryInterval()):
			}
			left, err := self.postPendingRemoves(ctx)
			if left == 0 && err == nil {
				return
			}
			if errors.Is(err, ErrSidecarNoIdentity) {
				return
			}
		}
	}()
}

// The act's removals at api, run by sidecarAct.Run once its statements are signed: each is kept, then posted at once,
// before the act keeps or posts any statement. An unanswered post leaves its record to the retry; only a failure to
// keep a record fails the act, before anything is posted.
func (self *sidecarAct) removeAtApi(ctx context.Context, signedStatements []*sidecarPendingStatement) error {
	removes, err := self.pendingRemoves(signedStatements)
	if err != nil || len(removes) == 0 {
		return err
	}
	for _, remove := range removes {
		if err := self.sidecar.keepPendingRemove(remove); err != nil {
			return err
		}
	}
	retry := false
	for _, remove := range removes {
		if err := self.sidecar.postPendingRemove(ctx, remove); err != nil {
			self.sidecar.log.Infof("[identity]the removal of statement %s at api goes again: %s", remove.id, err)
			retry = true
		}
	}
	if retry {
		self.sidecar.retryPendingRemoves()
	}
	return nil
}
