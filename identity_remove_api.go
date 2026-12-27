// A Community revocation's removal at api (STORAGE-814 T16; §7.10's Community paragraph, owner decision 816's answer
// 15, D-TEAM-38, FS-139's revocation clause, FS-146's mechanism; question storage-plan-remove-client-signed, QD-1568).
//
// On Community the log is in a local store, an island or the network's holder, which applies a revocation only at its
// next config apply and may be away. So the act that signs a revocation also removes the subject's client at api, which
// connect, sockets and the edges read at once:
//
//	keep    in the same act (sidecarAct.Run), before any statement is kept, each SidecarRevoke but reason `unpaired`
//	        (which leaves the device a client, D-ACL-29), each MemberRevoke, and each AuthorityProposal carrying one of
//	        those, gets the core namespace's pending-remove/<statement id> record: version 1, a kind byte, 0 for a
//	        plain removal and 1 for §7.10's stale revocation, which then adds its Worker's and member's ids, then the
//	        marshalled Signed, the same bytes the config post carries; a record that does not keep takes the act's
//	        others back, and the act fails with nothing kept, and a statement that then does not keep takes back its
//	        removal and those of the statements after it, so none is left to go for a statement the act did not keep
//	post    once the act's statements are kept too, so a kill at any post loses none, each record goes to POST
//	        /network/remove-client {signed} at once, ahead of the act's config posts (the write queue) and whatever the
//	        holder's state, since it goes to api and never the store; a stale revocation's is re-checked first, as its
//	        config post is (D-TEAM-29: again before each post or retry), and dropped unposted where its Worker holds a
//	        leaf again; a record is dropped once api answers, a removal or a refusal alike, and stays on a lost answer,
//	        a 401 (this device's token refused, not the removal), a 408, a 429, a 5xx, no token or an unavailable api
//	stays   api ends the removed device's sign-in to URnetwork too, unless another device lives on it that the log admits
//	        with the removal in it, as after a person started over on the same app (owner decision 1592). api holds no
//	        log and believes no row of its own there, so each post names the member's other devices that stand in this
//	        device's verified log; none is named after a compromise, or where no log is at hand, and the sign-in ends
//	refused what api refused is told where the act was a person's (DeviceRevocation.StillSignedIn): the log takes the
//	        device out all the same, but its app stays signed in until somebody else removes it
//	retry   a record api has not answered goes again every PendingRemoveRetryInterval while the Sidecar runs, one loop
//	        at a time, and at each repost of the pending statements, ahead of them: the daemon's at each generation's
//	        start, which is how a removal outlives a kill, and PostPendingStatements (postPendingStatements)
//
// After a restore of api's database this device's removals since the backup go again: identity_remove_again.go.
//
// Pro and Team (StorageMode hosted) keep no record: their revocation lands at api's own log, as today. Nothing here
// creates or unwraps a key.
//
// On every leg: root Id, no connect type.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The pending removes' prefix in the core namespace, and their record's values.
const (
	sidecarPendingRemovePrefix    = "pending-remove/"
	sidecarPendingRemoveVersion   = 1
	sidecarPendingRemoveKindPlain = 0
	sidecarPendingRemoveKindStale = 1
	// the version and kind bytes; a stale removal's Worker and member ids follow
	sidecarPendingRemoveHeaderLength      = 2
	sidecarPendingRemoveStaleHeaderLength = sidecarPendingRemoveHeaderLength + 16 + 16
)

// api's refusals of a signed removal that leave nothing signed in.
const (
	sidecarRemoveNoSubject = "no_subject"
	sidecarRemoveNotLocal  = "not_local"
)

// One removal at api not yet answered.
type sidecarPendingRemove struct {
	// the statement's id, §7.9's, as its pending/ record names it
	id string
	// the marshalled Signed
	signed []byte
	// set for §7.10's stale revocation, which each post re-checks
	stale *sidecarStaleRevocation
	// api's refusal, once it gave one: never kept
	refusal *SidecarApiError
	// api answered it, a removal or a refusal: never kept
	answered bool
}

// A loop that posts again what stayed unanswered, one at a time (Sidecar.retryUntilNoneStays): the removals'
// (Sidecar.apiRemovalRetry) and the statements' (Sidecar.pendingStatementRetry).
type sidecarRetryLoop struct {
	stateLock sync.Mutex
	// closed as the running loop ends; nil while none runs
	running chan struct{}
	// whether a post left a record unanswered while the loop ran, so it goes round once more
	again bool
	// whether that was since the loop's last round, so its wait starts short again
	asked bool
}

// Whether the loop was asked for since the last call.
func (self *sidecarRetryLoop) takeAsked() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	asked := self.asked
	self.asked = false
	return asked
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

// The device that a statement of signedType with body removes as lost, itself or as what a proposal carries: the one
// removal whose sign-in stays where another admitted device lives on it.
func sidecarRemovesLost(signedType bridge.SignedType, body []byte) (Id, bool) {
	if signedType == bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL {
		proposal := &protocol.AuthorityProposal{}
		if proto.Unmarshal(body, proposal) != nil {
			return Id{}, false
		}
		signedType, body = bridge.SignedType(proposal.GetStatementType()), proposal.GetStatement()
	}
	if signedType != bridge.SignedType_SIGNED_SIDECAR_REVOKE {
		return Id{}, false
	}
	revoke := &bridge.SidecarRevoke{}
	if proto.Unmarshal(body, revoke) != nil || revoke.GetReason() != bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST {
		return Id{}, false
	}
	sidecarId, err := IdFromBytes(revoke.GetSidecarId())
	return sidecarId, err == nil
}

// The devices of removedId's member that stand at state once removedId is out: persons' own, no tagged or ephemeral one.
// A removal as lost takes no other device's standing, so state may be from before it.
func sidecarAdmittedWithout(state *ConfigState, removedId Id) []Id {
	memberId, untagged := configRowMember(state.SidecarRow(removedId))
	if !untagged {
		return nil
	}
	admitted := []Id{}
	for _, sidecarId := range state.SidecarIds() {
		row := state.SidecarRow(sidecarId)
		if rowMemberId, untagged := configRowMember(row); untagged && rowMemberId == memberId && sidecarId != removedId &&
			!row.GetEphemeral() && gkmRowStanding(row) {
			admitted = append(admitted, sidecarId)
		}
	}
	return admitted
}

// The devices whose sign-ins stay with remove, by the log as this device verified it: none where it holds no log now.
func (self *Sidecar) admittedWith(remove *sidecarPendingRemove) []Id {
	signed := &bridge.Signed{}
	if proto.Unmarshal(remove.signed, signed) != nil {
		return nil
	}
	removedId, lost := sidecarRemovesLost(bridge.SignedType(signed.GetType()), signed.GetBody())
	if !lost {
		return nil
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return nil
	}
	return sidecarAdmittedWithout(state, removedId)
}

// Whether a refusal leaves the removed device signed in: any but that api knows no such device, or that the network's
// log is api's, which applies the revocation itself.
func (self *sidecarPendingRemove) leavesSignedIn() bool {
	return self.refusal != nil && self.refusal.Code != sidecarRemoveNoSubject && self.refusal.Code != sidecarRemoveNotLocal
}

// Whether this device's revocations remove the client at api: on Community, any mode but hosted.
func (self *Sidecar) removesAtApi() bool {
	mode := self.StorageMode()
	return mode != StorageModeHosted && mode != ""
}

// The record's bytes.
func (self *sidecarPendingRemove) encode() []byte {
	record := make([]byte, 0, sidecarPendingRemoveStaleHeaderLength+len(self.signed))
	record = append(record, sidecarPendingRemoveVersion)
	if self.stale == nil {
		record = append(record, sidecarPendingRemoveKindPlain)
	} else {
		record = append(record, sidecarPendingRemoveKindStale)
		record = append(record, self.stale.workerId[:]...)
		record = append(record, self.stale.memberId[:]...)
	}
	return append(record, self.signed...)
}

// A record's removal, or ErrSidecarStoreFailed for bytes no version of this file writes.
func decodeSidecarPendingRemove(id string, record []byte) (*sidecarPendingRemove, error) {
	if len(record) < sidecarPendingRemoveHeaderLength || record[0] != sidecarPendingRemoveVersion {
		return nil, fmt.Errorf("%w: a pending remove record", ErrSidecarStoreFailed)
	}
	remove := &sidecarPendingRemove{id: id}
	switch record[1] {
	case sidecarPendingRemoveKindPlain:
		remove.signed = record[sidecarPendingRemoveHeaderLength:]
	case sidecarPendingRemoveKindStale:
		if len(record) < sidecarPendingRemoveStaleHeaderLength {
			return nil, fmt.Errorf("%w: a pending remove record", ErrSidecarStoreFailed)
		}
		stale := &sidecarStaleRevocation{}
		copy(stale.workerId[:], record[2:18])
		copy(stale.memberId[:], record[18:34])
		remove.stale = stale
		remove.signed = record[sidecarPendingRemoveStaleHeaderLength:]
	default:
		return nil, fmt.Errorf("%w: a pending remove record", ErrSidecarStoreFailed)
	}
	if len(remove.signed) == 0 {
		return nil, fmt.Errorf("%w: a pending remove record", ErrSidecarStoreFailed)
	}
	return remove, nil
}

// The act's pending removes, from its statements and their signed bytes in act order: none off Community.
func (self *sidecarAct) pendingRemoves(signedStatements []*sidecarPendingStatement) ([]*sidecarPendingRemove, error) {
	if !self.sidecar.removesAtApi() {
		return nil, nil
	}
	removes := []*sidecarPendingRemove{}
	for index, statement := range self.statements {
		if !sidecarRemovesAtApi(statement.signedType, statement.body) {
			continue
		}
		pending := signedStatements[index]
		id, err := pending.id()
		if err != nil {
			return nil, err
		}
		removes = append(removes, &sidecarPendingRemove{id: id, signed: pending.signed, stale: statement.stale})
	}
	return removes, nil
}

// Keeps a pending remove, before its statement is kept.
func (self *Sidecar) keepPendingRemove(remove *sidecarPendingRemove) error {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return ErrSidecarNoIdentity
	}
	return secrets.Put(sidecarPendingRemovePrefix+remove.id, remove.encode())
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
		remove, err := decodeSidecarPendingRemove(strings.TrimPrefix(name, sidecarPendingRemovePrefix), record)
		if err != nil {
			return nil, err
		}
		removes = append(removes, remove)
	}
	return removes, nil
}

// Whether err is api's answer about the removal, a refusal in a 200 or any 4xx but 401, 408 and 429: the record is
// done with. A 401 refused this device's token, not the removal, and a refreshed one goes again; a lost answer, a 408,
// a 429, a 5xx or no token is no answer either.
func sidecarRemoveAnswered(err error) bool {
	apiErr := &SidecarApiError{}
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.Status {
	case http.StatusUnauthorized, http.StatusRequestTimeout, http.StatusTooManyRequests:
		return false
	}
	return apiErr.Status < http.StatusInternalServerError
}

// Posts one pending remove to api, dropping it once api answers; a stale revocation's is re-checked first, and dropped
// unposted where its Worker holds a leaf again. An error means api did not answer or the re-check did not run, and it
// stays.
func (self *Sidecar) postPendingRemove(ctx context.Context, remove *sidecarPendingRemove) error {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return ErrSidecarNoIdentity
	}
	if self.sidecarApi == nil {
		// no api client, as identity's other api calls answer it; the record stays for one
		return ErrSidecarClosed
	}
	if remove.stale != nil {
		post, err := self.recheckStaleRevocation(ctx, remove.stale)
		if err != nil {
			return err
		}
		if !post {
			return secrets.Delete(sidecarPendingRemovePrefix + remove.id)
		}
	}
	testHookBarrier("identity.remove_api.post.before", remove.id)
	err := self.sidecarApi.RemoveClientSigned(ctx, remove.signed, self.admittedWith(remove))
	testHookBarrier("identity.remove_api.post.after", remove.id)
	if err != nil && !sidecarRemoveAnswered(err) {
		return err
	}
	remove.answered = true
	if errors.As(err, &remove.refusal) {
		self.log.Warningf("[identity]api refused the removal of statement %s: %s", remove.id, err)
	}
	return secrets.Delete(sidecarPendingRemovePrefix + remove.id)
}

// Posts each of removes once, in order, whatever the holder's state. Answers how many stay, and the first error that
// left one.
func (self *Sidecar) postRemoves(ctx context.Context, removes []*sidecarPendingRemove) (int, error) {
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

// Posts every pending remove once, in id order. Answers how many stay, and the first error that left one.
func (self *Sidecar) postPendingRemoves(ctx context.Context) (int, error) {
	removes, err := self.pendingRemoves()
	if err != nil {
		return 0, err
	}
	return self.postRemoves(ctx, removes)
}

// Posts removes at once, the retry loop taking any api leaves unanswered.
func (self *Sidecar) postRemovesAtApi(ctx context.Context, removes []*sidecarPendingRemove) {
	if left, err := self.postRemoves(ctx, removes); 0 < left {
		self.log.Infof("[identity]%d removals at api go again: %s", left, err)
		self.retryPendingRemoves()
	}
}

// Posts every pending remove at once, ahead of a repost of the pending statements (postPendingStatements), the retry
// loop taking any api leaves unanswered.
func (self *Sidecar) repostPendingRemoves(ctx context.Context) {
	removes, err := self.pendingRemoves()
	if err != nil {
		if !errors.Is(err, ErrSidecarNoIdentity) {
			self.log.Infof("[identity]the pending removals at api did not read: %s", err)
		}
		return
	}
	self.postRemovesAtApi(ctx, removes)
}

// The retry interval of a pending remove.
func (self *SidecarSettings) pendingRemoveRetryInterval() time.Duration {
	if self.PendingRemoveRetryInterval <= 0 {
		return 30 * time.Second
	}
	return self.PendingRemoveRetryInterval
}

// Posts the pending removes again every retry interval until none stays, or the Sidecar's context ends.
func (self *Sidecar) retryPendingRemoves() {
	self.retryUntilNoneStays(&self.apiRemovalRetry, func(int) time.Duration {
		return self.settings.pendingRemoveRetryInterval()
	}, func(ctx context.Context) (bool, error) {
		left, err := self.postPendingRemoves(ctx)
		return 0 < left, err
	})
}

// Runs post after each wait until it leaves nothing and fails at nothing, the device has no identity, or the Sidecar's
// context ends: one loop of state at a time, a call while one runs sending it round once more. wait is given how many
// rounds went since the loop was last asked for. On the Sidecar's clock, so a test moves it.
func (self *Sidecar) retryUntilNoneStays(state *sidecarRetryLoop, wait func(round int) time.Duration, post func(ctx context.Context) (bool, error)) {
	ctx := self.ctx
	if ctx == nil {
		return
	}
	state.stateLock.Lock()
	if state.running != nil {
		state.again, state.asked = true, true
		state.stateLock.Unlock()
		return
	}
	running := make(chan struct{})
	state.running = running
	state.again, state.asked = false, false
	state.stateLock.Unlock()
	// Ends the loop, unless it is to go round once more: with nothing left, a call since the last round asked for
	// another. The check and the end are one hold of the lock, so a call never finds the loop running once the loop
	// has decided to end, and a record that call left is never stranded.
	end := func(force bool) bool {
		state.stateLock.Lock()
		defer state.stateLock.Unlock()
		if !force && state.again {
			state.again = false
			return false
		}
		state.running = nil
		state.again = false
		close(running)
		return true
	}
	go func() {
		for round := 0; ; round += 1 {
			select {
			case <-ctx.Done():
				end(true)
				return
			case <-self.clock.After(wait(round)):
			}
			left, err := post(ctx)
			if errors.Is(err, ErrSidecarNoIdentity) {
				end(true)
				return
			}
			if !left && err == nil && end(false) {
				return
			}
			if state.takeAsked() {
				round = -1
			}
		}
	}()
}

// Takes back the records of removes an act kept and then failed, so none goes to api.
func (self *Sidecar) dropPendingRemoves(removes []*sidecarPendingRemove) {
	if len(removes) == 0 {
		return
	}
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return
	}
	for _, remove := range removes {
		if err := secrets.Delete(sidecarPendingRemovePrefix + remove.id); err != nil {
			self.log.Warningf("[identity]a kept removal at api was not taken back: %s", err)
		}
	}
}

// The act's removals at api, kept by sidecarAct.Run once its statements are signed and before any is kept: none off
// Community. A record that does not keep takes back those kept before it, so the act fails with nothing kept.
func (self *sidecarAct) keepRemovesAtApi(signedStatements []*sidecarPendingStatement) ([]*sidecarPendingRemove, error) {
	removes, err := self.pendingRemoves(signedStatements)
	if err != nil || len(removes) == 0 {
		return nil, err
	}
	for index, remove := range removes {
		if err := self.sidecar.keepPendingRemove(remove); err != nil {
			self.sidecar.dropPendingRemoves(removes[:index])
			return nil, err
		}
	}
	return removes, nil
}

// Takes back, once a statement of the act did not keep, the kept removals of unkept, that statement and those after
// it, which Run never kept: none is left to go to api for a statement the act did not keep, while one whose statement
// stays pending goes with it.
func (self *sidecarAct) takeBackRemovesAtApi(removes []*sidecarPendingRemove, unkept []*sidecarPendingStatement) {
	if len(removes) == 0 {
		return
	}
	unkeptIds := map[string]bool{}
	for _, pending := range unkept {
		if id, err := pending.id(); err == nil {
			unkeptIds[id] = true
		}
	}
	back := []*sidecarPendingRemove{}
	for _, remove := range removes {
		if unkeptIds[remove.id] {
			back = append(back, remove)
		}
	}
	self.sidecar.dropPendingRemoves(back)
}
