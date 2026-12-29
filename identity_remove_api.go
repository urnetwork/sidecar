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
//	parked  a compromise parks in the log what the removed device let in since. The post names them, and api counts them as
//	        let in no more from the same moment; this device says it again once its log carries the removal
//	        (identity_let_in_api.go)
//	refused what api refused is told where the act was a person's (DeviceRevocation.StillSignedIn): the log takes the
//	        device out all the same, but its app stays signed in until somebody else removes it. Where api only doesn't
//	        count this device as let in yet (not_let_in, identity_let_in_api.go), the record stays and goes again later
//	replaced  the client a re-enrollment or a re-pair replaced (§5.6) goes the same way, with no statement: where api
//	        leaves its removal unanswered (finishBinding), its record, kind 2, holds that client's own token, the only
//	        credential that removes it. Its post goes with that token on every tier, and any refusal but a 408 or a 429
//	        ends it, the reaper having a client whose token api takes no more. It holds no queued write, and none waits
//	        for its post, which ends after ReplacedRemoveTimeout where api never answers, so it stops neither the retry
//	        loop nor a re-enrollment; its records have a prefix of their own, which a build that knows no kind 2 never
//	        reads and so never stops at; and this device's sign-out posts it once more and goes on whatever comes of it,
//	        though the wipe takes the token (identity_logout.go says what then ends the client)
//	own     this device's own sign-out (ur logout) is the one removal that waits for its statement: without its client
//	        the device could not reach a store another device holds, and the sign-out would never be in the log
//	retry   a record api has not answered goes again every PendingRemoveRetryInterval while the Sidecar runs, one loop
//	        at a time, and at each repost of the pending statements, ahead of them: the daemon's at each generation's
//	        start, which is how a removal outlives a kill, and PostPendingStatements (postPendingStatements); a
//	        replaced client's goes at the start too, beside them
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
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The pending removes' prefixes in the core namespace, a statement's and a replaced client's, and their record's values.
const (
	sidecarPendingRemovePrefix    = "pending-remove/"
	sidecarPendingReplacedPrefix  = "pending-remove-replaced/"
	sidecarPendingRemoveVersion   = 1
	sidecarPendingRemoveKindPlain = 0
	sidecarPendingRemoveKindStale = 1
	// a replaced client's token follows the header, in place of a Signed
	sidecarPendingRemoveKindReplaced = 2
	// the version and kind bytes; a stale removal's Worker and member ids follow
	sidecarPendingRemoveHeaderLength      = 2
	sidecarPendingRemoveStaleHeaderLength = sidecarPendingRemoveHeaderLength + 16 + 16
)

// api's refusals of a signed removal that leave nothing signed in.
const (
	sidecarRemoveNoSubject = "no_subject"
	sidecarRemoveNotLocal  = "not_local"
)

// api's refusal where another device than the one named has the network's storage by now (SidecarApiError.SuccessorId).
const sidecarRemoveStorageTaken = "storage_taken"

// One removal at api not yet answered.
type sidecarPendingRemove struct {
	// the statement's id, §7.9's, as its pending/ record names it, or a replaced client's id
	id string
	// the marshalled Signed, nil for a replaced client
	signed []byte
	// a replaced client's own token, empty for a statement's removal
	replacedByJwt string
	// set for §7.10's stale revocation, which each post re-checks
	stale *sidecarStaleRevocation
	// the device that goes on with the network's storage in the removed one's place (storage_take_ready.go), nil for none: never
	// kept
	storageTo *Id
	// api's refusal, once it gave one: never kept
	refusal *SidecarApiError
	// api answered it, a removal or a refusal: never kept
	answered bool
	// the name the record was read by, empty for one not kept yet
	name string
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

// The record's name in the core namespace: the one it was read by, since a build of 2026-12-24 kept a replaced client's
// under the statements' prefix, where a removal by today's name would leave it, and every queued write behind it.
func (self *sidecarPendingRemove) recordName() string {
	if self.name != "" {
		return self.name
	}
	if self.replacedByJwt != "" {
		return sidecarPendingReplacedPrefix + self.id
	}
	return sidecarPendingRemovePrefix + self.id
}

// The record's bytes.
func (self *sidecarPendingRemove) encode() []byte {
	record := make([]byte, 0, sidecarPendingRemoveStaleHeaderLength+len(self.signed))
	record = append(record, sidecarPendingRemoveVersion)
	if self.replacedByJwt != "" {
		record = append(record, sidecarPendingRemoveKindReplaced)
		return append(record, self.replacedByJwt...)
	}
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
	case sidecarPendingRemoveKindReplaced:
		remove.replacedByJwt = string(record[sidecarPendingRemoveHeaderLength:])
	default:
		return nil, fmt.Errorf("%w: a pending remove record", ErrSidecarStoreFailed)
	}
	if len(remove.signed) == 0 && remove.replacedByJwt == "" {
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
	return secrets.Put(remove.recordName(), remove.encode())
}

// Every pending remove of a statement's, in id order.
func (self *Sidecar) pendingRemoves() ([]*sidecarPendingRemove, error) {
	return self.readPendingRemoves(sidecarPendingRemovePrefix)
}

// Every pending remove of a replaced client, in id order.
func (self *Sidecar) pendingReplacedRemoves() ([]*sidecarPendingRemove, error) {
	return self.readPendingRemoves(sidecarPendingReplacedPrefix)
}

// The pending removes kept under prefix, in id order: one that went while they were read is left out, and one that does
// not read fails them all, since the device it names would stay admitted unseen.
func (self *Sidecar) readPendingRemoves(prefix string) ([]*sidecarPendingRemove, error) {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return nil, ErrSidecarNoIdentity
	}
	return readSidecarPendingRemoves(secrets, prefix)
}

// readPendingRemoves of the keychain secrets reads.
func readSidecarPendingRemoves(secrets SidecarSecrets, prefix string) ([]*sidecarPendingRemove, error) {
	names, err := secrets.List(prefix)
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
		remove, err := decodeSidecarPendingRemove(strings.TrimPrefix(name, prefix), record)
		if err != nil {
			return nil, err
		}
		remove.name = name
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

// Whether err is api's refusal of the token a call went with.
func sidecarBearerRefused(err error) bool {
	apiErr := &SidecarApiError{}
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusUnauthorized
}

// Whether err, of a token's refresh, says that api ended the token's client: a 401, or an answer that holds an error, which
// api gives for a client it holds no more. Its restore_required ends none: a restored api asks for the token again
// (D-CORE-8).
func sidecarRefreshEndsClient(err error) bool {
	apiErr := &SidecarApiError{}
	return errors.As(err, &apiErr) && apiErr.Code != SidecarApiCodeRestoreRequired &&
		(apiErr.Status == http.StatusUnauthorized || apiErr.Status == http.StatusOK)
}

// Whether err, of the removal of this device's own client, may say that the client is gone: api refused the client's token,
// or took it and answered in a 200 that it holds no such client, as where the removal of an earlier logout landed and its
// answer was lost.
func sidecarOwnRemoveRefused(err error) bool {
	return sidecarBearerRefused(err) || sidecarRefreshEndsClient(err)
}

// Whether the log holds sidecarId as revoked. Its removal at api is then due whatever it did since, and a view that reads
// the row calls no revoked Worker stale.
func (self *Sidecar) revokedInLog(sidecarId Id) bool {
	authority := self.authority()
	if authority == nil {
		return false
	}
	admission := authority.Admission(sidecarId)
	return admission != nil && admission.Row.GetRevokedAt() != 0
}

// Posts one pending remove to api, dropping it once api answers; a stale revocation's is re-checked first, and dropped
// unposted where its Worker ran again, unless the log holds the Worker as revoked. An error means api did not answer or
// the re-check did not run, and it stays.
func (self *Sidecar) postPendingRemove(ctx context.Context, remove *sidecarPendingRemove) error {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return ErrSidecarNoIdentity
	}
	if self.sidecarApi == nil {
		// no api client, as identity's other api calls answer it; the record stays for one
		return ErrSidecarClosed
	}
	if remove.replacedByJwt != "" {
		if err := self.removeReplacedClient(ctx, remove.replacedByJwt); err != nil {
			return err
		}
		return secrets.Delete(remove.recordName())
	}
	own := self.signsOutThisDevice(remove.signed)
	if own {
		signOuts, err := self.pendingSignOuts(self.currentIdentity().SidecarId)
		if err != nil {
			return err
		}
		if 0 < len(signOuts) {
			return fmt.Errorf("%w: this device's client goes once its sign-out is in the log", ErrSidecarActPending)
		}
	}
	if remove.stale != nil && !self.revokedInLog(remove.stale.workerId) {
		post, err := self.recheckStaleRevocation(ctx, remove.stale)
		if err != nil {
			return err
		}
		if !post {
			return secrets.Delete(remove.recordName())
		}
	}
	if left := self.removeWaitsLetIn(remove); 0 < left {
		return fmt.Errorf("%w: api takes this removal once it counts this device as let in, and is asked again in %s", ErrSidecarActPending, left)
	}
	testHookBarrier("identity.remove_api.post.before", remove.id)
	err := self.sidecarApi.RemoveClientSigned(ctx, remove.signed, self.admittedWith(remove), self.cascadeWith(remove), remove.storageTo)
	testHookBarrier("identity.remove_api.post.after", remove.id)
	if err != nil && (!sidecarRemoveAnswered(err) || self.removeNotLetIn(remove, err)) {
		return err
	}
	remove.answered = true
	if errors.As(err, &remove.refusal) {
		self.log.Warningf("[identity]api refused the removal of statement %s: %s", remove.id, err)
	} else if own {
		self.noteOwnClientRemoved()
	} else if removedId, reads := sidecarRevokedId(remove.signed); reads && storeHolderAfterRemoval != nil {
		storeHolderAfterRemoval(self, ctx, removedId)
	}
	return secrets.Delete(remove.recordName())
}

// Removes the client a newer binding replaced, with its own token. An error means api did not answer, within
// ReplacedRemoveTimeout, as no transport of api's bounds an answer that never comes: a refusal ends it, a 401 as well,
// since no refresh of that token follows.
func (self *Sidecar) removeReplacedClient(ctx context.Context, byJwt string) error {
	_, clientId, ok := sidecarJwtClient(byJwt)
	if !ok {
		return nil
	}
	removeCtx, cancel := context.WithTimeout(ctx, self.settings.replacedRemoveTimeout())
	defer cancel()
	err := self.sidecarApi.withByJwt(byJwt).RemoveClient(removeCtx, clientId)
	if err == nil {
		return nil
	}
	if !sidecarRemoveAnswered(err) && !sidecarBearerRefused(err) {
		return err
	}
	self.log.Infof("[identity]api refused the removal of the previous client, and the reaper will remove it: %s", err)
	return nil
}

// Whether api ended this device's own client, whose removal it refused for byJwt (sidecarOwnRemoveRefused) while the log
// holds the device removed. On hosted it did, by that entry. Off hosted only a signed removal ends it, which may have reached api
// or not, and a live client's token meets a 401 too, at a host of api's whose clock runs behind its issue or that does
// not hold its key yet. So there it is what ends a generation, api's refusal of the token's refresh (D-CORE-8,
// sidecarRefreshEndsClient): taken for ended, a live client would lose both its token and the signed removal to the wipe.
func (self *Sidecar) ownClientEnded(ctx context.Context, keys *sidecarIdentityKeys, byJwt string) bool {
	if mode, _, _ := self.knownStorageModeAndHolder(); mode == StorageModeHosted {
		return true
	}
	api := self.sidecarApi.withByJwt(byJwt)
	signer, err := newDpopSigner(keys.clientKeySeed, self.clock.Now, api.currentApiClockOffset, rand.Reader)
	if err != nil {
		return false
	}
	api.setDpopSigner(signer)
	if _, err = api.Refresh(ctx); sidecarRefreshEndsClient(err) {
		return true
	}
	self.log.Infof("[identity]api refused this device's token for the removal of its client and not for its refresh, so nothing is wiped: %v", err)
	return false
}

// Whether signedBytes is a SidecarRevoke of this device itself.
func (self *Sidecar) signsOutThisDevice(signedBytes []byte) bool {
	identity := self.currentIdentity()
	revokedId, reads := sidecarRevokedId(signedBytes)
	return identity != nil && reads && revokedId == identity.SidecarId
}

// The device that signedBytes, a SidecarRevoke, removes.
func sidecarRevokedId(signedBytes []byte) (revokedId Id, reads bool) {
	signed, revoke := &bridge.Signed{}, &bridge.SidecarRevoke{}
	if proto.Unmarshal(signedBytes, signed) != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_SIDECAR_REVOKE ||
		proto.Unmarshal(signed.GetBody(), revoke) != nil {
		return Id{}, false
	}
	revokedId, err := IdFromBytes(revoke.GetSidecarId())
	return revokedId, err == nil
}

// Drops the kept removal of this device's own sign-out, which the log refused: the log still admits the device, so api
// keeps its client. One that the log holds as removed already is still due.
func (self *Sidecar) dropOwnRemoveAtApi(pending *sidecarPendingStatement) error {
	if !self.signsOutThisDevice(pending.signed) || self.revokedInLog(self.currentIdentity().SidecarId) {
		return nil
	}
	id, err := pending.id()
	if err != nil {
		return err
	}
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return ErrSidecarNoIdentity
	}
	return secrets.Delete((&sidecarPendingRemove{id: id}).recordName())
}

// Notes that api removed this device's own client on its sign-out: api takes that client's token no more, so Logout does
// not ask for the removal again. A device killed here learns it as its next generation is refused.
func (self *Sidecar) noteOwnClientRemoved() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.identity != nil {
		clientId := self.identity.ClientId
		self.removedClientId = &clientId
	}
}

// Whether api removed clientId, this device's own, on its signed sign-out.
func (self *Sidecar) ownClientRemoved(clientId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.removedClientId != nil && *self.removedClientId == clientId
}

// Posts each of removes once, in order, whatever the holder's state. Answers how many stay, and the first error that
// left one.
func (self *Sidecar) postRemoves(ctx context.Context, removes []*sidecarPendingRemove) (int, error) {
	if slices.ContainsFunc(removes, func(remove *sidecarPendingRemove) bool { return remove.name == "" }) {
		// api judges the signer of somebody else's removal by it
		self.letInsNow(ctx)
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

// Posts every replaced client's removal once more before a logout's wipe takes their tokens, whatever comes of it, and
// all of them side by side in one removal's time: one that api leaves hanging takes no other's, whose token goes with the
// wipe, and the logout has the rest of its caller's. From the logout's own secrets: a Sidecar whose pending binding does
// not finish holds no identity, and so none of its own.
func (self *Sidecar) postReplacedRemovesBeforeWipe(ctx context.Context, secrets SidecarSecrets) {
	replacedCtx, cancel := context.WithTimeout(ctx, self.settings.replacedRemoveTimeout())
	defer cancel()
	removes, err := readSidecarPendingRemoves(secrets, sidecarPendingReplacedPrefix)
	if err != nil {
		self.log.Infof("[identity]the replaced clients' removals did not read before the wipe: %s", err)
		return
	}
	errs := make([]error, len(removes))
	var posts sync.WaitGroup
	for i, remove := range removes {
		posts.Go(func() { errs[i] = self.removeReplacedClient(replacedCtx, remove.replacedByJwt) })
	}
	posts.Wait()
	for i, remove := range removes {
		err := errs[i]
		if err == nil {
			err = secrets.Delete(remove.recordName())
		}
		if err != nil {
			self.log.Infof("[identity]a replaced client's removal did not end before the wipe: %s", err)
		}
	}
}

// Posts every pending remove read reads once. Answers how many stay, and the first error that left one.
func (self *Sidecar) postKeptRemoves(ctx context.Context, read func() ([]*sidecarPendingRemove, error)) (int, error) {
	removes, err := read()
	if err != nil {
		return 0, err
	}
	return self.postRemoves(ctx, removes)
}

// Posts every pending remove once, a replaced client's last. Answers how many stay, and the first error that left one:
// records of one sort that do not read hold up none of the other's.
func (self *Sidecar) postPendingRemoves(ctx context.Context) (int, error) {
	left := 0
	var firstErr error
	for _, read := range []func() ([]*sidecarPendingRemove, error){self.pendingRemoves, self.pendingReplacedRemoves} {
		count, err := self.postKeptRemoves(ctx, read)
		left += count
		if firstErr == nil {
			firstErr = err
		}
	}
	return left, firstErr
}

// Posts removes at once, the retry loop taking any api leaves unanswered.
func (self *Sidecar) postRemovesAtApi(ctx context.Context, removes []*sidecarPendingRemove) {
	if left, err := self.postRemoves(ctx, removes); 0 < left {
		self.log.Infof("[identity]%d removals at api go again: %s", left, err)
		self.retryPendingRemoves()
	}
}

// Posts every pending remove read reads at once, ahead of a repost of the pending statements, the retry loop taking any
// api leaves unanswered.
func (self *Sidecar) repostPendingRemoves(ctx context.Context, read func() ([]*sidecarPendingRemove, error)) {
	removes, err := read()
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
		return DefaultSidecarSettings().PendingRemoveRetryInterval
	}
	return self.PendingRemoveRetryInterval
}

// The time one removal of a replaced client has.
func (self *SidecarSettings) replacedRemoveTimeout() time.Duration {
	if self.ReplacedRemoveTimeout <= 0 {
		return DefaultSidecarSettings().ReplacedRemoveTimeout
	}
	return self.ReplacedRemoveTimeout
}

// Posts the pending removes again every retry interval until none stays, or the Sidecar's context ends: one loop at a
// time, a call while one runs sending it round once more. On the Sidecar's clock, so a test moves it.
func (self *Sidecar) retryPendingRemoves() {
	self.apiRemovalRetry.start(self, self.settings.pendingRemoveRetryInterval(), func(ctx context.Context) (bool, error) {
		left, err := self.postPendingRemoves(ctx)
		return 0 < left, err
	})
}

// Runs post after each wait until it leaves nothing and fails at nothing, the device has no identity, or the Sidecar's
// context ends: one loop of state at a time, as sidecarRetryLoop.start, but wait is given how many rounds went since the
// loop was last asked for. On the Sidecar's clock, so a test moves it.
func (self *Sidecar) retryUntilNoneStays(state *sidecarRetryLoop, wait func(round int) time.Duration, post func(ctx context.Context) (bool, error)) {
	ctx := self.ctx
	if ctx == nil {
		return
	}
	state.stateLock.Lock()
	if state.running != nil {
		state.again = true
		state.stateLock.Unlock()
		return
	}
	running := make(chan struct{})
	state.running = running
	state.again = false
	state.stateLock.Unlock()
	// Ends the loop, or answers that it was asked for since its last round and so goes round once more. The check and
	// the end are one hold of the lock, so a call never finds the loop running once the loop has decided to end, and a
	// record that call left is never stranded.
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
	// Whether the loop was asked for since the last call.
	takeAsked := func() bool {
		state.stateLock.Lock()
		defer state.stateLock.Unlock()
		asked := state.again
		state.again = false
		return asked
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
			if !left && err == nil {
				if end(false) {
					return
				}
				round = -1
			} else if takeAsked() {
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
		if err := secrets.Delete(remove.recordName()); err != nil {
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
	if err := self.sidecar.keepPendingRemoves(removes); err != nil {
		return nil, err
	}
	return removes, nil
}

// Keeps each of removes until api answered it, or none of them.
func (self *Sidecar) keepPendingRemoves(removes []*sidecarPendingRemove) error {
	for index, remove := range removes {
		if err := self.keepPendingRemove(remove); err != nil {
			self.dropPendingRemoves(removes[:index])
			return err
		}
	}
	return nil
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
