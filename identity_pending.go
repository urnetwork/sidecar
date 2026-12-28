// pendingStatements (CORE-M2-02, C-02): §5.9's "statements signed and not yet landed" in keychain.ur, and their posts
// to POST /network/config/delta (§7.9's statement row). A signed statement is kept before it is posted and dropped
// once api answers its entry or refuses it, so a kill, a lost answer or a 503 leaves it here, and
// PostPendingStatements posts the same bytes again until its not_after, as an act's retry loop does on its own once a
// post did not land (retryPendingStatements): api answers a retry of a statement it holds with that entry (§7.9's
// retry identity), and a statement past its not_after can no longer land, so it is dropped.
//
// Each record is the core namespace's pending/<statement id>, the id SHA-256 of the statement's signed bytes as §7.9
// names it, holding not_after_ms (8 bytes, big endian) then the marshalled Signed. A statement an act signed also has
// pending-act/<statement id>, written before it and removed after it: version 1, the act's 16-byte id, its index in
// the act (4 bytes, big endian), a kind byte, 0 for a plain statement and 1 for §7.10's stale revocation, which then
// adds its Worker's and member's ids. PostPendingStatements posts an act's statements in act order, a stale revocation
// re-checked first (identity_act_stale.go), and a statement kept alone in id order. A kept change of the AdminSet goes
// again only while the admins stand as they did when it was signed (config_member_role.go). One dropped so, refused or
// past its not_after, that was a person's answer to an item of their approvals has them asked again
// (dropRefusedStatement).
// Nothing here creates or unwraps a key.
//
// Away from the store's holder (Community, the log another device's; §11.11's queue row, §7.10's queued revocation;
// STORAGE-814 T46), a post that meets the holder away (EVS_HOLDER_OFFLINE) is held by what it is:
//
//	revocation  a SidecarRevoke, a MemberRevoke, or an AuthorityProposal carrying one, and every statement of an act
//	            that signed one, stays pending and goes first once the holder answers, ahead of every queued write
//	            (postQueuedRevocations, the write queue's QueueFirst); past its not_after, a SidecarRevoke or a
//	            MemberRevoke the identity key signed alone is signed again, the same body but its header's not_after,
//	            under the act's original confirmation, keeping its place in its act (QD-1564), so a holder away past 7
//	            days never lets a revocation lapse; one a presence countersigned, which only the person signs again,
//	            or a proposal, which other keys signed, drops as before
//	landed?     a statement read back from the records, or one after the first of its act, stays pending too: an
//	            earlier post of it, or of its act, may have landed
//	any other   the act's first post answers EVS_HOLDER_OFFLINE (ErrSidecarActRefused wrapping the
//	            *EvsHolderOfflineError), its act's statements dropped unposted: no log statement but a revocation waits
//	            for the holder, and the person acts again once it answers
//
// Pro's and Team's log is api's, which answers no EVS_HOLDER_OFFLINE, so nothing of this applies there.
//
// On every leg: root Id, no connect type.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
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

// The pending records' prefixes in the core namespace.
const (
	sidecarPendingStatementPrefix = "pending/"
	sidecarPendingActPrefix       = "pending-act/"
)

// The act record's values.
const (
	sidecarPendingActVersion       = 1
	sidecarPendingActKindPlain     = 0
	sidecarPendingActKindStale     = 1
	sidecarPendingActKindAdmission = 2
	sidecarPendingActByteCount     = 1 + 16 + 4 + 1
	sidecarPendingActStaleLength   = sidecarPendingActByteCount + 16 + 16
)

// One statement signed and not yet landed.
type sidecarPendingStatement struct {
	// the marshalled Signed, posted as it is, byte for byte, every time
	signed []byte
	// its header's not_after, past which it can no longer land
	notAfterMs int64
	// the act it was signed in, and its place there; nil for one kept alone
	act *sidecarPendingAct
	// read back from the pending records, so an earlier post of it may have landed; false for an act's own statement
	// on its first post
	stored bool
	// its act waits for the storage's device (withSidecarActWaits). In memory alone: one read back waits anyway
	waits bool
}

// How many of its own landed statements the sidecar keeps in memory: far more than land between two reads of the log.
const sidecarLandedStatementMaxCount = 256

// One of this sidecar's own statements, by the entry api answered for it.
type sidecarLandedStatement struct {
	n      uint64
	signed []byte
}

// The newest statements this sidecar posted since it started, by entry: what it did itself, though the log it reads may
// not show it yet (unshownStatements). In memory alone, so after a start the log is read to its end once before its
// state is taken for the whole (ConfigClient.Followed).
type sidecarLandedStatements struct {
	stateLock sync.Mutex
	networkId Id
	// in entry order
	statements []sidecarLandedStatement
	// the newest entry given up for room
	droppedThrough uint64
}

// Notes that signed landed at entry n of networkId's log; a statement answered again keeps its one row.
func (self *sidecarLandedStatements) note(networkId *Id, n uint64, signed []byte) {
	if networkId == nil || n == 0 {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.networkId != *networkId {
		self.networkId, self.statements, self.droppedThrough = *networkId, nil, 0
	}
	index, found := slices.BinarySearchFunc(self.statements, n, func(statement sidecarLandedStatement, n uint64) int {
		return cmp.Compare(statement.n, n)
	})
	if found || n <= self.droppedThrough {
		return
	}
	self.statements = slices.Insert(self.statements, index, sidecarLandedStatement{n: n, signed: bytes.Clone(signed)})
	if sidecarLandedStatementMaxCount < len(self.statements) {
		self.droppedThrough = self.statements[0].n
		self.statements = slices.Delete(self.statements, 0, 1)
	}
}

// Those of networkId's log past entry n, in entry order, and false where some of them were given up for room.
func (self *sidecarLandedStatements) after(networkId Id, n uint64) ([][]byte, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.networkId != networkId {
		return nil, true
	}
	after := [][]byte{}
	for _, statement := range self.statements {
		if n < statement.n {
			after = append(after, statement.signed)
		}
	}
	return after, self.droppedThrough <= n
}

// This sidecar's own statements that networkId's log at entry n does not show: those that landed past it, in entry
// order, and those still pending, which may have landed or may yet. An error where they are not all known.
func (self *Sidecar) unshownStatements(networkId Id, n uint64) (landed [][]byte, pending [][]byte, err error) {
	// the pending ones first: one that lands meanwhile is noted as landed before it is dropped
	pendings, err := self.pendingStatements()
	if err != nil {
		return nil, nil, err
	}
	for _, statement := range pendings {
		pending = append(pending, statement.signed)
	}
	landed, all := self.landed.after(networkId, n)
	if !all {
		return nil, nil, fmt.Errorf("%w: more of this device's own statements landed than it keeps", ErrSidecarStoreFailed)
	}
	return landed, pending, nil
}

// The signed browser admission that must land before its dependent statement can be posted.
type browserAdmissionDependency struct {
	target Id
	digest [sha256.Size]byte
}

// A pending statement's place in its act.
type sidecarPendingAct struct {
	actId Id
	index uint32
	// set for §7.10's stale revocation, which each post and retry re-checks
	stale *sidecarStaleRevocation
	// A browser OwnerConfirm or mailbox share is contingent on this exact signed admission landing.
	admission *browserAdmissionDependency
}

// The act record's bytes.
func (self *sidecarPendingAct) encode() []byte {
	record := make([]byte, 0, sidecarPendingActStaleLength)
	record = append(record, sidecarPendingActVersion)
	record = append(record, self.actId[:]...)
	record = binary.BigEndian.AppendUint32(record, self.index)
	if self.admission != nil {
		record = append(record, sidecarPendingActKindAdmission)
		record = append(record, self.admission.target[:]...)
		return append(record, self.admission.digest[:]...)
	}
	if self.stale == nil {
		return append(record, sidecarPendingActKindPlain)
	}
	record = append(record, sidecarPendingActKindStale)
	record = append(record, self.stale.workerId[:]...)
	return append(record, self.stale.memberId[:]...)
}

// An act record's fields, or ErrSidecarStoreFailed for bytes no version of this file writes.
func decodeSidecarPendingAct(record []byte) (*sidecarPendingAct, error) {
	if len(record) < sidecarPendingActByteCount || record[0] != sidecarPendingActVersion {
		return nil, fmt.Errorf("%w: a pending act record", ErrSidecarStoreFailed)
	}
	act := &sidecarPendingAct{index: binary.BigEndian.Uint32(record[17:21])}
	copy(act.actId[:], record[1:17])
	switch record[21] {
	case sidecarPendingActKindPlain:
		if len(record) != sidecarPendingActByteCount {
			return nil, fmt.Errorf("%w: a pending act record", ErrSidecarStoreFailed)
		}
	case sidecarPendingActKindStale:
		if len(record) != sidecarPendingActStaleLength {
			return nil, fmt.Errorf("%w: a pending act record", ErrSidecarStoreFailed)
		}
		stale := &sidecarStaleRevocation{}
		copy(stale.workerId[:], record[22:38])
		copy(stale.memberId[:], record[38:54])
		act.stale = stale
	case sidecarPendingActKindAdmission:
		if len(record) != sidecarPendingActByteCount+len(Id{})+sha256.Size {
			return nil, fmt.Errorf("%w: a pending admission dependency", ErrSidecarStoreFailed)
		}
		dependency := &browserAdmissionDependency{}
		copy(dependency.target[:], record[22:38])
		copy(dependency.digest[:], record[38:])
		act.admission = dependency
	default:
		return nil, fmt.Errorf("%w: a pending act record", ErrSidecarStoreFailed)
	}
	return act, nil
}

// Whether a limit's refusal ends the statement: one that gives a role which takes a paid seat where the Team has none free
// (config_member_seats.go), and a grant's activation past the plan's public addresses, which no wait lifts. Kept, the first
// would land by itself with a seat bought for somebody else, and the second would activate a grant that nobody holds any
// more as soon as another address ends. Every other statement at a limit stays pending, as an admission does until the
// network has room.
func (self *sidecarPendingStatement) endsAtLimit(apiErr *SidecarApiError) bool {
	if apiErr.refusesSeats() {
		return true
	}
	if apiErr.QuotaRefusal == nil || apiErr.QuotaRefusal.LimitKey != AclTlsEndpointsLimitKey {
		return false
	}
	return self.activatesGrant()
}

// Whether the statement activates a grant.
func (self *sidecarPendingStatement) activatesGrant() bool {
	signed := &bridge.Signed{}
	return proto.Unmarshal(self.signed, signed) == nil && bridge.SignedType(signed.GetType()) == bridge.SignedType_SIGNED_GRANT_ACTIVATE
}

// The statement's id, §7.9's: SHA-256 of its signed bytes, which a retry under another wrapper shares.
func (self *sidecarPendingStatement) id() (string, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(self.signed, signed); err != nil {
		return "", fmt.Errorf("%w: a pending statement", ErrSidecarStoreFailed)
	}
	signedType := bridge.SignedType(signed.GetType())
	purpose, ok := sidecarIdentitySignedPurpose(signedType)
	if !ok {
		return "", fmt.Errorf("%w: a pending statement of type %#x", ErrSidecarStoreFailed, int32(signedType))
	}
	digest := bridge.SignedBytesSha256(purpose, signedType, signed.GetBody())
	return hex.EncodeToString(digest[:]), nil
}

// Keeps a statement in the pending records, before it is posted: its act record first, so a pending statement an act
// signed always has its place.
func (self *Sidecar) keepPendingStatement(pending *sidecarPendingStatement) error {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return ErrSidecarNoIdentity
	}
	return pending.keep(secrets)
}

// Writes the statement's records to the core's namespace of its network, its act's first.
func (self *sidecarPendingStatement) keep(secrets SidecarSecrets) error {
	id, err := self.id()
	if err != nil {
		return err
	}
	if self.act != nil {
		if err := secrets.Put(sidecarPendingActPrefix+id, self.act.encode()); err != nil {
			return err
		}
	}
	record := binary.BigEndian.AppendUint64(make([]byte, 0, 8+len(self.signed)), uint64(self.notAfterMs))
	return secrets.Put(sidecarPendingStatementPrefix+id, append(record, self.signed...))
}

// Drops a statement from the pending records, then its act record.
func (self *Sidecar) dropPendingStatement(pending *sidecarPendingStatement) error {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return ErrSidecarNoIdentity
	}
	id, err := pending.id()
	if err != nil {
		return err
	}
	if err := secrets.Delete(sidecarPendingStatementPrefix + id); err != nil {
		return err
	}
	return secrets.Delete(sidecarPendingActPrefix + id)
}

// Drops a statement that can no longer land, refused or past its not_after. Where it was a person's answer to an item of
// their approvals, they are asked again first (askAgainAfter), so a kill between the two asks once more rather than
// never. A browser's admission takes along what its act signed to follow it, which no other admission lets go
// (checkBrowserAdmissionDependency): left pending, it would be posted, and refused, in place of the next admission's. A
// naming of a store indexer takes its act's rest along too (dropFollowUps), and this device's own sign-out its removal
// at api (dropOwnRemoveAtApi).
func (self *Sidecar) dropRefusedStatement(pending *sidecarPendingStatement) error {
	if err := self.dropFollowUps(pending); err != nil {
		return err
	}
	asked, err := self.askAgainAfter(pending)
	if err != nil {
		return err
	}
	// told before the statement goes, for the same reason: what is told is kept once
	self.ownProposalPosted(pending, nil)
	if !asked {
		self.ownActDropped(pending)
	}
	if err := self.pairingAdmissionDropping(pending); err != nil {
		return err
	}
	// before the statement, whose record alone holds the removal back
	if err := self.dropOwnRemoveAtApi(pending); err != nil {
		return err
	}
	if err := self.dropPendingStatement(pending); err != nil {
		return err
	}
	self.pairingAdmissionPosted(pending, false)
	return nil
}

// Drops the statements that wait for pending to land: those of a browser's admission, and what a naming of the network's
// storage holder signed with it, which takes the storage from the holder before and alone would leave the network none.
func (self *Sidecar) dropFollowUps(pending *sidecarPendingStatement) error {
	if pending.act != nil && pending.namesStore() {
		pendings, err := self.pendingStatements()
		if err != nil {
			return err
		}
		for _, other := range pendings {
			if other.act != nil && other.act.actId == pending.act.actId && pending.act.index < other.act.index {
				if err := self.dropPendingStatement(other); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if answer := pending.answer(); pending.act == nil || answer == nil || !slices.Contains(answer.kinds, SidecarApprovalAdmission) {
		return nil
	}
	id, err := pending.id()
	if err != nil {
		return err
	}
	pendings, err := self.pendingStatements()
	if err != nil {
		return err
	}
	for _, other := range pendings {
		if other.act != nil && other.act.admission != nil && hex.EncodeToString(other.act.admission.digest[:]) == id {
			if err := self.dropPendingStatement(other); err != nil {
				return err
			}
		}
	}
	return nil
}

// The answer to an approval item that a statement carries, itself or as the proposal it went as: nil for one of a type
// that answers none, and for a stale Worker's revocation, which an act adds by itself.
func (self *sidecarPendingStatement) answer() *sidecarSignedAnswer {
	signed := &bridge.Signed{}
	if self.act != nil && self.act.stale != nil || proto.Unmarshal(self.signed, signed) != nil {
		return nil
	}
	signedType, body := bridge.SignedType(signed.GetType()), signed.GetBody()
	if signedType == bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL {
		proposal := &protocol.AuthorityProposal{}
		if proto.Unmarshal(body, proposal) != nil {
			return nil
		}
		signedType, body = bridge.SignedType(proposal.GetStatementType()), proposal.GetStatement()
	}
	return sidecarSignedAnswerOf(signedType, body)
}

// Every pending statement, in id order.
func (self *Sidecar) pendingStatements() ([]*sidecarPendingStatement, error) {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return nil, ErrSidecarNoIdentity
	}
	names, err := secrets.List(sidecarPendingStatementPrefix)
	if err != nil {
		return nil, err
	}
	pendings := []*sidecarPendingStatement{}
	for _, name := range names {
		record, err := secrets.Get(name)
		if err != nil {
			return nil, err
		}
		if len(record) < 8 {
			return nil, fmt.Errorf("%w: a pending record", ErrSidecarStoreFailed)
		}
		pending := &sidecarPendingStatement{
			notAfterMs: int64(binary.BigEndian.Uint64(record[:8])),
			signed:     record[8:],
			stored:     true,
		}
		actRecord, err := secrets.Get(sidecarPendingActPrefix + strings.TrimPrefix(name, sidecarPendingStatementPrefix))
		switch {
		case err == nil:
			if pending.act, err = decodeSidecarPendingAct(actRecord); err != nil {
				return nil, err
			}
		case !errors.Is(err, ErrSidecarStoreAbsent):
			return nil, err
		}
		pendings = append(pendings, pending)
	}
	return pendings, nil
}

// Whether a pending statement waits for this device's store join, whose holder alone takes it: a pre-approved key's
// admission of a device whose store in use is not yet the one the key names (storage_join_bundle.go). Nil on a leg that
// joins no store.
var bundleAdmissionAwaitsStore func(self *Sidecar, pending *sidecarPendingStatement) bool

// Whether pending is identity's own admission signed by a Delegation, a bundle's.
func ownBundleAdmission(pending *sidecarPendingStatement, identity *SidecarIdentity) bool {
	if identity == nil {
		return false
	}
	signed := &bridge.Signed{}
	if proto.Unmarshal(pending.signed, signed) != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_SIDECAR_ADMIT ||
		len(signed.GetSignerId()) != authKeyDelegationIdByteCount {
		return false
	}
	admit := &protocol.SidecarAdmit{}
	return proto.Unmarshal(signed.GetBody(), admit) == nil && bytes.Equal(admit.GetSidecarId(), identity.SidecarId.Bytes())
}

// Whether a post's err refuses the device's own admission for good: the log's or api's verdict on the statement. A 409 is
// none, whatever its code: it says where or when the log takes statements (a moved tip, a log being restored, a store
// that holds it), and nobody can sign the admission again.
func bundleAdmissionRefused(err error) bool {
	apiErr := &SidecarApiError{}
	return errors.As(err, &apiErr) && (apiErr.Status == http.StatusForbidden || apiErr.Status == http.StatusBadRequest)
}

// Posts a bundle's kept admission until its log answers it, for as long as a generation runs (identity_bundle.go). Nil in
// the iOS extension, which enrolls no device by an auth key.
var repostBundleAdmission func(self *Sidecar, ctx context.Context)

// Starts the store join of a device a pre-approved key enrolled, as each generation starts: with no island log of its
// own to install, nothing else does. Nil on a leg that joins no store.
var resumeBundleStoreJoin func(self *Sidecar)

// Whether a pending statement, the end of a device's designation as the store's holder, would end a newer one of the same
// device than its signer had seen (storage_acts.go). Nil on a leg that names no holder.
var storeDesignationNamedSince func(self *Sidecar, ctx context.Context, pending *sidecarPendingStatement) (bool, error)

// What the team directory does once another post of a statement kept alone was answered, landed or refused: a grant that a
// directory decision signed has the decision go on (directory_host.go). It must not wait for what its caller holds. Nil on
// a leg that decides no directory request.
var directoryGrantAnswered func(self *Sidecar, signed []byte)

// The statement is posted by the device's store join, not here.
var errSidecarPendingAwaitsStore = errors.New("the auth key's admission waits for this device's store")

// Posts one pending statement in its act's order: a stale revocation is re-checked first, and dropped unposted, with a
// nil entry and no error, when its Worker holds a leaf again; one whose re-check cannot run stays pending. So is the end
// of a store designation once the same device is named again. A change of the AdminSet that was kept, or a cosign of one,
// is dropped as refused when the admins changed since it was signed (config_member_role.go). Else as postPendingStatement.
func (self *Sidecar) postPendingInOrder(ctx context.Context, pending *sidecarPendingStatement) (*bridge.AuthPin, error) {
	if bundleAdmissionAwaitsStore != nil && bundleAdmissionAwaitsStore(self, pending) && self.statementTime().UnixMilli() < pending.notAfterMs {
		return nil, errSidecarPendingAwaitsStore
	}
	if pending.notAfterMs <= self.statementTime().UnixMilli() {
		// a revocation the holder's absence held past its not_after, signed again before its re-check (QD-1564)
		renewed, err := self.renewQueuedRevocation(pending)
		if err != nil {
			return nil, err
		}
		if renewed != nil {
			pending = renewed
		}
	}
	if pending.act != nil && pending.act.admission != nil && self.statementTime().UnixMilli() < pending.notAfterMs {
		if err := self.checkBrowserAdmissionDependency(ctx, pending.act.admission); err != nil {
			if errors.Is(err, ErrSidecarActRefused) {
				if dropErr := self.dropPendingStatement(pending); dropErr != nil {
					return nil, dropErr
				}
			}
			return nil, err
		}
	}
	if storeDesignationNamedSince != nil && self.statementTime().UnixMilli() < pending.notAfterMs {
		named, err := storeDesignationNamedSince(self, ctx, pending)
		if err != nil {
			return nil, err
		}
		if named {
			return nil, self.dropPendingStatement(pending)
		}
	}
	if pending.act != nil && pending.act.stale != nil && self.statementTime().UnixMilli() < pending.notAfterMs {
		post, err := self.recheckStaleRevocation(ctx, pending.act.stale)
		if err != nil {
			return nil, err
		}
		if !post {
			return nil, self.dropPendingStatement(pending)
		}
	}
	if pending.stored && self.statementTime().UnixMilli() < pending.notAfterMs {
		if err := self.recheckAdminSet(ctx, pending); err != nil {
			if errors.Is(err, ErrSidecarActRefused) {
				if dropErr := self.dropRefusedStatement(pending); dropErr != nil {
					return nil, dropErr
				}
			}
			return nil, err
		}
	}
	return self.postPendingStatement(ctx, pending)
}

// The pending statements as they post: each act's in act order, acts by id, then each statement kept alone, in id
// order.
func sidecarPendingRuns(pendings []*sidecarPendingStatement) [][]*sidecarPendingStatement {
	actRuns := map[Id][]*sidecarPendingStatement{}
	actIds := []Id{}
	runs := [][]*sidecarPendingStatement{}
	alone := [][]*sidecarPendingStatement{}
	for _, pending := range pendings {
		if pending.act == nil {
			alone = append(alone, []*sidecarPendingStatement{pending})
			continue
		}
		if _, ok := actRuns[pending.act.actId]; !ok {
			actIds = append(actIds, pending.act.actId)
		}
		actRuns[pending.act.actId] = append(actRuns[pending.act.actId], pending)
	}
	slices.SortFunc(actIds, func(a Id, b Id) int {
		return bytes.Compare(a[:], b[:])
	})
	for _, actId := range actIds {
		run := actRuns[actId]
		slices.SortStableFunc(run, func(a *sidecarPendingStatement, b *sidecarPendingStatement) int {
			return cmp.Compare(a.act.index, b.act.index)
		})
		runs = append(runs, run)
	}
	return append(runs, alone...)
}

// Posts one pending statement: its entry once api answers one, after which it is dropped; ErrSidecarActRefused, and
// dropped, when api refuses it, a limit that ends it (endsAtLimit) included, or its not_after has passed; any other
// error, a lost answer or api unavailable, and it stays to be posted again with the same bytes.
func (self *Sidecar) postPendingStatement(ctx context.Context, pending *sidecarPendingStatement) (*bridge.AuthPin, error) {
	if pending.notAfterMs <= self.statementTime().UnixMilli() {
		if err := self.dropRefusedStatement(pending); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: its not_after passed before it landed", ErrSidecarActRefused)
	}
	id, err := pending.id()
	if err != nil {
		return nil, err
	}
	testHookBarrier("identity.post.before", id)
	var pin *bridge.AuthPin
	logClient, err := self.storeLogClient()
	if err == nil {
		pin, err = logClient.PostConfigDelta(ctx, pending.signed)
	}
	testHookBarrier("identity.post.after", id)
	if err != nil {
		apiErr := &SidecarApiError{}
		// A local Store handoff does not refuse the statement itself. Keep the exact signed act
		// pending until a verified route is available, without using the reply as a route. No 409 refuses a bundle's
		// admission, which nobody can sign again (bundleAdmissionRefused).
		if errors.As(err, &apiErr) && !apiErr.localStoreMoved() && (bundleAdmissionRefused(err) || !ownBundleAdmission(pending, self.currentIdentity())) &&
			(apiErr.Status == http.StatusForbidden || apiErr.Status == http.StatusConflict || apiErr.Status == http.StatusBadRequest ||
				pending.endsAtLimit(apiErr)) {
			self.noteRecoveryPosted(id, 0)
			if dropErr := self.dropRefusedStatement(pending); dropErr != nil {
				return nil, dropErr
			}
			if ownBundleAdmission(pending, self.currentIdentity()) {
				// repostAdmission tells it
				self.authKeyRefused.Store(true)
			}
			return nil, fmt.Errorf("%w: %w", ErrSidecarActRefused, err)
		}
		if offline, ok := EvsHolderOfflineOf(err); ok {
			// the holder away (the file header's holder rows): a revocation, and what may have landed, wait for it
			keeps, keepErr := self.keepsWhileAway(pending)
			if keepErr != nil {
				return nil, keepErr
			}
			if !keeps {
				if dropErr := self.pairingAdmissionDropping(pending); dropErr != nil {
					return nil, dropErr
				}
				if dropErr := self.dropPendingAct(pending); dropErr != nil {
					return nil, dropErr
				}
				self.pairingAdmissionPosted(pending, false)
				return nil, fmt.Errorf("%w: %w", ErrSidecarActRefused, offline)
			}
		}
		return nil, err
	}
	self.noteRecoveryPosted(id, pin.GetVersion())
	// before it leaves the pending records, so whoever reads those first and the landed ones after misses it in neither
	self.noteLanded(pin, pending.signed)
	if err := self.dropPendingStatement(pending); err != nil {
		return nil, err
	}
	self.pairingAdmissionPosted(pending, true)
	self.ownProposalPosted(pending, pin)
	return pin, nil
}

// Notes the entry that a statement of this device's landed at, and has the log's follower read on to it now. The hint
// of the entry may come late or never: a browser that keeps the log itself is told of none.
func (self *Sidecar) noteLanded(pin *bridge.AuthPin, signed []byte) {
	self.landed.note(self.knownNetworkId(), pin.GetVersion(), signed)
	if follower, ok := self.configFollower.Load().(interface{ followTo(n uint64) }); ok {
		follower.followTo(pin.GetVersion())
	}
}

// Whether a statement is a revocation that waits for an absent holder and goes first (the file header's revocation
// row): a SidecarRevoke, whatever its reason, a MemberRevoke, or an AuthorityProposal carrying either.
func sidecarQueuedRevocation(signedType bridge.SignedType, body []byte) bool {
	switch signedType {
	case bridge.SignedType_SIGNED_SIDECAR_REVOKE, bridge.SignedType_SIGNED_MEMBER_REVOKE:
		return true
	case bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL:
		proposal := &protocol.AuthorityProposal{}
		if proto.Unmarshal(body, proposal) != nil {
			return false
		}
		inner := bridge.SignedType(proposal.GetStatementType())
		return inner != bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL && sidecarQueuedRevocation(inner, proposal.GetStatement())
	}
	return false
}

// Whether a pending statement is such a revocation; false for bytes that do not parse.
func (self *sidecarPendingStatement) revokes() bool {
	signed := &bridge.Signed{}
	if proto.Unmarshal(self.signed, signed) != nil {
		return false
	}
	return sidecarQueuedRevocation(bridge.SignedType(signed.GetType()), signed.GetBody())
}

// The AdminSet a pending statement is, or proposes; nil for any other statement and for bytes that do not parse.
func (self *sidecarPendingStatement) adminSet() *protocol.AdminSet {
	signed := &bridge.Signed{}
	if proto.Unmarshal(self.signed, signed) != nil {
		return nil
	}
	signedType, body := bridge.SignedType(signed.GetType()), signed.GetBody()
	if signedType == bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL {
		proposal := &protocol.AuthorityProposal{}
		if proto.Unmarshal(body, proposal) != nil {
			return nil
		}
		signedType, body = bridge.SignedType(proposal.GetStatementType()), proposal.GetStatement()
	}
	adminSet := &protocol.AdminSet{}
	if signedType != bridge.SignedType_SIGNED_ADMIN_SET || proto.Unmarshal(body, adminSet) != nil {
		return nil
	}
	return adminSet
}

// The cosign a pending statement is; nil for any other statement and for bytes that do not parse.
func (self *sidecarPendingStatement) cosign() *protocol.AuthorityCosign {
	signed, cosign := &bridge.Signed{}, &protocol.AuthorityCosign{}
	if proto.Unmarshal(self.signed, signed) != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_AUTHORITY_COSIGN ||
		proto.Unmarshal(signed.GetBody(), cosign) != nil {
		return nil
	}
	return cosign
}

// Whether a pending statement names a store indexer; false for bytes that do not parse.
func (self *sidecarPendingStatement) namesStore() bool {
	set := self.networkIndexer()
	return set != nil && set.GetStore()
}

// The network's indexer designation a pending statement is, nil for any other statement and for bytes that do not parse.
func (self *sidecarPendingStatement) networkIndexer() *protocol.IndexerSet {
	signed, set := &bridge.Signed{}, &protocol.IndexerSet{}
	if proto.Unmarshal(self.signed, signed) != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_INDEXER_SET ||
		proto.Unmarshal(signed.GetBody(), set) != nil || set.GetScope() != protocol.IndexerScope_INDEXER_SCOPE_NETWORK {
		return nil
	}
	return set
}

// Drops each naming of a store indexer that this device signed before and the log has not taken yet, with its act, as the
// person names subjectId now, and what else it signed of that one's designation: sent after the newer word, the older
// would stand over it.
func (self *Sidecar) dropStoreNamings(subjectId []byte) error {
	pendings, err := self.pendingStatements()
	if err != nil {
		return err
	}
	for _, pending := range pendings {
		if set := pending.networkIndexer(); set != nil && (set.GetStore() || bytes.Equal(set.GetSidecarId(), subjectId)) {
			if err := self.dropPendingAct(pending); err != nil {
				return err
			}
		}
	}
	return nil
}

// Whether a post that met the holder away keeps pending (the file header's holder rows): a revocation and every
// statement of an act that signed one, a statement read back from the records, one after the first of its act, and every
// statement of an act that waits.
func (self *Sidecar) keepsWhileAway(pending *sidecarPendingStatement) (bool, error) {
	if pending.stored || pending.waits || (pending.act != nil && pending.act.index != 0) || pending.revokes() {
		return true, nil
	}
	if pending.act == nil {
		return false, nil
	}
	pendings, err := self.pendingStatements()
	if err != nil {
		return true, err
	}
	for _, other := range pendings {
		if other.act != nil && other.act.actId == pending.act.actId && other.revokes() {
			return true, nil
		}
	}
	return false, nil
}

// The first wait of the statements' retry loop.
func (self *SidecarSettings) pendingStatementRetryInterval() time.Duration {
	if self.PendingStatementRetryInterval <= 0 {
		return DefaultSidecarSettings().PendingStatementRetryInterval
	}
	return self.PendingStatementRetryInterval
}

// How many times its first wait the retry loop's longest is.
const sidecarPendingRetryMaxFactor = 10

// Posts what acts signed and did not land again until it lands, is refused or passes its not_after, the wait doubled
// after each round that leaves one: a person who removed a lost phone, or let a device in, was told that it goes again,
// and nothing else may run here for days (PostPendingStatements has the other callers). So does a grant that a directory
// decision signed, whose decision goes on once it is answered. Any other statement kept alone is its caller's.
func (self *Sidecar) retryPendingStatements() {
	self.retryUntilNoneStays(&self.pendingStatementRetry, func(round int) time.Duration {
		interval := self.settings.pendingStatementRetryInterval()
		return min(interval<<min(round, 4), sidecarPendingRetryMaxFactor*interval)
	}, func(ctx context.Context) (bool, error) {
		pendings, err := self.pendingStatements()
		if err != nil {
			return true, err
		}
		pendings = slices.DeleteFunc(pendings, func(pending *sidecarPendingStatement) bool {
			return pending.act == nil && !pending.grantsRepo()
		})
		if len(pendings) == 0 {
			return false, nil
		}
		if err := self.postPendingStatements(ctx, pendings); err != nil {
			if self.log.V(1).Enabled() {
				self.log.Infof("[identity]pending statements stay pending: %s", err)
			}
			return true, err
		}
		return false, nil
	})
}

// Whether a pending statement kept alone gives access to a repo, which only a directory decision keeps so
// (directory_host.go); false for bytes that do not parse.
func (self *sidecarPendingStatement) grantsRepo() bool {
	signed := &bridge.Signed{}
	if proto.Unmarshal(self.signed, signed) != nil {
		return false
	}
	signedType := bridge.SignedType(signed.GetType())
	return signedType == bridge.SignedType_SIGNED_REPO_GRANT || signedType == bridge.SignedType_SIGNED_EVS_SHARE
}

// Drops pending and every statement of its act, unposted: an act whose first post met the holder away.
func (self *Sidecar) dropPendingAct(pending *sidecarPendingStatement) error {
	if pending.act == nil {
		return self.dropPendingStatement(pending)
	}
	pendings, err := self.pendingStatements()
	if err != nil {
		return err
	}
	for _, other := range pendings {
		if other.act != nil && other.act.actId == pending.act.actId {
			if err := self.dropPendingStatement(other); err != nil {
				return err
			}
		}
	}
	return self.dropPendingStatement(pending)
}

// A revocation the holder's absence held past its not_after, signed again (the file header's revocation row; QD-1564):
// the same body with its header's not_after moved to a new statement time's, the identity key's signature under the
// act's original confirmation, kept in the act's place before the lapsed one is dropped, so a kill between leaves one
// of the two. nil where pending is no such revocation, off Community, and for one a presence countersigned or a
// recovery key signed, which drops as before.
func (self *Sidecar) renewQueuedRevocation(pending *sidecarPendingStatement) (*sidecarPendingStatement, error) {
	if !self.removesAtApi() {
		return nil, nil
	}
	signed := &bridge.Signed{}
	if proto.Unmarshal(pending.signed, signed) != nil || signed.GetWebauthn() != nil || 0 < len(signed.GetKeyId()) {
		return nil, nil
	}
	signedType := bridge.SignedType(signed.GetType())
	var body interface {
		proto.Message
		GetHeader() *bridge.StatementHeader
	}
	switch signedType {
	case bridge.SignedType_SIGNED_SIDECAR_REVOKE:
		body = &bridge.SidecarRevoke{}
	case bridge.SignedType_SIGNED_MEMBER_REVOKE:
		body = &bridge.MemberRevoke{}
	default:
		return nil, nil
	}
	if proto.Unmarshal(signed.GetBody(), body) != nil || body.GetHeader() == nil {
		return nil, nil
	}
	purpose, ok := sidecarIdentitySignedPurpose(signedType)
	if !ok {
		return nil, nil
	}
	notAfterMs := self.statementNotAfterMs()
	body.GetHeader().NotAfterMs = notAfterMs
	bodyBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
	if err != nil {
		return nil, err
	}
	renewed, err := self.Sign(purpose, signedType, bodyBytes, nil)
	if err != nil {
		return nil, err
	}
	renewedBytes, err := proto.Marshal(renewed)
	if err != nil {
		return nil, err
	}
	next := &sidecarPendingStatement{signed: renewedBytes, notAfterMs: notAfterMs, act: pending.act, stored: pending.stored}
	if err := self.keepPendingStatement(next); err != nil {
		return nil, err
	}
	if err := self.dropPendingStatement(pending); err != nil {
		return nil, err
	}
	self.log.Infof("[identity]a revocation held for the store's holder past its not_after is signed again")
	return next, nil
}

// EvsClientArgs.QueueFirst (the write queue's first step, evs_queue_deliver.go): the pending removals and statements
// posted again, as PostPendingStatements posts them, then an error while a revocation this device signed is still
// pending, so no queued write reaches the holder ahead of it (§7.10).
func (self *Sidecar) postQueuedRevocations(ctx context.Context) error {
	postErr := self.PostPendingStatements(ctx)
	removes, err := self.pendingRemoves()
	if err != nil {
		return err
	}
	// one that api answered, and takes once it counts this device as let in, holds up no write
	removes = slices.DeleteFunc(removes, func(remove *sidecarPendingRemove) bool { return 0 < self.removeWaitsLetIn(remove) })
	if len(removes) != 0 {
		return fmt.Errorf("%w: a revocation's client removal is still pending", ErrSidecarActPending)
	}
	pendings, err := self.pendingStatements()
	if err != nil {
		return err
	}
	for _, pending := range pendings {
		if !pending.revokes() {
			continue
		}
		if postErr != nil {
			return fmt.Errorf("%w: a revocation is still pending: %w", ErrSidecarActPending, postErr)
		}
		return fmt.Errorf("%w: a revocation is still pending", ErrSidecarActPending)
	}
	return nil
}

// Where a grant's activation that this device signed is still pending, posts what is pending again, then answers an error
// while one still is. After nil a grant of this device's that its log doesn't have won't come any more.
func (self *Sidecar) postPendingGrants(ctx context.Context) error {
	activates := func() (bool, error) {
		pendings, err := self.pendingStatements()
		return slices.ContainsFunc(pendings, (*sidecarPendingStatement).activatesGrant), err
	}
	if pending, err := activates(); err != nil || !pending {
		return err
	}
	postErr := self.PostPendingStatements(ctx)
	pending, err := activates()
	if err != nil {
		return err
	}
	if pending {
		return errors.Join(fmt.Errorf("%w: a grant's activation is still pending", ErrSidecarActPending), postErr)
	}
	return nil
}

// Posts every revocation's pending remove-client (identity_remove_api.go), then every pending statement again, the same bytes: each act's in act order, a stale revocation re-checked first,
// and each statement kept alone in id order. What the daemon runs at each start, and for what an act signed after a
// post's lost answer too (retryPendingStatements), until each lands, is refused or passes its not_after. An error
// leaves the rest of its act pending, so an act's order holds, and the other acts go on. Answers the first error that left a statement pending; a refusal drops its statement and is
// not returned.
func (self *Sidecar) PostPendingStatements(ctx context.Context) error {
	pendings, err := self.pendingStatements()
	if err != nil {
		return err
	}
	return self.postPendingStatements(ctx, pendings)
}

// Posts pendings as PostPendingStatements posts what is pending. One that no longer stands when its turn comes, which
// another post landed, refused or dropped unposted since pendings was read, is passed over, so it is not posted twice
// or posted past the re-check that dropped it. Every revocation's pending removal at api goes first, ahead of the write
// queue and whatever the holder's state, so the daemon's repost at a generation's start, which comes here, posts a
// removal a kill left (identity_remove_api.go); one api leaves unanswered goes to the retry loop, and no error of a
// removal's is answered here. A replaced client's removal is no revocation: the generation's start and the retry loop
// post it, so no statement and no write waits for an api that takes its time over it.
func (self *Sidecar) postPendingStatements(ctx context.Context, pendings []*sidecarPendingStatement) error {
	self.repostPendingRemoves(ctx, self.pendingRemoves)
	var firstErr error
	for _, run := range sidecarPendingRuns(pendings) {
		for _, pending := range run {
			standing, err := self.pendingStands(pending)
			if err == nil && !standing {
				continue
			}
			if err == nil {
				_, err = self.postPendingInOrder(ctx, pending)
				if pending.act == nil && directoryGrantAnswered != nil && (err == nil || errors.Is(err, ErrSidecarActRefused)) {
					directoryGrantAnswered(self, pending.signed)
				}
			}
			if err != nil && !errors.Is(err, ErrSidecarActRefused) {
				if firstErr == nil {
					firstErr = err
				}
				break
			}
		}
	}
	return firstErr
}

// Whether pending's record still stands in the pending records.
func (self *Sidecar) pendingStands(pending *sidecarPendingStatement) (bool, error) {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return false, ErrSidecarNoIdentity
	}
	id, err := pending.id()
	if err != nil {
		return false, err
	}
	if _, err := secrets.Get(sidecarPendingStatementPrefix + id); err != nil {
		if errors.Is(err, ErrSidecarStoreAbsent) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// POST /network/config/delta's body (§7.9; sidecartest/fake_api_config.go reads alike).
type sidecarConfigDeltaWire struct {
	Signed []byte `json:"signed"`
}

// Its answer: the entry's (n, A_n).
type sidecarConfigPinReply struct {
	N     uint64 `json:"n"`
	Chain []byte `json:"chain"`
}

// POST /network/config/delta (§7.9's statement row): one Signed statement, its bytes as given. Answers its entry's (n,
// A_n): a new entry, or, for a statement api already holds, that entry. A refusal is a *SidecarApiError: 403
// config_refused with the tip, 409 when the tip moved past a base or the source Store moved,
// and 503 while the log is unavailable.
func (self *SidecarApi) PostConfigDelta(ctx context.Context, signed []byte) (*bridge.AuthPin, error) {
	route := "POST /network/config/delta"
	if len(signed) == 0 {
		return nil, fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiArgs)
	}
	reply := &sidecarConfigPinReply{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route:     route,
		operation: "config_delta",
		method:    "POST",
		url:       self.settings.ApiUrl + "/network/config/delta",
		bearer:    true,
	}, &sidecarConfigDeltaWire{Signed: signed}, reply)
	if err != nil {
		self.noteHostedLogStopped(err)
		return nil, err
	}
	if reply.N == 0 || len(reply.Chain) != 32 {
		return nil, fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiReply)
	}
	return &bridge.AuthPin{Version: reply.N, Chain: reply.Chain}, nil
}

// Whether err is the log refusing a statement by its rules, 403 config_refused, as a filed statement's error carries it.
func configStatementRefused(err error) bool {
	apiErr := &SidecarApiError{}
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusForbidden && apiErr.Code == "config_refused"
}
