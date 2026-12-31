// §10.6's wrap checks and late wraps (D-KEYS-8, D-KEYS-24, D-KEYS-26; FI-4, FI-28): POST
// /gkm/groups/<id>/wraps/<g>/<c8>, a batch of 1 to 256 Signed ReaderWraps and DelegationWraps (QD-066), and GET
// /gkm/groups/<id>/wraps/<g>, a caller's own deliveries of g, over gkm/<group_id>/wrap/<g>/<c8>/<recipient>/<k8> on the
// repo's cluster.
//
// Each delivery is checked on its own and answered in order, so a batch of one behaves as one delivery would:
//
//	object  its body's group, generation, commitment prefix, recipient and key digest agree with the path; STAGED only
//	        while gen/<g> is absent, or of generation 1 by gen/1's signer while the repo is keying for its creation
//	        (KF1); LATE only once gen/<g> exists, is gen/'s newest and carries the body's commitment
//	signer  verifies as its SignedType under its signer's admitted identity key; admitted, not read_only, and not
//	        revoked, parked or suspended in gkm's newest state
//	late    auth at or past gen/<g>'s and the previous base, matching proj/ there; time_ms within 10 minutes of gkm's
//	        clock; the recipient reads R in gkm's newest state (a Delegation's reach holds R and it is live); a
//	        ReaderWrap's key digest names the ReaderKey gkm serves at rk/<recipient>
//	key     a DelegationWrap's key digest is the one its Delegation's row names (DESIGN-DETAILS 4.2.2): a forwarding
//	        Delegation's reader_key_sha256, any other's its reader key's SHA-256; a LATE one's always, and a STAGED
//	        one's wherever gkm's state holds the row, since its rotator's state may be ahead of gkm's and the members
//	        judge it at its claim's pin
//	bound   one object per (recipient, key), by If-None-Match; an uploader's STAGED objects in a group within
//	        StagedRate's count per hour per reader of R
//
// A wrong kind, generation, commitment or key answers 409, and so does every delivery to a group a re-form closed,
// whatever its PUT left, the fence reading the group's closing marker after the batch's PUTs (QD-1186;
// reform_fence.go); a key another delivery holds answers 412 with the winner, a check refused 403, the STAGED bound
// 429, and a delivery gkm did not reach a definite answer for, because its PUT was not started by
// WrapBatchStartDeadline into the request or its store did not answer, 0: the client sends it again, and If-None-Match
// makes that safe. PUTs run WrapPutConcurrency at once. A malformed delivery is refused as one whose signature does
// not verify, 403, since gkm cannot tell the two apart without trusting it.
//
// A ReaderWrap that stands (201, or 412 whatever its winner) and that its recipient can take now
// wakes the recipient with pending on its per-client topic: a LATE one, which comes with no new generation, and a
// STAGED one of a generation already claimed, KF1's generation 1, whose recipient follows no topic of a group it has
// not seen and synced the repo, if at all, at its RepoCreate, before the group was formed. A rotation's STAGED ones
// wake no one: their generation is claimed after them, and the claim's commit hint is the wake.
//
// Reads return only the caller's own objects: its s: deliveries, its covering Delegation's d: ones, and its own
// forwarding Delegations' d: ones, which its VPN component reads through its forwarding client, acting as the
// sidecar (DESIGN-DETAILS 4.2.5's compile, step 2). A read asking
// for a key (?want=<k8>&since=) that finds no delivery to it is a late delivery's ask: gkm hints wrap-pending naming
// the recipient to the repo's writers and to the device that let it in, and once since is LateAskWidenAge (15 minutes) old to up to
// LateAskOtherHolderMaxCount other holders, the recipient's member's devices first (§10.6's late wraps), at most once
// per LateAskHintInterval per recipient and generation in a process.

package gkmservice

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The STAGED and LATE kinds of KeyDelivery.delivery_kind (§10.9).
const (
	gkmDeliveryKindStaged = uint32(sidecar.GkmDeliveryStaged)
	gkmDeliveryKindLate   = uint32(sidecar.GkmDeliveryLate)
)

// The status of a delivery gkm did not reach a definite answer for (QD-066's 0).
const gkmWrapStatusNotTried = 0

// One item of a batch on its way to the store: its key and bytes, whether it is a LATE delivery, and where its answer
// goes.
type gkmWrapWrite struct {
	beforePut  func() bool
	wakeReader *sidecar.Id
	key        string
	body       []byte
	late       bool
	result     *protocol.GkmWrapResult
}

// What a batch judges each item against: gen/<g> as it stands, the repo's state and the STAGED bound.
type gkmWrapBatchContext struct {
	request    *GkmRequest
	groupId    sidecar.Id
	generation uint64
	c8         string
	// gen/<g>'s facts, nil while it is absent
	generationFacts *gkmGenerationFacts
	// whether gen/<g+1> exists, read once a LATE item needs it
	nextRead   bool
	nextExists bool
	keying     bool
	stagedRate GkmRate
}

// The path's generation and commitment prefix of a batch route. false once it has answered 400.
func readGkmWrapPath(request *GkmRequest) (uint64, string, bool) {
	generation, err := parseGkmNumber(request.Http.PathValue(gkmPathValueGeneration))
	c8 := request.Http.PathValue(gkmPathValueCommitmentPrefix)
	if err != nil || generation == 0 || !gkmHexPrefixForm(c8) {
		request.BadRequest()
		return 0, "", false
	}
	return generation, c8, true
}

// The context a batch at the path's generation is judged in. false once it has answered.
func (self *GkmEngine) newWrapBatchContext(request *GkmRequest, generation uint64, c8 string) (*gkmWrapBatchContext, bool) {
	groupId := *request.GroupId
	batch := &gkmWrapBatchContext{request: request, groupId: groupId, generation: generation, c8: c8}
	// a re-formed group takes no wrap until its ladder reaches its form's generation (QD-074 rule 5; reform.go)
	if pending, ok := self.reformLadderPending(request, groupId); !ok {
		return nil, false
	} else if pending {
		request.Forbidden()
		return nil, false
	}
	facts, err := self.generationFacts(request.Ctx, request.Cluster, groupId, generation)
	switch {
	case errors.Is(err, sidecar.ErrBlobNotFound):
	case err != nil:
		self.answerStoreError(request, err)
		return nil, false
	default:
		batch.generationFacts = facts
	}
	repoObject, err := self.repos.read(request.Ctx, request.Cluster, request.RepoId)
	if err != nil {
		self.answerStoreError(request, err)
		return nil, false
	}
	batch.keying = repoObject.GetState() == protocol.EvsRepoState_EVS_REPO_KEYING
	readerIds, answer := self.deps.AuthState.RepoReaders(request.Principal, request.RepoId, request.Now())
	if answer == GkmAuthUnknown {
		request.Unavailable()
		return nil, false
	}
	batch.stagedRate = GkmRate{
		Count:    self.settings.StagedRate.Count * max(1, len(readerIds)),
		Interval: self.settings.StagedRate.Interval,
	}
	return batch, true
}

// Whether a STAGED object of the batch's generation may be written now, by uploaderId: gen/<g> absent and the repo
// active, or KF1's generation 1 by gen/1's signer while the repo is keying. The status refusing it, or 0.
func (self *gkmWrapBatchContext) stagedStatus(uploaderId sidecar.Id) int {
	if self.generationFacts != nil {
		if self.generation == 1 && self.keying && bytes.Equal(self.generationFacts.signerId, uploaderId.Bytes()) {
			return 0
		}
		return 409
	}
	if self.keying {
		// a keying repo takes only its creation's deliveries
		return 403
	}
	return 0
}

// Whether gen/<g+1> exists, read once per batch.
func (self *GkmEngine) wrapBatchNextExists(batch *gkmWrapBatchContext) (bool, error) {
	if !batch.nextRead {
		exists, err := self.generationExists(batch.request.Ctx, batch.request.Cluster, batch.groupId, batch.generation+1)
		if err != nil {
			return false, err
		}
		batch.nextRead = true
		batch.nextExists = exists
	}
	return batch.nextExists, nil
}

// The ReaderKey gkm serves for sidecarId, its X-Wing key's SHA-256: what a LATE ReaderWrap's key digest must name.
// false for none.
func (self *GkmEngine) servedReaderKeySha256(ctx context.Context, sidecarId sidecar.Id) ([]byte, bool, error) {
	cluster, err := self.firstCluster()
	if err != nil {
		return nil, false, err
	}
	signed, err := self.readReaderKey(ctx, cluster, sidecarId)
	if err != nil {
		return nil, false, err
	}
	if len(signed.GetBody()) == 0 {
		return nil, false, nil
	}
	body := &protocol.ReaderKey{}
	if err := proto.Unmarshal(signed.GetBody(), body); err != nil {
		return nil, false, errors.Join(errGkmStoreFault, err)
	}
	keySha256 := sha256Of(body.GetXwingPublicKey())
	return keySha256, true, nil
}

// Judges one delivery of a batch: the key and bytes to write, or the status refusing it. An answer of the state that
// could not tell fails the whole batch, 503, so its client sends it again: ok false once it has answered.
func (self *GkmEngine) judgeDelivery(batch *gkmWrapBatchContext, deliveryBytes []byte) (write *gkmWrapWrite, status int, ok bool) {
	request := batch.request
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(deliveryBytes, signed); err != nil {
		return nil, 403, true
	}
	var wrapType sidecar.GkmWrapType
	switch signed.GetType() {
	case uint32(bridge.SignedType_SIGNED_READER_WRAP):
		wrapType = sidecar.GkmWrapTypeReader
	case uint32(bridge.SignedType_SIGNED_DELEGATION_WRAP):
		wrapType = sidecar.GkmWrapTypeDelegation
	default:
		return nil, 409, true
	}
	lookup := self.newSignerLookup(request.Principal)
	delivery, err := sidecar.ParseGkmDelivery(signed, wrapType, lookup.identityKey)
	if lookup.answer == GkmAuthUnknown {
		request.Unavailable()
		return nil, 0, false
	}
	if err != nil {
		return nil, 403, true
	}
	switch lookup.signerStanding() {
	case GkmAuthAllowed:
	case GkmAuthUnknown:
		request.Unavailable()
		return nil, 0, false
	default:
		return nil, 403, true
	}
	body := delivery.Body
	commitmentPrefix, digestOk := gkmDigestPrefix(body.GetCommitment())
	if !bytes.Equal(body.GetGroupId(), batch.groupId.Bytes()) || body.GetGeneration() != batch.generation ||
		!digestOk || commitmentPrefix != batch.c8 {
		return nil, 409, true
	}
	key, err := sidecar.GkmDeliveryPath(batch.groupId, delivery)
	if err != nil {
		return nil, 403, true
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return nil, 403, true
	}
	switch body.GetDeliveryKind() {
	case gkmDeliveryKindStaged:
		if status := batch.stagedStatus(request.SidecarId); status != 0 {
			return nil, status, true
		}
		if delivery.Type == sidecar.GkmWrapTypeDelegation {
			if status, ok := self.checkDelegationKeyDigest(request, body, false); !ok || status != 0 {
				return nil, status, ok
			}
		}
		rateKey := "staged:" + sidecar.EvsKeyId(request.SidecarId) + ":" + sidecar.EvsKeyId(batch.groupId)
		if !self.rates.Allow(batch.stagedRate, rateKey, request.Now()) {
			return nil, 429, true
		}
	case gkmDeliveryKindLate:
		status, ok := self.judgeLateDelivery(batch, delivery)
		if !ok || status != 0 {
			return nil, status, ok
		}
	default:
		return nil, 403, true
	}
	write = &gkmWrapWrite{key: key, body: raw, late: body.GetDeliveryKind() == gkmDeliveryKindLate}
	// a LATE ReaderWrap, or a STAGED one of a generation gen/ already holds, KF1's (the file header)
	if delivery.Type == sidecar.GkmWrapTypeReader && (write.late || batch.generationFacts != nil) {
		if recipient, err := sidecar.IdFromBytes(body.GetRecipient()); err == nil {
			write.wakeReader = &recipient
		}
	}
	return write, 0, true
}

// §10.6's late row for one LATE delivery: 0 when it passes, else the status refusing it. ok false once it has
// answered the whole batch.
func (self *GkmEngine) judgeLateDelivery(batch *gkmWrapBatchContext, delivery *sidecar.GkmDelivery) (status int, ok bool) {
	request := batch.request
	body := delivery.Body
	if batch.generationFacts == nil || batch.keying {
		// LATE only once gen/<g> exists, and a keying repo takes only its creation's deliveries
		return 409, true
	}
	next, err := self.wrapBatchNextExists(batch)
	if err != nil {
		self.answerStoreError(request, err)
		return 0, false
	}
	if next || !bytes.Equal(body.GetCommitment(), batch.generationFacts.commitment) {
		// not gen/'s newest, or another commitment than gen/<g>'s
		return 409, true
	}
	floor := batch.generationFacts.auth
	form, ok := self.movedGenerationForm(request, batch.groupId, batch.generationFacts.generation)
	if !ok {
		return 0, false
	}
	if form != nil {
		floor = form.GetAuth()
	}
	if body.GetAuth().GetVersion() < floor.GetVersion() {
		return 403, true
	}
	switch self.deps.AuthState.CheckPin(request.Principal, body.GetAuth()) {
	case GkmAuthAllowed:
	case GkmAuthDenied:
		return 403, true
	default:
		request.Unavailable()
		return 0, false
	}
	now := request.Now()
	at := time.UnixMilli(body.GetTimeMs())
	if at.Before(now.Add(-sidecar.GkmClockSkew)) || now.Add(sidecar.GkmClockSkew).Before(at) {
		return 403, true
	}
	var answer GkmAuthAnswer
	if delivery.Type == sidecar.GkmWrapTypeReader {
		recipientId, err := sidecar.IdFromBytes(body.GetRecipient())
		if err != nil {
			return 403, true
		}
		answer = self.deps.AuthState.Reads(request.Principal, request.RepoId, recipientId, now)
		if answer == GkmAuthAllowed {
			keySha256, found, err := self.servedReaderKeySha256(request.Ctx, recipientId)
			if err != nil {
				self.answerStoreError(request, err)
				return 0, false
			}
			if !found || !bytes.Equal(keySha256, body.GetRecipientKeySha256()) {
				// sealed to a key gkm does not serve: a replaced or forged one (FI-28)
				return 409, true
			}
		}
	} else {
		answer = self.deps.AuthState.DelegationReads(request.Principal, request.RepoId, body.GetRecipient(), now)
		if answer == GkmAuthAllowed {
			return self.checkDelegationKeyDigest(request, body, true)
		}
	}
	switch answer {
	case GkmAuthAllowed:
		return 0, true
	case GkmAuthDenied:
		return 403, true
	}
	request.Unavailable()
	return 0, false
}

// The key row for a DelegationWrap: its recipient_key_sha256 is the digest its Delegation's row names (DESIGN-DETAILS
// 4.2.2), 0 when it is and 409 when it is not, the stale-key answer a ReaderWrap's gets. A row gkm's state does not
// hold refuses a LATE delivery, 403, and passes a STAGED one to its members' checks when held is false. ok false once
// it has answered the whole batch.
func (self *GkmEngine) checkDelegationKeyDigest(request *GkmRequest, body *protocol.KeyDelivery, held bool) (status int, ok bool) {
	facts, answer := self.deps.AuthState.DelegationKey(request.Principal, body.GetRecipient())
	switch answer {
	case GkmAuthAllowed:
		if facts == nil || !bytes.Equal(facts.ReaderKeySha256, body.GetRecipientKeySha256()) {
			// sealed to a key the Delegation's row does not name
			return 409, true
		}
		return 0, true
	case GkmAuthDenied:
		if held {
			return 403, true
		}
		return 0, true
	}
	request.Unavailable()
	return 0, false
}

// POST /gkm/groups/<id>/wraps/<g>/<c8>: a GkmWrapBatch, answered by a GkmWrapBatchReply in order.
func (self *GkmEngine) serveWrapBatch(request *GkmRequest) {
	generation, c8, ok := readGkmWrapPath(request)
	if !ok {
		return
	}
	batchRequest := &protocol.GkmWrapBatch{}
	if !request.ReadMessage(batchRequest, self.settings.RequestBodyMaxByteCount) {
		return
	}
	deliveries := batchRequest.GetDeliveries()
	if len(deliveries) == 0 || self.settings.WrapBatchMaxCount < len(deliveries) {
		request.BadRequest()
		return
	}
	batch, ok := self.newWrapBatchContext(request, generation, c8)
	if !ok {
		return
	}
	reply := &protocol.GkmWrapBatchReply{Results: make([]*protocol.GkmWrapResult, len(deliveries))}
	writes := []*gkmWrapWrite{}
	for i, deliveryBytes := range deliveries {
		reply.Results[i] = &protocol.GkmWrapResult{}
		write, status, ok := self.judgeDelivery(batch, deliveryBytes)
		if !ok {
			return
		}
		if write == nil {
			reply.Results[i].Status = uint32(status)
			continue
		}
		write.result = reply.Results[i]
		writes = append(writes, write)
	}
	if !self.writeWrapBatch(request, batch.groupId, generation, writes) {
		return
	}
	// A first wrap can arrive without changing the generation, so its reader needs a work hint even
	// when it has already seen that generation's commit.
	readers := []sidecar.Id{}
	for _, write := range writes {
		if write.wakeReader != nil && (write.result.GetStatus() == 201 || write.result.GetStatus() == 412) {
			readers = append(readers, *write.wakeReader)
		}
	}
	if len(readers) != 0 {
		self.hintWork(readers, protocol.GkmHintKind_GKM_HINT_PENDING, batch.groupId, nil)
	}
	request.Reply(reply)
}

// Writes a batch's judged items, WrapPutConcurrency at once, each If-None-Match, starting none past
// WrapBatchStartDeadline into the request: 201, 412 with the winner, or 0 where no definite answer came, and 409 for
// each that stands in a group a re-form closed (fenceWrapBatch). repo/ is
// reread first, so a write in flight at a shred lands before its repeat. The items spend the write budget by class
// (budget.go): STAGED ones as their rotation's, P0 while gkm's newest state shows a drop since gen/<g-1>'s pin and
// time, at once, and LATE ones and the rest as P1, which the budget may shed, answering those items 429. false once
// it has answered.
func (self *GkmEngine) writeWrapBatch(request *GkmRequest, groupId sidecar.Id, generation uint64, writes []*gkmWrapWrite) bool {
	if len(writes) == 0 {
		return true
	}
	if !request.CheckRepoWritable() {
		return false
	}
	stagedKind := sidecar.WriteP0Kind("")
	for _, write := range writes {
		if !write.late {
			stagedKind = self.stagedWriteKind(request, groupId, generation)
			break
		}
	}
	type writeGroup struct {
		kind      sidecar.WriteP0Kind
		writes    []*gkmWrapWrite
		byteCount int64
	}
	// P0 first, so the budget's queue never holds a REMOVE rotation's deliveries behind a LATE one
	p0Group := &writeGroup{kind: stagedKind}
	p1Group := &writeGroup{}
	for _, write := range writes {
		group := p1Group
		if !write.late && stagedKind != "" {
			group = p0Group
		}
		group.writes = append(group.writes, write)
		group.byteCount += self.settings.Prices.create(len(write.body))
	}
	deadline := request.started.Add(self.settings.WrapBatchStartDeadline)
	barrierKey := gkmBarrierNumberKey(groupId, generation)
	for _, group := range []*writeGroup{p0Group, p1Group} {
		if len(group.writes) == 0 {
			continue
		}
		writeCtx, err := request.spendWrites(request.Cluster, group.kind, group.byteCount)
		if err != nil {
			status := uint32(gkmWrapStatusNotTried)
			var refusal *sidecar.WriteRefusal
			if errors.As(err, &refusal) {
				// shed by §11.13's budget, nothing written: the client sends these again
				status = http.StatusTooManyRequests
			}
			for _, write := range group.writes {
				write.result.Status = status
			}
			continue
		}
		self.putWraps(writeCtx, request, group.writes, barrierKey, deadline)
	}
	self.fenceWrapBatch(request, groupId, writes)
	return true
}

// The fence (QD-1186; reform_fence.go) on a batch's items that stand, 201 or 412: read after their PUTs, a closing
// marker of a re-form in the group answers each of them 409, the group taking no delivery, so a rotation stops before
// its claim and its rotator follows the form; a read that fails answers them 0, sent again.
func (self *GkmEngine) fenceWrapBatch(request *GkmRequest, groupId sidecar.Id, writes []*gkmWrapWrite) {
	standing := []*gkmWrapWrite{}
	for _, write := range writes {
		if status := write.result.GetStatus(); status == http.StatusCreated || status == http.StatusPreconditionFailed {
			standing = append(standing, write)
		}
	}
	if len(standing) == 0 {
		return
	}
	closing, err := self.readGroupClosing(request.Ctx, request.Cluster, groupId)
	status := uint32(0)
	switch {
	case err != nil:
		if errors.Is(err, errGkmStoreFault) {
			self.alarm("store_fault", err)
		}
		status = gkmWrapStatusNotTried
	case closing.closes():
		status = http.StatusConflict
	default:
		return
	}
	for _, write := range standing {
		write.result.Status = status
		write.result.Winner = nil
	}
}

// PUTs writes under ctx, WrapPutConcurrency at once, starting none past deadline, and sets each one's answer.
func (self *GkmEngine) putWraps(ctx context.Context, request *GkmRequest, writes []*gkmWrapWrite, barrierKey string, deadline time.Time) {
	slots := make(chan struct{}, self.settings.WrapPutConcurrency)
	var group sync.WaitGroup
	for _, write := range writes {
		slots <- struct{}{}
		if !self.clock.Now().Before(deadline) {
			<-slots
			write.result.Status = gkmWrapStatusNotTried
			continue
		}
		group.Add(1)
		go func() {
			defer group.Done()
			defer func() { <-slots }()
			testHookBarrier(BarrierWrapPutBefore, barrierKey)
			if write.beforePut != nil && !write.beforePut() {
				return
			}
			winner, err := createGkmObject(ctx, request.Cluster, write.key, write.body, self.settings.DeliveryMaxByteCount)
			testHookBarrier(BarrierWrapPutAfter, barrierKey)
			switch {
			case err != nil:
				write.result.Status = gkmWrapStatusNotTried
			case winner != nil:
				write.result.Status = 412
				write.result.Winner = winner
			default:
				write.result.Status = 201
			}
		}()
	}
	group.Wait()
}

// GET /gkm/groups/<id>/wraps/<g>?recipient=&want=<k8>&since=<ms>: a GkmWrapsReply of the caller's own deliveries of
// g: the object at want first, or the recipient's prefix on a miss or with no want. A miss is a late delivery's ask.
func (self *GkmEngine) serveWrapsRead(request *GkmRequest) {
	groupId := *request.GroupId
	generation, err := parseGkmNumber(request.Http.PathValue(gkmPathValueGeneration))
	if err != nil || generation == 0 {
		request.BadRequest()
		return
	}
	query := request.Http.URL.Query()
	ownRecipient := "s:" + sidecar.EvsKeyId(request.SidecarId)
	recipient := query.Get("recipient")
	if recipient == "" {
		recipient = ownRecipient
	} else if idText, found := strings.CutPrefix(recipient, "s:"); found {
		// as the objects' keys have it
		if recipientId, err := parseGkmRequestId(idText); err == nil {
			recipient = "s:" + sidecar.EvsKeyId(recipientId)
		}
	}
	covering := request.Sidecar.CoveringDelegationId
	if recipient != ownRecipient && (len(covering) == 0 || recipient != "d:"+hex.EncodeToString(covering)) {
		// a caller reads its own s: deliveries, its covering Delegation's d: ones and its own forwarding Delegations',
		// any of them, since a delivery valid at its own state stays its (§10.9's history row), alone
		own := false
		if hexId, found := strings.CutPrefix(recipient, "d:"); found {
			if delegationId, err := parseGkmDelegationId(hexId); err == nil {
				facts, answer := self.deps.AuthState.DelegationKey(request.Principal, delegationId)
				switch answer {
				case GkmAuthAllowed:
					own = facts != nil && facts.ForwardSidecarId != nil && *facts.ForwardSidecarId == request.SidecarId
				case GkmAuthUnknown:
					request.Unavailable()
					return
				}
			}
		}
		if !own {
			request.Forbidden()
			return
		}
	}
	want := query.Get("want")
	since := request.Now()
	if want != "" {
		if !gkmHexPrefixForm(want) {
			request.BadRequest()
			return
		}
		if sinceText := query.Get("since"); sinceText != "" {
			sinceMs, err := strconv.ParseInt(sinceText, 10, 64)
			if err != nil || sinceMs <= 0 {
				request.BadRequest()
				return
			}
			since = time.UnixMilli(sinceMs)
		}
	}
	facts, err := self.generationFacts(request.Ctx, request.Cluster, groupId, generation)
	if errors.Is(err, sidecar.ErrBlobNotFound) {
		request.NotFound()
		return
	}
	if err != nil {
		self.answerStoreError(request, err)
		return
	}
	c8, _ := gkmDigestPrefix(facts.commitment)
	prefix := GkmWrapRecipientPrefix(groupId, generation, c8, recipient)
	reply := &protocol.GkmWrapsReply{}
	read := func(key string) bool {
		held, _, err := readGkmObject(request.Ctx, request.Cluster, key, self.settings.DeliveryMaxByteCount)
		if errors.Is(err, sidecar.ErrBlobNotFound) {
			return true
		}
		if err != nil {
			self.answerStoreError(request, err)
			return false
		}
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(held, signed); err != nil {
			self.answerStoreError(request, errors.Join(errGkmStoreFault, err))
			return false
		}
		reply.Wraps = append(reply.Wraps, signed)
		return true
	}
	if want != "" {
		if !read(prefix + want) {
			return
		}
		if 0 < len(reply.GetWraps()) {
			request.Reply(reply)
			return
		}
	}
	infos, _, err := request.Cluster.List(request.Ctx, prefix, "", min(self.settings.WrapsReplyMaxCount, self.settings.ListPageCount))
	if err != nil {
		request.Unavailable()
		return
	}
	for _, info := range infos {
		if !read(info.Key) {
			return
		}
	}
	if want != "" {
		self.hintLateAsk(request, groupId, generation, recipient, since)
	}
	request.Reply(reply)
}

// KF2's devices that let the asker in and read the repo at now, those of writerIds left out: none for a Delegation's
// recipient, whose signer writes its wraps as it signs it.
func (self *GkmEngine) lateAskGrantingIds(request *GkmRequest, writerIds []sidecar.Id, recipient string, now time.Time) []sidecar.Id {
	if recipient != "s:"+sidecar.EvsKeyId(request.SidecarId) {
		return nil
	}
	facts, answer := self.deps.AuthState.Sidecar(request.Principal, request.SidecarId)
	if answer != GkmAuthAllowed {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(facts.AdmissionSignerIds), func(signerId sidecar.Id) bool {
		return slices.Contains(writerIds, signerId) ||
			self.deps.AuthState.Reads(request.Principal, request.RepoId, signerId, now) != GkmAuthAllowed
	})
}

// A late delivery's ask: wrap-pending naming recipient to the repo's writers and to the device that let the asker in, and,
// once since is LateAskWidenAge old, to up to LateAskOtherHolderMaxCount other holders, at most once per
// LateAskHintInterval per recipient and generation. The device that let it in delivers at once (KF2), and it may have found
// no ReaderKey as it did: a Team's member lets their own next device in and writes no config, whose writers answer after
// their random wait, or not while none is online. A state that cannot answer now loses the hint, which the next ask, a
// minute later, sends again.
func (self *GkmEngine) hintLateAsk(request *GkmRequest, groupId sidecar.Id, generation uint64, recipient string, since time.Time) {
	now := request.Now()
	rate := GkmRate{Count: 1, Interval: self.settings.LateAskHintInterval}
	rateKey := "late_ask:" + sidecar.EvsKeyId(groupId) + ":" + strconv.FormatUint(generation, 10) + ":" + recipient
	if !rate.valid() || !self.rates.Allow(rate, rateKey, now) {
		return
	}
	writerIds, answer := self.deps.AuthState.RepoWriters(request.Principal, request.RepoId, now)
	if answer != GkmAuthAllowed {
		return
	}
	hintedIds := slices.Concat(writerIds, self.lateAskGrantingIds(request, writerIds, recipient, now))
	self.hintWork(hintedIds, protocol.GkmHintKind_GKM_HINT_WRAP_PENDING, groupId, []byte(recipient))
	if now.Sub(since) < self.settings.LateAskWidenAge {
		return
	}
	holderIds, answer := self.deps.AuthState.LateHolders(request.Principal, request.RepoId, recipient, now)
	if answer != GkmAuthAllowed {
		return
	}
	hinted := map[sidecar.Id]bool{request.SidecarId: true}
	for _, hintedId := range hintedIds {
		hinted[hintedId] = true
	}
	otherIds := []sidecar.Id{}
	for _, holderId := range holderIds {
		if self.settings.LateAskOtherHolderMaxCount <= len(otherIds) {
			break
		}
		if !hinted[holderId] {
			hinted[holderId] = true
			otherIds = append(otherIds, holderId)
		}
	}
	self.hintWork(otherIds, protocol.GkmHintKind_GKM_HINT_WRAP_PENDING, groupId, []byte(recipient))
}
