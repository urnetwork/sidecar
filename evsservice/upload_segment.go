// PUT /evs/v1/repos/<id>/segments/<sid>?push=<push_id>[&closure=1|&drop=1] (§11.13's uploads table, §11.20;
// EVSB-M2-09): a client's segment, streamed straight to seg/<repo>/<sid> on the segment cluster, If-None-Match with
// its id as its checksum, never held in memory. The route takes rw or deposit; ?closure=1 takes admin, the team
// directory's included, refused before any write (I-EVS-16), and so does ?drop=1, an upload a DROP push will name; one
// marked both is no upload. It is the one route that carries §11.12's re-seed exception
// (EvsRoute.ReseedException; QD-977): a deleted repo's standing admin, whom the state gives admin alone (QD-880),
// passes the guard holding admin alone and marked while the host's reseed gate is on, and only there. In order,
// before the body moves:
//
//  1. §11.12's refused row from repo/ (a deleted repo 409 REPO_DELETED, unless a recovery is returning its history
//     to it, when its admin's uploads are taken; a request the guard passed marked is taken only so, and refused
//     403 SCOPE otherwise, as the guard would have refused it), the repo's facts from the projection, and the body's
//     length, known and within a segment's 8 MiB;
//  2. the storage gate (quota_gate.go): a closure upload through ChargeClosure, a drop's through ChargeDropUpload (on
//     a full cluster through CheckUpload, as any other), any other through CheckUpload, one
//     into a mail repo judged as a deposit in a downgrade's grace, §20.7's QuotaRefusal on a refusal;
//  3. §19.9's cohort limit (cluster_limit.go): while the repo's metadata cluster stands at it, 507 CLUSTER_FULL with
//     Retry-After for what the storage limit refuses, a re-seed upload passing and a closure upload held to the
//     closure bounds as at the limit;
//  4. the segment cluster's HDD share (hdd_admission.go): 503 with Retry-After past its line, an authorization or
//     closure upload exempt;
//  5. the 32 B public header: "URvs", format 1 with no flags, this repo and a generation; a format-1 instance refuses
//     a kind-5 header FORMAT_UNSUPPORTED {needs_format: 2}, and a format-2 one reads its push_id, answering 409
//     VERSIONING for another push's, and marks the receipt versionless
//     (upload_versionless.go).
//
// A stored segment answers 200 {EvsUploadReceipt} (upload_receipt.go), adds its size to the repo network's stored
// bytes through the usage batcher, counts toward the segment cluster's PUTs a second (HddAdmission.CountPut), and
// writes nothing to the metadata cluster. One that exists (412) is HEADed once: its LastModified is upload_ms, or
// 409 SEGMENT_STALE past 23 h, so the client re-seals. In a repo that is arriving, whose mover sends each segment as
// its source has it, that is the receipt at any age, so a move goes on after a pause of days whatever its mover kept.
// So it is for an admin while the reseed gate is on: a device that brings its history back can't seal anew what its
// statements name. The receipt says when the segment was stored, so a push takes it no longer than any other, and the
// re-seed, which reads seg/ itself, judges an old one as reseed.go's 5h says.
// The checksum is the store's to verify, and a body that is not the id it names writes nothing (400).

package evsservice

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// §11.6's segment: at most 8 MiB, a 32 B public header, format 2's kind-5 header 48 B.
const (
	evsSegmentMaxByteCount        = 8 * 1024 * 1024
	evsSegmentHeaderByteCount     = 32
	evsSegmentHeaderFormat1       = 1
	evsSegmentHeaderFormatKind5   = 2
	evsSegmentPathValue           = "segment_id"
	evsUploadClosureQueryValue    = "1"
	evsUploadClosureDebitDomain   = "UR evs 1.0 closure debit"
	evsUploadDropQueryValue       = "1"
	evsUploadDropDebitDomain      = "UR evs 1.0 drop upload debit"
	evsSegmentHeaderMagic         = "URvs"
	evsUploadSegmentRouteTemplate = "PUT /evs/v1/repos/{repo_id}/segments/{segment_id}"
)

// What the upload route needs beyond the engine's. A nil one, or one missing its keys, gate or batcher, answers
// every upload 503.
type EvsUploadDeps struct {
	Keys  *ReceiptKeys
	Quota *QuotaGate
	// The segment cluster's HDD share. nil admits every upload, as a cluster with no measured capacity does.
	Hdd   *HddAdmission
	Usage *UsageBatcher
	// §19.9's cohort limit on the repo's metadata cluster, for uploads and step 5c. nil is never full.
	ClusterLimit *ClusterLimit
	// nil takes the defaults.
	Settings *UploadReceiptSettings
}

// The upload route.
func (self *EvsEngine) uploadRoutes() []*EvsRoute {
	return []*EvsRoute{
		{
			Method:  http.MethodPut,
			Pattern: evsRoutePrefix + "repos/{" + evsRepoIdPathValue + "}/segments/{" + evsSegmentPathValue + "}",
			Name:    evsUploadSegmentRouteTemplate,
			Rights:  sidecar.AclEvsWrite | sidecar.AclEvsDeposit | sidecar.AclEvsAdmin,
			Write:   true,
			Placed:  true,
			// §11.12's refused row is the handler's, with the re-seed's exception (uploadRepoState), which a deleted
			// repo's standing admin reaches only through the guard's marked pass
			ReseedException: true,
			Serve:           self.serveUploadSegment,
		},
	}
}

// A segment id in a path: 64 lowercase hex characters.
func parseEvsSegmentId(text string) ([32]byte, bool) {
	var segmentId [32]byte
	if len(text) != 64 || strings.ToLower(text) != text {
		return segmentId, false
	}
	if _, err := hex.Decode(segmentId[:], []byte(text)); err != nil {
		return segmentId, false
	}
	return segmentId, true
}

// §20.7's QuotaRefusal as evs answers it: 429 RESOURCE_EXHAUSTED for a rate, 402 QUOTA_PAYMENT where a purchase lifts
// it, else 403 QUOTA_LIMIT, a held store at its cap or its disk's reserve included, never a 429, which refuses nothing
// (§11.13.1's refusal row, QD-1534).
// This reply mapper does not assign the fate of a signed push's refusal record.
func evsQuotaRefusalReply(refusal *sidecar.QuotaRefusal) *protocol.EvsRefusalReply {
	code := protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT
	switch {
	case 0 < refusal.RetryAfterMs:
		code = protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED
	case refusal.Upgrade:
		code = protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT
	}
	return &protocol.EvsRefusalReply{
		Code:         code,
		RetryAfterMs: refusal.RetryAfterMs,
		Quota: &protocol.EvsQuotaRefusal{
			LimitKey:     refusal.LimitKey,
			Limit:        refusal.Limit,
			Used:         refusal.Used,
			RetryAfterMs: refusal.RetryAfterMs,
			Upgrade:      refusal.Upgrade,
		},
	}
}

// §11.12's refused row for an upload, before anything else of the route, from repo/ cached at most 5 s: a deleted
// repo answers 409 REPO_DELETED and one past it 409 SHREDDING, keying and active pass, and a deleted repo that is
// taking its history back in a recovery takes its admin's segments (reseed.go's reseedAdmitsDeleted; §11.13), never
// a closure upload or a drop's, which no re-seed sends. An arriving or a deleted repo is refused only from a repo/ read
// from the cluster, as a push's is (evsRepoStateMovesOn): the save that sends the segment would end there.
//
// A request the guard passed by the exception alone (reseedAdmitted) is
// taken only through it, and every other answer to it is 403 SCOPE, the guard's refusal had the exception not
// applied (QD-977): a keying or active repo/ above all, as between the RepoDelete reaching the gate's state and
// repo/ showing deleted, and one past deleted or never written; a repo/ or projection evs cannot read takes nothing
// and answers as any request's read does. arriving says that a migration's mover brings the repo's history here. ok is
// false once it has answered the refusal.
func (self *EvsEngine) uploadRepoState(request *EvsRequest) (arriving bool, ok bool) {
	query := request.Http.URL.Query()
	marked := query.Get("closure") == evsUploadClosureQueryValue || query.Get("drop") == evsUploadDropQueryValue
	read, err := self.repos.Read(request.Ctx, request.Cluster, request.RepoId)
	if err == nil && sidecar.EvsRepoWholeArrival(read.Object.GetState()) {
		read, err = self.repos.ReadFresh(request.Ctx, request.Cluster, request.RepoId)
	}
	if request.reseedAdmitted {
		switch {
		case errors.Is(err, sidecar.ErrEvsRepoNotFound):
		case err != nil:
			self.answerTransition(request, err)
			return false, false
		case !marked && read.Object.GetState() == protocol.EvsRepoState_EVS_REPO_DELETED:
			facts, answer := self.deps.AuthState.Repo(request.Principal, request.RepoId)
			switch {
			case answer == EvsAuthAllowed && self.reseedAdmitsDeleted(request, facts, read.Object):
				return false, true
			case answer == EvsAuthUnknown:
				request.Unavailable(nil)
				return false, false
			}
		}
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		return false, false
	}
	if !self.answerTransition(request, err) {
		return false, false
	}
	if arriving, ok := self.uploadAdmits(request, read, marked); ok {
		return arriving, true
	}
	if refusal := checkRepoState(read.Object, self.settings.InstanceFormat); refusal != nil && read.Cached && evsRepoStateMovesOn(refusal) {
		// another process may have opened or restored the repo since this one read it
		read, err = self.repos.ReadFresh(request.Ctx, request.Cluster, request.RepoId)
		if !self.answerTransition(request, err) {
			return false, false
		}
		if arriving, ok := self.uploadAdmits(request, read, marked); ok {
			return arriving, true
		}
	}
	request.RefuseRepo(repoStateRefusal(read.Object))
	return false, false
}

// Whether a repo in the state of read takes the upload, and whether as a part of the history that a migration's mover
// brings. marked says that it is a closure's or a drop's.
func (self *EvsEngine) uploadAdmits(request *EvsRequest, read *EvsRepoRead, marked bool) (arriving bool, ok bool) {
	switch read.Object.GetState() {
	case protocol.EvsRepoState_EVS_REPO_KEYING, protocol.EvsRepoState_EVS_REPO_ACTIVE:
		return false, true
	case protocol.EvsRepoState_EVS_REPO_ARRIVING, protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING, protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING:
		// the migration's take row lands a repo's history with its segments (§11.12's Migration; migrate.go): its
		// admin's uploads, never a closure's or a drop's, under the storage limit as any upload (the quota gate kept)
		if !marked && request.Rights.Has(sidecar.AclEvsAdmin) && sidecar.EvsRepoOpenArrival(read.Object) {
			return true, true
		}
	case protocol.EvsRepoState_EVS_REPO_DELETED:
		// the projection's facts only for the exception: without them the refused row stands
		if marked {
			break
		}
		if facts, answer := self.deps.AuthState.Repo(request.Principal, request.RepoId); answer == EvsAuthAllowed && self.reseedAdmitsDeleted(request, facts, read.Object) {
			return false, true
		}
	}
	return false, false
}

// How long a segment may have stood at seg/ for an upload of it to be answered a receipt, or a re-seeded push to take it up.
func (self *EvsEngine) segmentExistingMaxAge() time.Duration {
	if deps := self.deps.Uploads; deps != nil && deps.Settings != nil {
		return deps.Settings.ExistingMaxAge
	}
	return DefaultUploadReceiptSettings().ExistingMaxAge
}

// See the file header.
func (self *EvsEngine) serveUploadSegment(request *EvsRequest) {
	arriving, ok := self.uploadRepoState(request)
	if !ok {
		return
	}
	deps := self.deps.Uploads
	if deps == nil || deps.Keys == nil || deps.Quota == nil || deps.Usage == nil {
		request.Unavailable(nil)
		return
	}
	segmentId, ok := parseEvsSegmentId(request.Http.PathValue(evsSegmentPathValue))
	if !ok {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	query := request.Http.URL.Query()
	pushId, err := sidecar.ParseId(query.Get("push"))
	if err != nil {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	closure := query.Get("closure") == evsUploadClosureQueryValue
	drop := query.Get("drop") == evsUploadDropQueryValue
	if closure && drop {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	if (closure || drop) && !request.RequireRights(sidecar.AclEvsAdmin) {
		return
	}
	facts, answer := self.deps.AuthState.Repo(request.Principal, request.RepoId)
	switch answer {
	case EvsAuthAllowed:
	case EvsAuthDenied:
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING)
		return
	default:
		request.Unavailable(nil)
		return
	}
	byteCount := request.Http.ContentLength
	if byteCount < evsSegmentHeaderByteCount || evsSegmentMaxByteCount < byteCount {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	networkId := connect.Id(facts.NetworkId)

	clusterFull := request.Cluster != nil && deps.ClusterLimit.Full(request.Cluster.ClusterId())
	reseed := self.host.GatesOrClosed().Reseed() && !drop
	// The recovery client uploads the owner's segments under its admin token before posting the kept history.
	// Even a retry answered by admission must leave its transfer out of the caller's usage window.
	if reseed && !closure && request.Rights.Has(sidecar.AclEvsAdmin) && facts.NetworkId == networkIdOf(request.Principal) {
		excludeReseedTransfer(request.Writer)
	}
	switch {
	case closure && clusterFull:
		debitSum := sha256.Sum256(append(append([]byte(evsUploadClosureDebitDomain), segmentId[:]...), request.SidecarId[:]...))
		refusal, oversize, err := deps.Quota.ChargeClosureAtClusterLimit(request.Ctx, networkId, connect.Id(request.SidecarId), byteCount, connect.Id(debitSum[:16]))
		switch {
		case err != nil:
			request.Unavailable(nil)
			return
		case refusal != nil:
			request.Refuse(evsQuotaRefusalReply(refusal))
			return
		case oversize:
			request.Refuse(deps.ClusterLimit.UploadRefusal())
			return
		}
	case closure:
		debitSum := sha256.Sum256(append(append([]byte(evsUploadClosureDebitDomain), segmentId[:]...), request.SidecarId[:]...))
		refusal, err := deps.Quota.ChargeClosure(request.Ctx, networkId, connect.Id(request.SidecarId), byteCount, connect.Id(debitSum[:16]))
		if err != nil {
			request.Unavailable(nil)
			return
		}
		if refusal != nil {
			request.Refuse(evsQuotaRefusalReply(refusal))
			return
		}
	case drop && !clusterFull:
		debitSum := sha256.Sum256(append(append([]byte(evsUploadDropDebitDomain), segmentId[:]...), request.SidecarId[:]...))
		refusal, err := deps.Quota.ChargeDropUpload(request.Ctx, networkId, byteCount, connect.Id(debitSum[:16]))
		if err != nil {
			request.Unavailable(nil)
			return
		}
		if refusal != nil {
			request.Refuse(evsQuotaRefusalReply(refusal))
			return
		}
	default:
		if refusal := deps.Quota.CheckUpload(networkId, reseed, QuotaMailRepo(facts.Kind, facts.Inbox)); refusal != nil {
			request.Refuse(evsQuotaRefusalReply(refusal))
			return
		}
		if clusterFull && !reseed {
			// what the storage limit refuses, on a cluster at its cohort limit, whatever the network's own state
			request.Refuse(deps.ClusterLimit.UploadRefusal())
			return
		}
	}

	if deps.Hdd != nil {
		class := HddUploadOrdinary
		switch {
		case closure:
			class = HddUploadClosure
		case facts.Kind == protocol.RepoKind_REPO_KIND_CONFIG || facts.Kind == protocol.RepoKind_REPO_KIND_MAILCFG:
			class = HddUploadAuthorization
		}
		var hddRefusal *HddRefusal
		if err := deps.Hdd.Admit(networkId, byteCount, class); errors.As(err, &hddRefusal) {
			request.Unavailable(&protocol.EvsRefusalReply{RetryAfterMs: uint32(max(0, hddRefusal.RetryAfter.Milliseconds()))})
			return
		}
	}

	header := make([]byte, evsSegmentHeaderByteCount)
	if _, err := io.ReadFull(request.Http.Body, header); err != nil {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	versionless := false
	switch {
	case string(header[0:4]) != evsSegmentHeaderMagic:
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	case header[4] == evsSegmentHeaderFormatKind5 && !self.format2Instance():
		request.Refuse(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_FORMAT_UNSUPPORTED, NeedsFormat: 2})
		return
	case header[4] == evsSegmentHeaderFormatKind5:
		if byteCount < evsSegmentHeaderByteCount+evsKind5HeaderTailByteCount {
			request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
			return
		}
		headerTail, refusal := self.readUploadKind5Header(request, header, byteCount, pushId)
		if refusal != nil {
			request.Refuse(refusal)
			return
		}
		header = append(header, headerTail...)
		versionless = true
	case header[4] != evsSegmentHeaderFormat1 || header[5] != 0 || header[6] != 0 || header[7] != 0:
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	case sidecar.Id(header[8:24]) != request.RepoId:
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	case binary.BigEndian.Uint64(header[24:32]) == 0:
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}

	segmentCluster, err := self.blobs.SegmentCluster()
	if err != nil {
		request.Unavailable(nil)
		return
	}
	key := SegmentKey(request.RepoId, segmentId)
	uploadTime := request.Now()
	// the client's body as it arrives, which the lb streams through: at the client's pace, outside the file clusters'
	// cap on a host's connections (QD-1402)
	_, err = segmentCluster.PutStream(sidecar.WithBlobClientPaced(request.Ctx), key, io.MultiReader(bytes.NewReader(header), request.Http.Body), byteCount, segmentId[:])
	stored := err == nil
	if stored && deps.Hdd != nil {
		// the cluster took the PUT whatever the answer below
		deps.Hdd.CountPut()
	}
	switch {
	case err == nil:
	case errors.Is(err, sidecar.ErrBlobChecksum):
		// the bytes are not the id the path names: nothing was written
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	case errors.Is(err, sidecar.ErrBlobPrecondition):
		// a re-upload: one HEAD, only now, for when it was stored
		info, headErr := segmentCluster.Head(request.Ctx, key)
		if headErr != nil {
			request.Unavailable(nil)
			return
		}
		// orphan GC leaves a repo that arrives alone (gc_orphans.go's gates), so what its mover put here stays however
		// long ago, and the mover cannot seal it anew: its statement names this id. A device that re-seeds cannot either
		reseeding := reseed && !closure && request.Rights.Has(sidecar.AclEvsAdmin)
		if !arriving && !reseeding && self.segmentExistingMaxAge() < request.Now().Sub(info.LastModified) {
			request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_SEGMENT_STALE)
			return
		}
		uploadTime = info.LastModified
	default:
		request.Unavailable(nil)
		return
	}
	receipt, err := IssueUploadReceipt(deps.Keys, request.RepoId, segmentId, uint64(byteCount), uploadTime, request.SidecarId, versionless, request.Now())
	if err != nil {
		request.Unavailable(nil)
		return
	}
	if stored {
		// a re-upload's bytes were counted when they were first stored; a batcher that will not take them loses
		// them to the nightly count, which corrects the drift (§20.7)
		if err := deps.Usage.AddStored(networkId, byteCount); err != nil {
			self.log.Infof("[evs]stored bytes of an upload not counted: %v\n", err)
		}
	}
	request.Reply(receipt)
}
