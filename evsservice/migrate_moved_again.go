// The one change an active merged repo takes to its boundaries (11.13.1's vouch row): another repo admin signs a ref's
// EvsMoved again, before the device that signed it stops being one, or at once after. Without it nobody could read what
// that device moved in once a base folded the pin it signed at.
//
//	take     POST .../migrate with field 8 alone and no query, on an active repo whose reseed/<repo>/<ref> holds an EvsMoved
//	same     the offered one names the held one's repo, ref, version, chain, migration and source Genesis, so it moves no
//	         boundary and vouches for nothing new; the ref's head may have gone on since
//	signer   its signer is the caller, a repo admin at the pin it names, which evs retains, and in its newest state: who
//	         could not sign a new move here now signs none again
//	proof    it carries the held one's refs_proof unchanged. The log's merge entry judges by that proof once no reader
//	         retains the pin (evs_moved_statement.go's again row), so one without it would lose the history for good
//	other    a signer signs its own again never (404, as before): a reader takes that one while its signer stands
//	order    by If-Match, so two admins at once leave one of the two; one at a pin below the held one's is answered as
//	         taken and changes nothing while the held one's signer still stands
//	receipt  the object's metadata keeps the first EvsMoved's SHA-256, which the activation's receipt was taken over

package evsservice

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The metadata of a reseed/ object signed again: the first EvsMoved's SHA-256, hex.
const movedFirstMetadata = "moved-first"

// The digest of the EvsMoved the repo was activated with, from the metadata and bytes of the one held now.
func firstMovedDigest(metadata map[string]string, raw []byte) ([sha256.Size]byte, error) {
	first, again := metadata[movedFirstMetadata]
	if !again {
		return sha256.Sum256(raw), nil
	}
	digest, err := hex.DecodeString(first)
	if err != nil || len(digest) != sha256.Size {
		return [sha256.Size]byte{}, ErrEvsStatementMismatch
	}
	return [sha256.Size]byte(digest), nil
}

// See the file header. False, with nothing answered, where the repo is not active or holds no EvsMoved of the ref, or
// the caller's own, which the arriving repo's rows answer.
func (self *EvsEngine) serveMovedAgain(request *EvsRequest, signed []byte) bool {
	read, err := self.repos.ReadFresh(request.Ctx, request.Cluster, request.RepoId)
	if err != nil || read.Object.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		return false
	}
	refuse := func(code protocol.EvsRefusalCode) bool {
		request.RefuseCode(code)
		return true
	}
	unavailable := func() bool {
		request.Unavailable(nil)
		return true
	}
	if self.settings.ReseedStatementMaxByteCount < len(signed) {
		return refuse(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	}
	if self.deps.GateViews == nil {
		return unavailable()
	}
	view, answer := self.deps.GateViews.View(networkIdOf(request.Principal))
	if answer != EvsAuthAllowed || view == nil {
		return unavailable()
	}
	boundary, err := sidecar.VerifyEvsMovedInRepo(view, signed, request.RepoId)
	if errors.Is(err, sidecar.ErrGkmAuthAhead) {
		// evs's own log is behind the signer's: the same bytes again shortly
		return unavailable()
	}
	signerId, signerErr := sidecar.EvsMovedSignerId(signed)
	switch {
	case signerErr != nil:
		return refuse(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	case signerId != request.SidecarId || !sidecar.EvsRepoAdminStands(view, request.RepoId, signerId):
		// before what the verification found, which refuses an admin that was as it does a wrong statement
		return refuse(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	case err != nil || boundary.Auth == nil:
		return refuse(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	}
	key, barrierKey := ReseedKey(request.RepoId, boundary.RefId), barrierRefKey(request.RepoId, boundary.RefId)
	for attempt := 0; attempt <= self.settings.ReseedStatementRetryCount; attempt += 1 {
		object, err := request.Cluster.Get(request.Ctx, key)
		if errors.Is(err, sidecar.ErrBlobNotFound) {
			return false
		}
		if err != nil {
			return unavailable()
		}
		stored, err := readAllLimited(object, int64(self.settings.ReseedStatementMaxByteCount))
		object.Body.Close()
		if err != nil {
			return unavailable()
		}
		held, offered, same := movedWitnessesOfOneRef(stored, signed)
		if held == nil {
			// an EvsReseed: a repo admin's word after a loss, which no move stands beside
			return false
		}
		if !same || held.GetVersion() != offered.GetVersion() || !bytes.Equal(held.GetChain(), offered.GetChain()) {
			request.NoteRefIds(boundary.RefId)
			return refuse(protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
		}
		if bytes.Equal(stored, signed) {
			request.Reply(&protocol.EvsPushReply{Version: boundary.Version})
			return true
		}
		if held.GetRefsProof() != nil && !proto.Equal(held.GetRefsProof(), offered.GetRefsProof()) {
			request.NoteRefIds(boundary.RefId)
			return refuse(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		}
		signerId, err := sidecar.EvsMovedSignerId(stored)
		if err != nil {
			return unavailable()
		}
		if signerId == boundary.SignerId {
			return false
		}
		request.Note("moved_again")
		request.NoteRefIds(boundary.RefId)
		if offered.GetAuth().GetVersion() < held.GetAuth().GetVersion() && sidecar.EvsRepoAdminStands(view, request.RepoId, signerId) {
			request.Reply(&protocol.EvsPushReply{Version: boundary.Version})
			return true
		}
		first, err := firstMovedDigest(object.Metadata, stored)
		if err != nil {
			return unavailable()
		}
		grant, ok := self.admitOne(request, WriteOperationOverwrite, int64(len(signed)))
		if !ok {
			return true
		}
		testHookBarrier(BarrierReseedStatementPutBefore, barrierKey)
		_, err = request.Cluster.PutIfMatch(grant.Context(), key, object.Etag, signed, &sidecar.BlobPutOptions{
			Metadata: map[string]string{movedFirstMetadata: hex.EncodeToString(first[:])},
		})
		testHookBarrier(BarrierReseedStatementPutAfter, barrierKey)
		grant.Close()
		var unknown *sidecar.BlobUnknownError
		switch {
		case err == nil:
			request.Reply(&protocol.EvsPushReply{Version: boundary.Version})
			return true
		case errors.Is(err, sidecar.ErrBlobPrecondition), errors.As(err, &unknown), errors.Is(err, sidecar.ErrBlobNotFound):
		default:
			return unavailable()
		}
	}
	return refuse(protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
}
