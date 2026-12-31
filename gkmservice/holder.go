// GET /gkm/repos/<id>/holder?without=<sidecar_id>: whether another device of the network has the repo's keys, for an
// Owner's own device that is about to go on without the one that brought the repo. It names the first such device that it
// finds and says nothing of a key.
//
// A device has them that stands in the log, or is only parked or suspended and may come back, and
//
//	that a generation gen/ holds was delivered to, or
//	that signed one, since whoever draws a generation delivers it to the others alone
//
// A live Delegation that a generation was delivered to counts too, and so does the asking member's recovery key, whose
// code opens the repo on a new device. Neither names a device. The answer never leaves out what it couldn't look at: a
// repo of more generations than HolderGenerationMaxCount, or a state that can't tell, answers 503.

package gkmservice

import (
	"bytes"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// What a GkmAuthState says besides for the holder route. One that doesn't say it refuses the route to everybody.
type GkmOwnersDeviceState interface {
	// Whether the token's sidecar is an Owner's device by that Owner's own consent, in the newest verified state at now.
	OwnersOwnDevice(principal *sidecar.Principal, now time.Time) GkmAuthAnswer
}

// Looks for one other holder of a repo.
type gkmHolderSearch struct {
	engine  *GkmEngine
	request *GkmRequest
	without sidecar.Id
	// by a delivery's recipient, as the wrap path writes it
	recipientHolds map[string]bool
}

func (self *GkmEngine) serveHolderRead(request *GkmRequest) {
	query, err := url.ParseQuery(request.Http.URL.RawQuery)
	if err != nil || 1 < len(query["without"]) {
		request.BadRequest()
		return
	}
	search := &gkmHolderSearch{engine: self, request: request, recipientHolds: map[string]bool{}}
	if query.Has("without") {
		if search.without, err = parseGkmRequestId(query.Get("without")); err != nil {
			request.BadRequest()
			return
		}
	}
	owners, ok := self.deps.AuthState.(GkmOwnersDeviceState)
	if !ok {
		request.Forbidden()
		return
	}
	switch owners.OwnersOwnDevice(request.Principal, request.Now()) {
	case GkmAuthAllowed:
	case GkmAuthDenied:
		request.Forbidden()
		return
	default:
		request.Unavailable()
		return
	}
	// a re-form that another process filed isn't in this one's list yet
	self.forms.forget(request.RepoId)
	forms, err := self.forms.forms(request.Ctx, request.Cluster, request.RepoId)
	if err != nil {
		self.answerStoreError(request, err)
		return
	}
	generationCount := 0
	for _, form := range slices.Backward(forms) {
		if held, answered := search.recoveryKeyHolds(form.GroupId); answered {
			return
		} else if held {
			request.Reply(&protocol.GkmHolderReply{Holder: protocol.GkmHolder_GKM_HOLDER_FOUND})
			return
		}
		generations, err := listGkmGenerations(request.Ctx, request.Cluster, form.GroupId, 0, self.settings.ListPageCount, self.settings.GenerationListMaxCount)
		if err != nil {
			self.answerStoreError(request, err)
			return
		}
		if generationCount += len(generations); self.settings.HolderGenerationMaxCount < generationCount {
			request.Unavailable()
			return
		}
		for _, generation := range slices.Backward(generations) {
			reply, answered := search.generationHolder(form.GroupId, generation)
			if answered {
				return
			}
			if reply != nil {
				request.Reply(reply)
				return
			}
		}
	}
	request.Reply(&protocol.GkmHolderReply{Holder: protocol.GkmHolder_GKM_HOLDER_NONE})
}

// Whether the recovery key of the asking device's member has a wrap of the group. answered is true once a refusal went
// out, here and below.
func (self *gkmHolderSearch) recoveryKeyHolds(groupId sidecar.Id) (held bool, answered bool) {
	memberId := self.request.Sidecar.MemberId
	if memberId == nil {
		return false, false
	}
	infos, _, err := self.request.Cluster.List(self.request.Ctx, GkmRecoveryMemberPrefix(*memberId)+sidecar.EvsKeyId(groupId)+"/", "", 1)
	if err != nil {
		self.request.Unavailable()
		return false, true
	}
	return 0 < len(infos), false
}

// Another holder of one generation, nil for none.
func (self *gkmHolderSearch) generationHolder(groupId sidecar.Id, generation uint64) (reply *protocol.GkmHolderReply, answered bool) {
	request := self.request
	facts, err := self.engine.generationFacts(request.Ctx, request.Cluster, groupId, generation)
	if err != nil {
		self.engine.answerStoreError(request, err)
		return nil, true
	}
	if signerId, err := sidecar.IdFromBytes(facts.signerId); err == nil {
		if held, answered := self.recipientHolder("s:" + sidecar.EvsKeyId(signerId)); answered {
			return nil, true
		} else if held {
			return &protocol.GkmHolderReply{Holder: protocol.GkmHolder_GKM_HOLDER_FOUND, SidecarId: signerId.Bytes()}, false
		}
	}
	c8, _ := gkmDigestPrefix(facts.commitment)
	// a staged delivery of a claim that was lost is no key of the repo's
	prefix := GkmWrapGenerationPrefix(groupId, generation) + c8 + "/"
	startAfter := ""
	for {
		infos, more, err := request.Cluster.List(request.Ctx, prefix, startAfter, self.engine.settings.ListPageCount)
		if err != nil {
			request.Unavailable()
			return nil, true
		}
		for _, info := range infos {
			recipient, _, _ := strings.Cut(strings.TrimPrefix(info.Key, prefix), "/")
			held, answered := self.recipientHolder(recipient)
			if answered {
				return nil, true
			}
			if held {
				reply := &protocol.GkmHolderReply{Holder: protocol.GkmHolder_GKM_HOLDER_FOUND}
				if sidecarId, err := parseGkmHexId(strings.TrimPrefix(recipient, "s:")); err == nil {
					reply.SidecarId = sidecarId.Bytes()
				}
				return reply, false
			}
		}
		if !more || len(infos) == 0 {
			return nil, false
		}
		startAfter = infos[len(infos)-1].Key
	}
}

// Whether a delivery's recipient, s:<sidecar_id> or d:<delegation_id>, counts as another holder.
func (self *gkmHolderSearch) recipientHolder(recipient string) (held bool, answered bool) {
	if held, ok := self.recipientHolds[recipient]; ok {
		return held, false
	}
	request, state := self.request, self.engine.deps.AuthState
	answer := GkmAuthDenied
	if hexId, found := strings.CutPrefix(recipient, "s:"); found {
		sidecarId, err := parseGkmHexId(hexId)
		if err != nil {
			self.engine.answerStoreError(request, errGkmStoreFault)
			return false, true
		}
		if sidecarId != request.SidecarId && sidecarId != self.without {
			var facts *GkmSidecarFacts
			if facts, answer = state.Sidecar(request.Principal, sidecarId); answer == GkmAuthAllowed && facts.Revoked {
				answer = GkmAuthDenied
			}
		}
	} else if hexId, found := strings.CutPrefix(recipient, "d:"); found {
		delegationId, err := parseGkmDelegationId(hexId)
		if err != nil {
			self.engine.answerStoreError(request, errGkmStoreFault)
			return false, true
		}
		if !bytes.Equal(delegationId, request.Sidecar.CoveringDelegationId) {
			answer = state.DelegationReads(request.Principal, request.RepoId, delegationId, request.Now())
		}
	} else {
		// one that this code doesn't know may hold them too
		self.engine.answerStoreError(request, errGkmStoreFault)
		return false, true
	}
	if answer == GkmAuthUnknown {
		request.Unavailable()
		return false, true
	}
	self.recipientHolds[recipient] = answer == GkmAuthAllowed
	return self.recipientHolds[recipient], false
}
