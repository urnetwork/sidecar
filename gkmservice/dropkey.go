// The drop-key route (D-KEYS-17; QD-156, QD-065): GET /gkm/repos/<id>/drop-key?since=<g>, which a depositor reads
// under deposit, and r, rw and admin also reach (QD-177). gkm resolves the repo's newest GroupForm, so a depositor
// needs no group id, and answers the newest GenRotates after since, at most 64 (§10.14), each the stored Signed bytes,
// which a depositor verifies under the depositor rule (§10.5): gkm proves nothing by serving them. With first=1 the 64
// are the first after since instead: a depositor whose pin lies further back than one answer reaches chains from it page
// by page, as a reader does over GET gen.
//
// The renewal duty (QD-065): a read whose newest GenRotate's drop key has under DropKeyRenewalWindow (7 days) left
// before drop_not_after_ms hints pending to the repo's writers, at most once per DropKeyRenewalHintInterval (an hour)
// per group and process, so a writer rotates with cause SCHEDULE before deposits stop.

package gkmservice

import (
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// §10.14's bound on one drop-key answer: a format value.
const gkmDropKeyReplyMaxCount = 64

// The since of a drop-key read: decimal, 0 when absent. false once it has answered 400.
func (self *GkmEngine) readSince(request *GkmRequest) (uint64, bool) {
	sinceText := request.Http.URL.Query().Get("since")
	if sinceText == "" {
		return 0, true
	}
	since, err := parseGkmNumber(sinceText)
	if err != nil {
		request.BadRequest()
		return 0, false
	}
	return since, true
}

// GET /gkm/repos/<id>/drop-key?since=<g>: a GkmGenerationsReply of the repo's newest group's GenRotates after g, the
// newest 64 of them, or with first=1 the first 64.
func (self *GkmEngine) serveDropKey(request *GkmRequest) {
	since, ok := self.readSince(request)
	if !ok {
		return
	}
	query := request.Http.URL.Query()
	first, ok := request.readFlag(query, "first")
	if !ok {
		return
	}
	pinned, ok := request.pinnedRead(query)
	if !ok || pinned && !request.checkRepoWhole() {
		return
	}
	form, err := self.dropKeyForm(request, pinned)
	if err != nil {
		self.answerStoreError(request, err)
		return
	}
	if form == nil {
		request.NotFound()
		return
	}
	groupId := form.GroupId
	request.GroupId = &groupId
	if arriving, err := self.wholeArriving(request); err != nil || arriving {
		self.answerStoreError(request, err)
		return
	}
	generations, err := self.generationNumbers(request.Ctx, request.Cluster, groupId, since)
	if err != nil {
		self.answerStoreError(request, err)
		return
	}
	served := generations
	switch {
	case len(generations) <= gkmDropKeyReplyMaxCount:
	case first:
		served = generations[:gkmDropKeyReplyMaxCount]
	default:
		served = generations[len(generations)-gkmDropKeyReplyMaxCount:]
	}
	signeds, err := self.readGenerations(request.Ctx, request.Cluster, groupId, served)
	if err != nil {
		self.answerStoreError(request, err)
		return
	}
	if 0 < len(generations) {
		newest := generations[len(generations)-1]
		if facts, err := self.generationFacts(request.Ctx, request.Cluster, groupId, newest); err == nil {
			self.hintDropKeyRenewal(request, groupId, facts)
		}
	}
	if pinned && !request.checkRepoWhole() {
		return
	}
	request.Reply(&protocol.GkmGenerationsReply{Generations: signeds})
}

// pending to the repo's writers when the newest drop key has under DropKeyRenewalWindow left, at most once per
// DropKeyRenewalHintInterval per group in this process.
func (self *GkmEngine) hintDropKeyRenewal(request *GkmRequest, groupId sidecar.Id, facts *gkmGenerationFacts) {
	if !facts.hasDropKey {
		return
	}
	now := request.Now()
	if self.settings.DropKeyRenewalWindow <= time.UnixMilli(facts.dropNotAfterMs).Sub(now) {
		return
	}
	rate := GkmRate{Count: 1, Interval: self.settings.DropKeyRenewalHintInterval}
	if !rate.valid() || !self.rates.Allow(rate, "drop_renew:"+sidecar.EvsKeyId(groupId), now) {
		return
	}
	writerIds, answer := self.deps.AuthState.RepoWriters(request.Principal, request.RepoId, now)
	if answer != GkmAuthAllowed {
		return
	}
	self.hintWork(writerIds, protocol.GkmHintKind_GKM_HINT_PENDING, &groupId, 0, nil)
}
