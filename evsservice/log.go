// GET /evs/v1/repos/<id>/log?ref=&since=&limit= (§11.9; EVS1-M2-14) gives up to 1,000 statements from since.
// A client may request a smaller limit. next_version names the next page and is zero at the head. Versions in the
// window come from the records at their entries' places, older ones from their log pages (log/<repo>/<ref>/<n>,
// which never change, so each is read once a process), and nothing is served above the head read for the answer,
// from the cache where §11.9's cache row allows it, since every version below a head is settled.

package evsservice

import (
	"errors"
	"net/url"
	"strconv"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// See the file header.
func (self *EvsEngine) serveLog(request *EvsRequest) {
	evsLogReplyMaxStatementCount := uint64(sidecar.DefaultEvsFormatSettings().LogReplyMaxStatementCount)
	// A malformed limit must never fall back to the full log page.
	query, err := url.ParseQuery(request.Http.URL.RawQuery)
	if err != nil || len(query["ref"]) != 1 || len(query["since"]) != 1 || len(query["limit"]) > 1 {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	refId, err := sidecar.ParseId(query.Get("ref"))
	if err != nil {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	since, err := strconv.ParseUint(query.Get("since"), 10, 64)
	if err != nil || since == 0 {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	limit := uint64(self.settings.LogReplyStatementCount)
	if query.Has("limit") {
		count, err := strconv.ParseUint(query.Get("limit"), 10, 64)
		if err != nil || count == 0 || evsLogReplyMaxStatementCount < count {
			request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
			return
		}
		limit = min(limit, count)
	}
	request.NoteRefIds(refId)
	ctx := request.Ctx
	cluster := request.Cluster
	head, err := self.heads.ReadCached(ctx, cluster, request.RepoId, refId, since, false)
	if err != nil {
		request.Unavailable(nil)
		return
	}
	reply := &protocol.EvsLogReply{}
	if head.Absent() || !evsHeadExists(head.Head) || head.Version() < since {
		request.Reply(reply)
		return
	}
	pushes := newReadPushes(self, ctx, cluster, request.RepoId, refId, head.Head)
	last := since + min(head.Version()-since, limit-1)
	for version := since; ; version += 1 {
		push, err := pushes.at(version)
		if err != nil {
			if errors.Is(err, ErrEvsStatementMismatch) || errors.Is(err, sidecar.ErrEvsPushInvalid) {
				self.log.Errorf("[evs] alarm log: repo %s ref %s version %d: %v", sidecar.EvsKeyId(request.RepoId), sidecar.EvsKeyId(refId), version, err)
				self.metrics.alarms.Add(1, "log")
			}
			request.Unavailable(nil)
			return
		}
		reply.Statements = append(reply.Statements, &protocol.EvsReadStatement{Version: version, Statement: push.statement.Bytes})
		if version == last {
			break
		}
	}
	if last < head.Version() {
		reply.NextVersion = last + 1
	}
	request.Reply(reply)
}
