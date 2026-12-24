// GET /evs/v1/repos/<id>/refs (§11.9; EVS1-M2-14): the repo's refs as their heads stand, with repo/'s format and the
// repo's push sequence. One LIST of head/<repo>/ pages the keys, each head read from the cluster together, at most
// EvsSettings.EntryReadConcurrency of them in flight (read_fanout.go), a placeholder head (version 0, no kind or
// mode) left out as absent, and each ref's push sequence from {evsh_}
// where it holds one. The ?moved_after= form reads and keeps only the refs past the value, or every ref with all set
// where the sequence cannot place it (refs_moved.go; EVS1-M6-01).

package evsservice

import (
	"context"
	"maps"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// See the file header.
func (self *EvsEngine) serveRefs(request *EvsRequest) {
	ctx := request.Ctx
	cluster := self.attemptCluster(request)
	repoId := request.RepoId
	// URL.Query silently drops a field with a bad escape. Losing refs_after would turn a bounded request
	// into the legacy full listing, including the repo's entire sequence cache.
	query, err := url.ParseQuery(request.Http.URL.RawQuery)
	if err != nil || query.Has("limit") && !query.Has(sidecar.EvsMigrationRefsAfterParameter) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	if query.Has(sidecar.EvsMigrationRefsAfterParameter) {
		self.serveMigrationRefsPage(request, cluster, query)
		return
	}
	moved := query.Has(evsMovedAfterParameter)
	movedAfter := uint64(0)
	if moved {
		request.Note("moved_after")
		value, ok := parseMovedAfter(query.Get(evsMovedAfterParameter))
		if !ok {
			request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
			return
		}
		movedAfter = value
	}
	repo, err := self.repos.Read(ctx, cluster, repoId)
	if !self.answerTransition(request, err) {
		return
	}
	if self.host.GatesOrClosed().Reseed() {
		request.Writer.Header().Set(sidecar.EvsRefsReseedHeader, sidecar.EvsRefsReseedOn)
	}
	reply := &protocol.EvsRefsReply{Format: repo.Object.GetFormat()}
	// Bound the reply's watermark before sampling the cache and durable heads.
	sequence, sequenceErr := ReadPushSequence(ctx, self.host.Redis, repoId)
	if sequenceErr == nil {
		reply.PushSequence = sequence
	}
	cachedRefs, cacheErr := self.heads.Cache().refHeads(ctx, repoId)
	prefix := HeadRepoPrefix(repoId)
	refIds := []sidecar.Id{}
	refEtags := map[sidecar.Id]string{}
	startAfter := ""
	for {
		objects, more, err := cluster.List(ctx, prefix, startAfter, self.settings.RefsListPageCount)
		if err != nil {
			request.Unavailable(nil)
			return
		}
		for _, object := range objects {
			refId, err := parseEvsHexId(strings.TrimPrefix(object.Key, prefix))
			if err != nil {
				continue
			}
			refIds = append(refIds, refId)
			if moved {
				refEtags[refId] = object.Etag
			}
			startAfter = object.Key
		}
		if !more || len(objects) == 0 {
			break
		}
	}
	all := true
	toRead := refIds
	if moved {
		toRead, all = movedRefCandidates(movedAfter, sequence, sequenceErr == nil, cachedRefs, cacheErr == nil, refIds, refEtags)
	}
	heads, ok := self.readRefHeads(ctx, cluster, repoId, toRead)
	if !ok {
		request.Unavailable(nil)
		return
	}
	if !all {
		for _, refId := range toRead {
			head := heads[refId]
			if !evsRefHeadStands(head) {
				continue
			}
			cached := cachedRefs[refId]
			if cached.pushSequence == 0 || cached.version != head.Version() {
				// The cache has no sequence for this head. Include every ref.
				all = true
				break
			}
		}
		if all {
			rest := []sidecar.Id{}
			for _, refId := range refIds {
				if _, read := heads[refId]; !read {
					rest = append(rest, refId)
				}
			}
			restHeads, ok := self.readRefHeads(ctx, cluster, repoId, rest)
			if !ok {
				request.Unavailable(nil)
				return
			}
			maps.Copy(heads, restHeads)
		}
	}
	for _, refId := range refIds {
		head := heads[refId]
		if !evsRefHeadStands(head) {
			continue
		}
		cached := cachedRefs[refId]
		if !all && cached.pushSequence <= movedAfter {
			continue
		}
		read := &readAttempt{engine: self, repoId: repoId, refId: refId, head: head}
		summary := read.headSummary()
		if cached.version == head.Version() {
			summary.PushSequence = cached.pushSequence
		}
		reply.Refs = append(reply.Refs, summary)
	}
	reply.All = all
	request.Reply(reply)
}

// Lists a bounded page of physical heads and returns only the fields that commit a migration's history.
// A page of placeholders still moves its cursor. Every read is fresh, without using the ref sequence cache.
func (self *EvsEngine) serveMigrationRefsPage(request *EvsRequest, cluster sidecar.BlobCluster, query url.Values) {
	after := query[sidecar.EvsMigrationRefsAfterParameter]
	limits := query["limit"]
	limit := sidecar.EvsMigrationRefsPageMaxCount
	if len(limits) == 1 {
		limit, _ = strconv.Atoi(limits[0])
	}
	if len(after) != 1 || len(limits) > 1 || limit <= 0 || sidecar.EvsMigrationRefsPageMaxCount < limit || query.Has(evsMovedAfterParameter) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	repoId := request.RepoId
	prefix := HeadRepoPrefix(repoId)
	startAfter := ""
	if after[0] != "" {
		refId, err := parseEvsHexId(after[0])
		if err != nil {
			request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
			return
		}
		startAfter = HeadKey(repoId, refId)
	}
	ctx := request.Ctx
	repo, err := self.repos.Read(ctx, cluster, repoId)
	if !self.answerTransition(request, err) {
		return
	}
	limit = min(limit, self.settings.RefsListPageCount)
	if limit <= 0 {
		request.Unavailable(nil)
		return
	}
	objects, more, err := cluster.List(ctx, prefix, startAfter, limit)
	if err != nil || limit < len(objects) || (more && len(objects) == 0) {
		request.Unavailable(nil)
		return
	}
	reply := &protocol.EvsRefsReply{Format: repo.Object.GetFormat(), All: startAfter == "" && !more}
	last := startAfter
	for _, object := range objects {
		if object == nil || object.Key <= last || !strings.HasPrefix(object.Key, prefix) {
			request.Unavailable(nil)
			return
		}
		last = object.Key
		refId, err := parseEvsHexId(strings.TrimPrefix(last, prefix))
		if err != nil {
			request.Unavailable(nil)
			return
		}
		head, err := self.heads.ReadCluster(ctx, cluster, repoId, refId)
		if err != nil || head == nil || head.Absent() {
			// A listed object disappeared. Only a positively read placeholder can be omitted.
			request.Unavailable(nil)
			return
		}
		if evsRefHeadStands(head) {
			version, chain := head.Version(), head.Head.GetChain()
			if version == 0 {
				genesis := sidecar.EvsChainStart(repoId, refId)
				chain = genesis[:]
			}
			reply.Refs = append(reply.Refs, &protocol.EvsHeadSummary{RefId: refId.Bytes(), Version: version, Chain: chain})
		}
	}
	next := sidecar.EvsMigrationRefsEnd
	if more {
		next = strings.TrimPrefix(last, prefix)
	}
	request.Writer.Header().Set(sidecar.EvsMigrationRefsNextHeader, next)
	request.Reply(reply)
}

// Each ref's head from the cluster, read together. false when any read failed.
func (self *EvsEngine) readRefHeads(ctx context.Context, cluster sidecar.BlobCluster, repoId sidecar.Id, refIds []sidecar.Id) (map[sidecar.Id]*EvsStoredHead, bool) {
	heads := make([]*EvsStoredHead, len(refIds))
	errs := make([]error, len(refIds))
	var waitGroup sync.WaitGroup
	for i, refId := range refIds {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			heads[i], errs[i] = self.heads.ReadCluster(ctx, cluster, repoId, refId)
		}()
	}
	waitGroup.Wait()
	refHeads := make(map[sidecar.Id]*EvsStoredHead, len(refIds))
	for i, refId := range refIds {
		if errs[i] != nil {
			return nil, false
		}
		refHeads[refId] = heads[i]
	}
	return refHeads, true
}

// Whether a head read stands as a ref: read, present, and no placeholder.
func evsRefHeadStands(head *EvsStoredHead) bool {
	return head != nil && !head.Absent() && evsHeadExists(head.Head)
}
