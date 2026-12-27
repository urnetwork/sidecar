//go:build !ios_extension

// search_agents (§16.10's agents row; §16.11's tools row; R-MCP-13, D-MCP-23, D-MCP-24, I-20, FS-88; SEARCH-M10-27):
// who is working on a task. search_agents(task) is search(task, kind [claim, handoff, ask, note, run], group_by agent),
// since SearchGroupSettings.AgentsSince unless the caller sets it; with more it reads the older index too, fetching what
// this device lacks of it, and has no start unless the caller sets one; with no task it lists the agents active in the
// window. Its repos are a search's: the repos named, else every repo of the network this sidecar reads, which in a
// team network is the directory, whose run announcements it groups, the caller's own vault, for its run cards, and,
// for admins and auditors, the team record, each as §8.6's local evaluation lets this sidecar read it. A run reaches
// the directory only as its announcement (I-20), and a member who opted out announces nothing (owner decision 170), so
// nothing of theirs is found there. Each hit's trust is judged for the reader, and untrusted text is withheld unless
// the caller asks for it and its taint lands first (search_trust.go).
//
// The search tools are R: Agents files no request, signs nothing and is never evidence (§16.10's approvals row).
// Nothing here holds a task past the call or logs one (I-13). Safe for concurrent use as the engine is.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"time"
)

// The record kinds search_agents reads (§16.10's agents row). Identifiers.
var searchAgentsKinds = []string{"claim", "handoff", "ask", "note", "run"}

// search_agents' request.
type SearchAgentsRequest struct {
	allowRepo func(Id) bool
	// The task, a query as search's; empty lists the agents active in the window.
	Task string
	// Zero: now less SearchGroupSettings.AgentsSince, and no end.
	Since time.Time
	Until time.Time
	// "search more": all is read too, fetched where this device lacks it, and a zero Since is no start.
	More bool
	// The repos read; empty reads the network's breadth, whose kind filter keeps only those logs' rows.
	Repos []Id
	// The groups returned at most; zero returns every one.
	GroupCount int
	// Untrusted text is returned, Taint called first.
	Include bool
	// Taints the caller's run, fsynced, before untrusted text is kept (D-MCP-16); nil refuses Include.
	Taint func(ctx context.Context) error
	// The reader each hit's trust is judged for; nil reads every hit untrusted.
	Reader *SearchTrustReader
	// The daemon's credentials and token forms, whose matches are withheld (I-7); nil matches nothing.
	Secret func(text []byte) bool
	// Whether a hit may be named at all, by its repo and whole path (MCP's guard); nil admits every hit.
	Admit func(repoId Id, path string) bool
	// Also exclude mail by document kind when a served row lacks a recognizable mail path.
	ExcludeMail bool
	// Whether a hit's exact version may reach the caller (SearchToolEnv.Visible); nil admits every hit.
	Visible func(ctx context.Context, hit *SearchHitRef) bool
	// The team directory's folded view (§16.11's tools row; DirectoryClient.SearchAgentsFold): reads each run
	// announcement hit at its item's current state and expiry, which a renewal moves and no index entry follows, and
	// answers the hits that stand. Nil leaves every hit as its row reads.
	Fold func(hits []SearchHit) []SearchHit
	// How long pages after the first may take, on the engine's clock; non-positive pages only the first. What landed
	// by then answers, incomplete.
	Wait time.Duration
}

// What search_agents answers.
type SearchAgentsResult struct {
	Groups []*SearchGroup
	// The search's running counts.
	Counts SearchHitCounts
	// Untrusted hits returned as stubs, and hits withheld for holding a credential.
	UntrustedWithheld int
	SecretWithheld    int
	// Every hit was read: no page left, and no more than SearchGroupSettings.AgentsHitCount. On a measured host also of
	// every ref (searchVisible). What the search could not look in is progress's to say.
	Complete bool
	// Untrusted text is in the groups: Taint ran first.
	Untrusted bool
	// The lowest trust of what the groups show: a stub's is never untrusted (searchShownTrust).
	Trust SearchTrust
	// The hits grouped, whole, and the cursor token that gave them, whose session their hit ids open in.
	hits   []SearchHit
	cursor string
	// The search's ended stream and its last progress, whose coverage names its gaps: what proves its hits' document ids
	// too (search_mcp_delivery.go).
	stream   *searchEngineStream
	progress SearchProgress
}

// search_agents in session on networkId's engine: see the file header. ctx bounds the call: what landed by its end
// answers, incomplete.
func (self *SearchEngine) Agents(ctx context.Context, session Id, networkId Id, request *SearchAgentsRequest) (*SearchAgentsResult, error) {
	if request == nil || request.GroupCount < 0 {
		return nil, ErrSearchRequest
	}
	if request.Include && request.Taint == nil {
		return nil, ErrSearchToolInclude
	}
	settings := self.groups
	now := self.clock.Now()
	search := &SearchRequest{allowRepo: request.allowRepo, Text: request.Task, Repos: request.Repos, Since: request.Since, Until: request.Until}
	if request.More {
		search.Scope = SearchAll
	} else if search.Since.IsZero() {
		search.Since = now.Add(-settings.AgentsSince)
	}
	for _, kind := range searchAgentsKinds {
		search.Filters = append(search.Filters, SearchFieldFilter{Name: "kind", Value: kind})
	}
	stream, cursor, err := self.open(ctx, session, search)
	if err != nil {
		return nil, err
	}
	stream.setAdmission(newSearchView(request.ExcludeMail, request.Admit, request.Visible))
	// its pages end with the call; the cursor stays, so its hits' ids open until it idles out
	defer self.cursors.finish(session, cursor)
	// the open's own wait for a sync comes out of the call's
	wait := max(0, request.Wait-self.clock.Now().Sub(now))
	hits, progress, done, err := searchCollect(ctx, stream, self.clock, settings.AgentsHitCount, wait, nil)
	if err != nil {
		return nil, err
	}
	if request.ExcludeMail {
		hits = slices.DeleteFunc(hits, searchHitIsMail)
	}
	if request.Admit != nil {
		hits = slices.DeleteFunc(hits, func(hit SearchHit) bool { return !request.Admit(hit.Repo, hit.Path) })
	}
	hits, whole := searchVisible(ctx, request.Visible, hits, &progress)
	if request.Fold != nil {
		hits = request.Fold(hits)
	}
	result := &SearchAgentsResult{Counts: progress.Counts, Complete: done && whole, hits: hits, cursor: cursor, stream: stream, progress: progress}
	searchJudgeTrust(hits, request.Reader)
	withheld, err := searchWithhold(ctx, hits, &searchWithholdArgs{
		reader: request.Reader, include: request.Include, taint: request.Taint, secret: request.Secret,
	})
	if err != nil {
		return nil, err
	}
	result.UntrustedWithheld, result.SecretWithheld, result.Untrusted = withheld.untrustedCount, withheld.secretCount, withheld.untrusted
	result.Trust = withheld.trust
	groups := searchGroup(hits, withheld.hits, SearchGroupByAgent, networkId, now, request.Reader, settings)
	if request.Task == "" {
		// no task: the agents active in the window
		active := []*SearchGroup{}
		for _, group := range groups {
			if group.Active {
				active = append(active, group)
			}
		}
		groups = active
	}
	if 0 < request.GroupCount && request.GroupCount < len(groups) {
		groups = groups[:request.GroupCount]
	}
	if stream.scopeEnded() {
		return nil, ErrSearchCursorExpired
	}
	result.Groups = groups
	return result, nil
}

// Pages of stream until it holds count hits, the search is done or wait passes on clock, the first page computed
// whatever the wait; hits past count go back to the stream, first on its next page, so a page is never revised. report
// gets the search's progress as pages and "search more" land, never after this returns; nil reports nothing. The
// progress answered is the last page's.
func searchCollect(ctx context.Context, stream *searchEngineStream, clock Clock, count int, wait time.Duration, report func(progress SearchProgress)) ([]SearchHit, SearchProgress, bool, error) {
	waitCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if 0 < wait {
		stop := clock.AfterFunc(wait, cancel)
		defer stop()
	}
	hits := []SearchHit{}
	progress := stream.currentProgress()
	done := false
	for first := true; len(hits) < count && !done; first = false {
		pageCtx := waitCtx
		if first {
			pageCtx = ctx
		}
		page, pageProgress, pageDone, err := stream.nextReporting(pageCtx, report)
		if err != nil {
			if !errors.Is(err, ErrSearchCursorExpired) && !first && waitCtx.Err() != nil && ctx.Err() == nil {
				// the wait ended mid-page: what landed answers
				break
			}
			return nil, progress, false, err
		}
		hits = append(hits, page...)
		progress, done = pageProgress, pageDone
		if report != nil && !done {
			report(progress)
		}
		if wait <= 0 || waitCtx.Err() != nil {
			// no wait: the first page alone; or the wait ended
			break
		}
	}
	if count < len(hits) {
		stream.holdBack(hits[count:])
		hits = hits[:count]
		done = false
	}
	return hits, progress, done, nil
}

// The hits a measured host lets its caller see, with progress cut down to them: the search's own counts and coverage also
// tell of the hits left out here, of those of pages not read yet, and of the repos they are in. Whether the search read
// all of its breadth is then one answer, with no word of which refs or how many. A nil visible leaves all of it, and true.
func searchVisible(ctx context.Context, visible func(ctx context.Context, hit *SearchHitRef) bool, hits []SearchHit, progress *SearchProgress) ([]SearchHit, bool) {
	if visible == nil {
		return hits, true
	}
	hits = slices.DeleteFunc(hits, func(hit SearchHit) bool {
		return !visible(ctx, &SearchHitRef{
			RepoId: hit.Repo, RefId: hit.Ref, RefName: hit.refName, Path: hit.Path, Version: hit.Version, DocKey: hit.DocKey, DocKind: hit.DocKind,
		})
	})
	whole := progress.readWhole()
	counts := SearchHitCounts{}
	refs := map[[2]Id]bool{}
	for _, hit := range hits {
		switch hit.State {
		case SearchVerified, SearchConfirmed:
			counts.Confirmed += 1
		case SearchNear:
			counts.Near += 1
		default:
			counts.Possible += 1
		}
		refs[[2]Id{hit.Repo, hit.Ref}] = true
	}
	counts.Repos = len(refs)
	progress.Counts, progress.Excluded, progress.TooBroad = counts, nil, false
	progress.Coverage = slices.DeleteFunc(progress.Coverage, func(coverage SearchRepoCoverage) bool {
		return !refs[[2]Id{coverage.RepoId, coverage.RefId}]
	})
	return hits, whole
}

// Whether the search read every ref of its breadth by its index, the older shards too, with no partition too broad. The
// repos of a kind that never has an index, the config and the mail settings, are no gap: every network has one.
func (self *SearchProgress) readWhole() bool {
	return !self.TooBroad && !slices.ContainsFunc(self.Excluded, func(exclusion SearchExclusion) bool {
		return exclusion.Reason != SearchExcludedNoIndex
	}) && !slices.ContainsFunc(self.Coverage, func(coverage SearchRepoCoverage) bool {
		return coverage.State != "searched" || 0 < coverage.AllTotal && coverage.All != SearchAllCurrent
	})
}

// A hit is mail by its kind or its exact message path. Neither a missing kind nor a misleading path can opt it in.
func searchHitIsMail(hit SearchHit) bool {
	return searchDocumentIsMail(hit.DocKind, hit.Path)
}
