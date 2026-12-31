//go:build !ios_extension && !sidecar_http

// The search tools' calls (§16.10's MCP tools; R-MCP-12, D-MCP-13, D-MCP-17, D-MCP-20, D-MCP-25, I-7, I-9, I-13, FS-80;
// SEARCH-M10-29): one implementation of search, search_agents and search_status over a network's engine
// (SearchTools), which the MCP tools (mcp/tools_search.go), the daemon's control methods (daemon_search.go) and the
// Harness's search tool (harness_tool_search.go, on every leg the Harness runs, phones among them, since mcp/ links on
// none) all run, so `ur search`, an MCP session and an agent in the Harness read the same results. It moved here from
// daemon_search.go, whose desktop-only legs held it, with nothing in it changed (HARN-M11-06).
//
//	in        §16.10's search in row: query (required unless filters are set), scope (repo or network), repos,
//	          filters {agent, sidecar, member, run, session, kind[], since, until, path_prefix, fields{subject, from,
//	          to, title}}, group_by (none | agent | run | repo), sort (time | path), latest, more, verify (local |
//	          none), untrusted (withhold | include), fuzzy, limit (hits 1-100, default 20; groups 1-50, default 10),
//	          wait_ms (0-25,000, default 2,000), cursor; a value outside them is refused with constant text that
//	          names no argument's value
//	pages     a call computes its first page whatever its wait, then pages on until it holds limit hits, the search
//	          is done or wait_ms passes on the engine's clock, counted from before the search opens, and answers what
//	          landed, with complete false and next_cursor; hits past limit go back to the cursor, first on its next
//	          page, so no page is revised; a cursor of another session or a forged one is refused, and one an erasure,
//	          a CUT, a drop or a lost read in scope ended answers cursor_expired
//	anew      a call that names no cursor has shown nothing yet: where its search ends so before it answers, as when
//	          somebody turns a repo's index off meanwhile, it begins another over what the index holds now, inside the
//	          same wait, up to SearchToolSettings.RestartCount times
//	group_by  a call collects up to HitMaxCount hits and groups those (search_group.go), limit counting groups; the
//	          hits ride in the groups' tops, and a next_cursor groups the hits after them on its own
//	trust     each hit judged for the reader (search_trust.go): untrusted text withheld as stubs unless include, whose
//	          taint lands, fsynced, before any untrusted text is kept (D-MCP-16), and is then put between §16.6's
//	          markers; a hit whose text holds the daemon's credentials is a stub whatever its trust (I-7)
//	sign-in   a hit that shows a mail document whose text reads as sign-in mail, a one-time code or a sign-in,
//	          reset, verification or magic link (harness_mail_signin.go's search row), is shown as mail_list lists such
//	          a message: its snippet "a sign-in code from <domain> (withheld)", or a sign-in link, its fields and
//	          correction with the code and links masked, unless the caller's switch, the person's sign_in_mail, reads
//	          allow; then every model sees it (QD-1617, as S-REACH-1 narrows it, QD-1630). The switch is read once a
//	          call, at the first such hit, and a caller that reads none withholds. Nothing is left out, so counts,
//	          cursors and hit ids stay as they are; a stub shows no text and stays one; a hit an indexer served is
//	          shaped here, on the asking device, as a local one is; and search_agents' hits are shaped alike
//	open      each hit names the R tool that opens it and its hit_id, opaque and bound to the session, which lasts as
//	          long as its cursor: OpenHit answers what an id names to that session alone, so a stub opens only by it
//	progress  while a call collects pages, phase 2's and "search more"'s included, its report gets the search's
//	          progress; none once the call returns (§16.10's async row)
//	status    per repo the engine's status (§18.5's SidecarSearchStatus), no requester and no query
//
// scope all fans out over every network the daemon hosts, for a person's terminal alone (daemon_search_all.go), and is
// refused here, where every call is one network's. search_status gives no remote serving counters. verify none checks as
// local does, since the engine checks only text this host already holds; a check that opens files is the terminal's
// (search_verify.go).
//
// The search tools are R: they file no request, sign nothing and are never evidence. Queries, hits and cursors are
// never logged (I-13). Safe for concurrent use as the engine is.

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// A search tool's argument outside what §16.10 takes. Constant text: it never echoes an argument.
	ErrSearchToolArguments = errors.New("search: an argument that search doesn't take: a query or filters, and scope, group_by, sort, verify, untrusted, limit and wait_ms within their ranges")
	// A network-bound tool was asked to search every network the daemon hosts.
	ErrSearchToolUnbuilt = errors.New("search: one network at a time here; a person can search all of them with ur search --scope all")
)

// What repos takes, in every search tool.
const searchTakesRepos = "repositories that evs_repos lists"

// What a search tool call holds to (§16.10's search in row).
type SearchToolSettings struct {
	// Hits a call returns where it names no limit: 20, and at most 100. Positive, the default within the most.
	HitCount    int
	HitMaxCount int
	// Groups a call returns where it names no limit: 10, and at most 50. Positive, the default within the most.
	GroupCount    int
	GroupMaxCount int
	// How long a call pages where it names no wait: 2 s, and at most 25 s, inside 16.4's 30 s. Positive.
	Wait    time.Duration
	WaitMax time.Duration
	// Hits a cursor keeps for their ids to open, the oldest forgotten first: 4,096, past what a cursor's pages give
	// in its ten minutes at 100 hits a call. Positive.
	OpenHitCount int
	// How often a call begins its search anew where the first one ended before it answered: 3. None or more.
	RestartCount int
	// A sign-in hit's stand-in snippet, and each display field it masks, hold within §16.10's result row: a snippet at
	// most 200 B and a field at most 256 B, the wire's (SearchWireSettings' SnippetMaxByteCount and
	// HitFieldTextMaxByteCount). Positive.
	SnippetMaxByteCount int
	FieldMaxByteCount   int
}

// The defaults, the only source of their values but the wire's. A fresh value each call.
func DefaultSearchToolSettings() *SearchToolSettings {
	wire := DefaultSearchWireSettings()
	return &SearchToolSettings{
		HitCount: 20, HitMaxCount: 100, GroupCount: 10, GroupMaxCount: 50, Wait: 2 * time.Second, WaitMax: 25 * time.Second,
		OpenHitCount: 4096, RestartCount: 3, SnippetMaxByteCount: wire.SnippetMaxByteCount, FieldMaxByteCount: wire.HitFieldTextMaxByteCount,
	}
}

// Refuses values no call can run on.
func (self *SearchToolSettings) check() error {
	if self.HitCount <= 0 || self.HitMaxCount < self.HitCount || self.GroupCount <= 0 || self.GroupMaxCount < self.GroupCount ||
		self.Wait <= 0 || self.WaitMax < self.Wait || self.OpenHitCount <= 0 || self.RestartCount < 0 || self.SnippetMaxByteCount <= 0 || self.FieldMaxByteCount <= 0 {
		return fmt.Errorf("%w: the search tools' bounds", errInvalidSettings)
	}
	return nil
}

// search's filters (§16.10's search in row).
type SearchToolFilters struct {
	Agent string `json:"agent,omitempty"`
	// A sidecar or a member, by id.
	Sidecar string   `json:"sidecar,omitempty"`
	Member  string   `json:"member,omitempty"`
	Run     string   `json:"run,omitempty"`
	Session string   `json:"session,omitempty"`
	Kind    []string `json:"kind,omitempty"`
	// RFC 3339, inclusive.
	Since      string `json:"since,omitempty"`
	Until      string `json:"until,omitempty"`
	PathPrefix string `json:"path_prefix,omitempty"`
	// subject, from, to or title, each confining its text to that field.
	Fields map[string]string `json:"fields,omitempty"`
}

// search's arguments, the MCP tool's and the control method's alike.
type SearchToolArgs struct {
	Query   string             `json:"query,omitempty"`
	Scope   string             `json:"scope,omitempty"`
	Repos   []string           `json:"repos,omitempty"`
	Ref     string             `json:"ref,omitempty"`
	Filters *SearchToolFilters `json:"filters,omitempty"`
	GroupBy string             `json:"group_by,omitempty"`
	Sort    string             `json:"sort,omitempty"`
	Latest  bool               `json:"latest,omitempty"`
	More    bool               `json:"more,omitempty"`
	Verify  string             `json:"verify,omitempty"`
	// spam and trash: the mail that a search leaves out unless asked (search_include.go).
	Include   []string `json:"include,omitempty"`
	Untrusted string   `json:"untrusted,omitempty"`
	Fuzzy     bool     `json:"fuzzy,omitempty"`
	Regex     bool     `json:"regex,omitempty"`
	Limit     int      `json:"limit,omitempty"`
	WaitMs    *int     `json:"wait_ms,omitempty"`
	Cursor    string   `json:"cursor,omitempty"`
}

// search_agents' arguments.
type SearchAgentsToolArgs struct {
	Task  string   `json:"task,omitempty"`
	Since string   `json:"since,omitempty"`
	Until string   `json:"until,omitempty"`
	Repos []string `json:"repos,omitempty"`
	// Also the older index, all, fetching what this device lacks of it; with no since, from the start.
	More      bool   `json:"more,omitempty"`
	Untrusted string `json:"untrusted,omitempty"`
	Limit     int    `json:"limit,omitempty"`
	WaitMs    *int   `json:"wait_ms,omitempty"`
}

// search_status' arguments.
type SearchStatusToolArgs struct {
	Repos []string `json:"repos,omitempty"`
}

// A hit's document.
type SearchToolDoc struct {
	// file, message, entry, run or announcement.
	Type string `json:"type"`
	// The doc_key in hex: opaque, the same on every reader. Empty where SearchToolEnv.ScreenedWhole would refuse the
	// answer for it.
	Key string `json:"key"`
}

// The R tool that opens a hit, and its arguments: a whole file's repo, path and version, which evs_read takes as they
// are; else the hit's id, which a stub opens by alone (§16.10's open row): evs_read and record_query take it, each
// reading it through SearchTools.OpenHit for the session (mcp/tools_hit.go), while mail_read's and directory_list's
// wait on their tools.
type SearchToolOpen struct {
	Tool      string         `json:"tool"`
	Arguments map[string]any `json:"arguments"`
}

// One hit as the tools return it (§16.10's search out row). Untrusted strings sit between §16.6's markers.
type SearchToolHit struct {
	HitId string `json:"hit_id"`
	// The repo and the ref by their ids, for the apps and the terminal. A tool has repo, path and ref_id in their place
	// (SearchToolEnv.Places).
	RepoId  string `json:"repo_id,omitempty" tool:"-"`
	Repo    string `json:"repo,omitempty"`
	Network string `json:"network"`
	Ref     string `json:"ref,omitempty" tool:"-"`
	RefId   string `json:"ref_id,omitempty"`
	// A file's path, where the hit may show it.
	Path    string        `json:"path,omitempty"`
	Doc     SearchToolDoc `json:"doc"`
	Version uint64        `json:"version"`
	Time    string        `json:"time"`
	Kind    string        `json:"kind,omitempty"`
	// confirmed, possible or near; by is text or field for a confirmed one.
	Match      string `json:"match"`
	By         string `json:"by,omitempty"`
	Correction string `json:"correction,omitempty"`
	// local, current, previous, older or all.
	Partition string `json:"partition"`
	Trust     string `json:"trust"`
	// index, or content for a scan of a ref with no index.
	Source string `json:"source"`
	// A stub: its text withheld.
	Stub bool `json:"stub,omitempty"`
	// By field name: subject, from, to, title, or the class's registered names.
	Fields  map[string]string `json:"fields,omitempty"`
	Snippet string            `json:"snippet,omitempty"`
	// The indexer that served it, by config name; empty for this device.
	Indexer string          `json:"indexer,omitempty"`
	Open    *SearchToolOpen `json:"open"`
	// what repo and ref name
	repoId, refId Id
}

// The repo and the ref the hit is in, however it writes them.
func (self *SearchToolHit) Place() (repoId Id, refId Id, err error) {
	if self.repoId != (Id{}) {
		return self.repoId, self.refId, nil
	}
	if repoId, err = ParseId(self.RepoId); err != nil {
		return Id{}, Id{}, err
	}
	if self.Ref != "" {
		refId, err = ParseId(self.Ref)
	}
	return repoId, refId, err
}

// One run a group holds.
type SearchToolRun struct {
	RunId        string `json:"run_id,omitempty"`
	Title        string `json:"title,omitempty"`
	Started      string `json:"started,omitempty"`
	LastActivity string `json:"last_activity,omitempty"`
	Ended        string `json:"ended,omitempty"`
}

// One claim a group holds.
type SearchToolClaim struct {
	ClaimId string `json:"claim_id"`
	Text    string `json:"text,omitempty"`
	Expires string `json:"expires,omitempty"`
	State   string `json:"state,omitempty"`
}

// One group as the tools return it.
type SearchToolGroup struct {
	Network    string `json:"network,omitempty"`
	Key        string `json:"key"`
	AgentLabel string `json:"agent_label,omitempty"`
	AgentId    string `json:"agent_id,omitempty"`
	// The sidecar's id and its member's, where shown.
	Device       string             `json:"device,omitempty"`
	Member       string             `json:"member,omitempty"`
	Trust        string             `json:"trust"`
	Stub         bool               `json:"stub,omitempty"`
	Active       bool               `json:"active"`
	LastActivity string             `json:"last_activity,omitempty"`
	Runs         []*SearchToolRun   `json:"runs,omitempty"`
	Claims       []*SearchToolClaim `json:"claims,omitempty"`
	HitCount     int                `json:"hit_count"`
	Top          []*SearchToolHit   `json:"top,omitempty"`
}

// A search's counts (§16.10's counts).
type SearchToolCounts struct {
	Confirmed         int `json:"confirmed"`
	Possible          int `json:"possible"`
	Near              int `json:"near"`
	UntrustedWithheld int `json:"untrusted_withheld"`
	Masked            int `json:"masked"`
	Repos             int `json:"repos"`
	Excluded          int `json:"excluded"`
}

// A search call's status (§16.10's status).
type SearchToolStatus struct {
	// The search ended. It says nothing of a push made without an index, which a coverage row's Uncovered counts.
	Complete   bool   `json:"complete"`
	TooBroad   bool   `json:"too_broad,omitempty"`
	NextCursor string `json:"next_cursor,omitempty"`
	// The call returned untrusted text, the run tainted first.
	Tainted bool `json:"tainted"`
	// The lowest trust of what the call shows.
	Trust        string `json:"trust"`
	MeteredBytes int64  `json:"metered_bytes"`
	// The network's store is on another device that does not answer (Community): the search read this device's own copies,
	// and what changed since it last reached the store is not among them.
	StoreAway bool `json:"store_away,omitempty"`
}

// One ref's coverage in a result, or one repo or ref left out and why.
type SearchToolCoverage struct {
	Network string `json:"network,omitempty"`
	// By its id for the apps and the terminal, and by its name for a tool (SearchToolEnv.Places).
	RepoId         string `json:"repo_id,omitempty" tool:"-"`
	Repo           string `json:"repo,omitempty"`
	RefId          string `json:"ref_id,omitempty"`
	IndexedThrough uint64 `json:"indexed_through,omitempty"`
	LatestFrom     string `json:"latest_from,omitempty"`
	All            string `json:"all,omitempty"`
	// The ref's recent changes not yet searchable here (§16.10's coverage row), for which a hit may be missing; nil where
	// nobody counted them.
	Uncovered *int `json:"uncovered,omitempty"`
	// searched, or an exclusion's reason.
	State string `json:"state"`
	// A mailbox or a group inbox that was left out.
	Mail bool `json:"mail,omitempty"`
	// What was left out of a repo that was searched without its index.
	LeftOut *SearchLeftOut `json:"left_out,omitempty"`
	repoId  Id
}

// search's result.
type SearchToolResult struct {
	Hits     []*SearchToolHit      `json:"hits"`
	Groups   []*SearchToolGroup    `json:"groups,omitempty"`
	Coverage []*SearchToolCoverage `json:"coverage"`
	Counts   SearchToolCounts      `json:"counts"`
	Status   SearchToolStatus      `json:"status"`
	// A local MCP search alone binds its delivered identifiers to the original session (QD-2160).
	delivery *searchMcpDelivery
}

// search_agents' result.
type SearchAgentsToolResult struct {
	Groups []*SearchToolGroup `json:"groups"`
	// As search's: without it, an answer of no groups beside a gap says that nobody works on the task.
	Coverage []*SearchToolCoverage `json:"coverage"`
	Counts   SearchToolCounts      `json:"counts"`
	Complete bool                  `json:"complete"`
	Tainted  bool                  `json:"tainted"`
	Trust    string                `json:"trust"`
	// Proof of the public document ids of the groups' hits (search_mcp_delivery.go); nil has none.
	delivery *searchMcpDelivery
}

// A search's progress (§16.10's async row): partitions searched of the total, "search more"'s bytes, changes not yet
// searchable (nil: not counted), what it waits on, and its counts so far. Numbers and fixed words only.
type SearchToolProgress struct {
	Searched     int              `json:"searched"`
	Total        int              `json:"total"`
	FetchBytes   int64            `json:"fetch_bytes"`
	FetchedBytes int64            `json:"fetched_bytes"`
	Uncovered    *int             `json:"uncovered,omitempty"`
	Waiting      string           `json:"waiting,omitempty"`
	Counts       SearchToolCounts `json:"counts"`
}

// One repo's status as search_status gives it.
type SearchToolRepoStatus struct {
	Network string `json:"network,omitempty"`
	// See SearchToolCoverage.
	RepoId              string `json:"repo_id,omitempty" tool:"-"`
	Repo                string `json:"repo,omitempty"`
	IndexOn             bool   `json:"index_on"`
	FormatSupported     bool   `json:"format_supported"`
	Policy              string `json:"policy,omitempty"`
	LatestFrom          string `json:"latest_from,omitempty"`
	AllCachedThrough    string `json:"all_cached_through,omitempty"`
	AllCachedByteCount  int64  `json:"all_cached_bytes"`
	AllMissingByteCount int64  `json:"all_missing_bytes"`
	// Changes not yet searchable; nil where nobody counted them.
	Uncovered *int `json:"uncovered,omitempty"`
}

// One repo or ref left out of indexed search, with the reason.
type SearchToolExclusion struct {
	Network string `json:"network,omitempty"`
	// See SearchToolCoverage.
	RepoId string `json:"repo_id,omitempty" tool:"-"`
	Repo   string `json:"repo,omitempty"`
	RefId  string `json:"ref_id,omitempty"`
	Reason string `json:"reason"`
}

// search_status' summaries and exclusions.
type SearchStatusToolResult struct {
	Repos    []*SearchToolRepoStatus `json:"repos"`
	Excluded []*SearchToolExclusion  `json:"excluded,omitempty"`
}

// What the search tools read of one network: its engine, the reader its hits are judged for, and the call's bounds.
// Safe for concurrent use.
type SearchTools struct {
	engine    *SearchEngine
	networkId Id
	reader    func() *SearchTrustReader
	settings  *SearchToolSettings
	// Registers a stream with the cache's open cursors, so a lock ends it; nil registers nothing.
	addCursor func(end func()) func()
	// The team directory's folded view behind search_agents (DirectoryClient.SearchAgentsFold); nil in a personal
	// network and before the directory exists.
	agentsFold func(hits []SearchHit) []SearchHit
	allowRepo  func(Id) bool
	// Classifies only entries already held by the mail client, without opening one.
	retainedMail func(repoId Id, month MailYearMonth, messageId Id) *MailSignIn
	// Why the store's holder does not answer, nil while it does (Sidecar.StoreHolderAway); nil where nothing tells.
	storeAway func() error
}

// Tools over engine, on networkId, judged for reader (nil judges every hit untrusted); nil settings take
// DefaultSearchToolSettings.
func NewSearchTools(engine *SearchEngine, networkId Id, reader func() *SearchTrustReader, settings *SearchToolSettings) (*SearchTools, error) {
	if engine == nil {
		return nil, ErrSidecarSearchUnavailable
	}
	if settings == nil {
		settings = DefaultSearchToolSettings()
	}
	if err := settings.check(); err != nil {
		return nil, err
	}
	if reader == nil {
		reader = func() *SearchTrustReader { return nil }
	}
	return &SearchTools{engine: engine, networkId: networkId, reader: reader, settings: settings}, nil
}

// Narrows the tool view to the caller's current repo grants, including queries and status without named repos.
// The host keeps its own view. Each paged request keeps checking the original session's grant.
func (self *SearchTools) WithRepoAccess(allow func(Id, time.Time) bool) *SearchTools {
	narrowed := *self
	narrowed.allowRepo = func(repo Id) bool { return allow != nil && allow(repo, self.engine.clock.Now()) }
	return &narrowed
}

// The search tools of this Sidecar's network: its installed engine, judged for this sidecar's member by its newest
// verified config state, each search's stream ended by a lock. ErrSidecarSearchUnavailable while no SEARCH-M10-26
// engine is installed.
func (self *Sidecar) SearchTools() (*SearchTools, error) {
	installed, err := self.searchEngine()
	if err != nil {
		return nil, err
	}
	engine, ok := installed.(*SearchEngine)
	if !ok {
		return nil, ErrSidecarSearchUnavailable
	}
	networkId, err := self.searchNetworkId()
	if err != nil {
		return nil, err
	}
	tools, err := NewSearchTools(engine, networkId, self.searchTrustReader, nil)
	if err != nil {
		return nil, err
	}
	tools.retainedMail = self.retainedMailSignIn
	tools.storeAway = self.StoreHolderAway
	if cache, err := self.SearchCache(); err == nil {
		tools.addCursor = cache.AddCursor
	}
	if directory := self.Directory(); directory != nil {
		tools.agentsFold = directory.SearchAgentsFold
	}
	return tools, nil
}

// This sidecar's trust reader (§16.6's team views): its member, each sidecar's member or sponsor and each repo's kind,
// from the newest verified config state. Nil before a state verifies, which reads every hit untrusted.
func (self *Sidecar) searchTrustReader() *SearchTrustReader {
	follower := self.ConfigFollower()
	identity := self.Identity()
	if follower == nil || identity == nil {
		return nil
	}
	state := follower.VerifiedState()
	if state == nil {
		return nil
	}
	memberId, ok := state.searchWriterMember(identity.SidecarId)
	if !ok {
		return nil
	}
	return &SearchTrustReader{
		MemberId: memberId,
		MemberOf: state.searchWriterMember,
		RepoKind: func(repoId Id) protocol.RepoKind {
			return state.Repo(repoId).GetKind()
		},
	}
}

// What one tool call runs with.
type SearchToolEnv struct {
	// A measured host rechecks the exact version before a snippet,
	// path, cursor or hit identifier can reach the caller, and its counts,
	// coverage and progress tell of the hits that pass alone (searchVisible).
	// Nil on any other (Sidecar.AgentSearchVisible).
	Visible func(context.Context, *SearchHitRef) bool
	// Reads the repos that the call names, and has the answer name repos, files and ids as every tool does. Nil for the
	// apps and the terminal, which take and get ids.
	Places *EvsPlaces
	// The calling session, whose limits, cursors and hit ids the call takes.
	Session Id
	// Taints the call's run, fsynced, before untrusted text joins the result (D-MCP-16); nil refuses include.
	Taint func(ctx context.Context) error
	// Puts an untrusted string between §16.6's markers; nil leaves it as it is.
	Fence func(text string) string
	// Whether text holds the daemon's credentials or a token form; nil matches nothing.
	Secret func(text []byte) bool
	// Gets the search's progress while the call pages, on the call's goroutine or a fetch's, never after the call
	// returns; nil reports nothing.
	Report func(progress *SearchToolProgress)
	// Whether a hit may be named at all, by its repo and whole path: MCP's guard on a search target (QD-673). A hit it
	// refuses is left out before anything of it is shown; nil admits every hit.
	Admit func(repoId Id, path string) bool
	// Also exclude mail by document kind when a served row lacks a recognizable mail path.
	ExcludeMail bool
	// The person's sign_in_mail switch (§16.4's models key), read at most once a call, at the first hit that shows
	// sign-in mail (the file header's sign-in row): allow shows such a hit whole; nil, or any other answer, withholds.
	SignInMail func(ctx context.Context) HarnessSignInMail
	// The whole answer is refused where Secret holds of any of it, as MCP does. Secret takes most document ids for a
	// token, so a hit leaves out such an id that no proof vouches for (QD-2160).
	ScreenedWhole bool
}

// A tool time as RFC 3339 in UTC, "" for zero.
func searchToolTime(at time.Time) string {
	if at.IsZero() {
		return ""
	}
	return at.UTC().Format(time.RFC3339)
}

// The ids of repo arguments, which places reads; nil reads ids alone.
func searchToolRepoIds(repos []string, places *EvsPlaces) ([]Id, error) {
	if places != nil {
		return places.RepoIds(repos)
	}
	repoIds := []Id{}
	for _, repo := range repos {
		repoId, err := ParseId(strings.TrimPrefix(repo, "id:"))
		if err != nil {
			return nil, ErrSearchToolArguments
		}
		repoIds = append(repoIds, repoId)
	}
	return repoIds, nil
}

// The search with its repos by their ids and its path prefix inside the one it names, as the guard judges it, however the
// call writes them.
func (self *SearchToolArgs) InPlaces(places *EvsPlaces) (*SearchToolArgs, error) {
	repoIds, err := places.RepoIds(self.Repos)
	if err != nil {
		return nil, err
	}
	args := *self
	if args.Filters != nil && isEvsPlaceText(args.Filters.PathPrefix) {
		place, err := places.Place("", args.Filters.PathPrefix)
		if err != nil {
			return nil, err
		}
		if len(repoIds) != 0 && !slices.Contains(repoIds, place.RepoId) || place.Ref != "" && args.Ref != "" && place.Ref != args.Ref {
			return nil, ErrEvsPlaceTwice
		}
		filters := *args.Filters
		filters.PathPrefix = place.Path
		args.Filters = &filters
		if place.RepoId != (Id{}) {
			repoIds = []Id{place.RepoId}
		}
		if place.Ref != "" {
			args.Ref = place.Ref
		}
	}
	args.Repos = nil
	for _, repoId := range repoIds {
		args.Repos = append(args.Repos, repoId.String())
	}
	return &args, nil
}

// args as the engine's request: its partitions, repos, times and §16.10's filters, the member's expanded to its
// sidecars by the reader's state.
func searchToolRequest(args *SearchToolArgs, reader *SearchTrustReader, pageSize int, places *EvsPlaces) (*SearchRequest, error) {
	request := &SearchRequest{Text: args.Query, Ref: args.Ref, Fuzzy: args.Fuzzy, Regex: args.Regex, Scope: SearchCached, PageSize: pageSize}
	switch {
	case args.Latest && args.More:
		return nil, refusalSaying(ErrSearchToolArguments, "search takes latest or more, not both")
	case args.Latest:
		request.Scope = SearchLatest
	case args.More:
		request.Scope = SearchAll
	}
	var err error
	if request.IncludeSpam, request.IncludeTrash, err = searchToolIncludeMail(args.Include); err != nil {
		return nil, err
	}
	if request.Repos, err = searchToolRepoIds(args.Repos, places); err != nil {
		return nil, refusalNaming(ErrSearchToolArguments, err, "repos", searchTakesRepos)
	}
	if args.Ref == string(EvsIndexRefName) {
		return nil, refusalOfMember(ErrSearchToolArguments, "ref", "a branch's name")
	}
	if (args.Scope == "repo" || args.Ref != "") && len(request.Repos) == 0 {
		return nil, refusalSaying(ErrSearchToolArguments, "scope repo and ref need repos")
	}
	if filters := args.Filters; filters != nil {
		if request.Since, err = ParseToolTime(filters.Since, false); err != nil {
			return nil, refusalNaming(ErrSearchToolArguments, err, "filters.since", ToolTakesTime)
		}
		if request.Until, err = ParseToolTime(filters.Until, true); err != nil {
			return nil, refusalNaming(ErrSearchToolArguments, err, "filters.until", ToolTakesTime)
		}
		add := func(name string, value string) {
			if value != "" {
				request.Filters = append(request.Filters, SearchFieldFilter{Name: name, Value: value})
			}
		}
		add("agent", filters.Agent)
		add("run", filters.Run)
		add("session", filters.Session)
		add("path_prefix", filters.PathPrefix)
		if filters.Sidecar != "" {
			sidecarId, err := ParseId(filters.Sidecar)
			if err != nil {
				return nil, refusalOfMember(ErrSearchToolArguments, "filters.sidecar", ToolTakesId)
			}
			add("sidecar", sidecarId.String())
		}
		for _, kind := range filters.Kind {
			if kind == "" {
				return nil, refusalOfMember(ErrSearchToolArguments, "filters.kind", "record kinds' names, none of them empty")
			}
			add("kind", kind)
		}
		if filters.Member != "" {
			memberId, err := ParseId(filters.Member)
			if err != nil {
				return nil, refusalOfMember(ErrSearchToolArguments, "filters.member", ToolTakesId)
			}
			// the member's sidecars, one of which wrote the row; a member the state names no sidecar of matches none
			request.Filters = append(request.Filters, SearchFieldFilter{Name: "member", Value: memberId.String()})
		}
		names := []string{}
		for name := range filters.Fields {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			if !slices.Contains([]string{"subject", "from", "to", "title"}, name) || filters.Fields[name] == "" {
				return nil, refusalOfMember(ErrSearchToolArguments, "filters.fields", "subject, from, to and title, each with its words")
			}
			add(name, filters.Fields[name])
		}
	}
	if strings.TrimSpace(request.Text) == "" && !request.hasFilters() {
		return nil, refusalSaying(ErrSearchToolArguments, "search needs a query, or filters")
	}
	return request, nil
}

// A count argument: its default for 0, refused outside [1, maximum].
func searchToolCount(value int, defaultCount int, maxCount int) (int, error) {
	if value == 0 {
		return defaultCount, nil
	}
	if value < 1 || maxCount < value {
		return 0, refusalOfMember(ErrSearchToolArguments, "limit", fmt.Sprintf("1 to %d", maxCount))
	}
	return value, nil
}

// The wait a call pages for: wait_ms, else the default, refused below 0 or past the most.
func (self *SearchTools) wait(waitMs *int) (time.Duration, error) {
	if waitMs == nil {
		return self.settings.Wait, nil
	}
	wait := time.Duration(*waitMs) * time.Millisecond
	if *waitMs < 0 || self.settings.WaitMax < wait {
		return 0, refusalOfMember(ErrSearchToolArguments, "wait_ms", fmt.Sprintf("0 to %d", self.settings.WaitMax.Milliseconds()))
	}
	return wait, nil
}

// ctx with the call's wait for syncs: Search.RecordSyncWaitTimeout, and never more than the call's own wait
// (search_sync_wait.go).
func (self *SearchTools) syncWait(ctx context.Context, wait time.Duration) context.Context {
	return withSearchSyncWait(ctx, self.engine.clock, min(self.engine.args.Settings.RecordSyncWaitTimeout, wait))
}

// Whether an untrusted argument asks for untrusted text.
func searchToolInclude(untrusted string) (bool, error) {
	switch untrusted {
	case "", "withhold":
		return false, nil
	case "include":
		return true, nil
	}
	return false, refusalOfMember(ErrSearchToolArguments, "untrusted", ToolTakesUntrusted)
}

// The doc type a hit shows: file, message, entry, run or announcement.
func searchToolDocType(hit *SearchHit, reader *SearchTrustReader) string {
	switch indexDocKind(hit.DocKind) {
	case indexDocMail:
		return "message"
	case indexDocRecord:
		return "entry"
	case indexDocDerived:
		if reader.directory(hit.Repo) {
			return "announcement"
		}
		return "run"
	}
	return "file"
}

// A field's name in a hit's result: §11.14's header names, else the class's registered name, else its number.
func searchToolFieldName(field int, registry *IndexFieldRegistry) string {
	switch field {
	case indexFieldSubject:
		return "subject"
	case indexFieldFrom:
		return "from"
	case indexFieldTo:
		return "to"
	case indexFieldTitle:
		return "title"
	}
	if registry != nil && indexFieldFirstRegistered <= field && field <= indexFieldLast {
		if name := registry.FieldNames[field-indexFieldFirstRegistered]; name != "" {
			return name
		}
	}
	return strconv.Itoa(field)
}

// The fields of a hit that hold an id in 32 digits.
var searchToolIdFields = []string{"run_id", "agent_id"}

// A shown hit as the tools return it, its untrusted strings fenced.
func (self *SearchTools) toolHitOf(env *SearchToolEnv, view *SearchHit, reader *SearchTrustReader) *SearchToolHit {
	session, fence, places := env.Session, env.Fence, env.Places
	untrusted := !view.Withheld && !view.Trust.shown()
	text := func(value string) string {
		if untrusted && fence != nil && value != "" {
			return fence(value)
		}
		return value
	}
	out := &SearchToolHit{
		HitId:      self.engine.cursors.hitId(session, view),
		RepoId:     view.Repo.String(),
		Network:    self.networkId.String(),
		Doc:        SearchToolDoc{Type: searchToolDocType(view, reader), Key: hex.EncodeToString(view.DocKey[:])},
		Version:    view.Version,
		Time:       searchToolTime(view.Time),
		Kind:       searchHitField(view, searchFieldKind),
		Correction: text(view.Correction),
		Partition:  view.PartitionName,
		Trust:      string(searchTrustMin(view.Trust, view.Trust)),
		Source:     "index",
		Stub:       view.Withheld,
		Snippet:    text(view.Snippet),
		Indexer:    view.By,
		repoId:     view.Repo, refId: view.Ref,
	}
	if view.Ref != (Id{}) {
		out.Ref = view.Ref.String()
	}
	if places != nil {
		out.RepoId, out.Repo, out.Ref, out.RefId = "", places.Repo(view.Repo), "", out.Ref
		out.Doc.Key = ToolIdText(view.DocKey)
	}
	switch view.State {
	case SearchVerified:
		out.Match, out.By = "confirmed", "text"
	case SearchConfirmed:
		out.Match, out.By = "confirmed", "field"
	case SearchNear:
		out.Match = "near"
	default:
		out.Match = "possible"
	}
	if out.Partition == "" {
		// a scan of a ref with no index (§11.14's off row)
		out.Partition, out.Source = "current", "content"
	}
	// a registered class's names: the directory's in the team directory, a record log's on any other record or derived
	// row
	var registry *IndexFieldRegistry
	switch {
	case reader.directory(view.Repo):
		registry = indexDirectoryFieldRegistry()
	case indexDocKind(view.DocKind).hasRegisteredFields():
		registry = indexRecordFieldRegistry()
	}
	for _, field := range view.Fields {
		if out.Fields == nil {
			out.Fields = map[string]string{}
		}
		name, value := searchToolFieldName(field.Field, registry), field.Text
		if places != nil && slices.Contains(searchToolIdFields, name) {
			value = ToolIdTextOf(value)
		}
		out.Fields[name] = text(value)
	}
	if view.Signer != (Id{}) {
		if out.Fields == nil {
			out.Fields = map[string]string{}
		}
		out.Fields[searchToolFieldName(searchFieldWriter, registry)] = view.Signer.String()
	}
	open := map[string]any{"hit": out.HitId}
	switch out.Doc.Type {
	case "message":
		out.Open = &SearchToolOpen{Tool: "mail_read", Arguments: open}
	case "entry", "run":
		out.Open = &SearchToolOpen{Tool: "record_query", Arguments: open}
	case "announcement":
		out.Open = &SearchToolOpen{Tool: "directory_list", Arguments: open}
	default:
		if !view.Withheld && !untrusted && view.refName == "" {
			// a file's own or a member's: evs_read takes its repo, path and version as they are
			open = map[string]any{"repo": out.RepoId, "path": view.Path, "version": view.Version}
			if places != nil {
				out.Path = places.Path(view.Repo, view.Path)
				open = map[string]any{"path": out.Path, "version": view.Version}
			}
		}
		out.Open = &SearchToolOpen{Tool: "evs_read", Arguments: open}
	}
	return out
}

// A group as the tools return it.
func (self *SearchTools) toolGroupOf(env *SearchToolEnv, group *SearchGroup, reader *SearchTrustReader) *SearchToolGroup {
	fence := env.Fence
	untrusted := !group.Trust.shown()
	text := func(value string) string {
		if untrusted && fence != nil && value != "" {
			return fence(value)
		}
		return value
	}
	out := &SearchToolGroup{
		Key: group.Key, AgentLabel: text(group.AgentLabel), AgentId: group.AgentId, Trust: string(group.Trust), Stub: group.Stub,
		Active: group.Active, LastActivity: searchToolTime(group.LastActivity), HitCount: group.HitCount,
	}
	if group.SidecarId != nil {
		out.Device = group.SidecarId.String()
	}
	if group.MemberId != nil {
		out.Member = group.MemberId.String()
	}
	for _, run := range group.Runs {
		out.Runs = append(out.Runs, &SearchToolRun{
			RunId: run.RunId, Title: text(run.Title), Started: searchToolTime(run.Started), LastActivity: searchToolTime(run.LastActivity),
			Ended: searchToolTime(run.Ended),
		})
	}
	for _, claim := range group.Claims {
		out.Claims = append(out.Claims, &SearchToolClaim{ClaimId: claim.ClaimId, Text: text(claim.Text), Expires: searchToolTime(claim.Expires), State: claim.State})
	}
	for index := range group.Top {
		out.Top = append(out.Top, self.toolHitOf(env, &group.Top[index], reader))
	}
	if env.Places != nil {
		out.WriteToolIds()
	}
	return out
}

// WriteToolIds puts the group's ids, which the index keeps in 32 digits, in the form that a person or a model reads
// (DESIGN-COMPUTE §31.5).
func (self *SearchToolGroup) WriteToolIds() {
	if runId, ok := strings.CutPrefix(self.Key, searchGroupRunPrefix); ok {
		self.Key = searchGroupRunPrefix + ToolIdTextOf(runId)
	} else if parts := strings.SplitN(self.Key, "/", 3); len(parts) == 3 {
		if agentId, ok := strings.CutPrefix(parts[2], searchGroupAgentIdPrefix); ok {
			self.Key = parts[0] + "/" + parts[1] + "/" + searchGroupAgentIdPrefix + ToolIdTextOf(agentId)
		}
	} else {
		self.Key = ToolIdTextOf(self.Key)
	}
	self.AgentId = ToolIdTextOf(self.AgentId)
	for _, run := range self.Runs {
		run.RunId = ToolIdTextOf(run.RunId)
	}
	for _, claim := range self.Claims {
		claim.ClaimId = ToolIdTextOf(claim.ClaimId)
	}
	for _, hit := range self.Top {
		hit.WriteToolIds()
	}
}

// WriteToolIds is the group's, for one hit.
func (self *SearchToolHit) WriteToolIds() {
	self.Doc.Key = ToolIdTextOf(self.Doc.Key)
	for _, name := range searchToolIdFields {
		if value, ok := self.Fields[name]; ok {
			self.Fields[name] = ToolIdTextOf(value)
		}
	}
}

// Whether env's switch shows sign-in mail whole: asked once, at the first call (the file header's sign-in row).
func searchToolSignInAllowed(ctx context.Context, env *SearchToolEnv) func() bool {
	return sync.OnceValue(func() bool {
		return env.SignInMail != nil && env.SignInMail(ctx) == HarnessSignInMailAllow
	})
}

// Withholds sign-in mail in the hits a call shows, in place (the file header's sign-in row): each whole hit of a mail
// document whose text reads as sign-in mail becomes its withheld form unless allowed answers true, which is asked only
// once such a hit is found. A hit is mail by its kind or by its locator, an m/ message's path, so a served hit an
// indexer sent without its kind is judged as mail too.
func (self *SearchTools) withholdSignIn(hits []SearchHit, allowed func() bool) {
	for index := range hits {
		hit := &hits[index]
		if hit.Withheld {
			continue
		}
		month, messageId, message := ParseMailMessagePath(hit.Path)
		if hit.DocKind != int(IndexDocMail) && !message {
			continue
		}
		signIn := mailSignInClassifyHit(hit)
		if message && self.retainedMail != nil {
			signIn.merge(self.retainedMail(hit.Repo, month, messageId))
		}
		if entry := hit.mailEntry; entry != nil {
			signIn.merge(MailSignInClassify(entry.From, entry.Subject, entry.Snippet, entry.OneTimeCode))
		}
		if signIn.Class == MailSignInNone || allowed() {
			continue
		}
		hits[index] = mailSignInWithholdHit(hit, signIn, self.settings.SnippetMaxByteCount, self.settings.FieldMaxByteCount)
	}
}

// The changes not yet searchable as the tools give them. A 0 that nobody counted is left out, so that no one reads it as
// "all is searchable".
func searchToolUncoveredOf(count int) *int {
	if count <= 0 {
		return nil
	}
	return &count
}

// The same of refs that say whether their changes were counted: a counted 0 is given.
func searchToolCountedOf(count int, counted bool) *int {
	if counted {
		return &count
	}
	return searchToolUncoveredOf(count)
}

// A progress as the tools give it.
func searchToolProgressOf(progress *SearchProgress) *SearchToolProgress {
	return &SearchToolProgress{
		Searched: progress.Searched, Total: progress.Total, FetchBytes: progress.FetchBytes, FetchedBytes: progress.FetchedBytes,
		Uncovered: searchToolUncoveredOf(progress.Uncovered), Waiting: progress.Waiting, Counts: searchToolCountsOf(progress),
	}
}

// A progress's counts as the tools give them.
func searchToolCountsOf(progress *SearchProgress) SearchToolCounts {
	return SearchToolCounts{
		Confirmed: progress.Counts.Confirmed, Possible: progress.Counts.Possible, Near: progress.Counts.Near,
		Masked: progress.Counts.Masked, Repos: progress.Counts.Repos, Excluded: progress.Counts.Excluded,
	}
}

// A search's stream for a call: the cursor's, resumed in the call's session, or a new search of args.
func (self *SearchTools) stream(ctx context.Context, env *SearchToolEnv, args *SearchToolArgs, reader *SearchTrustReader, pageSize int) (*searchEngineStream, string, error) {
	session := env.Session
	if args.Cursor != "" {
		self.engine.cursors.sweep()
		stream, err := self.engine.cursors.take(session, args.Cursor)
		return stream, args.Cursor, err
	}
	request, err := searchToolRequest(args, reader, pageSize, env.Places)
	if err != nil {
		return nil, "", err
	}
	request.allowRepo = self.allowRepo
	stream, token, err := self.engine.open(ctx, session, request)
	if err != nil {
		return nil, "", err
	}
	if self.addCursor != nil {
		stream.onClose(self.addCursor(stream.Close))
	}
	return stream, token, nil
}

// Runs a call that names cursor, empty for a new search, by the time it started, and anew where a new search ended
// before it answered: see the file header's anew row.
func searchToolAnew[T any](ctx context.Context, tools *SearchTools, cursor string, call func(started time.Time) (T, error)) (T, error) {
	started := tools.engine.clock.Now()
	result, err := call(started)
	for range tools.settings.RestartCount {
		if cursor != "" || !errors.Is(err, ErrSearchCursorExpired) || ctx.Err() != nil {
			break
		}
		result, err = call(started)
	}
	return result, err
}

// Runs one search call: see the file header.
func (self *SearchTools) Search(ctx context.Context, env *SearchToolEnv, args *SearchToolArgs) (*SearchToolResult, error) {
	if env == nil || args == nil {
		return nil, ErrSearchToolArguments
	}
	return searchToolAnew(ctx, self, args.Cursor, func(started time.Time) (*SearchToolResult, error) {
		return self.search(ctx, env, args, started)
	})
}

// One search of a call that started at started.
func (self *SearchTools) search(ctx context.Context, env *SearchToolEnv, args *SearchToolArgs, started time.Time) (*SearchToolResult, error) {
	include, err := searchToolInclude(args.Untrusted)
	if err != nil {
		return nil, err
	}
	for _, choice := range []struct {
		member, value string
		takes         []string
	}{
		{member: "group_by", value: args.GroupBy, takes: []string{"none", "agent", "run", "repo"}},
		{member: "sort", value: args.Sort, takes: []string{"time", "path"}},
		{member: "verify", value: args.Verify, takes: []string{"local", "none"}},
		{member: "scope", value: args.Scope, takes: []string{"repo", "network", "all"}},
	} {
		if choice.value != "" && !slices.Contains(choice.takes, choice.value) {
			return nil, refusalOfMember(ErrSearchToolArguments, choice.member, strings.Join(choice.takes, ", "))
		}
	}
	if args.Scope == "all" {
		return nil, ErrSearchToolUnbuilt
	}
	if include && env.Taint == nil {
		return nil, ErrSearchToolInclude
	}
	by := SearchGroupBy(args.GroupBy)
	if by == "none" {
		by = SearchGroupByNone
	}
	count, err := searchToolCount(args.Limit, self.settings.HitCount, self.settings.HitMaxCount)
	groupCount := 0
	if by != SearchGroupByNone {
		groupCount, err = searchToolCount(args.Limit, self.settings.GroupCount, self.settings.GroupMaxCount)
		count = self.settings.HitMaxCount
	}
	if err != nil {
		return nil, err
	}
	wait, err := self.wait(args.WaitMs)
	if err != nil {
		return nil, err
	}
	wait = max(0, wait-self.engine.clock.Now().Sub(started))
	reader, opened := self.reader(), self.engine.clock.Now()
	stream, token, err := self.stream(self.syncWait(ctx, wait), env, args, reader, count)
	if err != nil {
		return nil, err
	}
	stream.setAdmission(newSearchView(env.ExcludeMail, env.Admit, env.Visible))
	// the open's own wait for a sync comes out of the call's, so the call still returns by wait_ms
	wait = max(0, wait-self.engine.clock.Now().Sub(opened))
	var report func(progress SearchProgress)
	if env.Report != nil && env.Visible == nil {
		report = func(progress SearchProgress) {
			env.Report(searchToolProgressOf(&progress))
		}
	}
	// a new search this call cannot answer ends with it: its cursor is never given out
	abandon := func() {
		if args.Cursor == "" {
			self.engine.cursors.finish(env.Session, token)
		}
	}
	hits, progress, done, err := searchCollect(ctx, stream, self.engine.clock, count, wait, report)
	if err != nil {
		abandon()
		return nil, err
	}
	if env.ExcludeMail {
		hits = slices.DeleteFunc(hits, searchHitIsMail)
	}
	if env.Admit != nil {
		hits = slices.DeleteFunc(hits, func(hit SearchHit) bool { return !env.Admit(hit.Repo, hit.Path) })
	}
	hits, whole := searchVisible(ctx, env.Visible, hits, &progress)
	switch args.Sort {
	case "path":
		slices.SortStableFunc(hits, func(a SearchHit, b SearchHit) int { return strings.Compare(a.Path, b.Path) })
	case "time":
		slices.SortStableFunc(hits, func(a SearchHit, b SearchHit) int { return b.Time.Compare(a.Time) })
	}
	searchJudgeTrust(hits, reader)
	withheld, err := searchWithhold(ctx, hits, &searchWithholdArgs{reader: reader, include: include, taint: env.Taint, secret: env.Secret})
	if err != nil {
		abandon()
		return nil, err
	}
	self.withholdSignIn(withheld.hits, searchToolSignInAllowed(ctx, env))
	self.engine.cursors.noteHits(env.Session, token, hits, self.settings.OpenHitCount)
	result := &SearchToolResult{Hits: []*SearchToolHit{}, Coverage: []*SearchToolCoverage{}, Counts: searchToolCountsOf(&progress)}
	result.Counts.UntrustedWithheld = withheld.untrustedCount + withheld.secretCount
	result.Status = SearchToolStatus{
		Complete: done && whole, TooBroad: progress.TooBroad, Tainted: withheld.untrusted, Trust: string(withheld.trust), MeteredBytes: progress.FetchedBytes,
		StoreAway: self.storeAway != nil && self.storeAway() != nil,
	}
	if done {
		// no page is left; the cursor stays, its hit ids opening until it idles out
		self.engine.cursors.finish(env.Session, token)
	} else {
		result.Status.NextCursor = token
	}
	result.Coverage = searchToolCoverageOf(&progress, env.Places)
	if by != SearchGroupByNone {
		groups := searchGroup(hits, withheld.hits, by, self.networkId, self.engine.clock.Now(), reader, self.engine.groups)
		for _, group := range groups[:min(len(groups), groupCount)] {
			result.Groups = append(result.Groups, self.toolGroupOf(env, group, reader))
		}
	} else {
		for index := range withheld.hits {
			result.Hits = append(result.Hits, self.toolHitOf(env, &withheld.hits[index], reader))
		}
	}
	if stream.scopeEnded() {
		abandon()
		return nil, ErrSearchCursorExpired
	}
	if result.delivery = self.mcpDelivery(env, stream, result, result.mcpHits(), result.Coverage, withheld.hits); result.delivery == nil && env.ScreenedWhole {
		if err := searchMcpUnproven(env.Secret, result.Hits, result.Groups); err != nil {
			return nil, err
		}
	}
	return result, nil
}

// Formats ref coverage and exclusion reasons together for the tool response.
func searchToolCoverageOf(progress *SearchProgress, places *EvsPlaces) []*SearchToolCoverage {
	rows := make([]*SearchToolCoverage, 0, len(progress.Coverage)+len(progress.Excluded))
	for _, coverage := range progress.Coverage {
		rows = append(rows, &SearchToolCoverage{
			RepoId: coverage.RepoId.String(), RefId: coverage.RefId.String(), IndexedThrough: coverage.IndexedThrough,
			Uncovered: searchToolCountedOf(coverage.Uncovered, coverage.UncoveredCounted), LatestFrom: searchToolTime(coverage.LatestFrom), All: coverage.All,
			State: coverage.State, LeftOut: coverage.LeftOut, repoId: coverage.RepoId,
		})
	}
	for _, exclusion := range progress.Excluded {
		row := &SearchToolCoverage{RepoId: exclusion.RepoId.String(), State: exclusion.Reason, Mail: exclusion.Mail, repoId: exclusion.RepoId}
		if exclusion.RefId != nil {
			row.RefId = exclusion.RefId.String()
		}
		rows = append(rows, row)
	}
	if places != nil {
		for _, row := range rows {
			row.RepoId, row.Repo = "", places.Repo(row.repoId)
			if row.LeftOut != nil {
				leftOut := *row.LeftOut
				leftOut.Before, leftOut.BeforeMillis = ToolMillisText(leftOut.BeforeMillis), 0
				row.LeftOut = &leftOut
			}
		}
	}
	return rows
}

// Runs one search_agents call.
func (self *SearchTools) Agents(ctx context.Context, env *SearchToolEnv, args *SearchAgentsToolArgs) (*SearchAgentsToolResult, error) {
	if env == nil || args == nil {
		return nil, ErrSearchToolArguments
	}
	return searchToolAnew(ctx, self, "", func(started time.Time) (*SearchAgentsToolResult, error) {
		return self.agents(ctx, env, args, started)
	})
}

// One search of a search_agents call that started at started.
func (self *SearchTools) agents(ctx context.Context, env *SearchToolEnv, args *SearchAgentsToolArgs, started time.Time) (*SearchAgentsToolResult, error) {
	include, err := searchToolInclude(args.Untrusted)
	if err != nil {
		return nil, err
	}
	if include && env.Taint == nil {
		return nil, ErrSearchToolInclude
	}
	groupCount, err := searchToolCount(args.Limit, self.settings.GroupCount, self.settings.GroupMaxCount)
	if err != nil {
		return nil, err
	}
	wait, err := self.wait(args.WaitMs)
	if err != nil {
		return nil, err
	}
	wait = max(0, wait-self.engine.clock.Now().Sub(started))
	reader := self.reader()
	request := &SearchAgentsRequest{
		Task: args.Task, GroupCount: groupCount, Include: include, Taint: env.Taint, Reader: reader, Secret: env.Secret,
		Admit: env.Admit, Visible: env.Visible, ExcludeMail: env.ExcludeMail, Wait: wait, Fold: self.agentsFold, allowRepo: self.allowRepo,
		More: args.More,
	}
	if request.Since, err = ParseToolTime(args.Since, false); err != nil {
		return nil, refusalNaming(ErrSearchToolArguments, err, "since", ToolTakesTime)
	}
	if request.Until, err = ParseToolTime(args.Until, true); err != nil {
		return nil, refusalNaming(ErrSearchToolArguments, err, "until", ToolTakesTime)
	}
	if request.Repos, err = searchToolRepoIds(args.Repos, env.Places); err != nil {
		return nil, refusalNaming(ErrSearchToolArguments, err, "repos", searchTakesRepos)
	}
	agents, err := self.engine.Agents(self.syncWait(ctx, wait), env.Session, self.networkId, request)
	if err != nil {
		return nil, err
	}
	allowed := searchToolSignInAllowed(ctx, env)
	for _, group := range agents.Groups {
		self.withholdSignIn(group.Top, allowed)
	}
	self.engine.cursors.noteHits(env.Session, agents.cursor, agents.hits, self.settings.OpenHitCount)
	result := &SearchAgentsToolResult{
		Groups: []*SearchToolGroup{}, Coverage: searchToolCoverageOf(&agents.progress, env.Places), Complete: agents.Complete, Tainted: agents.Untrusted,
		Trust: string(agents.Trust),
		Counts: SearchToolCounts{
			Confirmed: agents.Counts.Confirmed, Possible: agents.Counts.Possible, Near: agents.Counts.Near, Masked: agents.Counts.Masked,
			Repos: agents.Counts.Repos, Excluded: agents.Counts.Excluded, UntrustedWithheld: agents.UntrustedWithheld + agents.SecretWithheld,
		},
	}
	for _, group := range agents.Groups {
		result.Groups = append(result.Groups, self.toolGroupOf(env, group, reader))
	}
	if err := self.engine.cursors.visit(env.Session, agents.cursor, nil); err != nil {
		return nil, err
	}
	result.delivery = self.mcpDelivery(env, agents.stream, result, result.mcpHits(), result.Coverage, searchMcpAgentViews(agents.Groups))
	if result.delivery == nil && env.ScreenedWhole {
		if err := searchMcpUnproven(env.Secret, nil, result.Groups); err != nil {
			return nil, err
		}
	}
	return result, nil
}

// Runs one search_status call: each named repo's status, or every repo's together. A status carries no requester and
// no query.
func (self *SearchTools) Status(args *SearchStatusToolArgs) (*SearchStatusToolResult, error) {
	return self.StatusIn(args, nil)
}

// Status as a tool takes and answers it: see SearchToolEnv.Places.
func (self *SearchTools) StatusIn(args *SearchStatusToolArgs, places *EvsPlaces) (*SearchStatusToolResult, error) {
	if args == nil {
		return nil, ErrSearchToolArguments
	}
	repoIds, err := searchToolRepoIds(args.Repos, places)
	if err != nil {
		return nil, refusalNaming(ErrSearchToolArguments, err, "repos", searchTakesRepos)
	}
	result := &SearchStatusToolResult{Repos: []*SearchToolRepoStatus{}}
	read := func(repoId *Id) error {
		status, err := self.engine.status(repoId, self.allowRepo)
		if err != nil {
			return err
		}
		repo := &SearchToolRepoStatus{
			IndexOn: status.IndexOn, FormatSupported: status.FormatSupported, Policy: status.Policy,
			LatestFrom: searchToolTime(status.LatestFrom), AllCachedThrough: searchToolTime(status.AllCachedThrough),
			AllCachedByteCount: status.AllCachedByteCount, AllMissingByteCount: status.AllMissingByteCount,
			Uncovered: searchToolCountedOf(status.Uncovered, status.UncoveredCounted),
		}
		if repoId != nil {
			repo.RepoId = repoId.String()
			if places != nil {
				repo.RepoId, repo.Repo = "", places.Repo(*repoId)
			}
		}
		result.Repos = append(result.Repos, repo)
		for _, exclusion := range status.Excluded {
			row := &SearchToolExclusion{RepoId: exclusion.RepoId.String(), Reason: exclusion.Reason}
			if exclusion.RefId != nil {
				row.RefId = exclusion.RefId.String()
			}
			if places != nil {
				row.RepoId, row.Repo = "", places.Repo(exclusion.RepoId)
			}
			result.Excluded = append(result.Excluded, row)
		}
		return nil
	}
	if len(repoIds) == 0 {
		return result, read(nil)
	}
	for _, repoId := range repoIds {
		if self.allowRepo != nil && !self.allowRepo(repoId) {
			continue
		}
		if err := read(&repoId); err != nil {
			return nil, err
		}
	}
	return result, nil
}

// What a hit id names, for session alone, while the cursor that gave it lives: what evs_read, mail_read, record_query
// and directory_list open a hit by (§16.10's open row). ErrSearchHitUnknown for any other id.
func (self *SearchTools) OpenHit(session Id, hitId string) (*SearchHitRef, error) {
	return self.engine.cursors.openHit(session, hitId)
}

// Ends what session holds on this network's engine, its cursors, hit ids and limits (SearchEngine.EndSession): what
// an MCP session's close calls in each network it searched in (D-MCP-25).
func (self *SearchTools) EndSession(session Id) {
	self.engine.EndSession(session)
}
