//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension

// The daemon's control-mode search methods (§16.10's CLI and wire rows; §5.8's control mode; R-MCP-12, D-MCP-17,
// D-MCP-25, I-7, I-9, I-13; SEARCH-M10-29): search, search.agents and search.status take the search tools' arguments
// (search_tools.go) on the call's network, so `ur search` and an agent read the same results.
//
//	networks  scope all searches every network the daemon hosts and names each hit's (daemon_search_all.go,
//	          daemon_search_agents_all.go): a person's own terminal's alone. A harness's shell is refused it and searches
//	          one network a call, as an MCP session and a Harness run do
//	verify    search.verify opens possible hits of the session's searches as reads (daemon_search_verify.go)
//	control   a search that asks for progress gets search.progress notifications on its session until it answers;
//	          include first taints, fsynced, each run whose harness process is the caller's ancestor, by the peer pid
//	          the system reports (§5.8; §16.7's pid ancestry), and a caller whose process cannot be read gets no
//	          untrusted text
//	sessions  each control session is a search session of its own, its cursors, limits and hit ids its own; once
//	          the session ends each engine it searched in ends what it held there, as an MCP session's close does
//	          (D-MCP-25)
//	device    search.status with device answers what this device holds of one repo, or of every repo, in one summary:
//	          Sidecar.GetSearchStatus, which an app's search settings show, on the wire the sdk reads it from
//	mail      search with mail searches the person's own mail repos by name (MailClient.SearchRepos), so a repo without
//	          an index is searched by its message list's entries; the reply's coverage says what was left out of each
//	sign-in   a hit that shows sign-in mail is withheld unless the call's network reads the person's sign_in_mail as
//	          allow (Sidecar.SignInMail; search_tools.go's sign-in row; QD-1617), on one network and on every
//	          network the daemon hosts (daemon_search_all.go), each network's hits by its own switch, since an agent's
//	          shell reads ur search as the person's terminal does
//
// No control path sets a remote mode or writes index settings (D-MCP-17). Queries, hits and cursors are never logged
// (I-13).

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
)

// The control methods the search tools run as, and the notification a search streams (§16.10's wire row).
const (
	DaemonMethodSearch       = "search"
	DaemonMethodSearchAgents = "search.agents"
	DaemonMethodSearchStatus = "search.status"
	// A notification, never a method: a search's progress, sent on its session while the call runs.
	DaemonMethodSearchProgress = "search.progress"
)

// Each control session's search session: its cursors, limits and hit ids are its own. Once the session ends its id is
// forgotten, and each engine it searched in ends what it held there (SearchEngine.EndSession), as an MCP session's
// close does (D-MCP-25).
type daemonSearchSessions struct {
	// called once an ended session's engines ended it: a test's seam, nil otherwise
	endedHook func(session Id)

	stateLock  sync.Mutex
	sessionIds map[<-chan struct{}]Id
	// the engines each session searched in
	sessionIdEngines map[Id]map[*SearchEngine]bool
}

// The search session of call's control session, minted at its first search, which tools' engine ends at the
// session's end; a call no session reader watches is a session of its own.
func (self *daemonSearchSessions) of(call *DaemonCall, tools *SearchTools) Id {
	if call.SessionDone == nil {
		return NewId()
	}
	sessionId, added := func() (Id, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.sessionIds == nil {
			self.sessionIds = map[<-chan struct{}]Id{}
			self.sessionIdEngines = map[Id]map[*SearchEngine]bool{}
		}
		sessionId, ok := self.sessionIds[call.SessionDone]
		if !ok {
			sessionId = NewId()
			self.sessionIds[call.SessionDone] = sessionId
			self.sessionIdEngines[sessionId] = map[*SearchEngine]bool{}
		}
		if tools != nil {
			self.sessionIdEngines[sessionId][tools.engine] = true
		}
		return sessionId, !ok
	}()
	if added {
		// forgotten when the session ends, which ends this wait
		go func(done <-chan struct{}) {
			<-done
			engines := func() map[*SearchEngine]bool {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				delete(self.sessionIds, done)
				engines := self.sessionIdEngines[sessionId]
				delete(self.sessionIdEngines, sessionId)
				return engines
			}()
			for engine := range engines {
				engine.EndSession(sessionId)
			}
			if self.endedHook != nil {
				self.endedHook(sessionId)
			}
		}(call.SessionDone)
	}
	return sessionId
}

// What the control methods act through, for the call's Sidecar. A nil Tools, TaintAncestors, Secret or SignInMail takes
// the Sidecar's own.
type DaemonSearchBackends struct {
	// The network's search tools: Sidecar.SearchTools.
	Tools func(sidecar *Sidecar) (*SearchTools, error)
	// Taints, fsynced, each run of the network whose harness process is an ancestor of pid: Sidecar.TaintAncestorRuns.
	TaintAncestors func(ctx context.Context, sidecar *Sidecar, pid int) error
	// The daemon's credentials as a matcher (I-7): Sidecar.SecretMatcher's, an error while it cannot be read.
	Secret func(sidecar *Sidecar) (func(text []byte) bool, error)
	// The person's sign_in_mail switch, which a hit showing sign-in mail is withheld by (QD-1617): Sidecar.SignInMail.
	SignInMail func(ctx context.Context, sidecar *Sidecar) HarnessSignInMail
	// Whether a harness run's process made the call, or one that cannot be told from it: DaemonCall.UnderHarness.
	UnderHarness func(ctx context.Context, call *DaemonCall) bool
	// Opens a hit's document to check it: Sidecar.openSearchDocument. A test's seam.
	openDocument func(ctx context.Context, sidecar *Sidecar, tools *SearchTools, ref *SearchHitRef) (*searchOpenedText, error)
	// Called once an ended control session's engines ended what it held: a test's seam, nil otherwise.
	sessionEnded func(session Id)
}

// search's control params: the tool's arguments, the call's network, whether to search the person's own mail alone in
// place of naming repos, and whether to stream search.progress.
type daemonSearchParams struct {
	SearchToolArgs
	Mail     bool   `json:"mail,omitempty"`
	Network  string `json:"network,omitempty"`
	Progress bool   `json:"progress,omitempty"`
	// Whether a search in vain says what is near.
	Near bool `json:"near,omitempty"`
}

// search.agents' control params.
type daemonSearchAgentsParams struct {
	SearchAgentsToolArgs
	Network string `json:"network,omitempty"`
	// all, or empty for the call's network.
	Scope string `json:"scope,omitempty"`
}

// search.status' control params.
type daemonSearchStatusParams struct {
	SearchStatusToolArgs
	Network string `json:"network,omitempty"`
	Scope   string `json:"scope,omitempty"`
	// This device's summary in place of the tool's list, of RepoId or of every repo.
	Device bool `json:"device,omitempty"`
	RepoId *Id  `json:"repo_id,omitempty"`
}

// search.status' reply with device: SearchStatus as an app shows it. Times are unix milliseconds, 0 for none.
type DaemonSearchDeviceStatus struct {
	IndexOn         bool `json:"index_on"`
	FormatSupported bool `json:"format_supported"`
	// The policy in force, and this network's remote mode.
	Policy                 string `json:"policy"`
	Remote                 string `json:"remote"`
	LatestFromMillis       int64  `json:"latest_from_millis,omitempty"`
	AllCachedThroughMillis int64  `json:"all_cached_through_millis,omitempty"`
	AllCachedByteCount     int64  `json:"all_cached_byte_count,omitempty"`
	AllMissingByteCount    int64  `json:"all_missing_byte_count,omitempty"`
	Uncovered              int    `json:"uncovered,omitempty"`
}

// What the device holds of repoId, or of every repo.
func daemonSearchDeviceStatus(sidecar *Sidecar, repoId *Id) (*DaemonSearchDeviceStatus, error) {
	status, err := sidecar.GetSearchStatus(repoId)
	if err != nil {
		return nil, err
	}
	reply := &DaemonSearchDeviceStatus{
		IndexOn: status.IndexOn, FormatSupported: status.FormatSupported, Policy: status.Policy, Remote: status.Remote,
		AllCachedByteCount: status.AllCachedByteCount, AllMissingByteCount: status.AllMissingByteCount, Uncovered: status.Uncovered,
	}
	if !status.LatestFrom.IsZero() {
		reply.LatestFromMillis = status.LatestFrom.UnixMilli()
	}
	if !status.AllCachedThrough.IsZero() {
		reply.AllCachedThroughMillis = status.AllCachedThrough.UnixMilli()
	}
	return reply, nil
}

// The daemon's control-mode search methods over backends: search, search.agents and search.status, each on its call's
// network with the MCP tools' arguments, none a Confirm one (they sign nothing). The daemon's composition registers
// them with RegisterMethod.
func DaemonSearchMethods(backends *DaemonSearchBackends) []*DaemonMethod {
	if backends == nil {
		backends = &DaemonSearchBackends{}
	}
	toolsOf := backends.Tools
	if toolsOf == nil {
		toolsOf = func(sidecar *Sidecar) (*SearchTools, error) {
			return sidecar.SearchTools()
		}
	}
	taintAncestors := backends.TaintAncestors
	if taintAncestors == nil {
		taintAncestors = func(ctx context.Context, sidecar *Sidecar, pid int) error {
			return sidecar.TaintAncestorRuns(ctx, pid)
		}
	}
	secretOf := backends.Secret
	if secretOf == nil {
		secretOf = func(sidecar *Sidecar) (func(text []byte) bool, error) {
			matcher, err := sidecar.SecretMatcher()
			if err != nil {
				return nil, err
			}
			return matcher.Matches, nil
		}
	}
	signInMailOf := backends.SignInMail
	if signInMailOf == nil {
		signInMailOf = func(ctx context.Context, sidecar *Sidecar) HarnessSignInMail {
			return sidecar.SignInMail(ctx)
		}
	}
	underHarness := backends.UnderHarness
	if underHarness == nil {
		underHarness = func(ctx context.Context, call *DaemonCall) bool {
			return call.UnderHarness(ctx)
		}
	}
	// every network at once is a person's own search: an agent's shell names one network a call
	allAdmitted := func(ctx context.Context, call *DaemonCall) error {
		if underHarness(ctx, call) {
			return errDaemonSearchAllPerson
		}
		return nil
	}
	sessions := &daemonSearchSessions{endedHook: backends.sessionEnded}
	decode := func(call *DaemonCall, params any) error {
		if len(call.Params) == 0 {
			return nil
		}
		decoder := json.NewDecoder(strings.NewReader(string(call.Params)))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(params); err != nil {
			return ErrSearchToolArguments
		}
		return nil
	}
	envOf := func(call *DaemonCall) (*SearchTools, *SearchToolEnv, error) {
		if call.Sidecar == nil {
			return nil, nil, ErrSidecarSearchUnavailable
		}
		tools, err := toolsOf(call.Sidecar)
		if err != nil {
			return nil, nil, err
		}
		env := &SearchToolEnv{
			Session: sessions.of(call, tools),
			// the caller's harness runs read untrusted text through this answer: they are tainted first, by the pid the
			// system reports for the socket's peer, never the hello's, which the caller writes (§5.8)
			Taint: func(ctx context.Context) error {
				pid := 0
				if call.Hello != nil {
					pid = int(call.Hello.PeerPid)
				}
				if pid <= 0 {
					return errors.New("the caller's process cannot be read, so no untrusted text is returned")
				}
				return taintAncestors(ctx, call.Sidecar, pid)
			},
			SignInMail: func(ctx context.Context) HarnessSignInMail {
				return signInMailOf(ctx, call.Sidecar)
			},
		}
		return tools, env, nil
	}
	// the daemon's credentials, which a hit holding one is withheld for (I-7): a call whose result could carry text is
	// refused while they cannot be read, as MCP's tools are
	matcherOf := func(call *DaemonCall, env *SearchToolEnv) error {
		secret, err := secretOf(call.Sidecar)
		if err != nil {
			return fmt.Errorf("the daemon's credentials cannot be read to check the result: %w", err)
		}
		env.Secret = secret
		return nil
	}
	return []*DaemonMethod{
		{
			Name:        DaemonMethodSearch,
			Network:     true,
			allNetworks: daemonSearchAllScope,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &daemonSearchParams{}
				if err := decode(call, params); err != nil {
					return nil, err
				}
				if params.Scope == "all" || strings.HasPrefix(params.Cursor, daemonSearchAllPrefix) {
					if params.Mail {
						return nil, ErrSearchToolArguments
					}
					if err := allAdmitted(ctx, call); err != nil {
						return nil, err
					}
					return daemonSearchAll(ctx, call, params, envOf, matcherOf)
				}
				tools, env, err := envOf(call)
				if err != nil {
					return nil, err
				}
				if params.Repos, err = daemonRepoIds(ctx, call.Sidecar, params.Repos); err != nil {
					return nil, err
				}
				if err := matcherOf(call, env); err != nil {
					return nil, err
				}
				var unreadGroups func() []Id
				if params.Mail {
					if unreadGroups, err = daemonSearchMail(ctx, call.Sidecar, &params.SearchToolArgs); err != nil {
						return nil, err
					}
				}
				if params.Progress && call.Notify != nil {
					env.Report = func(progress *SearchToolProgress) {
						// a notification past the call's answer is dropped by the session
						call.Notify(DaemonMethodSearchProgress, progress)
					}
				}
				if params.Near && !params.Mail {
					env.Near = &SearchNearEnv{Places: call.Sidecar.ReadablePlaces(ctx)}
				}
				result, err := tools.Search(ctx, env, &params.SearchToolArgs)
				if err == nil && call.Hello != nil && call.Hello.Mode == DaemonModeControl {
					daemonSearchFilePaths(result.Hits)
					daemonSearchMailPaths(tools, env.Session, result.Hits)
				}
				if err == nil && unreadGroups != nil {
					for _, repoId := range unreadGroups() {
						result.Coverage = append(result.Coverage, &SearchToolCoverage{
							RepoId: repoId.String(), State: SearchExcludedUnbuilt, Mail: true, LeftOut: &SearchLeftOut{Unread: true},
						})
					}
				}
				return result, err
			},
		},
		{
			Name:        DaemonMethodSearchAgents,
			Network:     true,
			allNetworks: daemonSearchAllScope,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &daemonSearchAgentsParams{}
				if err := decode(call, params); err != nil {
					return nil, err
				}
				switch params.Scope {
				case "":
				case "all":
					if err := allAdmitted(ctx, call); err != nil {
						return nil, err
					}
					return daemonSearchAgentsAll(ctx, call, params, envOf, matcherOf)
				default:
					return nil, ErrSearchToolArguments
				}
				tools, env, err := envOf(call)
				if err != nil {
					return nil, err
				}
				if err := matcherOf(call, env); err != nil {
					return nil, err
				}
				if params.Repos, err = daemonRepoIds(ctx, call.Sidecar, params.Repos); err != nil {
					return nil, err
				}
				return tools.Agents(ctx, env, &params.SearchAgentsToolArgs)
			},
		},
		{
			Name:        DaemonMethodSearchStatus,
			Network:     true,
			allNetworks: daemonSearchAllScope,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &daemonSearchStatusParams{}
				if err := decode(call, params); err != nil {
					return nil, err
				}
				if params.Device {
					if params.Scope != "" || len(params.Repos) > 0 {
						return nil, ErrSearchToolArguments
					}
					if call.Sidecar == nil {
						return nil, ErrSidecarSearchUnavailable
					}
					return daemonSearchDeviceStatus(call.Sidecar, params.RepoId)
				}
				if params.RepoId != nil {
					// the tool's list names its repos in repos
					return nil, ErrSearchToolArguments
				}
				if params.Scope == "all" {
					if params.Network != "" || len(params.Repos) > 0 {
						return nil, ErrSearchToolArguments
					}
					if err := allAdmitted(ctx, call); err != nil {
						return nil, err
					}
					if len(call.Networks) == 0 {
						return nil, ErrSidecarSearchUnavailable
					}
					out := &SearchStatusToolResult{Repos: []*SearchToolRepoStatus{}}
					for _, network := range call.Networks {
						tools, err := toolsOf(network.Sidecar)
						if err != nil {
							return nil, err
						}
						status, err := tools.Status(&params.SearchStatusToolArgs)
						if err != nil {
							return nil, err
						}
						for _, repo := range status.Repos {
							repo.Network = network.NetworkId.String()
							out.Repos = append(out.Repos, repo)
						}
						for _, exclusion := range status.Excluded {
							exclusion.Network = network.NetworkId.String()
							out.Excluded = append(out.Excluded, exclusion)
						}
					}
					return out, nil
				}
				tools, _, err := envOf(call)
				if err != nil {
					return nil, err
				}
				if params.Repos, err = daemonRepoIds(ctx, call.Sidecar, params.Repos); err != nil {
					return nil, err
				}
				return tools.Status(&params.SearchStatusToolArgs)
			},
		},
		daemonSearchVerifyMethod(backends, envOf, matcherOf),
	}
}

// The repos that a command names, by their ids: one named otherwise by the reader that the tools have (evs_repo_named.go), an
// id as it is. None is meant by the start of its id.
func daemonRepoIds(ctx context.Context, sidecar *Sidecar, repos []string) ([]string, error) {
	var places *EvsPlaces
	read := slices.Clone(repos)
	for i, repo := range repos {
		if _, err := ParseId(strings.TrimPrefix(repo, repoIdPrefix)); err == nil {
			continue
		}
		if sidecar == nil {
			return nil, ErrSearchToolArguments
		}
		if places == nil {
			places = sidecar.ReadablePlaces(ctx)
		}
		place, err := places.PlaceWhole(repo, "")
		if err != nil || place.RepoId == (Id{}) || place.Path != "" || place.Ref != "" {
			return nil, ErrSearchToolArguments
		}
		read[i] = place.RepoId.String()
	}
	return read, nil
}

// Names the person's own mail repos in a new search's arguments, and answers what gives the groups among them that
// couldn't be read. A cursor's search has its repos, and reading the mail's table again would end it.
func daemonSearchMail(ctx context.Context, sidecar *Sidecar, args *SearchToolArgs) (func() []Id, error) {
	if sidecar == nil {
		return nil, ErrSidecarSearchUnavailable
	}
	if len(args.Repos) != 0 || args.Ref != "" || args.Scope != "" {
		return nil, ErrSearchToolArguments
	}
	client, err := sidecar.Mail()
	if err != nil {
		return nil, err
	}
	if args.Cursor == "" {
		repoIds, err := client.SearchRepos(ctx)
		if err != nil {
			return nil, err
		}
		args.Scope = "repo"
		for _, repoId := range repoIds {
			args.Repos = append(args.Repos, repoId.String())
		}
	}
	return func() []Id {
		join, err := client.searchJoin()
		if err != nil {
			return nil
		}
		return client.searchUnreadGroups(join)
	}, nil
}

// The desktop SDK presents a file hit's path from its display fields. Use only
// the path the search tool already released in a plain evs_read action.
func daemonSearchFilePaths(hits []*SearchToolHit) {
	for _, hit := range hits {
		if hit == nil || hit.Stub || hit.Doc.Type != "file" || hit.Open == nil || hit.Open.Tool != "evs_read" {
			continue
		}
		path, ok := hit.Open.Arguments["path"].(string)
		if !ok || path == "" || hit.Fields["path"] != "" {
			continue
		}
		if hit.Fields == nil {
			hit.Fields = map[string]string{}
		}
		hit.Fields["path"] = path
	}
}

// A mail hit opens by its message's month and id, which only its path spells: a hit's id opens inside the daemon alone,
// and mail.read takes the message's. A stub keeps none.
func daemonSearchMailPaths(tools *SearchTools, session Id, hits []*SearchToolHit) {
	for _, hit := range hits {
		if hit == nil || hit.Stub || hit.Doc.Type != "message" {
			continue
		}
		ref, err := tools.OpenHit(session, hit.HitId)
		if err != nil {
			continue
		}
		if _, _, ok := ParseMailMessagePath(ref.Path); !ok {
			continue
		}
		if hit.Fields == nil {
			hit.Fields = map[string]string{}
		}
		hit.Fields["path"] = ref.Path
	}
}
