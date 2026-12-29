//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// ur daemon's web search method (DESIGN-COMPUTE §15.1's ur web-search, §21.6, §21.7, §16.6's taint row; R-SRCH-1,
// R-SRCH-6, R-SRCH-8, R-SRCH-9, D-SRCH-1, D-SRCH-7, D-SRCH-8, I-9; SRCH-M13-11): what `ur web-search` calls, on its
// call's network, over the Sidecar's surfaces' tool (WebSearchTool.SearchSurface, websearch_surface.go). The command is
// `ur web-search`, not `ur search`, which stays DESIGN §16.10's index search (compute-plan-ur-search-collision, QD-1382).
// The cli registers the method with urDaemonMethodExtensions (cli/cmd_websearch.go). The caller is read from the
// peer's pid, which it cannot set:
//
//	caller    the network's runs whose harness process is among the caller's ancestors, the nearest's newest first; a
//	          caller whose pid or ancestry cannot be read is refused before anything is searched
//	terminal  no run binds the caller: the search names no agent, charged to the device and counted toward no run; an
//	          unacknowledged search:<engine> answers ask disclosure_required, which ur shows on /dev/tty and the person
//	          acknowledges by CTRUST's flow before it asks again; personal data answers ask personal_data, which the
//	          person may confirm on /dev/tty, honored only on a call ur sent confirmed (D-CORE-13); a network scope's
//	          disclosure answers its refusal, naming --network, since only an Owner or Admin gives that; terms of the
//	          network's not yet accepted answer ask terms_required, which ur shows on /dev/tty as ur compute terms
//	          accept does
//	harness   a harness process is the caller's ancestor, an agent's shell: never an ask; the search is charged to the
//	          session's agent (its hello's, else the project's .ur default) and counted toward the nearest run, whose
//	          budget it spends where the Harness runs it, and whose taint the URL rule reads; disclosure_required names `ur disclosures` for the person, and personal data
//	          refuses
//	taint     before the answer returns, each of those runs is tainted, fsynced, web_tool, as the index search's ur
//	          search taints its readers (§16.6's taint row); a taint that fails withholds the results
//	served    the daemon makes the exact text ur prints and serves its hash under each of those runs, with the search's
//	          stub, to the record's served set before it answers (DESIGN-COMPUTE §24.9), so a harness's copy of the
//	          shell's output, in its transcript or a later request, is stubbed as the MCP tool's results are
//	output    text: which engine answered and which were passed over, then the whitelist the model reads, each line made
//	          printable; json: the details, the UI's whitelist of the results with the engine, the price, transaction and disclosure line
//
// Params are read strictly. Queries and results are never logged (I-13). Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// The method, the output's formats and the asks a terminal can answer: identifiers.
const (
	DaemonMethodWebSearch          = "web_search"
	DaemonWebSearchFormatText      = "text"
	DaemonWebSearchFormatJson      = "json"
	DaemonWebSearchAskDisclosure   = WebSearchCodeDisclosureRequired
	DaemonWebSearchAskPersonalData = "personal_data"
	DaemonWebSearchAskTerms        = WebSearchCodeTermsRequired
)

var (
	// The params do not decode, or the call names no network's sidecar: the text names nothing they held.
	ErrDaemonWebSearchParams = errors.New("web search: the params do not fit the method")
	// The caller's pid, or its ancestry, cannot be read, so whether a harness runs it cannot be told.
	ErrDaemonWebSearchCaller = errors.New("web search: the caller's process cannot be read, so no search is made")
	// Results the caller's runs could not be tainted, or the record could not stub, before they return.
	ErrDaemonWebSearchWithheld = errors.New("web search: the results are withheld")
)

// web_search's params: the search, its output's form, and the person's confirmation of its personal data.
type DaemonWebSearchParams struct {
	Network   string   `json:"network,omitempty"`
	Objective string   `json:"objective,omitempty"`
	Queries   []string `json:"queries"`
	Mode      string   `json:"mode,omitempty"`
	// The one engine to ask, within the network's rule and the person's choice; empty for both's.
	Engine string `json:"engine,omitempty"`
	// text, the default, or json.
	Format string `json:"format,omitempty"`
	// The person confirmed the search's personal data on /dev/tty: honored only on a confirmed call from a caller with
	// no harness process among its ancestors.
	PersonalConfirmed bool `json:"personal_confirmed,omitempty"`
}

// What a terminal can answer before anything leaves: the disclosure to acknowledge, or the personal data to confirm.
type DaemonWebSearchAsk struct {
	Code              string `json:"code"`
	DisclosureId      string `json:"disclosure_id,omitempty"`
	DisclosureVersion uint32 `json:"disclosure_version,omitempty"`
	Summary           string `json:"summary,omitempty"`
	// The kinds of personal data found, as the person is told them.
	Kinds []string `json:"kinds,omitempty"`
	// The engines the search would leave for, by name.
	Engines []string `json:"engines,omitempty"`
	// The version of the network's terms for web search that waits for an Owner's or an Admin's yes.
	TermsVersion int64 `json:"terms_version,omitempty"`
}

// web_search's answer: an ask, or the output ur prints, exactly.
type DaemonWebSearchReply struct {
	Ask *DaemonWebSearchAsk `json:"ask,omitempty"`
	// The bytes ur prints, whose hash the record's served set holds.
	Output       string `json:"output,omitempty"`
	Results      int    `json:"results"`
	PriceNanoUsd int64  `json:"price_nano_usd,omitempty"`
}

// What the method acts through, for the call's Sidecar; each nil takes the Sidecar's own.
type DaemonWebSearchBackends struct {
	// The surfaces' tool: Sidecar.WebSearchTool.
	Tool func(sidecar *Sidecar) (*WebSearchTool, error)
	// The network's runs whose harness process is among the caller's ancestors, the nearest's newest first, each's
	// Tainted as the store reads it now; an error where the caller's pid or ancestry cannot be read.
	AncestorRuns func(ctx context.Context, call *DaemonCall) ([]*RunFile, error)
	// Taints runId, write-ahead and fsynced.
	Taint func(ctx context.Context, sidecar *Sidecar, runId Id) error
	// The record's served set: Sidecar.SessionServedHashes.
	Served func(sidecar *Sidecar) (*SessionServedHashes, error)
}

// The network's runs whose harness process is an ancestor of pid, the nearest ancestor's first and, among one
// process's runs, the newest first; none for a pid outside every harness. Each file's Tainted is the store's reading
// now. An error where pid or its ancestry, or the runs, do not read.
func webSearchAncestorRunsOn(ctx context.Context, runs *RunStore, table ProcessTable, ingest *SidecarIngestSettings, pid int) ([]*RunFile, error) {
	ancestors, err := toldProcessAncestors(ctx, table, pid, ingest.AncestorDepthCount)
	if err != nil {
		return nil, err
	}
	files, err := runs.List(ctx)
	if err != nil {
		return nil, err
	}
	bound := []*RunFile{}
	distances := map[Id]int{}
	for _, file := range files {
		process := ProcessIdentity{Pid: file.ProcessId, StartMillis: file.ProcessStartMillis}
		if !process.Known() {
			continue
		}
		distance := slices.IndexFunc(ancestors, func(ancestor *ProcessInfo) bool { return ancestor.Identity == process })
		if distance < 0 {
			continue
		}
		file.Tainted = runs.Tainted(file.RunId)
		distances[file.RunId] = distance
		bound = append(bound, file)
	}
	if len(bound) == 0 {
		if err := agentRunUntold(ctx, ancestors); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(bound, func(a *RunFile, b *RunFile) int {
		if distances[a.RunId] != distances[b.RunId] {
			return distances[a.RunId] - distances[b.RunId]
		}
		// ids are ULIDs: the newest first
		return -strings.Compare(a.RunId.String(), b.RunId.String())
	})
	return bound, nil
}

// What a search's answer prints in format: the whitelist text, each line made printable, or the details' JSON.
func daemonWebSearchOutput(answer *WebSearchSurfaceAnswer, format string) (string, error) {
	if format == DaemonWebSearchFormatJson {
		encoded, err := json.Marshal(answer.Details)
		if err != nil {
			return "", err
		}
		return string(HarnessJsonTerminalSafe(encoded)) + "\n", nil
	}
	lines := strings.Split(answer.EngineText+"\n\n"+answer.Body, "\n")
	for i, line := range lines {
		lines[i] = HarnessSanitizeLine(line)
	}
	return strings.Join(lines, "\n") + "\n", nil
}

// A run that the answer reaches, with its own network's record.
type daemonWebSearchCaller struct {
	hosted *Sidecar
	runId  Id
	served *SessionServedHashes
}

// The method over backends (see the file header). ur daemon's composition registers it.
func DaemonWebSearchMethods(backends *DaemonWebSearchBackends) []*DaemonMethod {
	if backends == nil {
		backends = &DaemonWebSearchBackends{}
	}
	toolOf := backends.Tool
	if toolOf == nil {
		toolOf = func(sidecar *Sidecar) (*WebSearchTool, error) { return sidecar.WebSearchTool() }
	}
	ancestorRuns := backends.AncestorRuns
	if ancestorRuns == nil {
		ancestorRuns = func(ctx context.Context, call *DaemonCall) ([]*RunFile, error) {
			if call.Hello == nil || call.Hello.PeerPid <= 0 {
				return nil, ErrDaemonWebSearchCaller
			}
			runs, err := call.Sidecar.Runs()
			if err != nil {
				return nil, err
			}
			return webSearchAncestorRunsOn(ctx, runs, call.Sidecar.settings.Ingest.processTable(), call.Sidecar.settings.Ingest, int(call.Hello.PeerPid))
		}
	}
	taint := backends.Taint
	if taint == nil {
		taint = func(ctx context.Context, sidecar *Sidecar, runId Id) error {
			runs, err := sidecar.Runs()
			if err != nil {
				return err
			}
			return runs.Taint(ctx, runId, RunTaintWebTool)
		}
	}
	servedOf := backends.Served
	if servedOf == nil {
		servedOf = func(sidecar *Sidecar) (*SessionServedHashes, error) { return sidecar.SessionServedHashes() }
	}
	return []*DaemonMethod{{
		Name:    DaemonMethodWebSearch,
		Network: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			params := &DaemonWebSearchParams{}
			if err := decodeDaemonSocketParams(call, params); err != nil {
				return nil, fmt.Errorf("%w: %w", ErrDaemonWebSearchParams, err)
			}
			if call.Sidecar == nil {
				return nil, fmt.Errorf("%w: no network's sidecar", ErrDaemonWebSearchParams)
			}
			if params.Format != "" && params.Format != DaemonWebSearchFormatText && params.Format != DaemonWebSearchFormatJson {
				return nil, fmt.Errorf("%w: format is text or json", ErrDaemonWebSearchParams)
			}
			runs, err := ancestorRuns(ctx, call)
			if err != nil {
				return nil, fmt.Errorf("%w: %w", ErrDaemonWebSearchCaller, err)
			}
			callers := []*daemonWebSearchCaller{}
			for _, run := range runs {
				callers = append(callers, &daemonWebSearchCaller{hosted: call.Sidecar, runId: run.RunId})
			}
			tainted := 0 < len(runs) && runs[0].Tainted
			if call.Hello != nil {
				// an agent of another network's run is none the less one
				beside, err := call.Sidecar.callerRunsBeside(ctx, int(call.Hello.PeerPid))
				if err != nil {
					return nil, fmt.Errorf("%w: %w", ErrDaemonWebSearchCaller, err)
				}
				for _, run := range beside {
					callers = append(callers, &daemonWebSearchCaller{hosted: run.Hosted, runId: run.RunId})
					tainted = tainted || run.Runs.Tainted(run.RunId)
				}
			}
			underHarness := 0 < len(callers)
			for _, caller := range callers {
				// the record of each run must be able to stub what its harness's shell prints before anything leaves (§24.9)
				if caller.served, err = servedOf(caller.hosted); err != nil {
					return nil, fmt.Errorf("%w: the record cannot stub a search now: %w", ErrDaemonWebSearchWithheld, err)
				}
			}
			tool, err := toolOf(call.Sidecar)
			if err != nil {
				return nil, webSearchRefusal(WebSearchCodeUnavailable, err, "no web search on this device")
			}
			args := &WebSearchSurfaceArgs{Surface: WebSearchSurfaceTerminal, Objective: params.Objective, Queries: params.Queries, Mode: params.Mode, Engine: params.Engine}
			if underHarness {
				// an agent's shell: its session's agent, its nearest run
				if call.Agent != nil && call.Agent.Id != nil {
					agentId := *call.Agent.Id
					args.AgentId = &agentId
				}
				args.Tainted = tainted
				if 0 < len(runs) {
					runId := runs[0].RunId
					args.RunId = &runId
					for _, run := range runs[1:] {
						if run.ProcessId == runs[0].ProcessId && run.ProcessStartMillis == runs[0].ProcessStartMillis {
							args.OtherRunIds = append(args.OtherRunIds, run.RunId)
						}
					}
				}
			} else {
				args.PersonalConfirmed = params.PersonalConfirmed && call.Confirmed
			}
			answer, err := tool.SearchSurface(ctx, args)
			if err != nil {
				if ask := daemonWebSearchAsk(err, underHarness, args); ask != nil {
					return &DaemonWebSearchReply{Ask: ask}, nil
				}
				return nil, err
			}
			output, err := daemonWebSearchOutput(answer, params.Format)
			if err != nil {
				return nil, err
			}
			stub, err := answer.Stub.Json()
			if err != nil {
				return nil, err
			}
			for _, caller := range callers {
				// taint before data (D-MCP-16), then the printed text served under the run (§24.9), both before any of it
				// returns
				if err := taint(ctx, caller.hosted, caller.runId); err != nil {
					return nil, fmt.Errorf("%w: a run could not be tainted: %w", ErrDaemonWebSearchWithheld, err)
				}
				if err := caller.served.Serve(caller.runId, [][]byte{[]byte(output), []byte(strings.TrimRight(output, "\n"))}, stub); err != nil {
					return nil, fmt.Errorf("%w: the record could not stub it: %w", ErrDaemonWebSearchWithheld, err)
				}
			}
			return &DaemonWebSearchReply{Output: output, Results: answer.Results, PriceNanoUsd: answer.PriceNanoUsd}, nil
		},
	}}
}

// The ask a terminal can answer for err, nil for none: only a caller no harness runs, and only the person's own
// disclosure (never a network scope's), personal data no confirmation covered, and terms nobody accepted for the network.
// The terminal finds out who may accept them: a device of a network that keeps its own storage says no for everybody, where
// its person may with their own sign-in.
func daemonWebSearchAsk(err error, underHarness bool, args *WebSearchSurfaceArgs) *DaemonWebSearchAsk {
	if underHarness {
		return nil
	}
	var required *DisclosureRequiredError
	if errors.As(err, &required) {
		if required.Scope != ComputeDisclosureScopePerson || required.Version == 0 {
			return nil
		}
		return &DaemonWebSearchAsk{Code: DaemonWebSearchAskDisclosure, DisclosureId: required.Id, DisclosureVersion: required.Version,
			Summary: required.Summary}
	}
	var terms *WebSearchTermsError
	if errors.As(err, &terms) {
		return &DaemonWebSearchAsk{Code: DaemonWebSearchAskTerms, TermsVersion: terms.Terms.WebSearchClause.Version}
	}
	if errors.Is(err, ErrWebSearchQueryPersonal) && !args.PersonalConfirmed {
		ask := &DaemonWebSearchAsk{Code: DaemonWebSearchAskPersonalData, Kinds: CheckWebSearchQuery(args.Objective, args.Queries).PersonalKinds()}
		var refusal *WebSearchError
		if errors.As(err, &refusal) {
			for _, engine := range refusal.Engines {
				ask.Engines = append(ask.Engines, WebSearchEngineName(engine))
			}
		}
		return ask
	}
	return nil
}
