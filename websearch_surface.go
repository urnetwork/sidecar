//go:build !ios_extension && !sidecar_http

// One web search on a surface no person is attached to in a run (DESIGN-COMPUTE §21.6, §21.7, §15.1, §15.2, §11.10,
// R-SRCH-1, R-SRCH-5, R-SRCH-6, R-SRCH-8, R-SRCH-9, D-SRCH-1, D-SRCH-8, I-9; SRCH-M13-11, SRCH-M14-01): MCP's
// web_search, which external harnesses and an enclave's agents' container reach, and `ur web-search`, beside the
// Harness's own tool, which asks a person attached to its run (websearch_tool.go). The same tool answers them
// (WebSearchTool.SearchSurface), so its policy, network, mode, query and limit checks are one, each before a byte
// leaves:
//
//	policy      the newest verified policy's search line under a current ticket, and the network's compute block and
//	            this device's compute:search, as the Harness's tool reads them: search_off, mode_refused
//	disclosure  never a prompt: search:<engine> of the first engine the search may ask covered at its current version by
//	            the acknowledgments that cover this sidecar, else disclosure_required naming the fix, `ur disclosures ack
//	            search:<engine>`, with --network
//	            on a tagged or cloud sidecar, which only the person gives (§21.6's Who); `ur web-search` takes the
//	            person's acknowledgment on /dev/tty first, by CTRUST's flow, where no harness is its ancestor
//	query       a secret refuses; personal data refuses, since no person is attached, but for `ur web-search` at a
//	            terminal no run binds, whose person confirmed it on /dev/tty (the daemon honors that only from a
//	            confirmed call with no harness process among its ancestors: websearch_daemon.go); in a tainted run, a
//	            URL or host its fetches may not reach refuses unlisted_url_in_query
//	limits      RunSearchMaxCount for the bound run and AgentSearchMaxCount an AgentSearchWindow for the agent charged,
//	            the device's own bucket for a search naming no agent; a terminal search no run binds counts toward no
//	            run's limit
//	budgets     beside its agent's and the device's, those of the run it is bound to where this device's Harness runs it,
//	            and of the runs that one was launched from, as the run's own searches spend them (R-SRCH-2)
//	payments    each payment is told to the caller before its paid retry leaves (BeforePay), so the caller records it
//	            first; the stub names every payment the search made, which the charge check reads (SRCH-M13-12)
//	result      the model's whitelist text unfenced, which the caller fences in its own markers once it has tainted the
//	            run (MCP's Fence), or prints at a terminal; the details, the UI's whitelist, which --json prints; and
//	            the stub the record keeps in their place (§24.9)
//
// The Sidecar's tool for these surfaces is a compute component of its own (Sidecar.WebSearchTool) over the same seams
// as the Harness's, so their limits count apart from a Harness's. No cache across calls or runs (R-SRCH-8). Safe for
// concurrent use, as WebSearchTool is.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
)

// The surfaces a search answers on without the Harness's person: identifiers.
type WebSearchSurface string

const (
	// MCP's web_search (§15.2): an external harness's session, or an enclave's agents' container through its socket.
	WebSearchSurfaceMcp WebSearchSurface = "mcp"
	// `ur web-search` (§15.1).
	WebSearchSurfaceTerminal WebSearchSurface = "terminal"
)

var (
	// What a query_refused for a secret wraps: the objective or a query holds one of the record's secret rules.
	ErrWebSearchQuerySecret = errors.New("web search: the search holds a secret")
	// What a query_refused for personal data wraps: an email address or a phone number no person confirmed.
	ErrWebSearchQueryPersonal = errors.New("web search: the search holds personal data")
)

// One search on a surface.
type WebSearchSurfaceArgs struct {
	Surface WebSearchSurface
	// The tool's arguments (§21.6's schema), held to the settings' limits.
	Objective string
	Queries   []string
	// One of WebSearchModes; empty is fast.
	Mode string
	// One of WebSearchEngines to ask it alone, within the network's rule and the person's choice; empty for both's.
	Engine string
	// The agent the search is charged to (§21.9): the MCP session's, or a harness ancestor's at a terminal; nil charges
	// the device, naming no agent, which the charge check leaves out (§21.8).
	AgentId *Id
	// The run the call is bound to, for its limit, its fetch list and its budgets; nil for none, a terminal no run binds.
	RunId *Id
	// The other runs of the harness process that asks, where it can't be told which of them does. The search then spends
	// the run budgets that every one still open spends.
	OtherRunIds []Id
	// Whether that run reads tainted now (§21.6's tainted-run rule); true for a run whose taint cannot be read.
	Tainted bool
	// The person confirmed the search's personal data on /dev/tty at a terminal no run binds; only the terminal
	// surface's counts, and false refuses personal data.
	PersonalConfirmed bool
	// Told each payment before its paid retry leaves, so the caller records it first; an error stops the search unpaid.
	// Nil tells nothing.
	BeforePay func(payment *WebSearchPayment) error
}

// A served search, as a surface takes it.
type WebSearchSurfaceAnswer struct {
	// The model's whitelist text with no fence: the caller fences it in its own markers once the run is tainted, or
	// prints it at a terminal; never handed to a model as it is.
	Body string
	// The engine that answered, those passed over before it, and the line that says both.
	Engine     string
	PassedOver []*WebSearchPassedOver
	EngineText string
	// How many results came back.
	Results int
	// The UI's whitelist of the results, keep: false, with the disclosure's line from the newest verified policy.
	Details *WebSearchDetails
	// What the record keeps in place of the results and details, every payment the search made named.
	Stub *WebSearchStub
	// What the network is charged, in nano-USD.
	PriceNanoUsd int64
}

// The kinds of personal data check found, each once, as the person is told them: an email address, a phone number.
func (self *WebSearchQueryCheck) PersonalKinds() []string {
	kinds := []string{}
	for _, finding := range self.Personal {
		kind := webSearchRuleKind(finding.Rule)
		found := false
		for _, held := range kinds {
			found = found || held == kind
		}
		if !found {
			kinds = append(kinds, kind)
		}
	}
	return kinds
}

// The query check of a search that may go to engines, with no person to ask (see the file header's query row).
func (self *WebSearchTool) surfaceQuery(args *WebSearchSurfaceArgs, arguments *webSearchToolArguments, engines []string) error {
	names := webSearchEngineNames(engines)
	check := CheckWebSearchQuery(arguments.Objective, arguments.Queries)
	if 0 < len(check.Secrets) {
		finding := check.Secrets[0]
		return webSearchRefusal(WebSearchCodeQueryRefused, ErrWebSearchQuerySecret, "the %s holds %s; a search leaves for %s in plaintext, so nothing was sent",
			finding.Field, webSearchRuleKind(finding.Rule), names)
	}
	confirmed := args.PersonalConfirmed && args.Surface == WebSearchSurfaceTerminal
	if 0 < len(check.Personal) && !confirmed {
		refusal := webSearchRefusal(WebSearchCodeQueryRefused, ErrWebSearchQueryPersonal, "the search holds %s, personal data that leaves for %s in plaintext, "+
			"and no person here confirmed it; nothing was sent", strings.Join(check.PersonalKinds(), " and "), names)
		refusal.Engines = engines
		return refusal
	}
	if args.Tainted {
		runId := Id{}
		if args.RunId != nil {
			runId = *args.RunId
		}
		if _, unlisted := check.unlisted(self.runUrls, runId); unlisted {
			return webSearchRefusal(WebSearchCodeUnlistedUrl, nil, "this run read untrusted content, and its search names a URL or host it may not fetch")
		}
	}
	return nil
}

// One search on a surface no person is attached to in a run (see the file header).
func (self *WebSearchTool) SearchSurface(ctx context.Context, args *WebSearchSurfaceArgs) (*WebSearchSurfaceAnswer, error) {
	if args == nil {
		return nil, webSearchRefusal(WebSearchCodeInvalid, nil, "no search")
	}
	encoded, err := json.Marshal(&webSearchToolArguments{Objective: args.Objective, Queries: args.Queries, Mode: args.Mode})
	if err != nil {
		return nil, webSearchRefusal(WebSearchCodeInvalid, err, "the arguments do not encode")
	}
	arguments, err := self.arguments(encoded)
	if err != nil {
		return nil, err
	}
	line, err := self.policy.Line(ctx)
	if err != nil {
		return nil, err
	}
	may, err := self.checkNetwork(ctx, line, arguments.Mode, args.Engine)
	if err != nil {
		return nil, err
	}
	// never asked (see the file header's disclosure row)
	engines, err := self.covered(ctx, may.engines, func(verdict *ComputeDisclosureVerdict, summary string) error { return verdict.Required(summary) })
	if err != nil {
		return nil, err
	}
	if err := self.surfaceQuery(args, arguments, engines); err != nil {
		return nil, err
	}
	agentKey := Id{}
	if args.AgentId != nil {
		agentKey = *args.AgentId
	}
	// a search no run binds counts toward no run's limit: a key of its own, forgotten at RunCountIdleRetention
	runKey := NewId()
	if args.RunId != nil {
		runKey = *args.RunId
	}
	device, err := self.admit(ctx, runKey, RunAllowance{}, agentKey, nil)
	if err != nil {
		return nil, err
	}
	defer device.end()
	ctx = device.context(ctx)
	payments := []*WebSearchPayment{}
	var runBudgets []*ComputeBudget
	if self.runBudgets != nil && args.RunId != nil {
		runBudgets = self.runBudgets(append([]Id{*args.RunId}, args.OtherRunIds...))
	}
	answer, err := self.searcher.Search(ctx, &WebSearchQuery{
		Objective:  arguments.Objective,
		Queries:    arguments.Queries,
		Mode:       arguments.Mode,
		Engines:    engines,
		TierOff:    may.tierOff,
		AllowsTier: self.allowsTier,
		AgentId:    args.AgentId,
		RunBudgets: runBudgets,
		BeforePay: func(payment *WebSearchPayment) error {
			payments = append(payments, payment)
			if args.BeforePay != nil {
				return args.BeforePay(payment)
			}
			return nil
		},
	})
	if err != nil {
		return nil, err
	}
	self.price.Store(answer.PriceNanoUsd)
	if self.runUrls != nil && args.RunId != nil {
		urls := []string{}
		for _, result := range answer.Results {
			urls = append(urls, result.Url)
		}
		self.runUrls.AddSearchResults(*args.RunId, urls)
	}
	stub := NewWebSearchStub(arguments.Objective, arguments.Queries, answer)
	for _, payment := range payments {
		stub.Payments = append(stub.Payments, NewWebSearchStubPayment(payment, args.AgentId))
	}
	return &WebSearchSurfaceAnswer{
		Body:         WebSearchRenderBody(answer, self.settings),
		Engine:       answer.Engine,
		PassedOver:   answer.PassedOver,
		EngineText:   WebSearchEngineText(answer),
		Results:      len(answer.Results),
		Details:      NewWebSearchDetails(arguments.Objective, arguments.Queries, answer, self.detailsDisclosure(ctx, answer.Engine), self.settings),
		Stub:         stub,
		PriceNanoUsd: answer.PriceNanoUsd,
	}, nil
}

// The name the surfaces' tool registers its component under.
const webSearchSurfaceComponentName = "websearch_surface"

// Registers the surfaces' tool, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(webSearchSurfaceComponentName, newWebSearchSurfaceComponent, nil)
}

// The surfaces' tool on one Sidecar.
type webSearchSurfaceComponent struct {
	tool *WebSearchTool
}

// The tool over sidecar's seams, the Harness's own, each read at use; the disclosure's held to an enclave's sponsor
// (websearch_enclave.go).
func newWebSearchSurfaceComponent(sidecar *Sidecar) (*webSearchSurfaceComponent, error) {
	settings := sidecar.settings.WebSearch
	if settings == nil {
		settings = DefaultWebSearchSettings()
	}
	tool, err := NewWebSearchTool(&WebSearchToolArgs{
		Settings:    settings,
		Searcher:    &webSearchSidecarSearcher{sidecar: sidecar},
		Policy:      &webSearchSidecarPolicy{sidecar: sidecar, settings: settings},
		Network:     &webSearchSidecarNetworkPolicy{sidecar: sidecar},
		Disclosures: newWebSearchSidecarDisclosures(sidecar),
		RunBudgets: func(runIds []Id) []*ComputeBudget {
			// a Harness that isn't there runs none of them
			component, err := sidecarComputeComponent[sidecarHarness](sidecar, harnessComponentName)
			if err != nil {
				return nil
			}
			return component.harness.searchBudgetsOf(runIds)
		},
		Clock: sidecar.clock,
		Log:   sidecar.log,
	})
	if err != nil {
		return nil, err
	}
	return &webSearchSurfaceComponent{tool: tool}, nil
}

// The web_search tool the surfaces without the Harness's person search through (SearchSurface), or an error wrapping
// ErrComputeComponentUnavailable that says why there is none.
func (self *Sidecar) WebSearchTool() (*WebSearchTool, error) {
	component, err := sidecarComputeComponent[webSearchSurfaceComponent](self, webSearchSurfaceComponentName)
	if err != nil {
		return nil, err
	}
	return component.tool, nil
}
