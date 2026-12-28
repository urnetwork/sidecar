//go:build !ios_extension && !sidecar_http

// Affinity, a child's head and model changes inside the Harness (DESIGN-SECOND-PASS.md entry 25 §50.4 rules 2 and 9,
// §50.6, §50.12; D-CACHE-5, D-CACHE-8 to D-CACHE-10, D-CACHE-17, D-CACHE-27, D-CACHE-29, D-CACHE-31; Q-CACHE-4). Each
// call goes where its prefix is warm, and nothing the Harness changes mid-run breaks a prefix it need not break.
//
//	affinity  every call of a run names its root run as its InferAffinity (HarnessRun.bindInferRequest): each turn,
//	          each retry within §6.4's tries and the failure choice's retry, and each compaction's summary call, a fork
//	          of the agent's own request (harness_compact.go). A launched child names its root's (D-CACHE-9) and a
//	          continuation the continued run's. The router keeps one affinity's calls on one model where their prefix
//	          is warm, the TEE path on the instance the first took (cache-affinity-pin-keys); only a hedge leaves it
//	children  a launched child takes its parent's salt line (D-CACHE-9) and names its tools in its parent's order. On
//	          its parent's model and strength, where its parent holds every tool it names, it takes its parent's head
//	          (harnessChildHead): the system text its parent's tools give it, and on a form whose tools lead the
//	          prefix, Messages and Responses, its parent's whole tool list, held to its own set by the Harness's tool
//	          gate (modelToolRefusal refuses a call to a tool the agent's set does not hold) and by allowed_tools on
//	          Responses (InferRequest.allowedTools); on an automatic cache, its own subset in its parent's order, which
//	          reads its parent's prefix up to its first missing tool (Q-CACHE-4). A tool its parent loaded and sends
//	          deferred (harness_tools_load_run.go) is in no prefix, so a child leaves it out of its head; one that
//	          names it declares its own set, since it has no result that refers to it
//	settings  a run's request settings are fixed at its start: the Harness sets no tool_choice, schema, sampling,
//	          output cap or reasoning on a turn, and its tools change only at a planned break. A change of effort on
//	          the same model is a setting change, not a model change: a planned break labeled setting_change
//	          (harness_strength_dispatch.go). Messages and Responses take it in-band through the journaled model change
//	          and provider form (D-CACHE-27). A person's plan speaks Responses; no registered seller speaks either yet
//	model     a change of model for price is taken only where it pays (HarnessModelSwitchCost.PaysOver, D-CACHE-29): the
//	          input price gap over the run's remaining input, each model's input blended at the run's hit rate as
//	          §6.6.1's E blends it, must pass the new model's write of the context. Nothing starts such a change by
//	          itself: a run keeps the model its person picked. A person's switch shows its cache cost first, and after
//	          how much more input a lower price makes up for it (ModelSwitchCost; the daemon's harness.model_switch; ur
//	          harness's /model). A quick question to
//	          another model goes to a child with a short brief (agent_launch), whose context never takes in its
//	          parent's (§24.4), never to the run's whole context
//	mentor    §31.10's mentor and its consults are not built yet: a consult names the run's root and the mentor's own
//	          conversation (InferAffinity.Conversation), so each mentor keeps one instance in a run, once one exists
//
// Safe for concurrent use: what an agent holds is read under its stateLock.

package sidecar

import (
	"context"
	"fmt"
	"math"
	"math/bits"
	"slices"
)

// Who changed a run's model where the Harness took a cheaper one because the change pays for its cache (D-CACHE-29).
const HarnessModelChangedByPrice = "price"

// Tokens in the million a catalog price is per.
const harnessTokensPerMillion = 1_000_000

// A router that names the wire form a model's route speaks where the catalog's kinds cannot say: a direct seller whose
// half speaks another than Chat Completions.
type harnessApiFormRouter interface {
	apiForm(model string, entry *InferCatalogEntry) InferApiForm
}

// The wire form resolution's route speaks.
func (self *Harness) apiForm(resolution *InferCatalogResolution) InferApiForm {
	if forms, ok := self.router.(harnessApiFormRouter); ok {
		return forms.apiForm(resolution.Name, resolution.Entry)
	}
	return inferApiFormOf(resolution.Entry)
}

// What a launched child takes from its parent, read at the launch: its salt line, root run, model, strength and tools.
type harnessParentHead struct {
	saltLine      string
	affinityRunId Id
	model         string
	strength      HarnessStrength
	tools         *harnessToolSet
	// the tools of it that its last request sent deferred (harnessToolsLoadState.deferred)
	deferred []string
}

// The parent's head as a launch reads it.
func (self *harnessAgent) parentHead() *harnessParentHead {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return &harnessParentHead{saltLine: self.saltLine, affinityRunId: self.run.AffinityRunId(), model: self.model,
		strength: self.strength, tools: self.toolSet, deferred: slices.Clone(self.toolsLoad.deferred)}
}

// The tools an agent's start declares and the tools whose skills its system text carries: its own set for each, or
// its parent's (harnessChildHead).
type harnessAgentHead struct {
	tools  *harnessToolSet
	skills *harnessToolSet
}

// The agent's own head.
func harnessOwnHead(own *harnessToolSet) *harnessAgentHead {
	return &harnessAgentHead{tools: own, skills: own}
}

// The head a launched child declares (the file header's children row), own being its own tool set: its parent's where
// it runs on its parent's model and strength and its parent holds every tool it names, the whole list or its own subset by
// form; else its own.
func (self *Harness) childHead(parent *harnessParentHead, resolution *InferCatalogResolution, strength HarnessStrength, own *harnessToolSet) *harnessAgentHead {
	if parent == nil || parent.tools == nil || parent.model != resolution.Name || parent.strength.effective() != strength.effective() {
		return harnessOwnHead(own)
	}
	for _, name := range own.names {
		if !slices.Contains(parent.tools.names, name) {
			return harnessOwnHead(own)
		}
	}
	if self.apiForm(resolution).toolsLeadThePrefix() {
		if len(parent.deferred) == 0 {
			return &harnessAgentHead{tools: parent.tools, skills: parent.tools}
		}
		if slices.ContainsFunc(own.names, func(name string) bool { return slices.Contains(parent.deferred, name) }) {
			return harnessOwnHead(own)
		}
		cached := slices.DeleteFunc(slices.Clone(parent.tools.names), func(name string) bool { return slices.Contains(parent.deferred, name) })
		return &harnessAgentHead{tools: parent.tools.within(cached), skills: parent.tools}
	}
	return &harnessAgentHead{tools: own, skills: parent.tools}
}

// named in order's order, then the names order lacks in named's own: a child's tools in its parent's order, so an
// automatic cache serves its parent's prefix up to the first tool it lacks (Q-CACHE-4). Empty stays empty, the
// profile's whole set.
func harnessParentOrder(order []string, named []string) []string {
	if len(named) == 0 {
		return named
	}
	ordered := make([]string, 0, len(named))
	for _, name := range order {
		if slices.Contains(named, name) && !slices.Contains(ordered, name) {
			ordered = append(ordered, name)
		}
	}
	for _, name := range named {
		if !slices.Contains(ordered, name) {
			ordered = append(ordered, name)
		}
	}
	return ordered
}

// The root run a new agent's calls share a prefix with: a launched child's parent's root, a continuation's continued
// run's root where that run is open here, else the continued run; zero for its own.
func (self *Harness) affinityRunIdOf(start *harnessAgentStart, parent *harnessParentHead) Id {
	switch {
	case start.cacheBurst != nil:
		return start.cacheBurst.root
	case parent != nil:
		return parent.affinityRunId
	case start.continuation != nil:
		continued := start.continuation.ParentRunId
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, agent := range self.agents {
			if agent.run.Id() == continued {
				return agent.run.AffinityRunId()
			}
		}
		return continued
	}
	return Id{}
}

// Binds request to the agent's run (HarnessRun.bindInferRequest) and, where it lists tools the agent's set does not
// hold, names the ones it may call (InferRequest.allowedTools). A call to any other is refused by the tool gate
// whatever the form.
func (self *harnessAgent) bindRequest(request *InferRequest) {
	self.bindRun(request)
	if self.cacheBurst != nil {
		request.cacheProgramId = self.cacheBurst.key.version
		request.cacheBurst = self.cacheBurst
	}
	toolSet := func() *harnessToolSet {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.toolSet
	}()
	callable := make([]string, 0, len(request.Tools))
	outside := false
	for _, tool := range request.Tools {
		if tool == nil {
			continue
		}
		if _, _, held := toolSet.tool(tool.Name); held {
			callable = append(callable, tool.Name)
		} else {
			outside = true
		}
	}
	request.allowedTools = nil
	if outside {
		request.allowedTools = callable
	}
}

// What switching a run to another model costs its cache (entry 25 §50.6, D-CACHE-29): the new model writes the whole
// context cold, where the current one reads it from its cache. Prices are the catalog's, a write at the new model's
// price for its shortest lifetime, its input price where it lists no write price, as a seller without one charges it
// (§50.11), and a read at the current model's cached-input price; a local model's are zero.
type HarnessModelSwitchCost struct {
	// The canonical names switched from and to.
	From string `json:"from"`
	To   string `json:"to"`
	// The context the new model writes cold, the head and the conversation, in tokens as §7.4 estimates them.
	ContextTokens int64 `json:"context_tokens"`
	// The run's cached share of its input so far, the meter's h, as a whole percent.
	CachedPercent uint64 `json:"cached_percent"`
	// The new model's write of the context, and the current model's read of it, in nano-USD.
	WriteNanoUsd uint64 `json:"write_nano_usd"`
	ReadNanoUsd  uint64 `json:"read_nano_usd"`
	// The input still to come from which the new model's lower price makes up for that write (PaysOver); 0 for a model
	// that costs as much or more, which never does.
	PaysFromTokens int64 `json:"pays_from_tokens,omitempty"`

	// each model's input and cached-input prices, nano-USD per million tokens, and the run's h, for PaysOver
	fromInput  int64
	fromCached int64
	toInput    int64
	toCached   int64
	hitRate    float64
	// one of the two is on the person's own account, which nothing but their pick takes or leaves
	personal bool
	// the new model is on a provider key and nobody knows its price
	unpriced bool
}

// The switch's cost as one line a person reads before the switch applies.
func (self *HarnessModelSwitchCost) Text() string {
	tokens := uint64(max(self.ContextTokens, 0))
	context := fmt.Sprintf("Switching from %s to %s writes this run's context, about %s tokens, cold on %s", self.From, self.To,
		harnessMeterTokens(tokens, harnessMeterTokenUnit(tokens)), self.To)
	cached := fmt.Sprintf("%d%% of the run's input was read from the cache so far", self.CachedPercent)
	if self.unpriced {
		return fmt.Sprintf("%s: its price is unknown, and its first call reads nothing from the cache (%s).", context, cached)
	}
	if self.WriteNanoUsd == 0 && self.ReadNanoUsd == 0 {
		return fmt.Sprintf("%s: no charge, but its first call reads nothing from the cache (%s).", context, cached)
	}
	text := fmt.Sprintf("%s: %s to write it, where reading it from the cache on %s costs %s (%s).", context,
		harnessTerminalUsd(self.WriteNanoUsd), self.From, harnessTerminalUsd(self.ReadNanoUsd), cached)
	if 0 < self.PaysFromTokens {
		pays := uint64(self.PaysFromTokens)
		text += fmt.Sprintf(" Its lower price makes up for that once the run reads about %s more tokens.", harnessMeterTokens(pays, harnessMeterTokenUnit(pays)))
	}
	return text
}

// What the switch costs the cache: the write less the read it replaces, zero where the write costs no more.
func (self *HarnessModelSwitchCost) CacheNanoUsd() uint64 {
	if self.WriteNanoUsd <= self.ReadNanoUsd {
		return 0
	}
	return self.WriteNanoUsd - self.ReadNanoUsd
}

// Whether a change for price pays over remainingInputTokens, the run's expected input still to come: the input price
// gap over them, each model's input blended at the run's h as §6.6.1's E blends it, passes the new model's write of
// the context. A model that costs as much or more never pays, nor does one to or from the person's own account.
func (self *HarnessModelSwitchCost) PaysOver(remainingInputTokens int64) bool {
	gap := self.inputGap()
	if remainingInputTokens <= 0 || gap <= 0 {
		return false
	}
	saving := gap * float64(remainingInputTokens) / harnessTokensPerMillion
	return float64(self.WriteNanoUsd) < saving
}

// What a million input tokens cost less on the new model, each model's input blended at the run's h, in nano-USD; zero
// or below where it costs as much or more, and zero to or from the person's own account.
func (self *HarnessModelSwitchCost) inputGap() float64 {
	if self.personal {
		return 0
	}
	blend := func(input int64, cached int64) float64 {
		return float64(input)*(1-self.hitRate) + float64(cached)*self.hitRate
	}
	return blend(self.fromInput, self.fromCached) - blend(self.toInput, self.toCached)
}

// The fewest tokens of input still to come over which the change pays; 0 where none do.
func (self *HarnessModelSwitchCost) paysFrom() int64 {
	gap := self.inputGap()
	if gap <= 0 {
		return 0
	}
	tokens := math.Floor(float64(self.WriteNanoUsd)*harnessTokensPerMillion/gap) + 1
	if math.MaxInt64 <= tokens {
		return 0
	}
	return int64(tokens)
}

// tokens at perMillion nano-USD per million tokens, rounded down, saturating where it passes 64 bits; zero for a
// price below zero.
func harnessTokensNanoUsd(tokens int64, perMillion int64) uint64 {
	if tokens <= 0 || perMillion <= 0 {
		return 0
	}
	high, low := bits.Mul64(uint64(tokens), uint64(perMillion))
	if harnessTokensPerMillion <= high {
		return math.MaxUint64
	}
	quotient, _ := bits.Div64(high, low, harnessTokensPerMillion)
	return quotient
}

// A remote entry's input and cached-input prices, a provider key's among them; zero for a local entry or one without
// prices.
func harnessEntryInputPrices(entry *InferCatalogEntry) (int64, int64) {
	if entry != nil && entry.Kind == InferCatalogKindKey && entry.Key != nil && entry.Key.Price != nil {
		return entry.Key.Price.InputNanoUsdPerMillion, entry.Key.Price.CacheReadNanoUsdPerMillion
	}
	if entry == nil || entry.Remote == nil {
		return 0, 0
	}
	return entry.Remote.InputNanoUsdPerMillion, entry.Remote.CachedInputNanoUsdPerMillion
}

// What a remote entry charges to write a million tokens to its cache for the shortest time, its input price where it
// lists no write price, a provider key's among them; zero for a local entry or one without prices.
func harnessEntryWritePrice(entry *InferCatalogEntry) int64 {
	if entry != nil && entry.Kind == InferCatalogKindKey && entry.Key != nil && entry.Key.Price != nil {
		if 0 < entry.Key.Price.CacheWriteNanoUsdPerMillion {
			return entry.Key.Price.CacheWriteNanoUsdPerMillion
		}
		return entry.Key.Price.InputNanoUsdPerMillion
	}
	if entry == nil || entry.Remote == nil {
		return 0
	}
	if short, _ := entry.Remote.Cache.WritePrices(); 0 < short {
		return short
	}
	return entry.Remote.InputNanoUsdPerMillion
}

// What switching the run to model costs its cache now. Refused for a model the catalog does not name.
func (self *harnessAgent) ModelSwitchCost(ctx context.Context, model string) (*HarnessModelSwitchCost, error) {
	to, err := self.harness.modelEntry(ctx, model)
	if err != nil {
		return nil, err
	}
	fromName := self.currentModel()
	from, err := self.harness.modelEntry(ctx, fromName)
	if err != nil {
		return nil, err
	}
	skillText, err := self.harness.skill.Text(self.profile)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHarnessSkillUnavailable, err)
	}
	toolSet, usage := func() (*harnessToolSet, InferUsage) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.toolSet, self.meter.usage
	}()
	contextTokens := toolSet.tokens(self.harness.settings, skillText) + self.contextTokens()
	cost := &HarnessModelSwitchCost{From: from.Name, To: to.Name, ContextTokens: contextTokens,
		CachedPercent: InferCacheHitPercent(usage.CachedTokens, usage.InputTokens),
		hitRate:       InferCacheHitRate(usage.CachedTokens, usage.InputTokens)}
	cost.personal = from.Entry.Kind.personal() || to.Entry.Kind.personal()
	cost.unpriced = to.Entry.Kind == InferCatalogKindKey && (to.Entry.Key == nil || to.Entry.Key.Price == nil)
	cost.fromInput, cost.fromCached = harnessEntryInputPrices(from.Entry)
	cost.toInput, cost.toCached = harnessEntryInputPrices(to.Entry)
	cost.WriteNanoUsd = harnessTokensNanoUsd(contextTokens, harnessEntryWritePrice(to.Entry))
	cost.ReadNanoUsd = harnessTokensNanoUsd(contextTokens, cost.fromCached)
	if cost.From != cost.To {
		cost.PaysFromTokens = cost.paysFrom()
	}
	return cost, nil
}

// Weighs changing the run to model for price over remainingInputTokens (D-CACHE-29): the switch's cost now, and
// whether the change pays, in which case the model is taken at the next call as SetModel takes it, its model_change
// naming price and the call's miss labeled a model change. A change that does not pay leaves the run on its model.
// Nothing in the product starts one: no rule could say which other model does the same work, so whoever calls it names
// the model (§50.6, decided 2026-12-25).
func (self *harnessAgent) ChangeModelForPrice(ctx context.Context, model string, remainingInputTokens int64) (*HarnessModelSwitchCost, bool, error) {
	cost, err := self.ModelSwitchCost(ctx, model)
	if err != nil {
		return nil, false, err
	}
	if cost.From == cost.To || !cost.PaysOver(remainingInputTokens) {
		return cost, false, nil
	}
	if err := self.setModel(model, HarnessModelChangedByPrice); err != nil {
		return cost, false, err
	}
	return cost, true, nil
}

// Whether the run moving from the model named previous to selection changes only its effort, on the same catalog
// entry: a setting change, not a model change (D-CACHE-27). A previous model the catalog no longer names reads as
// another model.
func (self *harnessAgent) effortChangeOnly(ctx context.Context, previous string, selection *InferCatalogResolution) bool {
	if previous == "" || previous == selection.Name {
		return false
	}
	from, err := self.harness.modelEntry(ctx, previous)
	if err != nil {
		return false
	}
	return from.Entry.Provider == selection.Entry.Provider && from.Entry.Model == selection.Entry.Model
}
