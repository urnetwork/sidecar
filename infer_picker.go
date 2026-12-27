//go:build !ios_extension && !sidecar_http

// The picker applies the host's already enforced catalog and the same
// release-weighted measurements on every surface. No prompt is an input.
package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

// A session must wait for the person's choice before starting a run.
var ErrInferPickRequired = errors.New("Pick a model to start")

// Advisory data only. Pairing still needs an explicit choice of the
// combination and any disclosure acknowledgment on that exact row.
type InferMentorSuggestion struct {
	Combination string `json:"combination,omitempty"`
	Reason      string `json:"reason"`
	Tests       string `json:"tests,omitempty"`
}

// A worker and an optional mentor. Availability, disclosure and
// effective strength come from the live catalog, never the projections file.
type InferPickerRow struct {
	Id              string                 `json:"id"`
	Name            string                 `json:"name"`
	Group           string                 `json:"group"`
	Worker          *InferModelsEntry      `json:"worker"`
	Mentor          *InferModelsEntry      `json:"mentor,omitempty"`
	Role            string                 `json:"role,omitempty"`
	Local           bool                   `json:"local"`
	Free            bool                   `json:"free"`
	WholeTask       bool                   `json:"whole_task,omitempty"`
	Own             bool                   `json:"own,omitempty"`
	Privacy         string                 `json:"privacy"`
	Tier            ModelTier              `json:"tier"`
	Price           string                 `json:"price"`
	Disabled        string                 `json:"disabled,omitempty"`
	Acknowledge     bool                   `json:"acknowledge,omitempty"`
	Tag             PickerTag              `json:"tag"`
	Rank            int                    `json:"rank,omitempty"`
	Why             string                 `json:"why,omitempty"`
	SuggestedMentor *InferMentorSuggestion `json:"suggested_mentor,omitempty"`
	// The plan whose sign-in makes a disabled row pickable, by the id Plans().Connect takes: the one action such a row
	// has. Empty where there is none.
	Connect string `json:"connect,omitempty"`
}

// The visible list and the recommended ids, in their display order.
type InferPicker struct {
	Task            PickerTask `json:"task"`
	Title           string     `json:"title"`
	Baseline        string     `json:"baseline,omitempty"`
	Pick            string     `json:"pick,omitempty"`
	Recommendations []string   `json:"recommendations"`
	// Why no model of this device is among the rows, empty where the device has one.
	LocalNone InferLocalNone    `json:"local_none,omitempty"`
	Rows      []*InferPickerRow `json:"rows"`
	// The independent reviewer beside the chosen combination, never one of the rows.
	Reviewer *InferPickerReviewer `json:"reviewer,omitempty"`
	// Why no remote model can be picked, whatever the filter, or empty where one can (§6.3).
	RemoteUnavailable string `json:"remote_unavailable,omitempty"`
}

// The group of the models a person picked for their own provider keys (DESIGN-THIRD-PASS §56.5).
const inferPickerKeysGroup = "Your keys"

// Return only a row that actually appears under the current filter.
func (self *InferPicker) Entry(id string) *InferPickerRow {
	for _, row := range self.Rows {
		if row.Id == id {
			return row
		}
	}
	return nil
}

// A managed Google plan takes a whole task on the selected host (§46.15).
// Its model names do not grant direct inference or mentor rights.
func (self *InferModelsEntry) wholeTaskPlan() bool {
	return self.Kind == "plan" && self.Provider == "google"
}

// An attached session or an unsigned alias cannot inherit a measured model's score.
func (self *InferModelsEntry) pickerBenchMember() bool {
	if !self.Signed || self.wholeTaskPlan() {
		return false
	}
	switch self.Kind {
	case InferCatalogKindLocal, InferCatalogKindTee, InferCatalogKindDirect, "plan":
		return true
	default:
		return false
	}
}

// A provider as the person knows it, and who runs it.
func inferPickerProvider(provider string) (name string, company string) {
	switch provider {
	case PlanIdChatGpt:
		return "ChatGPT", "OpenAI"
	case PlanIdGoogle:
		return "Google AI", "Google"
	case PlanIdGrok:
		return "Grok", "xAI"
	default:
		return provider, provider
	}
}

// Why the person can't use the model, in the picker's words (§40.13), or empty where they can: which provider their team
// leaves out, stopped using or has paused after an overrun (§44.6, §44.7), that the team's floor or their own TEE only
// does, or how much memory the model needs beside what device has.
// Any other reason stays the router's own.
func (self *InferModelsEntry) pickerRefusal(device *InferDeviceCapabilities) string {
	switch {
	case self.Unavailable == "" && self.Probe.Refuses():
		// the picker chooses for the Harness, which the router keeps off the pair
		return "Failed the Harness probe on " + self.Probe.ProbedOn
	case self.Unavailable == "":
		return ""
	case self.RefusedBy == ComputeModelRuleProvider:
		name, _ := inferPickerProvider(self.Provider)
		return "Your team doesn't allow " + name
	case self.RefusedBy == ComputeModelRuleFloor, self.RefusedBy == ComputeModelRuleTeeOnly:
		return attachedRefusalLabel("", self.RefusedBy)
	case self.RefusedBy == ComputeModelRuleProviderStopped:
		return "Your network stopped using " + InferProviderName(self.Provider)
	case self.RefusedBy == ComputeModelRuleProviderPaused:
		return InferProviderName(self.Provider) + " is paused for your network"
	case self.Kind == InferCatalogKindLocal && self.Local != nil && device != nil && 0 < device.MemoryByteCount && device.MemoryByteCount < self.Local.MinMemoryByteCount:
		gib := func(byteCount int64) string {
			return strconv.FormatFloat(math.Round(10*float64(byteCount)/inferGibByteCount)/10, 'f', -1, 64)
		}
		return "Needs " + gib(self.Local.MinMemoryByteCount) + " GiB of memory; this " + cmp.Or(string(device.Class), "device") + " has " + gib(device.MemoryByteCount)
	}
	return self.Unavailable
}

// Names and prices for one member. A plan is usable only when its own catalog adapter lists it.
func inferPickerMember(entry *InferModelsEntry) (group string, privacy string, price string) {
	tokenPrice := "per token"
	if rates := entry.Remote; entry.Signed && rates != nil && rates.InputNanoUsdPerMillion >= 0 && rates.OutputNanoUsdPerMillion >= 0 {
		amount := func(nanoUsd int64) string { return "$" + strconv.FormatFloat(float64(nanoUsd)/1e9, 'f', -1, 64) }
		tokenPrice += " · " + amount(rates.InputNanoUsdPerMillion) + " in / " + amount(rates.OutputNanoUsdPerMillion) + " out per M"
	}
	switch string(entry.Kind) {
	case "local":
		return "On this device", "on this device", "Local · free"
	case "tee":
		// No catalog names a holder a device verified, and a seller's region is a claim, which HolderLine shows apart.
		label := InferHolderLine(entry.Label, nil)
		if label == "" {
			label = string(entry.Label)
		}
		return "In verified hardware", "In a TEE at " + entry.Provider + " · " + label, tokenPrice
	case "plan":
		name, company := inferPickerProvider(entry.Provider)
		return "Your plans", company + " sees it", "On your " + name + " plan"
	case "key":
		if entry.Key == nil {
			return inferPickerKeysGroup, entry.Provider + " sees it", "On your own key · price unknown"
		}
		return inferPickerKeysGroup, entry.Key.Reader + " sees it", "On " + entry.Key.Name + " · " + entry.Key.Price.words()
	case "direct":
		return "Providers that see your work", entry.Provider + " sees it", tokenPrice
	default:
		return "In your harnesses", entry.Provider + " sees it", "in your harness"
	}
}

// Whether the entry is a remote model the person can pick now.
func (self *InferModelsEntry) pickerRemote() bool {
	if self == nil || self.Unavailable != "" || self.Attached != nil || self.Probe.Refuses() {
		return false
	}
	switch self.Kind {
	case InferCatalogKindTee, InferCatalogKindDirect, InferCatalogKindPlan:
		return true
	default:
		return false
	}
}

// A pair belongs in the weaker member's group.
func inferPickerGroup(group string) int {
	switch group {
	case "On this device":
		return 0
	case "In verified hardware":
		return 1
	case "Your plans":
		return 2
	case inferPickerKeysGroup:
		return 3
	case "Providers that see your work":
		return 4
	default:
		return 5
	}
}

// Compare the rounded-down displayed number first. A more private row wins a tie.
func inferPickerCompare(a *InferPickerRow, b *InferPickerRow) int {
	shown := func(row *InferPickerRow) float64 {
		value, _, _ := strings.Cut(row.Tag.Display, "×")
		number, _ := strconv.ParseFloat(value, 64)
		return number
	}
	if order := cmp.Compare(shown(b), shown(a)); order != 0 {
		return order
	}
	if order := cmp.Compare(inferPickerGroup(a.Group), inferPickerGroup(b.Group)); order != 0 {
		return order
	}
	if a.Tag.Display == "" && b.Tag.Display == "" {
		// by the name the person reads: an attached session's id is a digest
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Id, b.Id))
	}
	if order := cmp.Compare(a.Tag.Worker.NanoUsdPerPass, b.Tag.Worker.NanoUsdPerPass); order != 0 {
		return order
	}
	return cmp.Compare(a.Id, b.Id)
}

// The device row gives its position among all eligible combinations.
func inferPickerRank(position int) string {
	suffix := "th"
	if position%100 < 11 || position%100 > 13 {
		switch position % 10 {
		case 1:
			suffix = "st"
		case 2:
			suffix = "nd"
		case 3:
			suffix = "rd"
		}
	}
	return strconv.Itoa(position) + suffix
}

// Construct a row using only identities in the catalog and approved candidate set.
func inferPickerRow(pair PickerCombination, worker *InferModelsEntry, mentor *InferModelsEntry, own string, device *InferDeviceCapabilities, tag PickerTag) *InferPickerRow {
	group, privacy, price := inferPickerMember(worker)
	local := worker.Kind == InferCatalogKindLocal
	row := &InferPickerRow{Id: pair.Id(), Name: pair.Worker, Group: group, Privacy: privacy, Price: price, Worker: worker, Mentor: mentor, Role: pair.Role,
		Tier: inferPickerTier(worker, mentor), Local: local, Free: local && mentor == nil, Own: local && mentor == nil && pair.Worker == own, Disabled: worker.pickerRefusal(device), Connect: worker.connect, Tag: tag}
	if worker.wholeTaskPlan() {
		row.WholeTask = true
		row.Disabled = cmp.Or(row.Disabled, "Run a whole task with Antigravity on a connected machine.")
	}
	if worker.Label == ComputeLabelNone && worker.DisclosureId != "" && !worker.onPage {
		row.Acknowledge = true
	}
	if mentor != nil {
		if pair.Role == "mentor" {
			row.Name += ", mentored by " + pair.Mentor
		} else {
			row.Name += " with " + pair.Mentor + " as backup"
		}
		other, permission, cost := inferPickerMember(mentor)
		if inferPickerGroup(other) > inferPickerGroup(group) {
			row.Group = other
		}
		refusal := mentor.pickerRefusal(device)
		if row.Disabled == "" || row.Connect != "" && refusal != "" && mentor.connect == "" {
			// the worker's sign-in is no fix where the mentor stays refused after it
			row.Disabled, row.Connect = refusal, mentor.connect
		}
		row.Price += " + " + strings.TrimPrefix(cost, "On ")
		if worker.Label != mentor.Label || worker.Provider != mentor.Provider {
			// after the tiers' page the pair's pill says it, and choosing the pair is the person's word
			row.Acknowledge = !worker.onPage
			if pair.Role == "mentor" {
				permission = strings.ReplaceAll(permission, " sees it", " sees what it reviews")
			}
			row.Privacy += " · " + permission
		}
	}
	if tag.Disabled {
		// no sign-in lifts what the combination can't do
		row.Disabled, row.Connect = tag.Status, ""
	}
	return row
}

// The plan the row's worker or its mentor runs on, by the name the person knows, or empty for none.
func (self *InferPickerRow) planName() string {
	for _, member := range []*InferModelsEntry{self.Worker, self.Mentor} {
		if member != nil && member.Kind == InferCatalogKindPlan {
			name, _ := inferPickerProvider(member.Provider)
			return name
		}
	}
	return ""
}

// Whether the person may name the row for one run, as ur harness --model does. The picker never runs a combination that
// can't do the task type, but nothing refuses it to a person who names it (§40.9). A member out of reach stays refused.
func (self *InferPickerRow) Nameable() bool {
	return self.Disabled == "" ||
		self.Tag.Disabled && self.Worker != nil && self.Worker.Unavailable == "" && (self.Mentor == nil || self.Mentor.Unavailable == "")
}

// Rank only eligible mentor pairs. Test language requires measurements
// of both configurations on the same current benchmark.
func (self *InferPicker) suggestMentors(ranked []*InferPickerRow) {
	if self.Task == PickerChat {
		return
	}
	best := map[string]*InferPickerRow{}
	for _, paired := range ranked {
		pair, ok := ParsePickerCombination(paired.Id)
		if ok && pair.Role == "mentor" && best[pair.Worker] == nil {
			best[pair.Worker] = paired
		}
	}
	for _, worker := range self.Rows {
		if worker.Mentor != nil || worker.Disabled != "" || worker.Worker == nil || !worker.Worker.pickerBenchMember() {
			continue
		}
		suggestion := &InferMentorSuggestion{Reason: "No eligible mentor has a tag for this task."}
		worker.SuggestedMentor = suggestion
		paired := best[worker.Id]
		if paired == nil {
			continue
		}
		suggestion.Combination = paired.Id
		suggestion.Reason = "Pairing a more powerful model with a lesser one is a great way to get more from the lesser model at a small cost."
		with, alone := paired.Tag, worker.Tag
		if with.Measured == "" || alone.Measured == "" || with.Stale || alone.Stale || with.Source != alone.Source || alone.Worker.NanoUsdPerPass <= 0 {
			continue
		}
		suggestion.Tests = inferMentorTests(with.Worker, alone.Worker)
	}
}

// What the bench measured of a pair beside its worker alone, rounded as every "In our tests" figure is (DESIGN-UI.md,
// Amplifiers): the share of tasks done to 5 points and the cost of a finished one to 10%.
func inferMentorTests(with PickerMetrics, alone PickerMetrics) string {
	settings := DefaultPickerSettings()
	rounded := func(share float64, step int) int {
		return step * int(math.Round(100*share/float64(step)))
	}
	done, before := rounded(with.Success, settings.TestsSuccessPoints), rounded(alone.Success, settings.TestsSuccessPoints)
	text := fmt.Sprintf("In our tests: %d%% of tasks done instead of %d%%, ", done, before)
	if done == before {
		text = fmt.Sprintf("In our tests: %d%% of tasks done, as without a mentor, ", done)
	}
	cost := rounded(with.NanoUsdPerPass/alone.NanoUsdPerPass-1, settings.TestsCostPercent)
	switch {
	case 0 < cost:
		return text + fmt.Sprintf("for about %d%% more cost.", cost)
	case cost < 0:
		return text + fmt.Sprintf("for about %d%% less cost.", -cost)
	default:
		return text + "for about the same cost."
	}
}

// The managed plan adapter supplies a canonical machine id and a display-only host name.
type inferManagedDestination interface {
	managedPlanDestination() (string, string)
}

// The same managed model can be offered by multiple computers. Keep its canonical
// name on the worker while distinguishing the offers without creating model aliases.
func (self *InferPicker) addWholeTask(entry *InferModelsEntry, machineId string, host string, all bool) {
	pair := PickerCombination{Worker: entry.Name}
	row := inferPickerRow(pair, entry, nil, "", nil, PickerTag{Task: self.Task, Status: "No tag yet"})
	if machineId != "" && host != "" {
		row.Id += "@" + machineId
		row.Name += " on " + host
	}
	if (!all && row.Id != self.Pick) || self.Entry(row.Id) != nil {
		return
	}
	row.Tag.Combination = row.Id
	self.Rows = append(self.Rows, row)
}

// Share this view between native clients and offline fixtures. Unavailable rows never
// enter recommendations. The host's own model remains listed even when a floor refuses it.
func BuildInferPicker(listing *InferModelsListing, table *PickerTable, task PickerTask, all bool, selected string) (*InferPicker, error) {
	if task == "" {
		task = PickerChat
	}
	if task.Label() == "" || listing == nil {
		return nil, ErrModelsKeyInvalid
	}
	view := &InferPicker{Task: task, Title: "Recommended for " + task.Label(), Pick: selected, Rows: []*InferPickerRow{}, Recommendations: []string{}, LocalNone: listing.LocalNone}
	if !slices.ContainsFunc(listing.Entries, (*InferModelsEntry).pickerRemote) {
		view.RemoteUnavailable = listing.RemoteUnavailable
	}
	entries := map[string]*InferModelsEntry{}
	pairs := map[string]PickerCombination{}
	offers := map[string]int{}
	for _, entry := range listing.Entries {
		if entry != nil && entry.Attached != nil {
			offers[entry.Attached.Id] += 1
		}
	}
	for _, entry := range slices.Concat(listing.Entries, listing.planOffers) {
		if entry == nil || entry.Name == "" || entry.Kind == InferCatalogKindSearch {
			continue
		}
		if entry.Kind == InferCatalogKindAttached || entry.Attached != nil {
			if entry.Attached != nil && offers[entry.Attached.Id] == 1 {
				view.addAttached(entry, all)
			}
			continue
		}
		if entry.wholeTaskPlan() {
			var machineId, host string
			if route, ok := any(entry).(inferManagedDestination); ok {
				machineId, host = route.managedPlanDestination()
			}
			view.addWholeTask(entry, machineId, host, all)
			continue
		}
		entries[entry.Name] = entry
		for _, alias := range entry.Names {
			entries[alias] = entry
		}
		pairs[entry.Name] = PickerCombination{Worker: entry.Name}
	}
	if table != nil {
		for _, pair := range table.combinations(task) {
			pairs[pair.Id()] = pair
		}
	}
	managed := map[string]bool{}
	for _, row := range view.Rows {
		managed[row.Id] = true
	}
	var ranked []*InferPickerRow
	for id, pair := range pairs {
		worker, mentor := entries[pair.Worker], entries[pair.Mentor]
		if worker == nil || (pair.Mentor != "" && mentor == nil) || managed[id] {
			continue
		}
		tag := PickerTag{Task: task, Combination: id, Status: "No tag yet"}
		eligible := worker.pickerBenchMember() && (mentor == nil || mentor.pickerBenchMember())
		if mentor != nil && !eligible {
			continue
		}
		if table != nil && eligible {
			tag = table.Lookup(task, id)
			view.Baseline = "Tags compare with " + tag.Baseline + " working alone"
		}
		row := inferPickerRow(pair, worker, mentor, cmp.Or(listing.deviceModel, listing.Recommended), listing.device, tag)
		if row.Disabled != "" && !all && !row.Own && id != selected {
			continue
		}
		view.Rows = append(view.Rows, row)
		if row.Disabled == "" && tag.Recommended {
			ranked = append(ranked, row)
		}
	}
	if selected != "" && view.Entry(selected) == nil {
		view.Rows = append(view.Rows, &InferPickerRow{
			Id: selected, Name: selected, Group: "Unavailable", Disabled: "Saved pick unavailable. Choose another model.",
			Tag: PickerTag{Task: task, Combination: selected},
		})
	}
	slices.SortFunc(ranked, inferPickerCompare)
	view.suggestMentors(ranked)
	for i, row := range ranked {
		row.Rank = i + 1
	}
	// Nothing recommends doing less for the money and time than the baseline alone. The device's own model is free, and
	// stays wherever it passes the gate (§40.13).
	recommended := slices.DeleteFunc(slices.Clone(ranked), func(row *InferPickerRow) bool { return !row.Own && row.Tag.Ratio < 1 })
	if len(recommended) > 0 {
		best := recommended[0]
		best.Why = "Most work for your money and time"
		if best.Own {
			best.Why += " · Local · free"
		}
		view.Recommendations = append(view.Recommendations, best.Id)
		var own, tee, plan *InferPickerRow
		for _, row := range recommended {
			// the device's own model, or else the best of its others that passes: hardware elsewhere is never the
			// most private while a row that stays on the device is recommended
			if row.Own || own == nil && row.Local && row.Mentor == nil {
				own = row
			}
			if tee == nil && row.Group == "In verified hardware" {
				tee = row
			}
			if plan == nil && row.Group == "Your plans" {
				plan = row
			}
		}
		if own != nil && own != best {
			own.Why = fmt.Sprintf("Most private · Local · free · stays on this device · %s for %s · Best %s", inferPickerRank(own.Rank), task.Label(), best.Tag.Display)
			view.Recommendations = append(view.Recommendations, own.Id)
		} else if own == nil && tee != nil && tee != best {
			tee.Why = "Most private · In verified hardware"
			view.Recommendations = append(view.Recommendations, tee.Id)
		}
		if plan != nil && plan != best {
			plan.Why = "On your plans · Uses your " + plan.planName() + " plan"
			view.Recommendations = append(view.Recommendations, plan.Id)
		}
	}
	slices.SortFunc(view.Rows, func(a, b *InferPickerRow) int {
		if a.Own != b.Own {
			if a.Own {
				return -1
			}
			return 1
		}
		if order := cmp.Compare(inferPickerGroup(a.Group), inferPickerGroup(b.Group)); order != 0 {
			return order
		}
		return inferPickerCompare(a, b)
	})
	return view, nil
}

// Use the release's table, even when no policy is currently available.
func (self *Sidecar) pickerTable() (*PickerTable, error) {
	if gate, err := self.ComputePolicyGate(); err == nil && gate != nil {
		return gate.store.PickerTable()
	}
	manifest, err := InferReleaseManifest(DefaultInferSettings())
	if err != nil || manifest.ProjectionsSha256 == "" {
		return nil, err
	}
	return manifest.pickerTable(inferReleaseProjections(), nil)
}

// Check the entire batch before reading a catalog. A blank task would
// request a plain list, which cannot establish the availability of a pick.
func (self *InferModelsChange) checkPicks() error {
	for name, id := range self.Picks {
		task := PickerTask(name)
		if task.Label() == "" {
			return ErrModelsKeyInvalid
		}
		if id == "" {
			continue
		}
		pair, ok := ParsePickerCombination(id)
		if !ok || strings.HasPrefix(pair.Worker, "harness/") || strings.HasPrefix(pair.Mentor, "harness/") ||
			task == PickerChat && pair.Mentor != "" {
			return ErrModelsKeyInvalid
		}
	}
	return nil
}

// Check a person's picks against current eligibility before changing the authenticated config.
func (self *Sidecar) validateModelPicks(ctx context.Context, change *InferModelsChange) error {
	if err := change.checkPicks(); err != nil {
		return err
	}
	for task, id := range change.Picks {
		if id == "" {
			continue
		}
		listing, err := self.inferModels(ctx, &InferModelsFilter{Task: task, All: true}, nil)
		if err != nil {
			return err
		}
		row := listing.Picker.Entry(id)
		if row == nil || row.Disabled != "" || row.Worker != nil && row.Worker.Kind == InferCatalogKindAttached {
			return ErrInferPickRequired
		}
		if row.Acknowledge && !change.AcknowledgePair {
			return fmt.Errorf("%w: review the mentor's disclosure", ErrModelsKeyInvalid)
		}
	}
	return nil
}

// Resolve a new member run without examining the prompt. An explicit model,
// including a program entry, takes precedence. No paid model is chosen by rank.
func (self *Harness) resolveTask(ctx context.Context, spec *HarnessAgentSpec) (*HarnessAgentSpec, error) {
	if spec == nil {
		return nil, ErrHarnessSpecInvalid
	}
	task := PickerTask(spec.Task)
	if task == "" {
		task = PickerChat
	}
	if task.Label() == "" {
		return nil, fmt.Errorf("%w: unknown task type", ErrHarnessSpecInvalid)
	}
	if spec.Model != "" || spec.Program != nil || spec.Parent != nil {
		return spec, nil
	}
	network, ok := self.network.(*harnessSidecarNetwork)
	if !ok || network.sidecar == nil {
		return spec, nil
	}
	settings, err := network.sidecar.InferModelsSettings(ctx)
	if err != nil {
		return nil, err
	}
	if settings.Unreadable {
		return nil, ErrInferPickRequired
	}
	listing, err := network.sidecar.inferModels(ctx, &InferModelsFilter{Task: string(task), All: true}, nil)
	if err != nil {
		return nil, err
	}
	return inferTaskSpec(spec, settings, listing)
}

// Missing evidence does not imply that a model failed a capability test.
func (self *InferPickerRow) pickWarning() string {
	if !self.Tag.Disabled && !self.Tag.Recommended && self.Tag.Reference.Success > 0 && self.Tag.Worker.Success*2 < self.Tag.Reference.Success {
		return self.Tag.Status
	}
	return ""
}

// Keep the explicit combination intact, including a saved choice of worker alone.
func inferTaskSpec(spec *HarnessAgentSpec, settings *InferModelsSettings, listing *InferModelsListing) (*HarnessAgentSpec, error) {
	task := cmp.Or(spec.Task, string(PickerChat))
	choice := settings.Picks[task]
	out := *spec
	out.Task = task
	if choice != "" {
		row := listing.Picker.Entry(choice)
		pair, ok := ParsePickerCombination(choice)
		if !ok || row == nil || row.Disabled != "" || row.Worker != nil && row.Worker.Kind == InferCatalogKindAttached {
			return nil, fmt.Errorf("%w: %s is unavailable", ErrInferPickRequired, choice)
		}
		out.picked = true
		out.pickWarning = row.pickWarning()
		out.Model = pair.Worker
		if out.Mentor == "" && out.Fallback == "" {
			if pair.Role == "mentor" {
				out.Mentor = pair.Mentor
				out.MentorLabelAcknowledged = true
			}
			if pair.Role == "fallback" {
				out.Fallback = pair.Mentor
			}
		}
	} else {
		out.Model = cmp.Or(settings.Default, listing.Recommended)
		if out.Model == "" {
			return nil, ErrInferPickRequired
		}
		for _, entry := range listing.Entries {
			if entry.Name == out.Model || entry.Alias == out.Model || slices.Contains(entry.Names, out.Model) {
				if listing.Picker != nil {
					row := listing.Picker.Entry(entry.Name)
					if row == nil || row.Disabled != "" {
						return nil, ErrInferPickRequired
					}
					out.pickWarning = row.pickWarning()
				}
				if entry.Kind == InferCatalogKindAttached || entry.Unavailable != "" || (settings.Default == "" && entry.Kind != InferCatalogKindLocal) {
					return nil, ErrInferPickRequired
				}
				return &out, nil
			}
		}
		return nil, ErrInferPickRequired
	}
	return &out, nil
}
