//go:build !ios_extension && !sidecar_http

// Delivery of a run that has its own reviewer (§49.4–§49.11).
// Select before the first worker call and keep that choice fixed.
package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"
)

// Trusted setup, copied at the command or manifest boundary before the
// Harness gives a new prompt program its own id. A generated id must not
// silently turn chat into a schedule.
type harnessReviewStart struct {
	standing *harnessReviewAppointment
	program  bool
	goal     string
	schedule string
	workers  []string
}

// Both switches come from the same verified read of the current member's config. While the store doesn't answer they are as
// this device last read them: every prompt asks first whether its run has a reviewer, and a session that the person works
// on goes on without a network (DESIGN-COMPUTE 7.10, owner decision 1142). That counts for a run whose work stays on this
// device alone; the settings then say how to read the file now (reviewChoice). A reviewer that is a remote model is still
// checked against the vault as it is picked, and one on this device goes by the same last read (selectDeliveryReviewer).
func (self *Sidecar) deliveryReviewSettings(ctx context.Context) (*harnessReviewSettings, error) {
	settings, onDevice, err := deliveryReviewSettingsOf(self.ModelsKeyOnDevice(ctx))
	if err != nil || !onDevice {
		return settings, err
	}
	settings.now = func(ctx context.Context) (*harnessReviewSettings, error) {
		settings, _, err := deliveryReviewSettingsOf(self.ModelsKey(ctx))
		return settings, err
	}
	return settings, nil
}

// The switches in a read of the member's config, and whether that read is the copy this device keeps.
func deliveryReviewSettingsOf(read *HarnessModelsKeyRead, err error) (settings *harnessReviewSettings, onDevice bool, _ error) {
	if err != nil || read == nil || read.Unreadable {
		return nil, false, ErrHarnessReviewUnavailable
	}
	settings, err = harnessReviewersFromConfig(read.Config)
	if err != nil {
		return nil, false, err
	}
	return settings, read.Config.OnDevice, nil
}

// Resolve the personal preference from the current member, never from
// the branch being resumed, a plan's advice or a child's launch request.
func (self *harnessAgent) reviewChoice(ctx context.Context) (*harnessReviewChoice, error) {
	// An attempt delivers to no one (§31.11): the run's test checks it, and the change the run keeps is reviewed with the
	// run's own delivery.
	if self.spec.attemptDir != "" {
		return nil, nil
	}
	// Nor does an evaluation's: the hidden tests grade it (§41.19).
	if self.template.isMeasured() {
		return nil, nil
	}
	if appointment := self.reviewStart.standing; appointment != nil {
		return appointment.choice(ctx)
	}
	if self.reviewStart.schedule != "" {
		return nil, ErrHarnessReviewUnavailable
	}
	preferences := self.harness.reviewSettings
	if preferences == nil {
		return self.reviewChoiceBy(nil)
	}
	config, err := preferences(ctx)
	if err != nil {
		return nil, err
	}
	if config == nil {
		return nil, ErrHarnessReviewUnavailable
	}
	choice, err := self.reviewChoiceBy(config)
	if config.now == nil || err == nil && self.reviewStaysOnDevice(ctx, choice) {
		return choice, err
	}
	// The run's work leaves this device, whose last read may lack a reviewer the person turned on since, or name one they
	// turned off, and the store may answer again by the time that work goes: only the file as it is now says it.
	if config, err = config.now(ctx); err != nil {
		return nil, fmt.Errorf("%w: %s", err, inferNeedsConnectionMessage)
	}
	return self.reviewChoiceBy(config)
}

// Whether every model that the run works with, and the reviewer that choice names, runs on this device.
func (self *harnessAgent) reviewStaysOnDevice(ctx context.Context, choice *harnessReviewChoice) bool {
	names := append(slices.Clone(self.reviewStart.workers), self.currentModel())
	if self.spec.Mentor != "" {
		names = append(names, self.spec.Mentor)
	}
	if choice != nil && choice.Reviewer.Model != "auto" {
		names = append(names, choice.Reviewer.Model)
	}
	return !slices.ContainsFunc(names, func(name string) bool {
		selection, err := self.harness.modelEntry(ctx, name)
		return err != nil || selection.Entry.remote()
	})
}

// The choice by config, the member's switches, nil where the Harness reads none.
func (self *harnessAgent) reviewChoiceBy(config *harnessReviewSettings) (*harnessReviewChoice, error) {
	spec := self.spec
	choice := spec.Reviewer
	disclosure := spec.ReviewerDisclosure
	binding := ""
	setup := harnessReviewSetup{program: self.reviewStart.program, schedule: self.reviewStart.schedule != "", launched: spec.Parent != nil}
	if config != nil {
		if saved, found := config.agents[spec.Name]; found && choice == nil && !setup.launched && !setup.program {
			choice = &saved.Reviewer
			disclosure = saved.Disclosure
			binding = saved.PlanBinding
		}
		if setup.launched || choice == nil && !setup.program {
			setup.defaultChoice = &config.defaultChoice.Reviewer
			disclosure = config.defaultChoice.Disclosure
			binding = config.defaultChoice.PlanBinding
		}
	}
	setup.choice = choice
	resolved := setup.reviewer()
	if !resolved.On {
		return nil, nil
	}
	current := &harnessReviewChoice{Reviewer: resolved, Disclosure: disclosure.clone(), PlanBinding: binding}
	if !current.valid() {
		return nil, ErrHarnessReviewUnavailable
	}
	return current, nil
}

// Named approval binds the same person, model, label and currently
// published disclosure. Automatic direct review can only reuse a worker
// disclosure already carried by the run's setup.
func harnessReviewDisclosed(sidecar *Sidecar, selection *InferCatalogResolution, receipt *HarnessReviewDisclosure) bool {
	if receipt == nil || receipt.Model != selection.Name || receipt.Label != string(selection.Entry.Label) || receipt.Id != selection.Entry.DisclosureId() {
		return false
	}
	registry, err := sidecar.ComputeDisclosureRegistry()
	if err != nil {
		return false
	}
	current, err := registry.Disclosure(receipt.Id)
	return err == nil && current != nil && current.Version() != 0 && current.Version() == receipt.Version && current.Label == selection.Entry.Label
}

// Use the same resolution for the active run as for the program's setup.
// The run's own current model and grants remain authoritative.
func (self *harnessAgent) selectReviewer(ctx context.Context, choice *harnessReviewChoice) (*harnessReviewPick, error) {
	names := append(slices.Clone(self.reviewStart.workers), self.currentModel())
	personal := !self.reviewStart.program && self.reviewStart.schedule == "" && self.reviewStart.standing == nil
	pick, err := self.harness.selectDeliveryReviewer(ctx, self.spec, names, self.run, choice, self.reviewStart.standing, personal)
	if err != nil {
		return nil, err
	}
	if appointment := self.reviewStart.standing; appointment != nil && appointment.card.SameFamily != pick.sameFamily {
		return nil, ErrHarnessReviewUnavailable
	}
	return pick, nil
}

// The device's recommended local worker can also qualify. Its display
// preference supplies no evidence for the task, signature or live route.
func harnessReviewCandidate(row *InferPickerRow, task PickerTask) bool {
	return row != nil && row.Worker != nil && !row.Worker.Kind.personal() && row.Worker.pickerBenchMember() && row.Worker.Unavailable == "" &&
		row.Mentor == nil && row.Disabled == "" && !row.WholeTask && !row.Tag.Disabled && row.Tag.Task == task
}

// Read the live single-worker rows. A pair's success includes its
// mentor, which this model will not have while grading the delivery.
func (self *Harness) selectDeliveryReviewer(ctx context.Context, spec *HarnessAgentSpec, names []string, run *HarnessRun, choice *harnessReviewChoice,
	appointment *harnessReviewAppointment, personal bool) (*harnessReviewPick, error) {
	member, ok := self.network.(*harnessSidecarNetwork)
	if !ok || member.sidecar == nil || self.router == nil || spec == nil || choice == nil || !choice.Reviewer.On {
		return nil, ErrHarnessReviewUnavailable
	}
	task := spec.Task
	if task == "" {
		task = string(PickerChat)
	}
	readKey := member.sidecar.ModelsKey
	if run != nil && appointment == nil {
		// a session that the person works on goes on without a network, so a model on the device may review it by the picks
		// that the device last read (DESIGN-COMPUTE 7.10). A schedule's reviewer waits for the vault.
		readKey = member.sidecar.ModelsKeyOnDevice
	}
	listing, err := member.sidecar.inferModelsByKey(ctx, &InferModelsFilter{Task: task, All: true}, nil, readKey)
	if err != nil {
		// with its cause: a read of the person's picks that got no answer refuses no reviewer (ProgramStanding.checkStart)
		return nil, fmt.Errorf("%w: %w", ErrHarnessReviewUnavailable, err)
	}
	if listing == nil || listing.Picker == nil {
		return nil, ErrHarnessReviewUnavailable
	}
	workers := []*InferCatalogResolution{}
	policy := member.sidecar.inferCurrentPolicy()
	for _, name := range names {
		worker, err := self.modelEntry(ctx, name)
		if err != nil || harnessReviewPrivacy(worker) == 0 {
			return nil, ErrHarnessReviewUnavailable
		}
		workers = append(workers, harnessReviewWorker(worker, policy))
	}
	var mentor *InferCatalogResolution
	if spec.Mentor != "" {
		mentor, err = self.modelEntry(ctx, spec.Mentor)
		if err != nil {
			return nil, err
		}
		mentor = harnessReviewWorker(mentor, policy)
	}
	if ProgramPlanModel(choice.Reviewer.Model) {
		if !personal || !choice.valid() || appointment != nil || run == nil {
			return nil, ErrHarnessReviewUnavailable
		}
		if _, err := self.modelEntry(ctx, choice.Reviewer.Model); err != nil {
			return nil, err
		}
	}
	offers := []harnessReviewOffer{}
	var short []harnessReviewOffer
	for _, row := range listing.Picker.Rows {
		plan := harnessReviewPlanRow(row, PickerTask(task))
		if (!plan && !harnessReviewCandidate(row, PickerTask(task))) || plan && (!personal || appointment != nil || run == nil) {
			continue
		}
		name := row.Worker.Name
		if choice.Reviewer.Model != "auto" {
			name = choice.Reviewer.Model
			if name != row.Worker.Name && !slices.Contains(row.Worker.Names, name) {
				continue
			}
		}
		selection, err := self.modelEntry(ctx, name)
		if err != nil || harnessReviewPrivacy(selection) == 0 {
			continue
		}
		check := &InferRequest{Model: selection.Name}
		if run != nil {
			run.bindInferRequest(check)
		}
		admitted, err := appointment.checked(ctx, self, selection)
		if err != nil {
			continue
		}
		disclosed := slices.ContainsFunc(workers, func(worker *InferCatalogResolution) bool {
			return worker.Entry.DisclosureId() != "" && selection.Entry.DisclosureId() == worker.Entry.DisclosureId() && selection.Entry.Label == worker.Entry.Label
		})
		offer := harnessReviewOffer{selection: selection, success: row.Tag.Worker.Success, disclosed: disclosed, acknowledged: harnessReviewDisclosed(member.sidecar, selection, choice.Disclosure)}
		if selection.Entry.Kind == InferCatalogKindPlan {
			if !plan || selection.Entry.Provider != row.Worker.Provider || selection.Alias {
				continue
			}
			family, binding := selection.Entry.planReviewFamily(member.sidecar.inferCurrentPolicy())
			if family == "" || binding == "" {
				continue
			}
			if choice.Reviewer.Model != "auto" && (choice.PlanBinding != binding || !offer.acknowledged) {
				return nil, ErrHarnessReviewAcknowledgment
			}
			offer.disclosed = harnessReviewSameLogin(workers, selection)
			if choice.Reviewer.Model == "auto" && !offer.disclosed {
				continue
			}
			offer.planFamily = family
			table, err := member.sidecar.pickerTable()
			if err != nil {
				return nil, ErrHarnessReviewUnavailable
			}
			if table != nil {
				tag := table.Lookup(PickerTask(task), selection.Name)
				if tag.Disabled || tag.Task != PickerTask(task) {
					continue
				}
				offer.success = tag.Worker.Success
			}
			admitted = inferCheckWithoutAsking(admitted)
		} else if plan {
			continue
		}
		if err := self.router.Check(admitted, check); err != nil {
			if plan && choice.Reviewer.Model != "auto" {
				return nil, err
			}
			if run != nil && offer.lacksRoom(err) {
				short = append(short, offer)
			}
			continue
		}
		offers = append(offers, offer)
	}
	return harnessReviewCheckedOffers(choice.Reviewer.Model, workers, mentor, offers, short)
}

// Even the single-call eligibility check can encounter too little room.
// Offer a raise only if the other selection rules allow a blocked model,
// and name the budget it lacks with what is left. No blocked model is ever
// returned to the caller.
func harnessReviewCheckedOffers(model string, workers []*InferCatalogResolution, mentor *InferCatalogResolution, offers, short []harnessReviewOffer) (*harnessReviewPick, error) {
	pick, err := harnessPickReviewer(model, workers, mentor, offers)
	if errors.Is(err, ErrHarnessReviewUnavailable) && len(short) > 0 {
		if blocked, wouldUse := harnessPickReviewer(model, workers, mentor, short); wouldUse == nil {
			for _, offer := range short {
				if offer.selection == blocked.selection && offer.exceeded != nil {
					return nil, harnessReviewReservationError(offer.exceeded)
				}
			}
			return nil, harnessReviewReservationError(ErrBudgetExceeded)
		}
	}
	return pick, err
}

// Use the same live redaction, output masking and work observer as a
// normal selected turn. A generic router cannot bind the reviewed pin.
func (self *harnessAgent) reviewDispatch(ctx context.Context, request *InferRequest, expected *InferCatalogResolution, receive func(*InferEvent)) error {
	router, checked := self.harness.router.(harnessSelectionRouter)
	if !checked || self.harness.liveCheck == nil || request == nil || expected == nil || expected.Entry == nil ||
		request.Model != expected.Name || expected.Name == "" || request.ToolChoice != "none" || len(request.Tools) != 0 {
		return ErrHarnessReviewUnavailable
	}
	ctx, err := self.reviewStart.standing.checked(ctx, self.harness, expected)
	if err != nil {
		return err
	}
	ctx, engine, err := self.engineLease(ctx, expected)
	if err != nil {
		return err
	}
	defer engine.completed(false)
	self.bindRun(request)
	request.affinity = nil
	request = self.liveCheckRequest(request, expected)
	if charge, ok := ctx.Value(harnessReviewChargeKey{}).(*harnessReviewCharge); ok {
		ctx, err = charge.budget.bind(ctx, charge, request)
		if err != nil {
			return err
		}
	}
	events, err := router.inferObserved(ctx, request, expected, nil)
	if err != nil {
		return err
	}
	self.relayInferenceWork(ctx, events, "reviewing the result", "K-6", engine.observing(receive))
	return nil
}

// Naming the person's options never changes a limit or a review setting.
func harnessReviewReservationError(err error) error {
	if errors.Is(err, ErrBudgetExceeded) {
		return fmt.Errorf("independent review needs more room. Raise the budget or turn off independent review: %w", err)
	}
	return err
}

// A missing or unaffordable reviewer blocks a run that requires it.
func (self *harnessAgent) beginDeliveryReview(ctx context.Context, request string) error {
	if self.template != nil && self.reviewer != nil {
		// a template's attempts are one run: its task and the hold of its two checks stand from the first (§49.12)
		return nil
	}
	self.closeDeliveryReview()
	self.reviewer = nil
	self.reviewBase.Store(nil)
	if self.spec.Mentor != "" {
		// the mentor reads the run's changes at delivery too, though no reviewer is set
		self.reviewBase.Store(newHarnessReviewBase(self.harness.settings.DeliveryReview.ReviewFileByteCount))
	}
	choice, err := self.reviewChoice(ctx)
	if err != nil || choice == nil {
		return err
	}
	pick, err := self.selectReviewer(ctx, choice)
	if err != nil {
		return err
	}
	budget, err := self.reserveReview(pick.selection)
	if err != nil {
		return harnessReviewReservationError(err)
	}
	state := &harnessDeliveryReviewer{agent: self, model: pick.selection, budget: budget, dispatch: self.reviewDispatch}
	if pick.selection.Entry.Kind == InferCatalogKindPlan {
		state.plan = &harnessReviewPlan{model: pick.selection, choice: *choice}
		if !state.plan.current(ctx, self) {
			budget.close()
			return ErrHarnessReviewUnavailable
		}
	}
	state.task.Task.Request = request
	state.task.Task.Goal = self.reviewStart.goal
	state.task.Task.Schedule = self.reviewStart.schedule
	self.reviewer = state
	self.reviewBase.Store(newHarnessReviewBase(self.harness.settings.DeliveryReview.ReviewFileByteCount))
	return nil
}

// A paused run never keeps an idle spend hold. The task and prior
// verdict survive only on this agent for the same prompt.
func (self *harnessAgent) closeDeliveryReview() {
	if current := self.reviewer; current != nil && current.budget != nil {
		current.budget.close()
	}
}

// A prompt's end gives back what its review didn't use. A template's runner reviews after its own checks, once the
// prompt has ended, and gives the hold back with the run (program_template_judge.go).
func (self *harnessAgent) leaveDeliveryReview() {
	if self.template == nil || self.lifeCtx.Err() != nil {
		self.closeDeliveryReview()
	}
}

// A recovered prompt with no private review state cannot complete a
// required review from its transcript. A changed choice or pin must
// not silently replace what this prompt was approved to use.
func (self *harnessAgent) resumeDeliveryReview(ctx context.Context) error {
	if self.template != nil {
		// nothing of it was given back, and each dispatch checks the appointment again
		return nil
	}
	prior := self.reviewer
	choice, err := self.reviewChoice(ctx)
	if err != nil {
		return err
	}
	if prior == nil && choice == nil {
		return nil
	}
	if prior == nil || choice == nil || prior.blocked || prior.budget == nil {
		return ErrHarnessReviewUnavailable
	}
	pick, err := self.selectReviewer(ctx, choice)
	if err != nil || pick == nil || pick.selection == nil || pick.selection.Entry == nil || !inferModelSelectionMatches(prior.model, pick.selection) {
		return ErrHarnessReviewUnavailable
	}
	if !prior.plan.current(ctx, self) {
		return ErrHarnessReviewUnavailable
	}
	reserve, err := self.reserveReviewAfter(pick.selection, prior.budget)
	if err != nil {
		return harnessReviewReservationError(err)
	}
	prior.model, prior.budget = pick.selection, reserve
	return nil
}

// Read from the owning turn only. A parked call may independently check
// the immutable snapshot it kept without reading the active turn's map.
func (self *harnessDeliveryReviewer) sameFiles(ctx context.Context) bool {
	names, _ := self.deliveredNames()
	if len(names) != len(self.files) {
		return false
	}
	for _, name := range names {
		if _, ok := self.files[name]; !ok {
			return false
		}
	}
	return self.files.matches(self.agent.checkingWorkspace()) && self.agent.holdsReviewTree(ctx, self.tree)
}

// The files the turns in hand deliver, by name in order: those they wrote, and those of the first pass where they made it or
// change it by a later item, which a prompt before them or a step's child wrote (§49.5). Of these last, one that is gone is
// left out, and unshown names one that is no text.
func (self *harnessDeliveryReviewer) deliveredNames() (names []string, unshown []string) {
	agent, d := self.agent, &self.agent.delivery
	names = slices.Collect(maps.Keys(agent.amplifier.files))
	if workspace := agent.checkingWorkspace(); workspace != nil && (d.firstInHand || d.laterActive != 0) {
		for name := range d.first {
			if agent.amplifier.files[name] {
				continue
			}
			data, _, err := workspace.ReadFile(name, workspace.CapByteCount())
			switch {
			case err == nil && utf8.Valid(data):
				names = append(names, name)
			case !errors.Is(err, fs.ErrNotExist):
				unshown = append(unshown, name)
			}
		}
	}
	slices.Sort(names)
	slices.Sort(unshown)
	return names, unshown
}

// Whether the delivery that the last verdict passed still stands: each file as it was judged, or as a later item the run
// kept since left it, with none beside them, and in an enclave its checkout.
func (self *harnessDeliveryReviewer) stands(ctx context.Context) bool {
	agent := self.agent
	workspace := agent.checkingWorkspace()
	if self.last == nil || !self.last.Verdict.Pass || workspace == nil {
		return false
	}
	names := map[string]bool{}
	for name := range self.files {
		names[name] = true
	}
	maps.Copy(names, agent.amplifier.files)
	for name := range names {
		data, _, err := workspace.ReadFile(name, workspace.CapByteCount())
		if err != nil {
			return false
		}
		digest := sha256.Sum256(data)
		judged, shown := self.files[name]
		kept, delivered := agent.delivery.outputs[name]
		if !(shown && digest == judged) && !(delivered && digest == kept) {
			return false
		}
	}
	if agent.profile == HarnessProfileEnclave && self.tree == "" && agent.commandCount != self.commandCount {
		// no tree tells what a command changed there, one that ran before the verdict too
		return false
	}
	return agent.holdsReviewTree(ctx, self.tree)
}

// The result and its evidence (§49.5). Deterministic checks record which
// paths the Harness actually changed. Read them again through the same
// workspace ceiling in a fixed order, and an enclave's changes from its
// checkout, where a command names no path it wrote.
func (self *harnessDeliveryReviewer) input(ctx context.Context, answer string, previews []string) (harnessReviewInput, error) {
	input := self.task
	input.Result.Answer = answer
	guard := &self.agent.amplifier
	if d := &self.agent.delivery; d.firstInHand && d.laterActive == 0 && d.asked != "" {
		// the turns of a wake may be the ones that deliver what the person asked
		input.Task.Request = d.asked
	}
	changes, err := self.checkoutChanges(ctx)
	if err != nil {
		return harnessReviewInput{}, ErrHarnessReviewUnavailable
	}
	var omitted []string
	if changes == nil && self.agent.profile == HarnessProfileEnclave && len(guard.commands) != 0 {
		omitted = append(omitted, "what the run's commands changed, which no Git checkout it can still read holds")
	}
	if changes != nil {
		input.tree, input.Evidence.Diff, omitted = changes.tree, changes.diff, changes.omitted
		input.Result.Files = changes.files
	}
	names, unshown := self.deliveredNames()
	if changes == nil {
		omitted = append(omitted, unshown...)
	}
	workspace := self.agent.checkingWorkspace()
	for _, name := range names {
		if workspace == nil {
			return harnessReviewInput{}, ErrHarnessReviewUnavailable
		}
		data, _, err := workspace.ReadFile(name, workspace.CapByteCount())
		if err != nil || !utf8.Valid(data) {
			return harnessReviewInput{}, ErrHarnessReviewUnavailable
		}
		input.hold(name, data)
		if !slices.ContainsFunc(input.Result.Files, func(file harnessReviewFile) bool { return file.Name == name }) {
			input.Result.Files = append(input.Result.Files, harnessReviewFile{Name: name, Content: string(data), others: !guard.files[name]})
		}
	}
	if base := self.agent.reviewBase.Load(); changes == nil && base != nil {
		var unknown []string
		input.Evidence.Diff, unknown = base.diff(input.Result.Files)
		for _, name := range unknown {
			omitted = append(omitted, "the diff of "+name)
		}
	}
	if len(omitted) != 0 {
		input.Evidence.Cut = "Not shown: " + strings.Join(omitted, "; ")
	}
	input.Evidence.Previews = slices.Clone(previews)
	if test := guard.checks.test; test.Command != "" {
		input.Evidence.Checks = append(input.Evidence.Checks, test)
	}
	if other := strings.TrimSpace(guard.checks.other); other != "" {
		input.Evidence.Checks = append(input.Evidence.Checks, harnessReviewEvidence{Output: other})
	}
	return input, nil
}

// A review failure has at most one work retry and uses one of the same
// attempts as the worker's own checks. A malformed or unavailable result
// never authorizes a retry, an override or an outward action.
func (self *harnessDeliveryReviewer) delivery(ctx context.Context, answer string, previews []string, messages *[]*HarnessPiMessage) (bool, *harnessRunEnd) {
	agent := self.agent
	guard := &agent.amplifier
	input, err := self.input(ctx, answer, previews)
	if err != nil {
		return false, &harnessRunEnd{stopReason: HarnessStopCheckFailed, errorMessage: err.Error()}
	}
	self.changed = self.changed[:0]
	for _, file := range input.Result.Files {
		self.changed = append(self.changed, file.Name)
	}
	previous := self.last
	review, err := self.check(ctx, input, guard.attempts)
	if err == nil && review != previous {
		if err = self.record(ctx, review); err != nil {
			self.blocked = true
		}
	}
	if ctx.Err() != nil {
		return false, agent.aborted()
	}
	if errors.Is(err, errHarnessReviewSpent) && len(previews) == 0 && self.stands(ctx) {
		// The turns after the one that passed, as the end check's or a job's, wrote only an answer. No third check may judge
		// it (§49.12), so the run ends on the delivery that passed and says so.
		if detail := strings.TrimSuffix(guard.checks.detail, "."); detail != "" {
			guard.checks.detail = detail + ". " + harnessReviewAnswerSpent
		} else {
			guard.checks.detail = harnessReviewAnswerSpent
		}
		return false, nil
	}
	if err != nil {
		return false, &harnessRunEnd{stopReason: HarnessStopCheckFailed, errorMessage: err.Error()}
	}
	if review.Verdict.Pass {
		// the first pass noted its files before its review, so what a retry repaired is noted as it passed
		for name, digest := range self.files {
			if _, delivered := agent.delivery.outputs[name]; delivered {
				agent.delivery.outputs[name] = digest
			}
		}
		return false, nil
	}
	if len(previews) > 0 && agent.harness.ui.Attached(agent.run.Id()) {
		return false, &harnessRunEnd{stopReason: HarnessStopCheckFailed, errorMessage: "Didn't pass review"}
	}
	return self.retry(ctx, review, messages)
}

// Both checks held for the run are used, and what it did since is not reviewed (§49.12). The person reads this as why the
// run ended.
var errHarnessReviewSpent = errors.New("No check was left to review what the run did last.")

// What a run says whose answer came after its last check, over a delivery that passed.
const harnessReviewAnswerSpent = "No check was left to review its last answer. The delivery that passed stands."

// What a later item came to that changed the first pass's own work and has no
// pass of the reviewer's.
const (
	harnessLaterReviewFailed = "Didn't pass review."
	harnessLaterReviewSpent  = "No check was left to review it."
	harnessLaterReviewNone   = "The reviewer gave no verdict on it."
)

// Whether what the run delivers still passes its review with a later item in
// it, for an item that changed the first pass's own work and before that item is
// kept (§49.6). The answer is empty where it does, and else what the item came
// to. It takes a check of the hold in force (§49.12). Where none is left, or the
// reviewer has no answer, the delivery it passed stands and the item stays on
// its own branch. The first delivery of a run on a device, where it is still to
// come, is reviewed whole with the item in it. An enclave's is not, since what it
// keeps of an item is on a branch and never in the checkout that is reviewed.
func (self *harnessAgent) reviewLater(ctx context.Context, checks harnessOutcome) string {
	reviewer := self.reviewer
	if reviewer == nil || !reviewer.judged && !reviewer.follows && self.delivery.checkout == nil {
		return ""
	}
	if !reviewer.room() {
		return harnessLaterReviewSpent
	}
	guard := &self.amplifier
	before := guard.checks
	defer func() { guard.checks = before }()
	// the result is the first pass's files with the item's, less what the item removed (deliveredNames)
	guard.checks = checks
	review, err := reviewer.later(ctx)
	if err != nil {
		self.harness.log.Infof("[harness]a later item was not reviewed: %v", err)
		return harnessLaterReviewNone
	}
	if !review.Verdict.Pass {
		return harnessLaterReviewFailed
	}
	return ""
}

// What the last verdict judged, for the caller to put back where the delivery stays that one: after a later item's verdict
// the reviewer else compares the run's own files with the copy the item was in (stands).
func (self *harnessDeliveryReviewer) standing() (putBack func()) {
	if self == nil {
		return func() {}
	}
	last, fingerprint, files, tree, commandCount := self.last, self.fingerprint, self.files, self.tree, self.commandCount
	return func() {
		self.last, self.fingerprint, self.files, self.tree, self.commandCount = last, fingerprint, files, tree, commandCount
	}
}

// The verdict on the delivery with the later item in hand, against what the
// person asked. The item's title says what the change is for, and is evidence
// alone, since an agent wrote it.
func (self *harnessDeliveryReviewer) later(ctx context.Context) (*HarnessReview, error) {
	input, err := self.input(ctx, self.agent.delivery.report, nil)
	if err != nil {
		return nil, err
	}
	if self.request != "" {
		input.Task.Request = self.request
	}
	item := harnessReviewEvidence{Source: "a later item agreed for this run, which changed files of the first pass", Output: self.agent.delivery.laterStep.Title}
	input.Evidence.Checks = append([]harnessReviewEvidence{item}, input.Evidence.Checks...)
	previous, blocked := self.last, self.blocked
	review, err := self.check(ctx, input, self.agent.amplifier.attempts)
	if err != nil {
		// the item is put aside, and what the run delivers next is still reviewed
		self.blocked = blocked
		return nil, err
	}
	if review != previous {
		if err := self.record(ctx, review); err != nil {
			self.blocked = true
			return nil, err
		}
	}
	return review, nil
}

// Whether a failed delivery gets its one repair: an attempt is left, and a check to judge it by. A later item may have
// taken the check that a retry needs (§49.6), and work nobody can judge any more is not asked for.
func (self *harnessDeliveryReviewer) mayRetry() bool {
	checked := self.budget != nil && 2 <= self.budget.checks
	return !self.retried && !checked && self.agent.amplifier.attempts < self.agent.harness.settings.CheckAttemptCount
}

// At most one repair after a valid delivery failure. Declining, dismissing
// or exhausting the attempt limit cannot consume another attempt.
func (self *harnessDeliveryReviewer) retry(ctx context.Context, review *HarnessReview, messages *[]*HarnessPiMessage) (bool, *harnessRunEnd) {
	agent := self.agent
	guard := &agent.amplifier
	if !self.mayRetry() {
		return false, &harnessRunEnd{stopReason: HarnessStopCheckFailed, errorMessage: "Didn't pass review"}
	}
	self.retried = true
	guard.attempts++
	guard.repairing = false
	guard.calls = nil
	guard.detections = 0
	guard.firstLoop = nil
	text := fmt.Sprintf("Attempt %d. The independent reviewer found issues. Recheck the task and evidence before delivering.\n", guard.attempts) + review.retryText()
	evidence := guard.checks.detail
	if test := guard.checks.test; test.Command != "" {
		evidence = strings.TrimSpace(guard.checks.other + "\n" + test.Command + "\n" + test.Output)
	}
	if evidence != "" {
		text += "\n" + HarnessUntrustedText("check evidence", harnessEvidence(agent.harness.settings, evidence))
	}
	text += agent.touchedText(self.changed)
	if err := agent.steerAmplifier(ctx, guard.start, text, messages); err != nil {
		return false, &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
	}
	return true, nil
}
