//go:build !ios_extension && !sidecar_http

// A template run's delivery in the order of its run (DESIGN-COMPUTE §41.8, §41.12):
//
//	before  the scheduler reads what the program last delivered from its schedule's record, and the run takes that
//	        branch up, or ends before its checks where the pull request is another's now or has all it may hold
//	after   the finished tree is kept in the member's EVS repository while the checkout is open. The workspace closes,
//	        and only then does the run ask its person, so an unanswered tap holds no container
//	record  the delivery is part of the run's result, where the next run finds it
package sidecar

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"time"
)

// What delivery needs of a run's workspace. One without it leaves the finished work private, as Retain has it.
type templateDeliveryWorkspace interface {
	deliveryObjects(settings *ProgramTemplateDeliverySettings) *templateObjects
	takeUp(tree map[string]string) error
}

var _ templateDeliveryWorkspace = (*programTemplateRun)(nil)

// The newest delivery among a schedule's versions, whichever run recorded it, nil for none. Of a pull request whose update
// the person declined it is what the host has, so the declined work is left (§41.12's again).
func (self *programScheduleHistory) templateDelivered(head *programScheduleVersion, settings *ProgramSettings) *ProgramTemplateRunDelivery {
	for version := head; version != nil; version = self.entries[recordIdOf(version.body.GetReplaces())] {
		if raw := version.body.GetLastResultJson(); len(raw) != 0 {
			result := programTemplateRunResult(raw, settings)
			if result == nil {
				continue
			}
			if result.Delivery != nil {
				return self.templatePushed(version, result.Delivery, settings, func(result *ProgramTemplateRunResult) *ProgramTemplateRunDelivery { return result.Delivery })
			}
			if result.Ended != nil {
				// what an older run delivered is merged or closed
				return nil
			}
		}
	}
	return nil
}

// What the host has of held, a delivery that version records: held itself, or where its person declined to update a pull
// request, what the run that last pushed it recorded.
func (self *programScheduleHistory) templatePushed(version *programScheduleVersion, held *ProgramTemplateRunDelivery, settings *ProgramSettings,
	of func(result *ProgramTemplateRunResult) *ProgramTemplateRunDelivery) *ProgramTemplateRunDelivery {
	if held.Reason != ProgramTemplateDeliveryDeclined || held.Pull == "" || len(held.Unpushed) == 0 {
		return held
	}
	for version = self.entries[recordIdOf(version.body.GetReplaces())]; version != nil; version = self.entries[recordIdOf(version.body.GetReplaces())] {
		raw := version.body.GetLastResultJson()
		if len(raw) == 0 {
			continue
		}
		if result := programTemplateRunResult(raw, settings); result != nil {
			if pushed := of(result); pushed != nil && pushed.Branch == held.Branch && pushed.Pull == held.Pull && pushed.Head == held.PullHead && len(pushed.Unpushed) == 0 {
				return pushed
			}
		}
	}
	return held
}

// What current says of a run whose tap is asked or answered, read again within the settings' tries while the vault can't be
// reached: that says nothing against the run, and one that ended on it would leave its question open for a yes that no
// run takes.
func (self *ProgramScheduler) currentOnceRead(ctx context.Context, current func() error) error {
	for try := 1; ; try++ {
		err := current()
		if err == nil || !StoreUnanswered(err) || try >= self.Standing.program.TemplateInstallTryCount {
			return err
		}
		if err := self.waitAgain(ctx); err != nil {
			return err
		}
	}
}

// The delivery of one claimed run, from the schedule's own record and the person's connection. A repository with no
// connection has no host, and its branch is kept.
func (self *ProgramScheduler) templateDelivery(ctx context.Context, start *ProgramScheduledStart, repo *ProgramTemplateRepository) (*templateDelivery, error) {
	record, store, err := self.openRunner()
	if err != nil {
		return nil, err
	}
	scope, err := store.readableVaultScope()
	if err != nil {
		return nil, err
	}
	view, err := self.read(ctx, record, store)
	if err != nil {
		return nil, err
	}
	identity := self.runner.Identity()
	if identity == nil {
		return nil, ErrProgramScheduleRefused
	}
	program, card := start.Version.Program, start.Approval.Template
	settings := &self.Standing.program
	delivery := &templateDelivery{settings: settings.templateDelivery(), clock: clockOrReal(self.Clock),
		words:    templateDeliveryWords{name: program.Name, version: program.Template.Version, sha256: program.Template.Sha256, why: program.Template.Why},
		template: card.Id, prefix: card.Prefix, repository: card.Repository, program: program.Id, run: start.RunId,
		connection: repo.Connection, clientId: identity.ClientId, base: repo.Base}
	delivery.secrets = func() (SafetySecretMatcher, error) { return self.runner.SecretMatcher() }
	delivery.current = func(ctx context.Context) error {
		return self.currentOnceRead(ctx, func() error { return self.currentTemplateReview(ctx, start, delivery.observed) })
	}
	if prior := view.history.templateDelivered(view.history.heads[start.Approval.Schedule.ScheduleId], settings); prior != nil && prior.Repository == card.Repository {
		delivery.prior = prior.clone()
	}
	var threads *ThreadSettings
	if harness := self.runner.settings.Harness; harness != nil {
		threads = harness.Threads
	}
	changes := *delivery
	start.changes = &changes
	start.changes.words.changes, start.changes.mark, start.changes.prior = true, templateChangesMark, nil
	proposed, refused := view.history.templateProposed(view.history.heads[start.Approval.Schedule.ScheduleId], settings)
	if start.changes.refused = refused; proposed != nil && proposed.Repository == card.Repository {
		start.changes.prior = proposed.clone()
	}
	start.reports = view.history.templateReports(view.history.heads[start.Approval.Schedule.ScheduleId], settings)
	start.practice = view.history.templatePractice(view.history.heads[start.Approval.Schedule.ScheduleId], settings)
	host := func() templatePublishHost {
		return newTemplatePublishHost(templatePullHostArgs{member: self.runner,
			owner:   ProgramTemplateOwner{MemberId: scope.memberId, VaultId: scope.vaultId, DeviceId: self.RunnerId},
			program: program.Id, run: start.RunId, connection: repo.Connection, repository: card.Repository, prefix: card.Prefix, base: repo.Base,
			pauseLimit: time.Duration(start.Approval.Schedule.PauseLimitMinutes) * time.Minute, clock: delivery.clock,
			settings: threadSettingsOr(threads), current: delivery.current})
	}
	// one goroutine uses a host, and the two ask at the same time
	delivery.host, start.changes.host = host(), host()
	return delivery, nil
}

// Before the run's first check: the tree it starts from and what its pull request still takes. A result ends the run
// there, with nothing checked and nobody asked.
func (self *templateDelivery) begin(ctx context.Context, run *templateRun, work ProgramTemplateRunWorkspace) (*ProgramTemplateRunResult, error) {
	workspace, ok := work.(templateDeliveryWorkspace)
	if ok {
		if self.objects = workspace.deliveryObjects(self.settings); self.objects != nil {
			self.objects.guard = &run.guard
		}
	}
	taken, held, err := self.start(ctx, run.guard.base, run.guard.controlled)
	if err != nil {
		return nil, err
	}
	if held != nil {
		return &ProgramTemplateRunResult{State: ProgramTemplateRunHeld, Words: self.words.name + ": " + held.words(), Delivery: held}, nil
	}
	if taken != nil {
		if err := workspace.takeUp(taken); err != nil {
			return nil, err
		}
		run.start, run.guard.base = taken, taken
	}
	run.preview, run.leaves = self.preview, self.withoutSecrets
	room := templateRunRoom{}
	room.findings, room.lines = self.room()
	run.room = &room
	return nil, nil
}

// While the checkout is still open, after the work was retained: the finished tree becomes the program's branch. A run
// that found nothing to add still brings its open pull request up to date, and any other leaves it as it stands.
func (self *templateDelivery) retained(ctx context.Context, run *templateRun, result *templateRunResult, outcome *ProgramTemplateRunResult) error {
	tree := result.tree
	if tree == nil && (self.behind() || self.unasked()) {
		tree = run.start
		outcome.State = ProgramTemplateRunHeld
		outcome.Words = self.words.name + ": nothing to add to the branch that waits for you"
		if self.behind() {
			outcome.Words = self.words.name + ": brought its pull request up to date with " + cmp.Or(self.prior.Target, "the default branch")
		}
	}
	outcome.Delivery = self.prior.clone()
	if self.ended != nil {
		outcome.Ended = &ProgramTemplateEndedPull{Branch: self.ended.Branch, Pull: self.ended.Pull, Merged: self.merged}
	}
	if tree == nil || self.objects == nil {
		return nil
	}
	if len(result.written) != 0 {
		tree = maps.Clone(tree)
		maps.Copy(tree, result.written)
	}
	self.words.left, self.words.summary = result.left, result.reply
	if result.tree != nil {
		self.review = result.review
	}
	for _, check := range outcome.Checks {
		line := check.Name + ": " + check.State
		if check.Left != 0 {
			line = fmt.Sprintf("%s, %d left", line, check.Left)
		}
		self.words.checks = append(self.words.checks, line)
	}
	for _, test := range result.mutants {
		self.words.tests = append(self.words.tests, fmt.Sprintf("%s: passes 5 runs on the unchanged code and fails on %s; coverage %+d", test.Test, cmp.Or(test.Mutant, "its mutant"), test.CoverageDelta))
	}
	kept, err := self.keep(ctx, tree, result.delivered)
	if err != nil {
		return err
	}
	outcome.Delivery = kept
	return nil
}
