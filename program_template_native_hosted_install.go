//go:build !ios_extension && !sidecar_http

// The install's own branch and pull request in a repository on a git host (DESIGN-COMPUTE §41.7, §41.12, §41.29):
//
//	covered  a branch of the previewed files, lockfile additions and baselines alone goes out under the install's own
//	         approval, one push and one draft, while the checkout is open
//	parked   any other branch, and each update of an installed template's checks, first asks the person with the exact
//	         pull request, once the checkout is closed. Unanswered or declined, nothing leaves the runner
//	ready    either draft is marked ready where its CI passes in the delivery's own time, and else stays a draft
//	record   the runner's signed end says what was installed. The commit and the pull request name no record of the
//	         member's, since others may read them
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// What an install needs of its repository's host beside a run's delivery.
type templateInstallPublishHost interface {
	templatePublishHost
	// Pushes the branch and opens its draft under the approval of the install itself, until a time. The caller has held
	// the branch to what that approval covers. Doing it again finds the pull request that stands.
	Covered(ctx context.Context, args *templateDeliverArgs, approval Id, until time.Time) (*templateDelivered, error)
	// The pull request that an earlier try of this same install opened, also once the person merged, closed or added to
	// it. "" for none.
	Standing(ctx context.Context, args *templateDeliverArgs) (string, error)
	// Marks that draft ready, as Ready does for one the person answered for.
	CoveredReady(ctx context.Context, delivery *ProgramTemplateRunDelivery) error
}

// A host whose draft went out under the install's approval.
type templateCoveredHost struct {
	templateInstallPublishHost
}

// See templatePublishHost.
func (self *templateCoveredHost) Ready(ctx context.Context, delivery *ProgramTemplateRunDelivery) error {
	return self.CoveredReady(ctx, delivery)
}

// One install's delivery between its checkout and its record.
type programTemplateHostedInstall struct {
	host     templateInstallPublishHost
	settings *ProgramTemplateDeliverySettings
	claim    *programTemplateInstallClaim
	args     *templateDeliverArgs
	record   ProgramTemplateInstallRecord
}

// What the tap for a parked install shows first: its pull request, and the files its preview didn't list.
func templateInstallLine(title, repository string, unlisted []string, most int) string {
	line := "Open pull request: " + title + " in " + repository
	if len(unlisted) == 0 {
		return line
	}
	named := unlisted
	if most = max(most, 1); most < len(named) {
		named = named[:most]
	}
	line += fmt.Sprintf(". It also changes %s", strings.Join(named, ", "))
	if more := len(unlisted) - len(named); 0 < more {
		line += fmt.Sprintf(" and %d more", more)
	}
	return line + ", which the preview didn't list"
}

// What a parked install changes in the files its preview didn't list, for the tap: the files that its line names, each
// with the numbered lines that go and come.
func templateInstallDifference(unlisted []string, before, after map[string]string, settings *ProgramTemplateDeliverySettings) string {
	lines := []string{}
	for _, name := range unlisted[:min(len(unlisted), max(settings.UnlistedMaxCount, 1))] {
		state := "new"
		if _, known := before[name]; known {
			state = "changed"
		}
		lines = append(lines, name+", "+state)
		if difference, _ := harnessEditDiff(before[name], after[name]); difference != "" {
			for line := range strings.SplitSeq(difference, "\n") {
				lines = append(lines, "  "+line)
			}
		}
	}
	text := strings.Join(lines, "\n")
	if len(text) <= settings.DifferenceMaxByteCount {
		return text
	}
	cut := max(settings.DifferenceMaxByteCount, 0)
	for 0 < cut && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut] + "\nThe rest isn't shown here."
}

// The first file that would take a secret to the host, "" for none. The tap shows only a part of a long change, so the
// whole of each file is read. A secret that the approved commit already has in that file is there already, and one more
// beside it isn't.
func templateSecretFile(before, files map[string]string, secrets SafetySecretMatcher) string {
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if SafetySecretHolds(files[name], secrets) && (before[name] == "" || !SafetySecretHolds(before[name], secrets) ||
			SafetySecretHolds(templateRemovedLines(files[name], before[name]), secrets)) {
			return name
		}
	}
	return ""
}

// Builds the install's one commit from the checkout, and sends it where the approval covers it.
func (self *programTemplateNativeInstall) commitHosted(ctx context.Context, delivery *ProgramTemplateDelivery) error {
	native, claim, base := self.native, self.claim, self.checkout.Scope.Base
	identity, release := native.device.Identity(), releaseTemplate(self.checkout.Template)
	if identity == nil || release == nil || claim == nil || claim.current == nil {
		return ErrProgramTemplateUnavailable
	}
	secrets, err := native.device.SecretMatcher()
	if err != nil {
		return err
	}
	if name := templateSecretFile(self.texts, delivery.Files, secrets); name != "" {
		return templateRefusal(nil, "%s holds a secret. Nothing was pushed.", name)
	}
	settings := native.settings.templateDelivery()
	candidate := maps.Clone(self.texts)
	maps.Copy(candidate, delivery.Files)
	built, err := (&templateObjects{guest: self, checkout: self.checkout, settings: settings}).build(ctx, &templateCommit{branch: delivery.Branch, base: base,
		files: self.texts, candidate: candidate, message: delivery.Title, name: release.Name, clientId: identity.ClientId, now: claim.due})
	if err != nil {
		return err
	}
	var threads *ThreadSettings
	if harness := native.device.settings.Harness; harness != nil {
		threads = harness.Threads
	}
	host, ok := native.publisher(templatePullHostArgs{member: native.device, owner: self.checkout.Owner, program: claim.program, run: claim.run,
		connection: self.place.connection(), repository: self.place.host.name(), prefix: release.Template.Prefix, base: base, pauseLimit: claim.pauseLimit, clock: native.device.settings.programScheduleClock(),
		settings: threadSettingsOr(threads), current: claim.current}).(templateInstallPublishHost)
	if !ok {
		return templateRefusal(nil, "This enclave can't reach the repository's host.")
	}
	state, err := host.State(ctx)
	if err != nil {
		return templatePassing(err, "The repository's host could not be read.")
	}
	head, err := host.Head(ctx, delivery.Branch)
	if err != nil {
		return templatePassing(err, "The repository's host could not be read.")
	}
	install := &programTemplateHostedInstall{host: host, settings: settings, claim: claim,
		record: ProgramTemplateInstallRecord{Entry: claim.entry, Branch: delivery.Branch, Findings: delivery.Result.Findings, Parked: delivery.Parked},
		args: &templateDeliverArgs{branch: built.branch, pack: built.pack, line: templateInstallLine(delivery.Title, self.place.host.name(), self.unlistedFor(delivery), settings.UnlistedMaxCount),
			difference: templateInstallDifference(self.unlistedFor(delivery), self.texts, delivery.Files, settings),
			proposal: programPullProposal{Program: claim.program, Run: claim.run, Connection: self.place.connection(), Repository: self.place.host.name(),
				Target: state.Target, Base: base, Branch: delivery.Branch, NewHead: built.branch.Head, Commits: built.commits, Files: built.files,
				Title: delivery.Title, Body: delivery.Body}}}
	standing, err := host.Standing(ctx, install.args)
	if err != nil {
		return templatePassing(err, "The repository's host could not be read.")
	}
	if head != "" && head != built.branch.Head && standing == "" {
		// nothing here forces a branch, and what stands there may be someone's work
		return templateRefusal(nil, "The branch %s is already there with other commits. Delete it on the host, then install again.", delivery.Branch)
	}
	switch {
	case delivery.Draft && standing != "":
		install.record.Pull = standing
	case delivery.Draft:
		delivered, err := host.Covered(ctx, install.args, claim.approval, clockOrReal(native.device.clock).Now().Add(native.settings.TemplateInstallTimeout))
		if err != nil {
			return templatePassing(err, "The install's pull request could not be opened.")
		}
		install.record.Pull = delivered.Pull
	}
	claim.delivered = install
	result := delivery.Result
	self.result = &result
	return nil
}

// The files a parked delivery changes that its preview didn't list. An update's are all listed: it asks because it
// changes checks that stand.
func (self *programTemplateNativeInstall) unlistedFor(delivery *ProgramTemplateDelivery) []string {
	if !delivery.Parked {
		return nil
	}
	return self.unlisted
}

// Asks for a parked install, waits for CI and marks the draft ready. nil is an install on evs, with nothing left to do.
func (self *programTemplateHostedInstall) finish(ctx context.Context, clock Clock) (*ProgramTemplateInstallRecord, error) {
	if self == nil {
		return nil, nil
	}
	record, request := self.record, self.claim.approval
	delivery := &templateDelivery{settings: self.settings, clock: clockOrReal(clock), host: &templateCoveredHost{templateInstallPublishHost: self.host}, current: self.claim.current}
	if record.Parked {
		delivered, err := self.host.Deliver(ctx, self.args)
		if errors.Is(err, errTemplateUnanswered) || errors.Is(err, errTemplateDeclined) {
			return &record, ctx.Err()
		}
		if errors.Is(err, errProgramPullParked) || errors.Is(err, errTemplateNoHost) || errors.Is(err, errTemplateSecret) {
			return nil, templateRefusal(err, "The install's pull request could not be opened.")
		}
		if err != nil {
			// asked once: the next try finds the person's answer, and whatever left already
			return nil, templatePassing(err, "The install's pull request could not be opened.")
		}
		record.Pull, request, delivery.host = delivered.Pull, delivered.Request, self.host
	}
	proposal := &self.args.proposal
	result := &ProgramTemplateRunDelivery{State: ProgramTemplateDeliveryDraft, Repository: proposal.Repository, Branch: proposal.Branch, Base: proposal.Base,
		Target: proposal.Target, Head: proposal.NewHead, Pull: record.Pull, PullHead: proposal.NewHead, Title: proposal.Title, Request: &request}
	delivery.watch(ctx, result)
	record.Ready = result.State == ProgramTemplateDeliveryReady
	return &record, ctx.Err()
}
