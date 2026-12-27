//go:build !ios_extension && !sidecar_http

// The first run's checkout in the approved enclave, and the same install as the member's other devices see it (§41.7,
// §41.29). The enclave writes one branch of the template's own in the member's repository, ur/<template>/install or
// update, and nothing else: main stays as it is until the person takes the branch.
package sidecar

import (
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
)

// The work itself. The scheduler's claim opened it.
type programTemplateNativeInstall struct {
	programTemplateNativeGuest
	claim   *programTemplateInstallClaim
	planned map[string]string
	// The files the approval listed as the checkout got them, and the paths that hold something else since.
	listed   map[string]string
	unlisted []string
	result   *ProgramTemplateResult
}

// This install's end: what this checkout just delivered, or what an earlier one's record says.
func (self *programTemplateNativeInstall) Receipt(ctx context.Context) (*ProgramTemplateResult, error) {
	if self.result != nil {
		result := *self.result
		return &result, nil
	}
	end, err := self.native.installs.templateInstallState(ctx, self.checkout.Scope.ScheduleId, self.checkout.InstallEntryId)
	if err != nil || end.outcome != ProgramScheduleCompleted {
		return nil, err
	}
	return self.native.result(ctx, end)
}

// Writes the base with the approved files over it into the container.
func (self *programTemplateNativeInstall) Prepare(ctx context.Context, files map[string]string) error {
	tree, err := self.files(ctx)
	if err != nil {
		return err
	}
	maps.Copy(tree, files)
	if err := self.sandbox.writeTree(ctx, "tree", tree, self.tree); err != nil {
		return err
	}
	self.planned, self.listed = tree, maps.Clone(files)
	return nil
}

// Runs one check on a copy of the prepared files.
func (self *programTemplateNativeInstall) Check(ctx context.Context, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	if self.planned == nil {
		return nil, 0, ErrProgramStandingNotCovered
	}
	return self.check(ctx, self.planned, check, pin, env)
}

// Every file the checkout now holds that the base doesn't hold so. A file that went is no change an install can make.
func (self *programTemplateNativeInstall) Changes(ctx context.Context) (map[string]string, error) {
	if self.planned == nil {
		return nil, ErrProgramStandingNotCovered
	}
	found, err := self.sandbox.readTree(ctx, "tree")
	if err != nil {
		return nil, err
	}
	changed := map[string]string{}
	for name, text := range found {
		if before, ok := self.texts[name]; !ok || before != text {
			changed[name] = text
		}
	}
	for name := range self.texts {
		if _, ok := found[name]; !ok {
			return nil, templateRefusal(nil, "A file of the repository's was removed during the first run.")
		}
	}
	self.unlisted = nil
	for _, name := range slices.Sorted(maps.Keys(changed)) {
		if text, ok := self.listed[name]; !ok || text != changed[name] {
			self.unlisted = append(self.unlisted, name)
		}
	}
	return changed, nil
}

// Commits the delivery on the template's branch, on a git host with its pull request. The scheduler then signs the end; until it does, a repeat makes the same
// commit, which changes nothing.
func (self *programTemplateNativeInstall) Commit(ctx context.Context, checkout ProgramTemplateCheckout, delivery *ProgramTemplateDelivery) error {
	if self.closed || checkout != self.checkout || delivery == nil || self.planned == nil || !templateBranchOf(checkout.Template, delivery.Branch) {
		return ErrProgramStandingNotCovered
	}
	if self.place.host != nil {
		return self.commitHosted(ctx, delivery)
	}
	if delivery.Draft {
		return ErrProgramStandingNotCovered
	}
	receipt := &programTemplateReceipt{entry: checkout.InstallEntryId, release: checkout.ReleaseSha256, parked: delivery.Parked, findings: delivery.Result.Findings}
	if _, err := self.native.repositories.publish(ctx, &programTemplatePublish{Place: self.place, Branch: delivery.Branch, Base: checkout.Scope.Base,
		Files: delivery.Files, Message: receipt.message(delivery.Title, delivery.Body)}); err != nil {
		return err
	}
	result := delivery.Result
	self.result = &result
	return nil
}

// The install as a device that is not its runner sees it. It holds no container, no file and no way to make one.
type programTemplateNativeView struct {
	programTemplateNativeGuest
}

// The enclave's own end of this install, waited for within the settings' time. An install still going, and one that
// stopped, each answer their own error, so neither reads as an install to begin here.
func (self *programTemplateNativeView) Receipt(ctx context.Context) (*ProgramTemplateResult, error) {
	changes := make(chan struct{}, 1)
	unlisten, err := self.native.installs.templateInstallChanges(changes)
	if err != nil {
		return nil, err
	}
	defer unlisten()
	timer := self.native.device.settings.programScheduleClock().After(self.native.settings.TemplateInstallWaitTimeout)
	for {
		end, err := self.native.installs.templateInstallState(ctx, self.checkout.Scope.ScheduleId, self.checkout.InstallEntryId)
		if err != nil {
			return nil, err
		}
		switch end.outcome {
		case ProgramScheduleCompleted:
			return self.native.result(ctx, end)
		case ProgramScheduleStopped, ProgramScheduleInterrupted, ProgramScheduleStoppedPlanLimit, ProgramScheduleStoppedPlanEnded, ProgramSchedulePausedTimeout:
			if end.words != "" {
				return nil, fmt.Errorf("%w: %s", ErrProgramTemplateInstallStopped, end.words)
			}
			return nil, ErrProgramTemplateInstallStopped
		}
		select {
		case <-changes:
		case <-timer:
			return nil, errTemplateInstallRunning
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Refused: a check's tool is for the enclave alone.
func (self *programTemplateNativeView) Tool(ctx context.Context, name, version string) (io.ReadCloser, ProgramSha256, error) {
	return nil, ProgramSha256{}, ErrProgramTemplateUnavailable
}

// Refused: no file of an install is written on this device.
func (self *programTemplateNativeView) Prepare(ctx context.Context, files map[string]string) error {
	return ErrProgramTemplateUnavailable
}

// Refused: no check runs on this device.
func (self *programTemplateNativeView) Check(ctx context.Context, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	return nil, 0, ErrProgramTemplateUnavailable
}

// Refused: there is no checkout here.
func (self *programTemplateNativeView) Changes(ctx context.Context) (map[string]string, error) {
	return nil, ErrProgramTemplateUnavailable
}

// Refused: only the runner's own checkout is delivered.
func (self *programTemplateNativeView) Commit(ctx context.Context, checkout ProgramTemplateCheckout, delivery *ProgramTemplateDelivery) error {
	return ErrProgramTemplateUnavailable
}
