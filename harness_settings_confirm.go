//go:build !ios_extension && !sidecar_http

// A model call that waits for the person's settings (owner decision 1135; models_member_unconfirmed.go): a device they
// removed wrote them last, and older versions weren't all read, so no model counts as allowed yet. Where the person
// attends the run it asks them once, with the values filled in; the page or `ur` writes their answer (settings.confirm)
// before it answers, since a run may not. A run no one attends keeps its place, shown in Needs you with the reason, and
// goes on by itself once they answered or the older versions are read.

package sidecar

import (
	"context"
	"strings"
	"time"
)

const (
	// The person's settings wait for them, those in the facts; the options are the HarnessSettings* values.
	HarnessUiPurposeSettings HarnessUiPurpose = "settings_to_confirm"

	// The settings are confirmed: the call goes again.
	HarnessSettingsConfirmed = "confirmed"
	HarnessSettingsStop      = "stop"
)

// A router whose calls the member's settings can hold.
type harnessSettingsRouter interface {
	// The models key its next call is judged by, nil for none.
	modelsKey(ctx context.Context) (*HarnessModelsKeyRead, error)
}

// The models key as the checker's sources read it, or nil when there is no such source.
func (self *inferRouter) modelsKey(ctx context.Context) (*HarnessModelsKeyRead, error) {
	checker, ok := self.checker.(*inferSourceChecker)
	if !ok || checker.sources == nil || checker.sources.ModelsKey == nil {
		return nil, nil
	}
	return checker.sources.ModelsKey.ModelsKey(ctx)
}

// Through the Sidecar's router, whichever it is now.
func (self *harnessSidecarRouter) modelsKey(ctx context.Context) (*HarnessModelsKeyRead, error) {
	component, err := sidecarComputeComponent[sidecarInfer](self.sidecar, computeInferComponentName)
	if err != nil {
		return nil, err
	}
	return component.router.modelsKey(ctx)
}

// The models key, asked of the router that the editor's router wraps.
func (self *programEditorRouter) modelsKey(ctx context.Context) (*HarnessModelsKeyRead, error) {
	host, ok := self.InferRouter.(harnessSettingsRouter)
	if !ok {
		return nil, errProgramEditor
	}
	return host.modelsKey(ctx)
}

// What the question shows and its answer keeps: each setting the models wait for, with the value that counts, and the
// device whose settings aren't used any more.
func (self *HarnessModelsKeyRead) toConfirm() ([]*MemberHarnessConfigUnconfirmed, *Id) {
	settings := []*MemberHarnessConfigUnconfirmed{}
	if self == nil || !self.ToConfirm || self.Config == nil {
		return settings, nil
	}
	for _, entry := range self.Config.Unconfirmed {
		if entry.Ask && strings.HasPrefix(entry.Name, harnessModelsKeyName+".") {
			settings = append(settings, entry)
		}
	}
	if len(self.Config.PassedOverDevices) == 0 {
		return settings, nil
	}
	return settings, &self.Config.PassedOverDevices[0].SidecarId
}

// Waits for the person's settings: true to call again, else the run's end.
func (self *harnessAgent) settingsChoice(ctx context.Context, failure *InferError) (bool, *harnessRunEnd) {
	stop := &harnessRunEnd{stopReason: HarnessStopError, errorMessage: failure.Error(), cause: failure}
	if !self.harness.ui.Attached(self.run.Id()) {
		return self.awaitSettings(ctx, failure, stop)
	}
	facts := &HarnessUiFacts{Model: failure.Model, Code: failure.Code, Reason: failure.Reason}
	if router, ok := self.harness.router.(harnessSettingsRouter); ok {
		if key, err := router.modelsKey(ctx); err == nil {
			facts.Settings, facts.SettingsDevice = key.toConfirm()
		}
	}
	lines := append([]string{failure.Message}, MemberSettingsLines(facts.Settings, facts.SettingsDevice)...)
	response, err := self.harness.ui.Ask(ctx, self.run.Id(), self.id, &HarnessUiRequest{waitRow: "K-17", Method: HarnessUiSelect,
		Title: "Confirm your model settings", Message: strings.Join(lines, "\n"), Options: []string{HarnessSettingsConfirmed, HarnessSettingsStop},
		Purpose: HarnessUiPurposeSettings, Facts: facts})
	if ctx.Err() != nil {
		return false, self.aborted()
	}
	if err != nil || response.Cancelled || response.Value == nil || *response.Value != HarnessSettingsConfirmed {
		return false, stop
	}
	return true, nil
}

// Holds the agent, with no one attending, until its models wait no longer.
func (self *harnessAgent) awaitSettings(ctx context.Context, failure *InferError, stop *harnessRunEnd) (bool, *harnessRunEnd) {
	router, ok := self.harness.router.(harnessSettingsRouter)
	if !ok {
		return false, stop
	}
	resume := harnessObserveWorkWait(ctx, self.run.Id(), self.id, failure.Message, AgentWorkAttentionSettings, self.run.Id().String())
	defer resume()
	ready := make(chan struct{})
	waitCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		for {
			select {
			case <-waitCtx.Done():
				return
			case <-ClockAfterAt(self.harness.clock, self.harness.clock.Now().Add(max(self.harness.settings.SettingsPollInterval, time.Second))):
			}
			// one that can't be read now is asked for again
			if key, err := router.modelsKey(waitCtx); err == nil && (key == nil || !key.ToConfirm) {
				close(ready)
				return
			}
		}
	}()
	wait := &HarnessWait{Row: "K-17", Cause: HarnessWaitPerson, Holds: HarnessWaitHoldsAgent, On: failure.Message, AgentId: self.id, RunId: self.run.Id()}
	if err := self.harness.Wait(ctx, wait, ready, nil); err != nil {
		if ctx.Err() != nil {
			return false, self.aborted()
		}
		return false, stop
	}
	return true, nil
}
