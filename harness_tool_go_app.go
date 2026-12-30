//go:build !ios_extension && !sidecar_http && !js

// go_build and go_run, by which an agent of the Harness on a person's own device builds a folder of Go and runs the file
// (DESIGN-COMPUTE.md §58.6, §7.5; D-WASM-9). Both act in the call's own run, under go_apps_agent.go's rules:
//
//	where     the local profile alone, where an app or ur can build and run Go apps. Not in an enclave, which has bash, and
//	          not in a page
//	tier      W, one at a time, so none in a run that only plans. A guest's run and a scheduled one have neither
//	rights    each call of the Go app needs the agent's own tool for it, one that it declares or that ur reaches, and what
//	          that tool would refuse now is refused
//	mail      as mail_send: the same owner checks and marks, and the session's claim. An agent whose deliveries go through a
//	          review sends none by a Go app, since nobody would review it
//	end       the Go app ends with the call, the time that it was given, or the agent
//
// What a tainted run's app printed, or its build, is untrusted.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"slices"
)

const (
	harnessGoBuildSchema = `{"type":"object","properties":{"repo":{"type":"string","description":"The repo's name or id."},` +
		`"path":{"type":"string","description":"The folder, as /evs/<repo>/<path> or inside repo; empty for its root."}},"additionalProperties":false}`
	harnessGoRunSchema = `{"type":"object","properties":{"repo":{"type":"string","description":"The repo's name or id."},` +
		`"path":{"type":"string","description":"The folder, as /evs/<repo>/<path> or inside repo; empty for its root."},"sha256":{"type":"string","description":"The file's, from go_build"},` +
		`"timeout_s":{"type":"integer","minimum":1,"maximum":600}},"required":["sha256"],"additionalProperties":false}`
)

var (
	errHarnessGoAppUnavailable = errors.New("no Go app can be built and run here")
	errHarnessGoAppReviewed    = errors.New("what this agent sends is reviewed first, so its Go apps send nothing")
)

// go_build or go_run, for one Harness.
type harnessGoAppTool struct {
	name string
	// what outputs are cut to
	settings *HarnessSettings
	// what the calls name, nil where nothing has a name
	places func(ctx context.Context) *EvsPlaces
	apps   func() (*GoApps, error)
}

// Registers both.
func init() {
	for _, name := range []string{HarnessToolGoBuild, HarnessToolGoRun} {
		RegisterHarnessTool(&HarnessToolSpec{
			Name:     name,
			Profiles: []HarnessProfile{HarnessProfileLocal},
			BuiltIn:  true,
			New: func(harness *Harness) (HarnessTool, error) {
				if harness == nil || harness.settings == nil {
					return nil, errors.New("a Go app's tool needs the Harness's settings")
				}
				return &harnessGoAppTool{name: name, settings: harness.settings, places: func(ctx context.Context) *EvsPlaces {
					return harnessPlacesOf(ctx, harness.network, harness.clock.Now())
				}, apps: func() (*GoApps, error) {
					network, ok := harness.network.(*harnessSidecarNetwork)
					if !ok || network == nil || network.sidecar == nil {
						return nil, errHarnessGoAppUnavailable
					}
					return network.sidecar.GoApps()
				}}, nil
			},
		})
	}
}

var _ HarnessToolAvailable = (*harnessGoAppTool)(nil)

// See HarnessTool.
func (self *harnessGoAppTool) Name() string { return self.name }

// See HarnessTool.
func (self *harnessGoAppTool) Description() string {
	if self.name == HarnessToolGoBuild {
		return HarnessGoBuildDescription
	}
	return HarnessGoRunDescription + " It is ended after timeout_s seconds, 120 if omitted."
}

// See HarnessTool.
func (self *harnessGoAppTool) Schema() []byte {
	if self.name == HarnessToolGoBuild {
		return []byte(harnessGoBuildSchema)
	}
	return []byte(harnessGoRunSchema)
}

// See HarnessTool: a build writes the file, and a run may write too.
func (self *harnessGoAppTool) Mode() string { return HarnessToolSequential }

// See HarnessTool.
func (self *harnessGoAppTool) Tier() string { return HarnessToolTierWrite }

// See HarnessToolAvailable.
func (self *harnessGoAppTool) Available(ctx context.Context) bool {
	apps, err := self.apps()
	return err == nil && apps != nil && apps.ServesAgents()
}

// Builds or runs in the call's own run.
func (self *harnessGoAppTool) Execute(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok {
		return nil, ErrHarnessRunInvalid
	}
	agent, err := call.goAppAgentRun(ctx)
	if err != nil {
		return nil, err
	}
	apps, err := self.apps()
	if err != nil {
		return nil, err
	}
	if !apps.ServesAgents() {
		return nil, errHarnessGoAppUnavailable
	}
	places := NewEvsPlaces(&EvsPlacesArgs{})
	if self.places != nil {
		places = self.places(ctx)
	}
	text := ""
	if self.name == HarnessToolGoBuild {
		in := &GoAppFolderArgs{}
		if err := harnessToolArgs(args, in); err != nil {
			return nil, err
		}
		key, err := in.Key(places)
		if err != nil {
			return nil, err
		}
		build, err := apps.BuildAndWaitForAgent(ctx, key, 0, agent)
		if err != nil {
			return nil, err
		}
		text = build.AgentText()
	} else {
		in := &GoAppRunArgs{}
		if err := harnessToolArgs(args, in); err != nil {
			return nil, err
		}
		key, timeout, err := in.Read(places)
		if err != nil {
			return nil, err
		}
		end, err := apps.RunAndWaitForAgent(ctx, key, in.Sha256, timeout, agent)
		if err != nil {
			return nil, err
		}
		text = end.AgentText(self.settings.OutputByteCount)
	}
	if call.Run().Tainted() {
		return &HarnessToolResult{Text: HarnessUntrustedText(self.name, text), Trust: HarnessToolUntrusted}, nil
	}
	return &HarnessToolResult{Text: text, Trust: HarnessToolTrusted}, nil
}

// The call's agent and its run, as a Go app is held to them. ErrHarnessRunInvalid for a call that isn't an agent's own in
// the local profile, as one by ur in a terminal.
func (self *HarnessCall) goAppAgentRun(ctx context.Context) (*GoAppAgentRun, error) {
	agent, run := self.agent, self.run
	if self.profile != HarnessProfileLocal || agent == nil || run == nil || agent.run != run || run.terminalCommand() ||
		run.AgentId() != agent.id || agent.lifeCtx == nil || agent.spec == nil {
		return nil, ErrHarnessRunInvalid
	}
	// read here, where the prompt that owns it waits for this call
	isReviewed := agent.reviewer != nil
	goApp := &GoAppAgentRun{Run: run, Name: self.agentName}
	goApp.Over = func() error {
		if err := agent.lifeCtx.Err(); err != nil {
			return err
		}
		if agent.isClosed() || !agent.lease.live() {
			return ErrHarnessAgentClosed
		}
		return nil
	}
	goApp.Refusal = func(ctx context.Context, name string) error {
		tool, ok := agent.ownTool(ctx, name)
		if !ok {
			return errHarnessToolOutsideCeiling
		}
		// as the loop would make the call: with whom the agent works for, and whether it only plans, as they are now
		same := agent.newLoopCall(run, &HarnessPiToolCall{Id: NewId().String(), Name: name})
		if err := same.guestRefusal(HarnessToolGoRun, []byte("{}")); err != nil {
			return err
		}
		if deadline := agent.deadlineSnapshot(agent.harness.clock.Now()); deadline.Revision != 0 && deadline.Phase == "stop" {
			return errors.New("the run reached its deadline")
		}
		if same.planFirst && tool.Tier() != HarnessToolTierRead {
			return errHarnessPlanning
		}
		if name != harnessMailSendName {
			return nil
		}
		draft, ok := tool.(*harnessSendDraft)
		if !ok || isReviewed {
			return errHarnessGoAppReviewed
		}
		if !agent.lease.admitsAction(ctx) {
			return ErrHarnessAgentClosed
		}
		if err := harnessMailCalendarUse(ctx, same, draft.device); err != nil {
			return err
		}
		_, err := draft.owner(ctx, same)
		return err
	}
	for _, name := range GoAppAgentToolNames() {
		if _, ok := agent.ownTool(ctx, name); ok {
			goApp.Tools = append(goApp.Tools, name)
		}
	}
	return goApp, nil
}

// The built-in of this name that the agent could call now: one that it declares, or that one of ur's commands reaches for
// it.
func (self *harnessAgent) ownTool(ctx context.Context, name string) (HarnessTool, bool) {
	if 0 < len(self.spec.Tools) && !slices.Contains(self.spec.Tools, name) {
		return nil, false
	}
	self.stateLock.Lock()
	toolSet := self.toolSet
	self.stateLock.Unlock()
	if toolSet != nil {
		if tool, spec, ok := toolSet.tool(name); ok {
			if tool == nil || spec == nil || !spec.BuiltIn || spec.Name != name || !slices.Contains(spec.Profiles, self.profile) {
				return nil, false
			}
			if offered, dynamic := tool.(HarnessToolAvailable); dynamic && !offered.Available(ctx) {
				return nil, false
			}
			return tool, true
		}
	}
	at := slices.IndexFunc(harnessUrCommands(), func(command harnessUrCommand) bool { return command.tool == name })
	if at < 0 || !self.servesUr() {
		return nil, false
	}
	tool, _, ok := self.urTool(ctx, harnessUrCommands()[at])
	return tool, ok
}
