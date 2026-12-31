//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

// Installs sidecartest's stand-in for Claude Code and Codex for the root's internal tests, which import no sidecartest.

import (
	"context"
	"io"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/importharness"
)

// Gives sidecar's own tests the stand-in program of a package that imports sidecar, which they cannot.
func init() {
	sidecar.NewHarnessDrivenProgramForTest = func(args *sidecar.HarnessDrivenProgramArgsForTest) sidecar.HarnessDrivenProgramForTest {
		program := &importharness.Program{Name: args.Name, Own: args.Own}
		for _, command := range args.Commands {
			program.Commands = append(program.Commands, (*importharness.Command)(command))
		}
		if args.Script != nil {
			program.Script = func(message string) []*importharness.Step { return harnessDrivenStandInSteps(args.Script(message)) }
		}
		return &harnessDrivenStandIn{program: program}
	}
}

// A stand-in for the root's internal tests.
type harnessDrivenStandIn struct {
	program *importharness.Program
}

// See sidecar.HarnessDrivenProgramForTest.
func (self *harnessDrivenStandIn) Name() string {
	return self.program.Name
}

// See sidecar.HarnessDrivenProgramForTest.
func (self *harnessDrivenStandIn) Run(ctx context.Context, argv []string, stdin io.Reader, stdout io.Writer) int {
	return self.program.Run(ctx, argv, stdin, stdout)
}

// See sidecar.HarnessDrivenProgramForTest.
func (self *harnessDrivenStandIn) SetMode(mode string) {
	self.program.Mode = mode
}

// See sidecar.HarnessDrivenProgramForTest.
func (self *harnessDrivenStandIn) SetDeaf() {
	self.program.Deaf = true
}

// See sidecar.HarnessDrivenProgramForTest.
func (self *harnessDrivenStandIn) Messages() []string {
	return self.program.Messages()
}

// See sidecar.HarnessDrivenProgramForTest.
func (self *harnessDrivenStandIn) Decisions() []*sidecar.HarnessDrivenDecisionForTest {
	decisions := []*sidecar.HarnessDrivenDecisionForTest{}
	for _, decision := range self.program.Decisions() {
		decisions = append(decisions, (*sidecar.HarnessDrivenDecisionForTest)(decision))
	}
	return decisions
}

// See sidecar.HarnessDrivenProgramForTest.
func (self *harnessDrivenStandIn) Stops() int {
	return self.program.Stops()
}

// The script's steps in the stand-in's own types.
func harnessDrivenStandInSteps(steps []*sidecar.HarnessDrivenStepForTest) []*importharness.Step {
	out := make([]*importharness.Step, 0, len(steps))
	for _, step := range steps {
		made := &importharness.Step{Think: step.Think, Say: step.Say, Wait: step.Wait, Fail: step.Fail, Exit: step.Exit, Refuse: step.Refuse}
		for _, call := range step.Calls {
			made.Calls = append(made.Calls, (*importharness.Call)(call))
		}
		for _, ask := range step.Ask {
			question := &importharness.Question{Question: ask.Question, Header: ask.Header, Multi: ask.Multi, Secret: ask.Secret}
			for _, option := range ask.Options {
				question.Options = append(question.Options, (*importharness.Option)(option))
			}
			made.Ask = append(made.Ask, question)
		}
		out = append(out, made)
	}
	return out
}
