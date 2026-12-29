//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What the driven harness's tests use of sidecartest's stand-in, as the root names it.

import (
	"context"
	"encoding/json"
	"io"
)

// What the driven harness's tests use of sidecartest/importharness's Program, the stand-in for Claude Code or Codex.
// harness_driven_importharness_test.go installs it from the external test package, since the root and its internal
// tests import no sidecartest (§4.4, DESIGN-COMPUTE §3.3).
type HarnessDrivenProgramForTest interface {
	Name() string
	// Serves one start until its input ends or ctx does, and answers its exit status.
	Run(ctx context.Context, argv []string, stdin io.Reader, stdout io.Writer) int
	// What Claude Code says its permission mode is.
	SetMode(mode string)
	// From its next start it reads no request to stop.
	SetDeaf()
	// The messages it got, in order.
	Messages() []string
	// How its prompts were answered, in the order the answers came.
	Decisions() []*HarnessDrivenDecisionForTest
	// How often it was asked to stop.
	Stops() int
}

// What a stand-in is made of.
type HarnessDrivenProgramArgsForTest struct {
	// HarnessDrivenClaude or HarnessDrivenCodex.
	Name     string
	Commands []*HarnessDrivenPackCommandForTest
	// What the model does with a message, one step for each of its responses.
	Script func(message string) []*HarnessDrivenStepForTest
	// Codex alone: after its first message's turn it starts one of its own, which works until it is stopped.
	Own bool
}

// One command of the pack's, as the program lists it.
type HarnessDrivenPackCommandForTest struct {
	Name  string
	About string
	// Where Codex has its skill file. Empty is a path made from Name.
	Path string
	// The program's own, which is no command of the pack's.
	Builtin bool
}

// One response of the model's, and what comes of it.
type HarnessDrivenStepForTest struct {
	Think string
	Say   string
	// Its calls, all in one response.
	Calls []*HarnessDrivenCallForTest
	// Questions of its own to the person.
	Ask []*HarnessDrivenQuestionForTest
	// Goes on until it is stopped.
	Wait bool
	// Ends the turn as failed, for this reason.
	Fail string
	// Ends the program here, with this exit status less one.
	Exit int
	// Codex alone, as a message's first step: it starts no turn on the message, for this reason.
	Refuse string
}

// One call of a tool.
type HarnessDrivenCallForTest struct {
	Tool  string
	Input json.RawMessage
	// Whether the person must allow it first, and whether Codex asks once more, to run it outside its sandbox.
	Permission bool
	Retry      bool
	// What it answers once allowed.
	Output string
	Failed bool
}

// One question.
type HarnessDrivenQuestionForTest struct {
	Question string
	Header   string
	Multi    bool
	Secret   bool
	Options  []*HarnessDrivenOptionForTest
}

// One choice of a question.
type HarnessDrivenOptionForTest struct {
	Label       string
	Description string
}

// The answer one prompt got.
type HarnessDrivenDecisionForTest struct {
	// The tool it was about, "question" for the program's own.
	Tool    string
	Allowed bool
	// Why not, where Claude Code was told.
	Why string
	// Each question's answer, by its words.
	Answers map[string]string
}

// Makes a stand-in; harness_driven_importharness_test.go sets it.
var NewHarnessDrivenProgramForTest func(args *HarnessDrivenProgramArgsForTest) HarnessDrivenProgramForTest
