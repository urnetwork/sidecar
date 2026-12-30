//go:build !ios_extension && !sidecar_http

// ur bash, enclave_exec and the Harness share an enclave-only execution
// boundary (§37.16). No shell or process on the calling device is used.
// A host must provide its own verified incarnation and isolated executor.
// The ordinary agents' container cannot serve as that executor.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
)

// The control method shared by the native CLI and paired SDK.
const HumanBashMethod = "human.bash"

// The tool a dialog names for a command of no run, as one the person typed at their own terminal is.
const HumanBashOwnTool = "ur bash"

// A command with no stand-in, sent from another surface than the person's
// own terminal, which shows them nothing to approve.
var ErrHumanBashConfirm = errors.New("this command asks for nothing in ur's dialog, so confirm it in a terminal on that device: run it there with ur bash --enclave")

// The enclave started the command and its result never came whole, so it may
// have done all of its work. Whoever reads this must not take it for a
// command that never ran and send it again unlooked.
var ErrHumanBashLost error = &humanEnclaveRefusal{reason: "the command started in your enclave, but ur has no result of it; check what it did before you run it again"}

// What was shown to the person no longer stands. Nothing was sent.
var errHumanEnclaveMoved = &humanEnclaveRefusal{reason: "your enclave or your network changed while ur checked it; try again"}

// The daemon command contains just the user's choice of enclave and the
// command with the stand-ins intact. It never takes input from stdin.
type HumanBashParams struct {
	Network string `json:"network,omitempty"`
	Enclave string `json:"enclave,omitempty"`
	Command string `json:"command"`
}

// A redacted result, safe for the tool and the recorder.
type HumanBashResult struct {
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	ExitCode int    `json:"exit_code"`
	// A stream passed the most ur keeps, so its end is missing.
	Truncated bool `json:"truncated,omitempty"`
	// The command was stopped at its time limit, with everything it started.
	TimedOut bool `json:"timed_out,omitempty"`
}

// The redacted result, or that the person must confirm a command that asks them nothing in ur's own dialog. The
// confirmation is on their controlling terminal, as ur ssh's is, and it approves that one command.
type DaemonHumanBashReply struct {
	NeedsTerminal bool `json:"needs_terminal,omitempty"`
	HumanBashResult
}

// After checking the owner's attestation and the current ReaderKey,
// Begin authorizes and records the exact command and applies the run's
// taint before returning the isolated, incarnation-bound channel. A nil
// host is the normal refusal on devices without an attested runner.
type HumanEnclaveHost interface {
	Begin(ctx context.Context, request HumanInputRequest, enclave string) (HumanEnclaveSession, error)
}

// The daemon in a verified enclave supplies this channel. Run maps the
// streams starting at fd 3 inside the isolated process namespace of its
// sandbox user. It must consume and release them before returning, with
// no copies in argv, environment, files, logs or the agents' namespace.
type HumanEnclaveSession interface {
	Destination() HumanDestination
	Run(ctx context.Context, command string, descriptors []io.Reader) (stdout []byte, stderr []byte, exitCode int, err error)
	Close()
}

// A session that says how its command ended: whether a stream lost its
// end, where half a value may stand, and whether the limit stopped it.
type HumanEnclaveOutcome interface {
	Outcome() (truncated bool, timedOut bool)
}

// A reason the caller may read: fixed words of ur's own, with no value,
// name or remote text in them. It is an ErrHumanInputEnclave.
type humanEnclaveRefusal struct {
	reason string
}

// The fixed words.
func (self *humanEnclaveRefusal) Error() string {
	return self.reason
}

// Every such reason is a refusal to run away from the person's enclave.
func (self *humanEnclaveRefusal) Is(target error) bool {
	return target == ErrHumanInputEnclave
}

// Passes on ur's own reasons and the provider disclosure still owed. Any
// other failure reads as the ordinary refusal, whatever its cause said.
func humanEnclaveReason(err error) error {
	var refusal *humanEnclaveRefusal
	if errors.As(err, &refusal) {
		return refusal
	}
	var disclosure *DisclosureRequiredError
	if errors.As(err, &disclosure) {
		return disclosure
	}
	return ErrHumanInputEnclave
}

// The device's own way to the person's enclaves, for a core whose host
// brings none of its own. Nil on a build that dials no enclave.
var humanEnclaveDeviceHost func(core *Sidecar, person bool) HumanEnclaveHost

// Inside a trusted execution boundary, expand each occurrence to its
// own descriptor. Repeated occurrences read independently.
func humanCommand(command string, found []humanStandIn, values *humanValues) (string, []io.Reader) {
	var out strings.Builder
	var descriptors []io.Reader
	at := 0
	for i, stand := range found {
		out.WriteString(command[at:stand.start])
		out.WriteString("/dev/fd/")
		out.WriteString(strconv.Itoa(humanFirstDescriptor + i))
		descriptors = append(descriptors, bytes.NewReader(values.byField[stand.field]))
		at = stand.end
	}
	out.WriteString(command[at:])
	return out.String(), descriptors
}

// Resolves only after the destination is known. The renderer receives
// the stand-ins, the sandbox receives descriptor paths, and the caller
// receives the output only after the run's echo filter.
func (self *HumanInput) bash(ctx context.Context, host HumanEnclaveHost, enclave string, request HumanInputRequest) (*HumanBashResult, error) {
	found, err := humanStandIns(request.Call)
	if err != nil || strings.TrimSpace(request.Call) == "" || strings.ContainsRune(request.Call, 0) || strings.ContainsAny(enclave, humanOpen+humanClose) {
		return nil, ErrHumanInputField
	}
	if host == nil || request.RunId == (Id{}) {
		return nil, ErrHumanInputEnclave
	}
	if len(found) > 0 && self == nil {
		return nil, ErrHumanInputNotHere
	}
	session, err := host.Begin(ctx, request, enclave)
	if err != nil || session == nil {
		return nil, humanEnclaveReason(err)
	}
	defer session.Close()
	destination := session.Destination()
	if destination.EnclaveId == (Id{}) || destination.IncarnationId == (Id{}) || destination.Provider == "" || destination.Egress == "" || destination.Origin == "" || destination.Label == "" {
		return nil, ErrHumanInputEnclave
	}
	request.Destination = destination
	values := self.echoesForRun(request.RunId)
	if len(found) > 0 {
		fields := []HumanInputField{}
		for _, stand := range found {
			if !slices.Contains(fields, stand.field) {
				fields = append(fields, stand.field)
			}
		}
		values, err = self.resolve(ctx, request, fields)
		if err != nil {
			return nil, err
		}
		defer values.close()
	}
	native, isNative := HarnessCallFromContext(ctx)
	if isNative {
		// the result is looked at once more before the model has it (§37.22)
		native.givenPrivate(values)
	}
	if ctx.Err() != nil || session.Destination() != destination {
		return nil, errHumanEnclaveMoved
	}
	command, descriptors := humanCommand(request.Call, found, values)
	stdout, stderr, code, err := session.Run(ctx, command, descriptors)
	defer clear(stdout)
	defer clear(stderr)
	if err != nil {
		return nil, humanEnclaveReason(err)
	}
	result := &HumanBashResult{ExitCode: code}
	if outcome, ok := session.(HumanEnclaveOutcome); ok {
		result.Truncated, result.TimedOut = outcome.Outcome()
	}
	stdout, stderr = values.mask(stdout), values.mask(stderr)
	if result.Truncated || result.TimedOut {
		// either end can fall inside a value
		stdout, stderr = values.uncut(stdout), values.uncut(stderr)
	}
	result.Stdout, result.Stderr = string(stdout), string(stderr)
	if !isNative {
		out, errOut := &HarnessToolResult{Text: result.Stdout}, &HarnessToolResult{Text: result.Stderr}
		self.withoutPrivate(ctx, &request, values, nil, out, errOut)
		result.Stdout, result.Stderr = out.Text, errOut.Text
	}
	return result, nil
}

// An attached tool's run is always treated as tainted. A standalone
// invocation gets a fresh identity and retains nothing after it returns.
func (self *Sidecar) HumanBash(ctx context.Context, params *HumanBashParams, runId Id, agentId Id) (*HumanBashResult, error) {
	if self == nil || params == nil {
		return nil, ErrHumanInputEnclave
	}
	host, ok := self.host.(HumanEnclaveHost)
	if !ok && humanEnclaveDeviceHost != nil {
		host = humanEnclaveDeviceHost(self, runId == (Id{}))
	}
	if host == nil {
		return nil, ErrHumanInputEnclave
	}
	input := self.humanInputProvider()
	tool, own := "enclave_exec", false
	if runId == (Id{}) {
		runId = NewId()
		tool, own = HumanBashOwnTool, true
		defer input.EndRun(runId)
	}
	request := HumanInputRequest{RunId: runId, AgentId: agentId, Tool: tool, Call: params.Command, Tainted: true, Own: own}
	if found, err := humanStandIns(params.Command); err == nil && len(found) != 0 && agentId != (Id{}) {
		request.AgentName = self.humanAgentName(ctx, runId, agentId)
	}
	return input.bash(ctx, host, params.Enclave, request)
}

// Who the dialog says is asking in an attached harness's run: the agent by
// its registered name, else the harness its run is of.
func (self *Sidecar) humanAgentName(ctx context.Context, runId Id, agentId Id) string {
	if identity := self.Identity(); identity != nil {
		if name := self.fileAgentName(ctx, identity.SidecarId, agentId); name != "" {
			return name
		}
	}
	runs, err := self.Runs()
	if err != nil {
		return ""
	}
	file, err := runs.Get(runId)
	if err != nil || file == nil {
		return ""
	}
	return file.Harness
}
