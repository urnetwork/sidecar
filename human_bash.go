//go:build !ios_extension && !sidecar_http

// ur bash, enclave_exec and the Harness share an enclave-only execution
// boundary (§37.16). No shell or process on the calling device is used.
// A host must provide its own verified incarnation and isolated executor.
// The ordinary agents' container cannot serve as that executor.
package sidecar

import (
	"bytes"
	"context"
	"io"
	"slices"
	"strconv"
	"strings"
)

// The control method shared by the native CLI and paired SDK.
const HumanBashMethod = "human.bash"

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
		return nil, ErrHumanInputUnavailable
	}
	session, err := host.Begin(ctx, request, enclave)
	if err != nil || session == nil {
		return nil, ErrHumanInputEnclave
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
	if ctx.Err() != nil || session.Destination() != destination {
		return nil, ErrHumanInputEnclave
	}
	command, descriptors := humanCommand(request.Call, found, values)
	stdout, stderr, code, err := session.Run(ctx, command, descriptors)
	defer clear(stdout)
	defer clear(stderr)
	if err != nil {
		return nil, ErrHumanInputEnclave
	}
	return &HumanBashResult{Stdout: string(values.mask(stdout)), Stderr: string(values.mask(stderr)), ExitCode: code}, nil
}

// An attached tool's run is always treated as tainted. A standalone
// invocation gets a fresh identity and retains nothing after it returns.
func (self *Sidecar) HumanBash(ctx context.Context, params *HumanBashParams, runId Id, agentId Id) (*HumanBashResult, error) {
	if self == nil || params == nil {
		return nil, ErrHumanInputEnclave
	}
	host, ok := self.host.(HumanEnclaveHost)
	if !ok {
		return nil, ErrHumanInputEnclave
	}
	input := self.humanInputProvider()
	tool := "enclave_exec"
	if runId == (Id{}) {
		runId = NewId()
		tool = "ur bash"
		defer input.EndRun(runId)
	}
	return input.bash(ctx, host, params.Enclave, HumanInputRequest{RunId: runId, AgentId: agentId, Tool: tool, Call: params.Command, Tainted: true})
}
