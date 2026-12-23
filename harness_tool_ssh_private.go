//go:build !ios_extension && !sidecar_http && !js

// The Harness's ssh_exec with a stand-in for a private input (DESIGN-COMPUTE 37.16).

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
)

// A command with a stand-in is one text that the enclave runs under the Harness's default limit (§37.16).
var errSshExecPrivate = errors.New("a command with a stand-in runs on the enclave it names and takes no stdin, cwd, timeout, or_hosts or setup; write what it needs into the command")

// Whether args name a command with a stand-in, which the enclave's private runner alone takes.
func sshExecAsksPerson(args []byte) bool {
	var in SshExecInput
	return json.Unmarshal(args, &in) == nil && strings.ContainsAny(in.Command, humanOpen+humanClose)
}

// Runs a command with stand-ins in the person's own enclave through the runner ur bash uses (§37.16), on no other path.
// The dialog opens on this device, whose Harness makes the call (QD-2000), and its Submit is the call's approval. The
// call is parked until then.
func (self *harnessSshExec) private(ctx context.Context, call *HarnessCall, args []byte) (*HarnessToolResult, error) {
	if call.outcome != nil {
		return nil, ErrHarnessToolUngated
	}
	var in harnessSshCommand
	if !sshControlFields(args, &in, "host", "command", "stdin", "cwd", "timeout", "or_hosts", "setup") || !enclaveLaunchWord(in.Host) {
		return nil, ErrSshCommandRefused
	}
	if in.Stdin != "" || in.Cwd != "" || in.Timeout != nil || len(in.OrHosts) != 0 || in.Setup != "" {
		return nil, errSshExecPrivate
	}
	tools, err := self.harness.enclaveCall(ctx, call)
	if err != nil {
		return nil, &harnessSshHostError{host: in.Host, err: err}
	}
	input := tools.core.humanInputProvider()
	if !input.ready() {
		return nil, ErrHumanInputUnavailable
	}
	call.run.humanInput.Store(input)
	host, ok := tools.core.host.(HumanEnclaveHost)
	if !ok {
		host = &humanEnclaveDevice{core: tools.core, harness: tools}
	}
	out, err := input.bash(ctx, host, in.Host, HumanInputRequest{RunId: call.run.Id(), AgentId: call.agentId, Tool: self.Name(), Call: in.Command, Tainted: true})
	if errors.Is(err, ErrHumanInputEnclave) {
		return nil, &harnessSshHostError{host: in.Host, err: err}
	}
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(&SshExecResult{Stdout: out.Stdout, Stderr: out.Stderr, ExitCode: uint32(out.ExitCode), Truncated: out.Truncated, TimedOut: out.TimedOut})
	if err != nil {
		return nil, err
	}
	return &HarnessToolResult{Text: string(raw), Details: raw, Trust: HarnessToolUntrusted, commandTainted: call.run}, nil
}
