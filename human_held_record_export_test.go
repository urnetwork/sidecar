//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// A call held at the human input dialog, for the tests outside the package.

import "context"

// Asks for one field as a call of owner's that waits at the dialog itself does, on a device its person calls
// dana-laptop. The person types text; an empty one is a caller that leaves with the dialog open. own is a command they
// typed at their terminal, which is of no run.
func HoldHumanInputForTest(ctx context.Context, owner *Sidecar, memberId Id, runId Id, agentId Id, own bool, text string) error {
	asked, leave := context.WithCancel(ctx)
	defer leave()
	host := &testHumanHost{text: text}
	settings := DefaultHumanInputSettings()
	settings.Host, settings.DeviceId, settings.MemberId, settings.Clock = host, owner.Identity().SidecarId, memberId, owner.clock
	settings.DeviceName = func(context.Context) string { return "dana-laptop" }
	settings.Count, settings.Record = owner.countPrivate, owner.recordHeldHumanInput
	if text == "" {
		settings.Host = &testHumanLeavingHost{testHumanHost: host, leave: leave}
	}
	input, err := NewHumanInput(settings)
	if err != nil {
		return err
	}
	defer input.EndRun(runId)
	values, err := input.resolve(asked, HumanInputRequest{RunId: runId, AgentId: agentId, Own: own, Tool: "enclave_exec", Tainted: true,
		Call: "login < stand-in", Destination: HumanDestination{Origin: "https://demo.example:443"}}, []HumanInputField{{Kind: "password", Label: "Registry"}})
	if err == nil {
		values.close()
	}
	return err
}

// Has the run hold value as one the person gave another of its calls.
func (self *HumanInput) EchoForTest(runId Id, value string) error {
	self.stateLock.Lock()
	run, err := self.runWithLock(runId)
	self.stateLock.Unlock()
	if err == nil {
		_, err = run.echoes.Redact([]byte(value))
	}
	return err
}

// Runs command for a call of runId that waits at the dialog itself, in an enclave where it answers the two streams.
func HumanBashForTest(ctx context.Context, input *HumanInput, runId Id, command string, stdout string, stderr string) (string, string, error) {
	enclave := &testHumanEnclaveEnd{testHumanEnclave: &testHumanEnclave{destination: HumanDestination{
		EnclaveId: NewId(), IncarnationId: NewId(), Origin: "demo", Provider: "synthetic", Label: "A1", Egress: "none"}}, stdout: stdout, stderr: stderr}
	result, err := input.bash(ctx, enclave, "", HumanInputRequest{RunId: runId, Tool: "enclave_exec", Tainted: true, Call: command})
	if err != nil {
		return "", "", err
	}
	return result.Stdout, result.Stderr, nil
}
