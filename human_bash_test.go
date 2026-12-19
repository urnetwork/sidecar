//go:build !ios_extension && !sidecar_http

// A synthetic enclave channel. It reads descriptor streams without
// launching a command or opening a local or remote shell.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

// Keeps only the stand-in command and descriptor layout.
type testHumanEnclave struct {
	destination HumanDestination
	requested   string
	executed    string
	descriptors int
	changed     bool
	closed      bool
}

// Accepts one request, with no plaintext.
func (self *testHumanEnclave) Begin(ctx context.Context, request HumanInputRequest, enclave string) (HumanEnclaveSession, error) {
	self.requested = request.Call
	return self, nil
}

// A rotated incarnation in between checks must prevent execution.
func (self *testHumanEnclave) Destination() HumanDestination {
	if self.changed {
		self.destination.IncarnationId = NewId()
	}
	return self.destination
}

// Echo a value to both streams. Neither may reach the caller as written.
func (self *testHumanEnclave) Run(ctx context.Context, command string, descriptors []io.Reader) ([]byte, []byte, int, error) {
	self.executed = command
	self.descriptors = len(descriptors)
	if len(descriptors) != 2 {
		return nil, nil, 1, ErrHumanInputField
	}
	a, err := io.ReadAll(descriptors[0])
	if err != nil {
		return nil, nil, 1, err
	}
	b, err := io.ReadAll(descriptors[1])
	if err != nil || !bytes.Equal(a, b) {
		return nil, nil, 1, ErrHumanInputField
	}
	return a, b, 0, nil
}

// Records the channel close for refusals too.
func (self *testHumanEnclave) Close() { self.closed = true }

// One prompt, two independent reads, no argv leak, refusal away from
// an enclave or across a change of its attested identity.
func TestHumanBash(t *testing.T) {
	host := &testHumanHost{text: "synthetic plum"}
	input := newTestHuman(t, host)
	request := HumanInputRequest{RunId: NewId(), Tool: "bash", Tainted: true, Call: "read < ⟦ask:password:Demo⟧ && read < ⟦ask:password:Demo⟧"}
	defer input.EndRun(request.RunId)
	if _, err := input.bash(t.Context(), nil, "", request); !errors.Is(err, ErrHumanInputEnclave) || host.calls != 0 {
		t.Fatal("local command admitted")
	}
	channel := &testHumanEnclave{destination: HumanDestination{EnclaveId: NewId(), IncarnationId: NewId(), Origin: "demo", Provider: "synthetic", Label: "A1", Egress: "none"}}
	out, err := input.bash(t.Context(), channel, "", request)
	if err != nil {
		t.Fatal(err)
	}
	if channel.executed != "read < /dev/fd/3 && read < /dev/fd/4" || channel.descriptors != 2 || channel.requested != request.Call || !channel.closed || host.calls != 1 || len(host.prompt.Fields) != 1 || !host.prompt.Tainted {
		t.Fatal("incorrect execution boundary")
	}
	for _, text := range []string{out.Stdout, out.Stderr} {
		if strings.Contains(text, host.text) || !strings.Contains(text, "[REDACTED:") {
			t.Fatal("unmasked result")
		}
	}
	channel.executed = ""
	channel.changed = true
	if _, err := input.bash(t.Context(), channel, "", request); !errors.Is(err, ErrHumanInputEnclave) || channel.executed != "" {
		t.Fatal("incarnation changed")
	}
}
