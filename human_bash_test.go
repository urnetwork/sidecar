//go:build !ios_extension && !sidecar_http && !js

// A synthetic enclave channel. It reads descriptor streams without
// launching a command or opening a local or remote shell.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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
	if _, err := input.bash(t.Context(), channel, "", request); err != error(errHumanEnclaveMoved) || channel.executed != "" {
		t.Fatalf("the incarnation changed after the person answered: %v", err)
	}
}

// A session that ends as a test says: refused before or after the dialog, or with its output cut or stopped.
type testHumanEnclaveEnd struct {
	*testHumanEnclave
	beginErr  error
	runErr    error
	stdout    string
	stderr    string
	truncated bool
	timedOut  bool
}

// The session itself, or the refusal the test set.
func (self *testHumanEnclaveEnd) Begin(ctx context.Context, request HumanInputRequest, enclave string) (HumanEnclaveSession, error) {
	return self, self.beginErr
}

// The output and the error the test set, at a timeout's exit code.
func (self *testHumanEnclaveEnd) Run(ctx context.Context, command string, descriptors []io.Reader) ([]byte, []byte, int, error) {
	return []byte(self.stdout), []byte(self.stderr), 124, self.runErr
}

// Whether the output was cut, and whether the time ran out.
func (self *testHumanEnclaveEnd) Outcome() (bool, bool) { return self.truncated, self.timedOut }

// A reason of ur's own reaches the caller, and any other cause reads as the
// ordinary refusal, so no remote or internal text does.
func TestHumanBashReasons(t *testing.T) {
	host := &testHumanHost{text: "synthetic plum"}
	input := newTestHuman(t, host)
	request := HumanInputRequest{RunId: NewId(), Tool: "bash", Tainted: true, Call: "read < ⟦ask:password:Demo⟧"}
	defer input.EndRun(request.RunId)
	channel := &testHumanEnclave{destination: HumanDestination{EnclaveId: NewId(), IncarnationId: NewId(), Origin: "demo", Provider: "synthetic", Label: "A1", Egress: "none"}}
	owed := &DisclosureRequiredError{Id: "enclave:synthetic"}
	for _, test := range []struct {
		err  error
		want string
	}{
		{err: errHumanEnclaveSeveral, want: errHumanEnclaveSeveral.Error()},
		{err: fmt.Errorf("inner: %w", errHumanEnclaveAway), want: errHumanEnclaveAway.Error()},
		{err: owed, want: owed.Error()},
		{err: errors.New("remote text"), want: ErrHumanInputEnclave.Error()},
	} {
		if _, err := input.bash(t.Context(), &testHumanEnclaveEnd{testHumanEnclave: channel, beginErr: test.err}, "", request); err == nil || err.Error() != test.want || host.calls != 0 {
			t.Fatalf("before the dialog: %v, %d dialogs", err, host.calls)
		}
	}
	if !errors.Is(errHumanEnclaveSeveral, ErrHumanInputEnclave) {
		t.Fatal("a reason is no refusal to run elsewhere")
	}
	if _, err := input.bash(t.Context(), &testHumanEnclaveEnd{testHumanEnclave: channel, runErr: errors.New("remote text")}, "", request); err == nil || err.Error() != ErrHumanInputEnclave.Error() {
		t.Fatal(err)
	}
	// a command that started is never told as one that did not run
	if _, err := input.bash(t.Context(), &testHumanEnclaveEnd{testHumanEnclave: channel, runErr: ErrHumanBashLost}, "", request); err != ErrHumanBashLost {
		t.Fatal(err)
	}
}

// Output cut at ur's limit, or by the command's, can end in half a value, which no filter knows.
// The cut's end goes, whatever form the value stood in.
func TestHumanBashCutOutput(t *testing.T) {
	host := &testHumanHost{text: "synthetic plum with a long tail"}
	input := newTestHuman(t, host)
	request := HumanInputRequest{RunId: NewId(), Tool: "bash", Tainted: true, Call: "read < ⟦ask:password:Demo⟧"}
	defer input.EndRun(request.RunId)
	channel := &testHumanEnclave{destination: HumanDestination{EnclaveId: NewId(), IncarnationId: NewId(), Origin: "demo", Provider: "synthetic", Label: "A1", Egress: "none"}}
	lines := strings.Repeat("ordinary line\n", 100)
	half := host.text[:len(host.text)-1]
	end := &testHumanEnclaveEnd{testHumanEnclave: channel, stdout: lines + half}
	out, err := input.bash(t.Context(), end, "", request)
	if err != nil || out.Stdout != lines+half || out.Truncated || out.TimedOut {
		t.Fatalf("whole output changed: %+v, %v", out, err)
	}
	for _, cut := range []struct{ truncated, timedOut bool }{{truncated: true}, {timedOut: true}, {truncated: true, timedOut: true}} {
		end.truncated, end.timedOut = cut.truncated, cut.timedOut
		out, err = input.bash(t.Context(), end, "", request)
		if err != nil {
			t.Fatal(err)
		}
		if out.Truncated != cut.truncated || out.TimedOut != cut.timedOut || out.ExitCode != 124 || strings.Contains(out.Stdout, "synthetic") ||
			!strings.HasPrefix(lines, out.Stdout) || len(out.Stdout) != len(lines)+len(half)-scrubEncodedByteCount*len(host.text) {
			t.Fatalf("a cut value was shown: %+v", out)
		}
	}
	// nor does a whole value that the part which goes would halve
	end.stdout = lines + host.text + strings.Repeat("z", scrubEncodedByteCount*len(host.text)-10)
	if out, err = input.bash(t.Context(), end, "", request); err != nil || strings.Contains(out.Stdout, "synthetic") || !strings.HasPrefix(out.Stdout, lines) {
		t.Fatalf("a value before the cut was shown: %+v, %v", out, err)
	}
}
