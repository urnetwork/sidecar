//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A reviewed synthetic endpoint in place of the EVS directory. The
// wire, signed exchange, sealed key and receipts remain real.
type testSshControlRoute struct {
	test    *testSshCommand
	t       *testing.T
	revoked atomic.Bool
}

// The synthetic writer can be withdrawn between preview and dispatch.
func (self *testSshControlRoute) current(ctx context.Context) bool {
	return ctx.Err() == nil && !self.revoked.Load()
}

// The in-memory endpoint is the only permitted destination.
func (self *testSshControlRoute) invoke(ctx context.Context, client *sshCommandClient) error {
	_, conn, done := self.test.caller.connect(self.t)
	ctx = client.dial(ctx, self.test.host.device)
	args, err := self.test.caller.local.openAttachChannel(ctx, conn, self.test.host.device, Id{}, self.test.caller.sign, client.origin, false, self.test.host, self.test.world.verifier)
	if args != nil {
		return ErrSshCommandRefused
	}
	return errors.Join(sshEnclaveRefusal("enclave:harbor-bench", err), <-done)
}

// A fresh synthetic root review bound to one control.
func newTestSshControl(t *testing.T) (*HarnessRemoteControl, *testSshControlRoute, *HarnessRemoteParams) {
	route := &testSshControlRoute{test: newTestSshCommand(t), t: t}
	core := &Sidecar{settings: DefaultSidecarSettings()}
	control := core.NewHarnessRemoteControl(t.Context())
	t.Cleanup(control.Close)
	client := route.test.client("shell")
	client.op.user = "root"
	reference := NewId().String()
	control.terminals = &sshPersonTerminals{control: control, sessions: map[string]*sshPersonSession{},
		pending: &sshPersonReview{review: SshReview{Reference: reference}, route: route, op: client.op, expires: clockOrReal(core.clock).Now().Add(time.Minute)}}
	raw, _ := json.Marshal(HarnessRemoteKeyConfirmation{Reference: reference, Confirmed: true})
	return control, route, &HarnessRemoteParams{Operation: "ssh_open", Body: raw}
}

// What the daemon's own method answers the terminal whose review control holds.
func testSshControlDaemon(t *testing.T, control *HarnessRemoteControl, params *HarnessRemoteParams) (any, error) {
	t.Helper()
	networkId, done := NewId(), make(chan struct{})
	control.core.networkId = &networkId
	remote := newHarnessDaemonRemote(func(context.Context, *DaemonCall) bool { return true }, nil, nil)
	asked := *params
	asked.Network = "example"
	data, err := json.Marshal(&asked)
	if err != nil {
		t.Fatal(err)
	}
	call := &DaemonCall{Sidecar: control.core, Network: asked.Network, NetworkId: networkId, SessionDone: done, Confirmed: true,
		Hello: &DaemonHello{PeerPid: 12}, Params: data}
	remote.controls[harnessDaemonRemoteOwner{done: call.SessionDone, network: networkId, core: call.Sidecar, peer: 12}] = control
	return remote.method().Handler(t.Context(), call)
}

// A second control, changed selection, impersonated user, expired
// review and a replay all fail before the lone recipient is invoked.
func TestSshControlRequiresCurrentConfirmation(t *testing.T) {
	for _, mode := range []string{"decline", "different", "unknown", "expired", "stale", "alias", "duplicate", "replaced", "closed"} {
		control, route, open := newTestSshControl(t)
		pending := control.terminals.pending
		bad := *open
		switch mode {
		case "decline":
			bad.Body, _ = json.Marshal(HarnessRemoteKeyConfirmation{Reference: pending.review.Reference})
		case "different":
			bad.Body, _ = json.Marshal(HarnessRemoteKeyConfirmation{Reference: NewId().String(), Confirmed: true})
		case "unknown":
			bad.Body = json.RawMessage(`{"reference":"bad","confirmed":true,"user":"root"}`)
		case "expired":
			pending.expires = time.Time{}
		case "stale":
			route.revoked.Store(true)
		case "alias":
			bad.Body = json.RawMessage(`{"reference":"bad","Confirmed":true}`)
		case "duplicate":
			bad.Body = json.RawMessage(`{"reference":"bad","confirmed":false,"confirmed":true}`)
		case "replaced":
			control.terminalOwner = func(context.Context) bool { return false }
		case "closed":
			control.Close()
		}
		for _, request := range []*HarnessRemoteParams{&bad, open} {
			if reply, err := control.Call(t.Context(), request); err == nil || reply != nil || route.test.backend.calls != 0 {
				t.Fatal(mode, "released a command")
			}
		}
	}
}

// The person who confirmed reads which enclave was refused and which
// proof it failed (DESIGN-COMPUTE 12.6), and nothing of another failure.
func TestSshControlNamesTheFailedProof(t *testing.T) {
	for _, c := range []struct {
		name  string
		spoil func(devices *testSshDevices)
		want  string
	}{
		{name: "another host key", want: "enclave SSH command refused: enclave harbor-bench: its host key is not the one registered for it",
			spoil: func(devices *testSshDevices) { devices.server.local.signer = devices.local.signer }},
		{name: "no evidence", want: "enclave SSH command refused: enclave harbor-bench: it gave no valid evidence for this session",
			spoil: func(devices *testSshDevices) {
				devices.server.quote = func(context.Context, []byte, []byte) (*protocol.EnclaveEvidenceAnswer, error) {
					return nil, ErrEnclaveGuestQuote
				}
			}},
		{name: "no server", want: ErrHarnessRpcRefused.Error(), spoil: func(devices *testSshDevices) { devices.server.commands = nil }},
	} {
		control, route, open := newTestSshControl(t)
		c.spoil(route.test.caller)
		reply, err := control.Call(t.Context(), open)
		if err == nil || reply != nil || !errors.Is(err, ErrSshCommandRefused) || route.test.backend.calls != 0 {
			t.Fatalf("%s: opened %+v, %v", c.name, reply, err)
		}
		// what the daemon answers ur, which another daemon's control of the same review asks
		control, route, open = newTestSshControl(t)
		c.spoil(route.test.caller)
		if said, err := testSshControlDaemon(t, control, open); err == nil || said != nil || err.Error() != c.want {
			t.Errorf("%s reads as %v, want %q", c.name, err, c.want)
		}
	}
}

// With the correct review, only the originating control can read or
// write this terminal. The command and opening can never be repeated.
func TestSshControlBoundShell(t *testing.T) {
	control, route, open := newTestSshControl(t)
	other := control.core.NewHarnessRemoteControl(t.Context())
	defer other.Close()
	if _, err := other.Call(t.Context(), open); err == nil {
		t.Fatal("cross-control decision")
	}
	route.test.backend.check = func(op *sshOperation, streams *sshCommandStreams) error {
		if op.user != "root" || op.operation != "shell" || op.shell != (sshShellSize{Cols: 92, Rows: 24}) {
			return ErrSshCommandRefused
		}
		var b [2]byte
		if _, err := io.ReadFull(streams.input, b[:]); err != nil || string(b[:]) != "ok" {
			return ErrSshCommandRefused
		}
		if size := <-streams.sizes; size != (sshShellSize{Cols: 87, Rows: 26}) {
			return ErrSshCommandRefused
		}
		_, err := streams.output.Write([]byte("confirmed"))
		return err
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	result, err := control.Call(ctx, open)
	if err != nil || result.View == "" {
		t.Fatal("terminal admission", err)
	}
	if _, err := control.Call(ctx, open); err == nil {
		t.Fatal("replayed decision")
	}
	read := &HarnessRemoteParams{View: result.View, Operation: "ssh_read"}
	if _, err := other.Call(ctx, read); err == nil {
		t.Fatal("cross-control read")
	}
	for _, op := range []*HarnessRemoteParams{
		{Operation: "ssh_write", View: result.View, Body: json.RawMessage(`{"data":"b2s="}`)},
		{Operation: "ssh_resize", View: result.View, Body: json.RawMessage(`{"rows":26,"cols":87}`)},
	} {
		if _, err := control.Call(ctx, op); err != nil {
			t.Fatal(err)
		}
	}
	var data []byte
	for {
		event, err := control.Call(ctx, read)
		if err != nil {
			t.Fatal(err)
		}
		if event.SshEvent == nil {
			runtime.Gosched()
			continue
		}
		data = append(data, event.SshEvent.Data...)
		if code := event.SshEvent.Exit; code != nil {
			if *code != 7 || string(data) != "confirmed" || route.test.backend.calls != 1 || len(route.test.caller.receipts) != 2 {
				t.Fatal("corrupt terminal result")
			}
			break
		}
	}
	if _, err := control.Call(ctx, read); err == nil {
		t.Fatal("terminal replay")
	}
}

// Controls are a closed vocabulary. No Worker, origin, authority or
// caller-selected command fields can pass as a terminal confirmation.
func TestSshControlFieldsAndOverflow(t *testing.T) {
	var holder struct {
		User string `json:"user"`
	}
	for _, raw := range []string{`{"USER":"root"}`, `{"user":null}`, `{"user":"agent","user":"root"}`, `{"user":"root","origin":"person"}`, `{"user":"agent"} {}`} {
		if sshControlFields([]byte(raw), &holder, "user") {
			t.Fatal("malformed terminal request")
		}
	}
	control, _, _ := newTestSshControl(t)
	control.settings.DaemonViewEventCount = 1
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	session := &sshPersonSession{owner: control.terminals, ctx: ctx, cancel: cancel}
	if session.output(false, []byte("one")) != nil || session.output(false, []byte("two")) == nil {
		t.Fatal("lost output boundary")
	}
	session.close()
	if len(session.queue) != 0 || session.output(false, []byte("late")) == nil {
		t.Fatal("retained closed stream")
	}
}
