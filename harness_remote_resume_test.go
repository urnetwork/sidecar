//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A view of a remote run that goes on after its host was away (harness_remote_resume.go).

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A clock on which the evidence timeout of the dials under way passes once a test says so.
type testHarnessDialClock struct {
	Clock
	timeout   time.Duration
	stateLock sync.Mutex
	pending   map[*func()]bool
}

// Keeps an evidence timeout for expire, and any other is the clock's.
func (self *testHarnessDialClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	if timeout != self.timeout {
		return self.Clock.AfterFunc(timeout, function)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.pending == nil {
		self.pending = map[*func()]bool{}
	}
	self.pending[&function] = true
	return func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		held := self.pending[&function]
		delete(self.pending, &function)
		return held
	}
}

// Has the evidence timeout of every dial under way pass.
func (self *testHarnessDialClock) expire() {
	self.stateLock.Lock()
	pending := self.pending
	self.pending = nil
	self.stateLock.Unlock()
	for function := range pending {
		(*function)()
	}
}

// OPEN-9. A view attached to a run on another host reads that run's files over a session of its own. Where the host goes
// away and comes back, the view gets both links back, and nothing is dialed again once the right to the host ended.
func TestHarnessRemoteControlResumesItsSession(t *testing.T) {
	core, devices, name, count, _ := testHarnessRemoteControl(t)
	clock := &testHarnessDialClock{Clock: clockOrReal(core.clock), timeout: core.settings.Ssh.EvidenceTimeout}
	core.clock = clock
	host := newHarnessTestWorld(t, nil, nil, &HarnessArgs{OpenRuns: testHarnessOpenRuns(t)})
	devices.server.target = host.harness
	host.router.script(harnessTextCall("Standing by."))
	control := core.NewHarnessRemoteControl(t.Context())
	defer control.Close()
	call := func(operation, view string, body any) (*HarnessRemoteReply, error) {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return control.Call(t.Context(), &HarnessRemoteParams{Operation: operation, Harness: name, View: view, Body: data})
	}
	managed, err := call("manage", "", struct{}{})
	if err != nil {
		t.Fatal(err)
	}
	launched, err := call("launch", managed.View, &HarnessRemoteLaunch{Name: "stand-by", Model: harnessTestModel, Instructions: "You work for Dana."})
	if err != nil {
		t.Fatal(err)
	}
	agentId, _ := ParseId(launched.Agent)
	agent, ok := host.harness.agentOf(agentId)
	if !ok {
		t.Fatal("the launched agent is not on its host")
	}
	if err := errors.Join(agent.Prompt(t.Context(), "Stand by.", nil), agent.WaitForIdle(t.Context())); err != nil {
		t.Fatal(err)
	}
	attached, err := call("attach", "", map[string]string{"session": agent.Run().Id().String()})
	if err != nil {
		t.Fatal(err)
	}
	viewId, _ := ParseId(attached.View)
	view := control.views[viewId]
	files := func(when string, standing bool) {
		t.Helper()
		if _, err := core.fileSession(name); (err == nil) != standing {
			t.Fatalf("%s, the run's files are reached %t: %v", when, err == nil, err)
		}
	}
	events := func(when string, reconnecting bool, dials int32) {
		t.Helper()
		reply, err := call("events", attached.View, struct{}{})
		if err != nil || reply.Reconnecting != reconnecting || count.Load() != dials {
			t.Fatalf("%s, the view reads %+v, %v after %d dials, want %d", when, reply, err, count.Load(), dials)
		}
	}
	files("once attached", true)
	events("once attached", false, 2)

	// the view's own link is lost, which its next use finds
	lose := func() {
		t.Helper()
		held := view.heldSession()
		held.codec.link.Close()
		if row, err := held.SessionAgent(t.Context()); err == nil {
			t.Fatalf("a lost link answered %+v", row)
		}
	}
	held := view.heldSession()
	lose()
	files("with its own link lost", false)
	events("with its own link lost", false, 3)
	files("dialed again", true)
	if view.heldSession() == held {
		t.Fatal("the view kept its lost session")
	}

	// the host goes away with the shared link, and nobody has used the view's own meanwhile
	view.link.host.stateLock.Lock()
	shared := view.link.host.link
	view.link.host.stateLock.Unlock()
	shared.Close()
	events("with its host away", true, 3)
	files("with its host away", false)
	if again, err := call("manage", managed.View, struct{}{}); err != nil || len(again.Agents) != 1 || count.Load() != 4 {
		t.Fatalf("the host that is back lists %+v, %v after %d dials", again, err, count.Load())
	}
	events("with its host back", false, 5)
	files("with its host back", true)

	// She opens the agent again while the view has not found its lost links yet, and has it as before.
	again := func(when string, dials int32) {
		t.Helper()
		reply, err := call("attach", attached.View, map[string]string{"session": agent.Run().Id().String()})
		if err != nil || reply.View != attached.View || reply.Agent != attached.Agent || count.Load() != dials {
			t.Fatalf("%s, opened again: %+v, %v after %d dials, want %d", when, reply, err, count.Load(), dials)
		}
	}
	again("with its links up", 5)
	view.heldSession().codec.link.Close()
	again("with its own link lost", 6)
	end := func() {
		view.link.host.stateLock.Lock()
		defer view.link.host.stateLock.Unlock()
		view.link.host.link.Close()
		view.heldSession().Close()
	}
	end()
	again("with both links lost", 8)
	end()
	if _, err := call("watch", attached.View, struct{}{}); err != nil || count.Load() != 10 {
		t.Fatalf("watched again with both links lost: %v after %d dials", err, count.Load())
	}

	// where the host can't be dialed, she is told so and not that it refused her
	view.link.host.stateLock.Lock()
	open := view.link.host.open
	view.link.host.open = func(context.Context, string) (*HarnessRemoteSession, error) { return nil, errors.New("no route to it") }
	view.link.host.stateLock.Unlock()
	end()
	if reply, err := call("attach", attached.View, map[string]string{"session": agent.Run().Id().String()}); !errors.Is(err, ErrHarnessRemoteReconnecting) || count.Load() != 10 {
		t.Fatalf("opened again on a host that can't be dialed: %+v, %v after %d dials", reply, err, count.Load())
	}
	view.link.host.stateLock.Lock()
	view.link.host.open = open
	view.link.host.stateLock.Unlock()
	again("with its host back", 12)

	// An answer her host gave stands though both links end after it, as an answer to a view that only manages does.
	end()
	if !view.answered(t.Context()) || count.Load() != 12 {
		t.Fatalf("an answer was taken back because the links ended after it, after %d dials", count.Load())
	}
	again("with both links lost after an answer", 14)

	// Her view finds its own link lost first, while the shared one still looks up, and its host can't be reached: she is
	// told that it is dialed again, whether the way there failed or gave no answer in time.
	component, err := sidecarComputeComponent[remoteHarnessComponent](core, remoteHarnessComponentName)
	if err != nil {
		t.Fatal(err)
	}
	dial := component.current().Open
	for _, c := range []struct {
		when string
		open func(context.Context) error
	}{
		{when: "with no route to its host", open: func(context.Context) error { return errors.New("no route to it") }},
		{when: "with a host that never answers", open: func(ctx context.Context) error {
			clock.expire()
			<-ctx.Done()
			return ErrSshDeviceKeyRefused
		}},
	} {
		tries := 0
		component.current().Open = func(ctx context.Context, _ RemoteHarnessTarget, _ Id) (*HarnessRemoteSessionArgs, error) {
			tries++
			return nil, c.open(ctx)
		}
		dials := count.Load()
		view.heldSession().codec.link.Close()
		if reply, err := call("attach", attached.View, map[string]string{"session": agent.Run().Id().String()}); !errors.Is(err, ErrHarnessRemoteReconnecting) || 1 < tries {
			t.Fatalf("%s, opened again: %+v, %v after %d tries", c.when, reply, err, tries)
		}
		events(c.when, true, dials)
		if _, err := call("watch", attached.View, struct{}{}); !errors.Is(err, ErrHarnessRemoteReconnecting) {
			t.Fatalf("%s, watched again: %v", c.when, err)
		}
		component.current().Open = dial
		events("with its host back after that", false, dials+1)
	}

	// a host that answers and refuses is no absence, and a refusal after an absence ends the wait for it
	refusal := errors.New("no route to it")
	component.current().Open = func(context.Context, RemoteHarnessTarget, Id) (*HarnessRemoteSessionArgs, error) { return nil, refusal }
	lose()
	events("with its host away once more", true, 16)
	refusal = ErrHarnessRpcRefused
	if reply, err := call("events", attached.View, struct{}{}); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("a view whose host refuses its session reads %+v, %v", reply, err)
	}
	component.current().Open = dial
	again("with its host taking it again", 17)

	// a right that ended is not dialed for again
	view.heldSession().codec.link.Close()
	devices.roster.mustPost(devices.desktop, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{
		Header: devices.roster.header(), KeyId: testConfigId("desktop ssh").Bytes(),
	})
	if reply, err := call("events", attached.View, struct{}{}); !errors.Is(err, ErrHarnessRpcRefused) || count.Load() != 17 || view.answered(t.Context()) {
		t.Fatalf("a view of a host with no live key reads %+v, %v after %d dials", reply, err, count.Load())
	}
}

// A dial that a host or this device answers with a no ends the wait for the host; one that is lost on the way does not.
func TestHarnessSessionRefused(t *testing.T) {
	// a real handshake with a host that takes no key of this device
	handshake := func(serve func(conn net.Conn, config *ssh.ServerConfig)) error {
		t.Helper()
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewSignerFromKey(private)
		if err != nil {
			t.Fatal(err)
		}
		config := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			return nil, errors.New("not this key")
		}}
		config.AddHostKey(signer)
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		go func() {
			if conn, err := listener.Accept(); err == nil {
				serve(conn, config)
			}
		}()
		conn, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _, _, err = ssh.NewClientConn(conn, "device", &ssh.ClientConfig{
			User: "agent", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		})
		if err == nil {
			t.Fatal("the handshake passed")
		}
		return err
	}
	unauthenticated := handshake(func(conn net.Conn, config *ssh.ServerConfig) { ssh.NewServerConn(conn, config) })
	cut := handshake(func(conn net.Conn, _ *ssh.ServerConfig) { conn.Close() })
	for _, c := range []struct {
		what    string
		err     error
		refused bool
	}{
		{what: "no error"},
		{what: "a host that takes no key of this device", err: unauthenticated, refused: true},
		{what: "a host that opens no session", err: &ssh.OpenChannelError{Reason: ssh.Prohibited, Message: "no"}, refused: true},
		{what: "another host key", err: fmt.Errorf("ssh: handshake failed: %w", errSshEnclaveHostKey), refused: true},
		{what: "a device its person has not confirmed", err: sshEnclaveRefusal("enclave:lab", ErrDeviceUnconsented), refused: true},
		{what: "a policy with no rule for it", err: sshEnclaveRefusal("enclave:lab", errAclEnclaveNoRule), refused: true},
		{what: "evidence refused", err: ErrEnclaveEvidenceRefused, refused: true},
		{what: "a link cut in the handshake", err: cut},
		{what: "no route", err: errors.New("no route")},
		{what: "no enclave of that name", err: sshEnclaveReadError(ErrEnclaveNameMissing), refused: true},
		{what: "an enclave whose settings' holder is away", err: sshEnclaveReadError(ErrEnclaveSettingsUnavailable)},
		{what: "an enclave whose settings' holder left meanwhile", err: sshEnclaveReadError(&EvsHolderOfflineError{Holder: "desk", Err: ErrStorageHolderOffline})},
		{what: "a timeout", err: context.DeadlineExceeded},
	} {
		if refused := harnessSessionRefused(c.err); refused != c.refused {
			t.Errorf("%s (%v) reads refused %t", c.what, c.err, refused)
		}
	}
}
