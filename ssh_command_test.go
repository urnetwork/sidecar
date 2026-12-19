//go:build !ios_extension && !sidecar_http && !js

// A measured guest and signed in-process transport with an inert
// command backend. No socket, external provider, process or live key.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Inspect the actual request at the guest boundary. A fake never
// evaluates anything it receives.
type testSshCommandHost struct {
	calls int
	check func(*sshOperation, *sshCommandStreams) error
}

func (self *testSshCommandHost) ready(user, operation string) bool {
	return user == "agent" || user == "root"
}

func (self *testSshCommandHost) run(ctx context.Context, op *sshOperation, streams *sshCommandStreams) (uint32, error) {
	self.calls++
	if self.check != nil {
		return 7, self.check(op, streams)
	}
	return 0, nil
}

// The real client and recipient authenticate the session and both
// proofs. Every attempt uses a fresh exchange and cannot reuse a channel.
type testSshCommand struct {
	caller  *testSshDevices
	world   *testEnclaveVerifyWorld
	host    *sshEnclaveInstance
	backend *testSshCommandHost
	store   *testAgentsStore
}

func newTestSshCommand(t *testing.T) *testSshCommand {
	t.Helper()
	caller, world, host := testSshIncarnation(t)
	backend := &testSshCommandHost{}
	caller.server.commands = backend
	test := &testSshCommand{caller: caller, world: world, host: host, backend: backend, store: newTestAgentsStore()}
	test.reopen()
	return test
}

func (self *testSshCommand) reopen() {
	self.caller.server.target.openRuns = &harnessStoreOpenRuns{store: func() (SidecarStore, error) { return self.store, nil }}
}

func (self *testSshCommand) client(operation string) *sshCommandClient {
	key := sha256.Sum256([]byte("synthetic effect"))
	op := sshOperation{operation: operation, user: "agent", key: key[:]}
	if operation == "exec" {
		op.exec = sshExecFields{Command: "synthetic command", Cwd: "/fixture", Stdin: []byte("input")}
	}
	if operation == "shell" {
		op.shell = sshShellSize{Cols: 92, Rows: 24}
	}
	return &sshCommandClient{op: op, settings: self.caller.local.settings, origin: HarnessPersonOrigin(), current: func() bool { return true }, onOutput: func(bool, []byte) error { return nil }}
}

func (self *testSshCommand) invoke(t *testing.T, client *sshCommandClient, sign func(*protocol.HarnessAttachOrigin) (*bridge.Signed, error)) error {
	t.Helper()
	if sign == nil {
		sign = self.caller.sign
	}
	ctx, conn, done := self.caller.connect(t)
	ctx = client.dial(ctx, self.host.device)
	args, err := self.caller.local.openAttachChannel(ctx, conn, self.host.device, Id{}, sign, client.origin, false, self.host, self.world.verifier)
	if args != nil {
		t.Fatal("command granted a Harness channel")
	}
	return errors.Join(err, <-done)
}

// Both streams are bounded independently and the private guest may
// consume a given key once across sessions and registry reopen.
func TestSshExecCapsAndTruncation(t *testing.T) {
	test := newTestSshCommand(t)
	client := test.client("exec")
	progress := 0
	out := &sshExecOutput{limit: 4, progress: func() { progress++ }}
	client.onOutput = out.append
	test.backend.check = func(op *sshOperation, streams *sshCommandStreams) error {
		body, err := io.ReadAll(streams.input)
		if err != nil || string(body) != "input" || op.exec.Cwd != "/fixture" || op.exec.Command != "synthetic command" || len(test.caller.receipts) != 1 || test.store.shared.commitCount != 2 {
			return ErrSshCommandRefused
		}
		if _, err := streams.output.Write([]byte("abcdef")); err != nil {
			return err
		}
		_, err = streams.stderr.Write([]byte("123456789"))
		return err
	}
	if err := test.invoke(t, client, nil); err != nil {
		t.Fatal(err)
	}
	if client.exit != 7 || progress < 2 || !out.truncated || out.stdout.String() != "abcd" || out.stderr.String() != "1234" {
		t.Fatal("stream accounting", client.exit, out.stdout.String(), out.stderr.String(), progress)
	}
	if len(test.caller.receipts) != 2 || !bytes.Equal(test.caller.actions[0], test.caller.actions[1]) || test.caller.receipts[1].GetServerByteCount() != 15 || test.caller.receipts[1].GetClientByteCount() != 5 {
		t.Fatal("missing private receipt pair")
	}
	for name, value := range test.store.shared.files {
		if len(value) != 33 || name != sshClaimName(client.op.key) || bytes.Contains(value, client.op.key) || bytes.Contains(value, []byte("input")) {
			t.Fatal("unexpected replay data")
		}
	}
	test.reopen()
	if err := test.invoke(t, test.client("exec"), nil); err == nil || test.backend.calls != 1 {
		t.Fatal("replayed a claimed effect")
	}
	lookup := test.client("lookup")
	if err := test.invoke(t, lookup, nil); err != nil || !lookup.claimed {
		t.Fatal("claimed opening not found", err)
	}
	for _, change := range []func(*sshCommandClient){
		func(c *sshCommandClient) { c.op.user = "root" },
		func(c *sshCommandClient) { c.op.key[0] ^= 1 },
	} {
		c := test.client("lookup")
		change(c)
		if err := test.invoke(t, c, nil); err == nil || c.claimed {
			t.Fatal("unrelated lookup found a receipt")
		}
	}
	if test.backend.calls != 1 || len(test.caller.receipts) != 2 {
		t.Fatal("lookup mutated the guest")
	}
}

// An interrupted opening is an uncertain use. Neither a fresh
// connection nor a different user can turn it into a retry.
func TestSshEffectInterruptedOpening(t *testing.T) {
	test := newTestSshCommand(t)
	test.caller.refuse = true
	if err := test.invoke(t, test.client("exec"), nil); err == nil {
		t.Fatal("receipt failure admitted")
	}
	test.caller.refuse = false
	test.reopen()
	for _, operation := range []string{"lookup", "exec", "shell"} {
		c := test.client(operation)
		c.onOpen = func(*sshInteractive) {}
		if err := test.invoke(t, c, nil); err == nil || c.claimed || test.backend.calls != 0 {
			t.Fatal("retried after an uncertain opening")
		}
	}
}

// Alter the bytes after signing, including on the carried-run path.
func TestSshEffectBoundRequest(t *testing.T) {
	for _, mode := range []string{"command", "cwd", "input", "purpose", "mode", "timeout", "dials", "exchange", "denied", "zero", "other-user", "host"} {
		test := newTestSshCommand(t)
		c := test.client("exec")
		test.reach(t, c)
		if mode == "zero" {
			clear(c.op.key)
		}
		if mode == "other-user" {
			c.op.user = "root"
		}
		if mode == "host" {
			test.caller.server.commands = nil
		}
		signatures := 0
		sign := func(statement *protocol.HarnessAttachOrigin) (*bridge.Signed, error) {
			signatures++
			result, err := test.caller.sign(statement)
			if signatures == 2 {
				switch mode {
				case "command":
					c.op.exec.Command = "replacement"
				case "cwd":
					c.op.exec.Cwd = "/other"
				case "input":
					c.op.exec.Stdin[0] ^= 1
				case "purpose":
					c.op.operation = "shell"
				case "mode":
					c.op.egress = EnclaveEgressAuto
				case "timeout":
					c.op.timeout++
				case "dials":
					c.op.dials = true
				case "exchange":
					result.Signature[0] ^= 1
				case "denied":
					c.current = func() bool { return false }
				}
			}
			return result, err
		}
		if err := test.invoke(t, c, sign); err == nil || test.backend.calls != 0 || len(test.caller.receipts) != 0 {
			t.Fatal("unproved operation", mode)
		}
		if mode != "zero" && mode != "other-user" && signatures != 2 {
			t.Fatal("did not reach purpose proof", mode, signatures)
		}
	}
}

// Unsupported forms have no canonical executable representation.
func TestSshExecRefusesRootAndEdit(t *testing.T) {
	settings := DefaultSshSettings()
	key := sha256.Sum256([]byte("synthetic"))
	for _, user := range []string{"root", "edit", "", "agent\x00"} {
		op := &sshOperation{operation: "exec", user: user, key: key[:], exec: sshExecFields{Command: "synthetic"}}
		if _, err := op.scope(settings, HarnessRunOrigin(NewId(), NewId(), false)); err == nil {
			t.Fatal("accepted run user", user)
		}
	}
	op := &sshOperation{operation: "exec", user: "agent", key: key[:], exec: sshExecFields{Command: "synthetic", Stdin: make([]byte, settings.ExecInputMaxByteCount+1)}}
	if _, err := op.scope(settings, HarnessPersonOrigin()); err == nil {
		t.Fatal("oversized input")
	}
	var scope sshEffectScope
	op.exec.Stdin = nil
	raw, err := op.scope(settings, HarnessPersonOrigin())
	if err != nil || ssh.Unmarshal(raw, &scope) != nil || scope.Version != 1 || !bytes.Equal(scope.Key, key[:]) {
		t.Fatal("invalid effect framing")
	}
}

// A shell occupies a distinct signed session and cannot be opened by
// even a correctly identified run. Relay only its exact stream and size.
func TestSshShellResizeAndClose(t *testing.T) {
	test := newTestSshCommand(t)
	client := test.client("shell")
	var received bytes.Buffer
	client.onOutput = func(stderr bool, p []byte) error {
		if stderr {
			return ErrSshCommandRefused
		}
		_, err := received.Write(p)
		return err
	}
	resized := sshShellSize{Cols: 130, Rows: 45}
	client.onOpen = func(terminal *sshInteractive) {
		if terminal.resize(sshShellSize{}) == nil || terminal.resize(resized) != nil || terminal.write([]byte("read")) != nil {
			t.Error("terminal control failed")
		}
	}
	test.backend.check = func(op *sshOperation, streams *sshCommandStreams) error {
		if op.shell != client.op.shell {
			return ErrSshCommandRefused
		}
		size, ok := <-streams.sizes
		if !ok || size != resized {
			return ErrSshCommandRefused
		}
		var data [4]byte
		if _, err := io.ReadFull(streams.input, data[:]); err != nil || string(data[:]) != "read" {
			return ErrSshCommandRefused
		}
		_, err := streams.output.Write([]byte("result"))
		return err
	}
	if err := test.invoke(t, client, nil); err != nil || received.String() != "result" || len(test.caller.receipts) != 2 {
		t.Fatal("terminal failed", err, received.String())
	}
	c := test.client("shell")
	c.origin = HarnessRunOrigin(NewId(), NewId(), false)
	c.onOpen = client.onOpen
	if _, err := c.op.scope(c.settings, c.origin); err == nil {
		t.Fatal("an agent got a person’s terminal")
	}
}

// A key claimed by either simultaneous use survives a registry reopen.
// A crash before the receipt can never turn into a positive lookup.
func TestSshEffectSingleClaim(t *testing.T) {
	store := newTestAgentsStore()
	registry := &harnessStoreOpenRuns{store: func() (SidecarStore, error) { return store, nil }}
	action := sha256.Sum256([]byte("opening"))
	key := sha256.Sum256([]byte("effect"))
	type answer struct {
		publish func() error
		err     error
	}
	results := make(chan answer, 2)
	for range 2 {
		go func() {
			publish, err := registry.reserveSsh(key[:], action)
			results <- answer{publish: publish, err: err}
		}()
	}
	first, second := <-results, <-results
	if first.err != nil {
		first, second = second, first
	}
	if first.err != nil || second.err == nil || registry.sshWasClaimed(key[:], action) {
		t.Fatal("claim not exclusive")
	}
	if first.publish() != nil || !registry.sshWasClaimed(key[:], action) || first.publish() == nil {
		t.Fatal("missing or repeated opening")
	}
	store.shared.files[sshClaimName(key[:])] = []byte{1}
	if registry.sshWasClaimed(key[:], action) {
		t.Fatal("truncated receipt")
	}
	if _, err := registry.reserveSsh(key[:], action); err == nil {
		t.Fatal("reissued uncertain reservation")
	}
}
