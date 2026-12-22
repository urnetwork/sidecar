//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"strings"
	"testing"
)

// An independent guest supplies the applied network settings while
// the caller commits its reviewed values to the second signature.
func (self *testSshCommand) reach(t *testing.T, c *sshCommandClient) *harnessCrossingView {
	t.Helper()
	_, role, _ := newTestHarnessCrossing(t)
	v := role.view
	v.guest = self.host.device
	v.sponsor = self.caller.net.member
	v.enclave.EnclaveId = self.host.id.Bytes()
	v.enclave.Incarnation = self.host.incarnation
	self.caller.server.target.container = role
	c.origin = HarnessRunOrigin(NewId(), NewId(), true)
	c.op.egress = EnclaveEgressNone
	c.op.timeout = 120
	return v
}

// A run's proof requires both the mode and the service-dial bit even
// when those fields say the guest is isolated.
func TestSshCommandReach(t *testing.T) {
	for _, change := range []string{"none", "routed", "service", "absent", "missing", "zero-time", "long-time", "mode", "dial", "guest", "sponsor", "id", "incarnation"} {
		test := newTestSshCommand(t)
		client := test.client("exec")
		view := test.reach(t, client)
		allow := false
		switch change {
		case "none":
			allow = true
		case "routed":
			view.mode, client.op.egress, allow = EnclaveEgressAuto, EnclaveEgressAuto, true
		case "service":
			view.dials, client.op.dials, allow = true, true, true
		case "absent":
			test.caller.server.target.container = nil
		case "missing":
			client.op.egress = ""
		case "zero-time":
			client.op.timeout = 0
		case "long-time":
			client.op.timeout = 86401
		case "mode":
			view.mode = EnclaveEgressAuto
		case "dial":
			view.dials = true
		case "guest":
			view.guest = NewId()
		case "sponsor":
			view.sponsor = NewId()
		case "id":
			view.enclave.EnclaveId = NewId().Bytes()
		case "incarnation":
			view.enclave.Incarnation++
		}
		err := test.invoke(t, client, nil)
		if allow {
			if err != nil || test.backend.calls != 1 || len(test.caller.receipts) != 2 {
				t.Fatal("verified command", change, err, test.backend.calls, len(test.caller.receipts))
			}
		} else if err == nil || test.backend.calls != 0 || len(test.caller.receipts) != 0 {
			t.Fatal("unexpected command", change)
		}
	}
}

// The prior command format cannot express run reach. Human commands
// never accept the new fields, and lookup carries no command.
func TestSshCommandReachVersion(t *testing.T) {
	test := newTestSshCommand(t)
	client := test.client("exec")
	human := client.op.execBody()
	if sshOperationVersion(client.origin, "exec") != 1 {
		t.Fatal("human version")
	}
	test.reach(t, client)
	run := client.op.execBody()
	if sshOperationVersion(client.origin, "exec") != 2 || sshOperationVersion(client.origin, "lookup") != 1 {
		t.Fatal("run version")
	}
	if !new(sshOperation).readExec(1, human) || !new(sshOperation).readExec(2, run) ||
		new(sshOperation).readExec(1, run) || new(sshOperation).readExec(2, human) || new(sshOperation).readExec(3, run) {
		t.Fatal("version confusion")
	}
	run[len(run)-5] = 2
	if new(sshOperation).readExec(2, run) {
		t.Fatal("ambiguous service reach")
	}
}

// The guest's own error, which its log keeps, names what the command
// lacked. The caller hears a refusal and nothing of its cause.
func TestSshCommandRefusalNamesItsCause(t *testing.T) {
	for _, change := range []struct{ name, cause string }{
		{name: "mode", cause: "the caller reviewed another reach than egress auto, dials false"},
		{name: "incarnation", cause: "the network settings are another incarnation's"},
		{name: "receipt", cause: "its receipt: "},
	} {
		test := newTestSshCommand(t)
		client := test.client("exec")
		view := test.reach(t, client)
		switch change.name {
		case "mode":
			view.mode = EnclaveEgressAuto
		case "incarnation":
			view.enclave.Incarnation++
		case "receipt":
			test.caller.refuse = true
		}
		ctx, conn, done := test.caller.connect(t)
		_, err := test.caller.local.openAttachChannel(client.dial(ctx, test.host.device), conn, test.host.device, Id{}, test.caller.sign,
			client.origin, false, test.host, test.world.verifier)
		if !errors.Is(err, ErrSshCommandRefused) || strings.Contains(err.Error(), change.cause) {
			t.Errorf("%s: the caller heard %v", change.name, err)
		}
		if err := <-done; !errors.Is(err, ErrSshCommandRefused) || !strings.Contains(err.Error(), change.cause) {
			t.Errorf("%s: the guest answered %v", change.name, err)
		}
	}
}
