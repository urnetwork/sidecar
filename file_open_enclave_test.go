//go:build !ios_extension && !sidecar_http && !js

// Run the file origin check after the reference provider's measured
// launch. The loopback stands in for the attach link only. The guest
// lifetime, admission evidence and file receiver are real fixture calls.
package sidecar_test

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// Carry the origin into the receiver even for a run. This deliberately
// does not filter the request in the transport.
type testFileEnclaveSession struct {
	guest    *computetest.FakeEnclaveGuest
	receive  func(context.Context, *sidecar.HarnessRpcCommand) (*sidecar.HarnessRpcResponse, error)
	origin   *sidecar.HarnessOrigin
	received int
}

// A stopped incarnation cannot be replaced underneath the same session.
func (self *testFileEnclaveSession) Call(ctx context.Context, command *sidecar.HarnessRpcCommand) (*sidecar.HarnessRpcResponse, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-self.guest.Done():
		return nil, computetest.ErrFakeEnclaveVmDown
	default:
	}
	incoming := *command
	incoming.Origin = self.origin
	self.received++
	return self.receive(ctx, &incoming)
}

// Even on an admitted enclave, a run cannot request a file and a
// person's request cannot escape the bound agent's workspace. A lost
// guest is distinguishable from either refusal.
func TestFileEditorAttachEnclaveOriginAndDeparture(t *testing.T) {
	ctx := t.Context()
	world := newTestEnclaveRouteWorld(t, sidecar.ComputePolicyCpuTdx, true)
	root := world.provider.Image(testEnclaveRouteImageVersion).PayloadRootSha256()
	bootstrap := world.bootstrap(1, testEnclaveRouteImageVersion, root[:])
	nonce, err := world.verifier.Nonce()
	if err != nil {
		t.Fatal(err)
	}
	answer, machine := world.answer(1, bootstrap, nonce)
	if _, err := world.verifier.Verify(ctx, world.args(bootstrap, nonce, answer)); err != nil {
		t.Fatal(err)
	}
	vms, err := world.provider.ListVms(ctx)
	if err != nil || len(vms) != 1 || vms[0].Machine != machine || vms[0].EnclaveId != world.enclaveId {
		t.Fatalf("unexpected reference VM %v %v", vms, err)
	}
	guest, err := world.provider.Guest(vms[0].VmId)
	if err != nil {
		t.Fatal(err)
	}
	net, device, _ := newAdmissionTestSidecar(t)
	guestDevice, err := net.AddSidecar("enclave-files", nil)
	if err != nil {
		t.Fatal(err)
	}
	agentId := sidecar.NewId()
	link := &testFileEnclaveSession{
		guest:   guest,
		receive: guestDevice.Sidecar().FileSessionHandler(agentId),
		origin:  sidecar.HarnessRunOrigin(sidecar.NewId(), agentId, false),
	}
	host := "enclave:studio"
	detach, err := device.Sidecar().AttachFileSession(host, link)
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	for _, method := range []string{sidecar.HarnessRpcFileCard, sidecar.HarnessRpcFileRead, sidecar.HarnessRpcFileSave} {
		command := sidecar.NewHarnessRpcCommand(sidecar.NewId().String(), method)
		if err := command.SetField("path", "notes.txt"); err != nil {
			t.Fatal(err)
		}
		if response, err := link.Call(ctx, command); !errors.Is(err, sidecar.ErrHarnessRpcRefused) || response != nil {
			t.Fatalf("%s reached file lookup, reply %v, error %v", method, response, err)
		}
	}
	link.origin = sidecar.HarnessPersonOrigin()
	request := sidecar.FileOpenArgs{Host: host, Path: "../private"}
	if cards, err := device.Sidecar().FileCards(ctx, request); err == nil || errors.Is(err, sidecar.ErrFileHostAway) || cards != nil || link.received != 4 {
		t.Fatalf("workspace refusal %v %v after %d", cards, err, link.received)
	}
	if err := world.provider.StopVm(ctx, guest.VmId()); err != nil {
		t.Fatal(err)
	}
	request.Path = "notes.txt"
	cards, err := device.Sidecar().FileCards(ctx, request)
	if err != nil || len(cards.Cards) != 1 || cards.Cards[0].Path != request.Path || cards.Cards[0].ReadOnly != "studio is offline" || link.received != 4 {
		t.Fatalf("lost guest %+v %v after %d", cards, err, link.received)
	}
	if opened, err := device.Sidecar().FileOpen(ctx, request); !errors.Is(err, sidecar.ErrFileHostAway) || opened != nil || link.received != 4 {
		t.Fatalf("opened on a lost guest %v %v after %d", opened, err, link.received)
	}
}
