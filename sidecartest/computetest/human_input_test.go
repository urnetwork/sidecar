//go:build !js && !ios_extension && !sidecar_http

// HUMAN-1 and HUMAN-8. Use the local fake provider and the device's
// attestation verifier. A guest callback consumes descriptors in memory.
// No host shell, public provider or real account participates.
package computetest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
)

// One synthetic enclave and one owner. Device signature checks are covered
// separately against the core's registered presence key fixtures.
type testHumanEnclaveHost struct {
	world       *testEnclaveWorld
	vmId        string
	bootstrap   []byte
	guest       *FakeEnclaveGuest
	store       sidecar.SidecarStore
	keyStore    sidecar.SidecarKeyStore
	input       *sidecar.HumanInput
	incarnation sidecar.Id
	field       []byte
	transcript  []byte
	lose        bool
	opened      int
	executed    int
	closed      int
}

// The core owns a fresh memory store for this test.
func (self *testHumanEnclaveHost) Store() sidecar.SidecarStore { return self.store }

// The test device's memory key store.
func (self *testHumanEnclaveHost) KeyStore() sidecar.SidecarKeyStore { return self.keyStore }

// No account or token.
func (self *testHumanEnclaveHost) TokenSource() sidecar.SidecarTokenSource { return nil }

// The fixture has no credential stores to scan.
func (self *testHumanEnclaveHost) HostCredentialStores() []sidecar.SidecarHostCredentialStore {
	return nil
}

// The sole synthetic device.
func (self *testHumanEnclaveHost) HumanInputFor(*sidecar.Sidecar) *sidecar.HumanInput {
	return self.input
}

// Bind the host-side grant to a fresh report over this guest's live keys.
func (self *testHumanEnclaveHost) Begin(ctx context.Context, request sidecar.HumanInputRequest, enclave string) (sidecar.HumanEnclaveSession, error) {
	if ctx.Err() != nil || !request.Tainted || enclave != "isolated" || request.Call != "read < ⟦ask:password:Example⟧" {
		return nil, sidecar.ErrHumanInputEnclave
	}
	nonce := sha256.Sum256(request.RunId[:])
	answer := self.world.evidence(self.vmId, nonce[:])
	if !proto.Equal(answer.GetKeys(), self.guest.PublicKeys()) {
		return nil, sidecar.ErrHumanInputEnclave
	}
	expected := self.world.expected(nonce[:], self.bootstrap, self.guest.PublicKeys())
	if _, err := self.world.verify(answer.GetEvidence(), sidecar.AttestSchemeEnclave, expected); err != nil {
		return nil, sidecar.ErrHumanInputEnclave
	}
	return self, nil
}

// Loading the guest again detects loss between user consent and dispatch.
func (self *testHumanEnclaveHost) Destination() sidecar.HumanDestination {
	current, err := self.world.provider.Guest(self.vmId)
	if err != nil || current != self.guest {
		return sidecar.HumanDestination{}
	}
	return sidecar.HumanDestination{EnclaveId: self.world.enclaveId, IncarnationId: self.incarnation,
		Origin: self.vmId, Provider: string(self.world.adapter.Id()), Label: "A1", Egress: "none"}
}

// Return an owned input buffer and the transcript to verify, with an
// optional guest loss while the dialog is open.
func (self *testHumanEnclaveHost) Prompt(ctx context.Context, request *sidecar.HumanInputRequest) (*sidecar.HumanInputAnswer, error) {
	if ctx.Err() != nil || request.Destination != self.Destination() || len(request.Fields) != 1 || request.Fields[0].Kind != "password" {
		return nil, sidecar.ErrHumanInputDeclined
	}
	self.opened++
	uses := []string{""}
	wire, err := request.Approval(uses)
	if err != nil {
		return nil, err
	}
	self.transcript = wire
	self.field = []byte("synthetic-private-input")
	if self.lose {
		if err := self.world.provider.Lose(self.vmId); err != nil {
			return nil, err
		}
	}
	return &sidecar.HumanInputAnswer{DeviceId: self.world.sidecarId, Uses: uses, Values: [][]byte{self.field}, Proof: []byte("fixture")}, nil
}

// The test prompt accepts only its last exact one-use transcript.
func (self *testHumanEnclaveHost) Verify(ctx context.Context, id sidecar.Id, transcript, proof []byte) error {
	valid := ctx.Err() == nil && id == self.world.sidecarId && bytes.Equal(proof, []byte("fixture")) && bytes.Equal(transcript, self.transcript)
	self.transcript = nil
	if !valid {
		return sidecar.ErrHumanInputDeclined
	}
	return nil
}

// Read once from a descriptor, then echo on both channels.
func (self *testHumanEnclaveHost) Run(ctx context.Context, command string, descriptors []io.Reader) ([]byte, []byte, int, error) {
	if ctx.Err() != nil || command != "read < /dev/fd/3" || len(descriptors) != 1 || self.Destination().EnclaveId != self.world.enclaveId {
		return nil, nil, 0, sidecar.ErrHumanInputEnclave
	}
	data, err := io.ReadAll(descriptors[0])
	if err != nil || !bytes.Equal(data, []byte("synthetic-private-input")) {
		return nil, nil, 0, sidecar.ErrHumanInputEnclave
	}
	self.executed++
	return data, bytes.Clone(data), 0, nil
}

// Count every closed channel, including after guest loss.
func (self *testHumanEnclaveHost) Close() { self.closed++ }

// Exercise the same sidecar command that the CLI and enclave_exec call.
func TestHumanInputFakeEnclave(t *testing.T) {
	world := newTestEnclaveWorld(t, &FakeEnclaveProviderArgs{Form: FakeEnclaveFormImage})
	bootstrap := world.bootstrap(1)
	vm, guest := world.create(world.spec(1, bootstrap, nil))
	host := &testHumanEnclaveHost{world: world, vmId: vm.VmId, bootstrap: bootstrap, guest: guest,
		incarnation: sidecar.NewId(), keyStore: sidecar.NewSidecarMemoryKeyStore()}
	settings := sidecar.DefaultSidecarSettings()
	settings.Clock, settings.Log = world.clock, sidecar.NewNoopLogger()
	settings.ApiUrl, settings.AuthUrl = "https://api.example", "https://auth.example"
	settings.PlatformUrl = "wss://platform.example"
	settings.EvsUrl, settings.GkmUrl = "https://evs.example", "https://gkm.example"
	settings.SocketsUrl, settings.DnsUrl = "https://sockets.example", "https://dns.example"
	instance, err := sidecar.NewSidecarInstance(t.Context(), &sidecar.SidecarInstanceArgs{
		Backend: sidecar.NewSidecarMemoryBackend(), KeyStore: host.keyStore, Settings: settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	host.store = instance.Store(nil)
	config := sidecar.DefaultHumanInputSettings()
	config.Clock, config.Host, config.DeviceId = world.clock, host, world.sidecarId
	host.input, err = sidecar.NewHumanInput(config)
	if err != nil {
		t.Fatal(err)
	}
	running, err := sidecar.NewSidecar(t.Context(), host, nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	defer running.Close()
	params := &sidecar.HumanBashParams{Enclave: "isolated", Command: "read < ⟦ask:password:Example⟧"}
	if err := world.provider.SetFaults(vm.VmId, FakeTeeFaultDebug); err != nil {
		t.Fatal(err)
	}
	if _, err := running.HumanBash(t.Context(), params, sidecar.Id{}, sidecar.Id{}); !errors.Is(err, sidecar.ErrHumanInputEnclave) || host.opened != 0 {
		t.Fatal("an unverified guest reached the prompt")
	}
	if err := world.provider.SetFaults(vm.VmId); err != nil {
		t.Fatal(err)
	}
	out, err := running.HumanBash(t.Context(), params, sidecar.Id{}, sidecar.Id{})
	if err != nil {
		t.Fatal(err)
	}
	for _, stream := range []string{out.Stdout, out.Stderr} {
		if strings.Contains(stream, "synthetic-private-input") || !strings.Contains(stream, "[REDACTED:") {
			t.Fatal("private echo escaped")
		}
	}
	if host.opened != 1 || host.executed != 1 || host.closed != 1 || !bytes.Equal(host.field, make([]byte, len(host.field))) {
		t.Fatal("input ownership or execution count changed")
	}
	host.lose = true
	runId := sidecar.NewId()
	defer running.EndHumanInput(runId)
	if _, err := running.HumanBash(t.Context(), params, runId, sidecar.NewId()); !errors.Is(err, sidecar.ErrHumanInputEnclave) ||
		host.opened != 2 || host.executed != 1 || host.closed != 2 || !bytes.Equal(host.field, make([]byte, len(host.field))) {
		t.Fatal("a revoked guest received an input")
	}
}
