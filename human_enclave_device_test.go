//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Saves a file for an agents' enclave of its own id, its one incarnation at step.
func (self *testEnclaveDirectory) saveAt(t *testing.T, writer Id, name string, step int) {
	t.Helper()
	file, _, _ := testEnclaveSettingsFile(t, step)
	_, args := testEnclaveBootstrap(t)
	args.EnclaveId = NewId()
	bootstrap, err := NewEnclaveBootstrap(args, DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	file.EnclaveId, file.Name, file.Incarnations[0].Bootstrap = args.EnclaveId, name, bootstrap
	data, err := MarshalEnclaveSettingsFile(file, DefaultEnclaveSettings())
	if err != nil {
		t.Fatal(err)
	}
	path := EnclaveSettingsPath(file.EnclaveId)
	self.put(path, writer, data)
	self.listing.Entries = append(self.listing.Entries, &EvsListEntry{
		Name: []byte(strings.TrimPrefix(path, enclaveSettingsDirectory)), Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE,
	})
}

// With no enclave named, the person's one running agents' enclave is the answer. One that never ran or still starts is
// none, and with two running the person must say which.
func TestHumanEnclaveDefault(t *testing.T) {
	world := newTestEnclaveStoreWorld()
	store, directory := testEnclaveDirectoryStore(t, world, world.phone)
	check := func(when string, want string, refusal error) {
		t.Helper()
		if name, err := humanEnclaveDefault(t.Context(), store); name != want || !errors.Is(err, refusal) {
			t.Fatalf("%s: %q, %v", when, name, err)
		}
	}
	check("no enclave", "", ErrHumanInputEnclave)
	directory.save(t, world.phone, NewId(), "saved")
	directory.saveAt(t, world.phone, "starting", EnclaveStepRunning-1)
	check("none that runs", "", ErrHumanInputEnclave)
	directory.saveAt(t, world.other, "stranger", EnclaveStepRunning)
	check("another member's word", "", ErrHumanInputEnclave)
	directory.saveAt(t, world.laptop, "studio", EnclaveStepRunning)
	check("one", "studio", nil)
	directory.saveAt(t, world.phone, "second", EnclaveStepRunning)
	check("two", "", errHumanEnclaveSeveral)
}

// Only a person whose own settings hold the enclave is told to try again. Any other name reads as no enclave at all, so
// the answer tells nobody of another member's.
func TestHumanEnclaveUnresolved(t *testing.T) {
	world := newTestEnclaveStoreWorld()
	store, directory := testEnclaveDirectoryStore(t, world, world.phone)
	directory.saveAt(t, world.laptop, "studio", EnclaveStepRunning)
	directory.saveAt(t, world.other, "stranger", EnclaveStepRunning)
	for _, test := range []struct {
		store *EnclaveSettingsStore
		name  string
		want  error
	}{
		{store: store, name: "studio", want: errHumanEnclaveUnknown},
		{store: store, name: "stranger", want: ErrHumanInputEnclave},
		{store: store, name: "nowhere", want: ErrHumanInputEnclave},
		{store: nil, name: "studio", want: ErrHumanInputEnclave},
	} {
		if err := humanEnclaveUnresolved(t.Context(), test.store, test.name); err != test.want {
			t.Errorf("%q: %v", test.name, err)
		}
	}
	if !errors.Is(errHumanEnclaveUnknown, ErrHumanInputEnclave) || !errors.Is(errHumanEnclaveMoved, ErrHumanInputEnclave) {
		t.Error("a reason to try again is no refusal")
	}
}

// The key the values are sealed to is the incarnation's own: signed by the identity key its evidence names, and still
// valid. What the state or gkm says alone proves neither.
func TestHumanEnclaveReaderKey(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member := NewId()
	device := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	guest, other := world.device(nil), world.device(nil)
	hash := bridge.SigningKeyHash(guest.signer.publicKey())
	key, err := humanEnclaveReaderKey(t.Context(), device, NewId(), guest.id, hash[:], world.clock)
	if err != nil || !bytes.Equal(key.KeySha256, guest.newestKey().sha256) {
		t.Fatalf("the enclave's own key: %v", err)
	}
	refused := func(name string, writer Id, proved []byte) {
		t.Helper()
		if key, err := humanEnclaveReaderKey(t.Context(), device, NewId(), writer, proved, world.clock); err != errHumanEnclaveKey || key != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	otherHash := bridge.SigningKeyHash(other.signer.publicKey())
	refused("evidence for another identity", guest.id, otherHash[:])
	refused("no evidence", guest.id, nil)
	refused("a sidecar the state doesn't admit", NewId(), hash[:])
	kept := guest.keys
	guest.keys = other.keys
	refused("another sidecar's key served", guest.id, hash[:])
	guest.keys = nil
	refused("none served", guest.id, hash[:])
	guest.keys = kept
	world.clock.Advance(GkmReaderKeyLifetime)
	refused("a key past its end", guest.id, hash[:])
}

// A device that holds no enclave asks nothing and says why.
func TestHumanEnclaveNone(t *testing.T) {
	network := testNetworkId
	instance, _, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	prompts := &testHumanHost{text: "synthetic plum"}
	host := &struct {
		SidecarHost
		HumanInputHost
	}{HumanInputHost: prompts}
	core := &Sidecar{settings: DefaultSidecarSettings(), networkId: &network, instance: instance, host: host}
	for _, person := range []bool{true, false} {
		for _, call := range []string{"read < ⟦ask:password:Demo⟧", "echo hi"} {
			session, err := humanEnclaveDeviceHost(core, person).Begin(t.Context(), HumanInputRequest{RunId: NewId(), AgentId: NewId(), Tool: "ur bash", Call: call}, "")
			if session != nil || err == nil || err.Error() != ErrHumanInputEnclave.Error() || prompts.calls != 0 {
				t.Fatalf("person %t: %v, %d dialogs", person, err, prompts.calls)
			}
		}
	}
	for _, command := range []string{"", "a\x00b", strings.Repeat("a", core.settings.Ssh.ExecCommandMaxByteCount+1)} {
		if _, err := humanEnclaveDeviceHost(core, true).Begin(t.Context(), HumanInputRequest{RunId: NewId(), Call: command}, "studio"); err != errHumanEnclaveCommand {
			t.Errorf("a command of %d bytes: %v", len(command), err)
		}
	}
	if _, err := humanEnclaveDeviceHost(nil, true).Begin(t.Context(), HumanInputRequest{Call: "echo"}, ""); !errors.Is(err, ErrHumanInputEnclave) {
		t.Fatal(err)
	}
}
