//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The enclave a person's request means (human_enclave_device.go).

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"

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

// The command itself says so: it answered as if no such enclave ran, and sent the person to start one that did.
func TestHumanEnclaveBeginUnresolved(t *testing.T) {
	core := newTestSafetyApprovalWorld(t, `{"version":1}`).core
	models, err := core.models()
	if err != nil {
		t.Fatal(err)
	}
	world := newTestEnclaveStoreWorld()
	store, directory := testEnclaveDirectoryStore(t, world, world.phone)
	directory.saveAt(t, world.laptop, "studio", EnclaveStepRunning)
	models.enclaves = store
	for _, test := range []struct {
		name string
		want error
	}{{name: "studio", want: errHumanEnclaveUnknown}, {name: "nowhere", want: ErrHumanInputEnclave}} {
		session, err := humanEnclaveDeviceHost(core, true).Begin(t.Context(), HumanInputRequest{RunId: NewId(), Tool: "ur bash", Call: "echo hi"}, test.name)
		if session != nil || err != test.want {
			t.Errorf("a command in %q answered %v, want %v", test.name, err, test.want)
		}
	}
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

// Once the enclave confirmed the start, whatever ended the command reads as one that may have run. Before that, the
// reason stands.
func TestHumanEnclaveFailure(t *testing.T) {
	remote := fmt.Errorf("%w: remote text", ErrSshCommandRefused)
	for _, test := range []struct {
		err   error
		begun bool
		want  error
	}{
		{err: errSshCommandUnconfirmed, want: errHumanEnclaveAway},
		{err: errHumanEnclaveApproval, want: errHumanEnclaveApproval},
		{err: remote, want: ErrHumanInputEnclave},
		{err: remote, begun: true, want: ErrHumanBashLost},
		{err: errHumanEnclaveApproval, begun: true, want: ErrHumanBashLost},
	} {
		if err := humanEnclaveReason(humanEnclaveFailure(test.err, test.begun)); err.Error() != test.want.Error() {
			t.Errorf("%v, begun %t: %v", test.err, test.begun, err)
		}
	}
}

// A reader that keeps every buffer it filled.
type testHumanBuffers struct {
	io.Reader
	filled [][]byte
}

// Reads, and keeps the part of data that was filled.
func (self *testHumanBuffers) Read(data []byte) (int, error) {
	count, err := self.Reader.Read(data)
	self.filled = append(self.filled, data[:count])
	return count, err
}

// A value is read whole at any size the settings take, one byte more is read so that it is refused later, and once the
// command ends no buffer holds a part of it.
func TestHumanEnclaveValues(t *testing.T) {
	settings := DefaultSidecarSettings()
	command := &humanEnclaveCommand{core: &Sidecar{settings: settings}}
	for _, byteCount := range []int{1, 4000, settings.Ssh.ExecPrivateMaxByteCount, settings.Ssh.ExecPrivateMaxByteCount + 9} {
		value := bytes.Repeat([]byte("p"), byteCount)
		reader := &testHumanBuffers{Reader: iotest.HalfReader(bytes.NewReader(value))}
		values, err := command.values([]io.Reader{reader})
		if err != nil || len(values) != 1 || !bytes.Equal(values[0], value[:min(byteCount, settings.Ssh.ExecPrivateMaxByteCount+1)]) {
			t.Fatalf("%d bytes: %d values, %v", byteCount, len(values), err)
		}
		clearHumanPrivate(values)
		for _, filled := range reader.filled {
			if bytes.Contains(filled, []byte("p")) {
				t.Fatalf("%d bytes: a part of the value was left behind", byteCount)
			}
		}
	}
	if values, err := command.values([]io.Reader{strings.NewReader("")}); err == nil || values != nil {
		t.Errorf("an empty value: %v", err)
	}
}
