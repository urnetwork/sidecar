//go:build !ios_extension && !sidecar_http && !js

// A private command's values between the device and the enclave's daemon: their seal, and their way through the real
// signed session of one incarnation. No process runs and no value is real.
package sidecar

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"errors"
	"io"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A ReaderKey's pair and the hash both sides name it by.
func testHumanPrivateKey(t *testing.T) (hpke.PrivateKey, []byte) {
	t.Helper()
	private, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(private.PublicKey().Bytes())
	return private, hash[:]
}

// The values open under exactly the command, reach, limit, receipt, key and count they were sealed for, and their
// sealed size says no more than how many kibibytes they pad to.
func TestHumanPrivateSeal(t *testing.T) {
	settings := DefaultSshSettings()
	private, reader := testHumanPrivateKey(t)
	other, _ := testHumanPrivateKey(t)
	action := sha256.Sum256([]byte("one use"))
	binding := func() *humanPrivateBinding {
		return &humanPrivateBinding{Action: bytes.Clone(action[:]), Command: "read < /dev/fd/3; read < /dev/fd/4", Egress: "auto", Dials: true, Timeout: 120, Count: 2, Reader: bytes.Clone(reader)}
	}
	values := [][]byte{[]byte("synthetic plum"), []byte("synthetic violet\nsecond line")}
	sealed, err := sealHumanPrivate(settings, private.PublicKey(), binding(), values)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, values[0]) || len(sealed) != gkmXWingEncapsulationByteCount+settings.ExecPrivatePadByteCount+deviceSealTagByteCount {
		t.Fatalf("a sealed form of %d bytes", len(sealed))
	}
	again, err := sealHumanPrivate(settings, private.PublicKey(), binding(), [][]byte{[]byte("a"), []byte("b")})
	if err != nil || len(again) != len(sealed) {
		t.Fatalf("the size tells the values' length: %d and %d, %v", len(again), len(sealed), err)
	}
	opened, err := openHumanPrivate(settings, private, binding(), sealed)
	if err != nil || !slices.EqualFunc(opened, values, bytes.Equal) {
		t.Fatalf("the values did not open: %v", err)
	}
	clearHumanPrivate(opened)
	if !bytes.Equal(opened[0], make([]byte, len(values[0]))) {
		t.Fatal("a cleared value stands")
	}
	for name, change := range map[string]func(*humanPrivateBinding){
		"receipt": func(b *humanPrivateBinding) { b.Action[0] ^= 1 },
		"command": func(b *humanPrivateBinding) { b.Command += " " },
		"egress":  func(b *humanPrivateBinding) { b.Egress = "direct" },
		"dials":   func(b *humanPrivateBinding) { b.Dials = false },
		"limit":   func(b *humanPrivateBinding) { b.Timeout++ },
		"count":   func(b *humanPrivateBinding) { b.Count-- },
		"reader":  func(b *humanPrivateBinding) { b.Reader[0] ^= 1 },
		"none":    func(b *humanPrivateBinding) { b.Count = 0 },
	} {
		changed := binding()
		change(changed)
		if opened, err := openHumanPrivate(settings, private, changed, sealed); !errors.Is(err, errHumanPrivate) || opened != nil {
			t.Errorf("another %s opened the values: %v", name, err)
		}
	}
	if _, err := openHumanPrivate(settings, other, binding(), sealed); !errors.Is(err, errHumanPrivate) {
		t.Errorf("another key opened the values: %v", err)
	}
	for _, length := range []int{0, 1, gkmXWingEncapsulationByteCount, len(sealed) - 1} {
		if _, err := openHumanPrivate(settings, private, binding(), sealed[:length]); !errors.Is(err, errHumanPrivate) {
			t.Errorf("%d bytes of the sealed form opened: %v", length, err)
		}
	}
	for name, refused := range map[string][][]byte{
		"one value":   {[]byte("a")},
		"empty value": {[]byte("a"), {}},
		"too long":    {make([]byte, settings.ExecPrivateMaxByteCount/2), make([]byte, settings.ExecPrivateMaxByteCount/2)},
	} {
		if _, err := sealHumanPrivate(settings, private.PublicKey(), binding(), refused); !errors.Is(err, errHumanPrivate) {
			t.Errorf("sealed with %s: %v", name, err)
		}
	}
	// A plaintext with bytes past its last value that are not the padding, as another writer could seal it.
	odd := make([]byte, settings.ExecPrivatePadByteCount)
	copy(odd, []byte{0, 0, 0, 1, 'a', 0, 0, 0, 1, 'b', 'x'})
	raw, err := deviceSealSeal(private.PublicKey(), []byte(humanPrivateInfo), binding().aad(), odd)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openHumanPrivate(settings, private, binding(), raw); !errors.Is(err, errHumanPrivate) {
		t.Errorf("bytes after the values were taken: %v", err)
	}
}

// A guest that holds its ReaderKey's private half.
type testSshPrivateHost struct {
	*testSshCommandHost
	private hpke.PrivateKey
	reader  []byte
}

// The private half for its own ReaderKey alone.
func (self *testSshPrivateHost) privateKey(readerSha256 []byte) (hpke.PrivateKey, error) {
	if !bytes.Equal(readerSha256, self.reader) {
		return nil, ErrDeviceSealNoEntry
	}
	return self.private, nil
}

// One private command of a run, ready to send, its values sealed for the session's own incarnation.
func (self *testSshCommand) privateClient(t *testing.T, origin *HarnessOrigin, values ...string) *sshCommandClient {
	t.Helper()
	private, reader := testHumanPrivateKey(t)
	self.caller.server.commands = &testSshPrivateHost{testSshCommandHost: self.backend, private: private, reader: reader}
	client := self.client("exec")
	self.reach(t, client)
	client.op.operation, client.op.exec = "private", sshExecFields{Command: "read < /dev/fd/3"}
	if origin != nil {
		client.origin = origin
	}
	if len(values) == 0 {
		return client
	}
	client.op.private = sshPrivateValues{reader: reader, count: uint32(len(values))}
	grant := &sshDeviceGrant{login: "agent", enclave: self.host, source: AclSidecarSubject(self.caller.local.device), target: self.host.device}
	action, err := grant.commandAction(client.op.key, client.origin)
	if err != nil {
		t.Fatal(err)
	}
	buffers := [][]byte{}
	for _, value := range values {
		buffers = append(buffers, []byte(value))
	}
	client.op.private.sealed, err = sealHumanPrivate(client.settings, private.PublicKey(), client.op.privateBinding(action), buffers)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// The guest's daemon opens the values for the one signed command, hands them to what runs it and keeps none: not in its
// claims, its receipts or its buffers after the end. A person's command and a run's both go this way, with and without
// a value.
func TestSshPrivateCommand(t *testing.T) {
	for _, person := range []bool{true, false} {
		for _, values := range [][]string{{"synthetic plum", "synthetic violet"}, nil} {
			test := newTestSshCommand(t)
			origin := (*HarnessOrigin)(nil)
			if person {
				origin = HarnessPersonOrigin()
			}
			client := test.privateClient(t, origin, values...)
			var held [][]byte
			test.backend.check = func(op *sshOperation, streams *sshCommandStreams) error {
				held = op.values
				for i, value := range op.values {
					if string(value) != values[i] {
						t.Errorf("value %d opened as another", i)
					}
				}
				if input, err := io.ReadAll(streams.input); err != nil || len(input) != 0 || op.operation != "private" || op.user != "agent" || op.timeout != 120 ||
					op.exec.Command != "read < /dev/fd/3" || len(op.values) != len(values) {
					t.Errorf("the command the guest ran: %+v, %v", op.exec, err)
				}
				return nil
			}
			if err := test.invoke(t, client, nil); err != nil {
				t.Fatalf("person %t with %d values: %v", person, len(values), err)
			}
			if test.backend.calls != 1 || client.exit != 7 || len(test.caller.receipts) != 2 {
				t.Fatalf("%d commands, exit %d, %d receipts", test.backend.calls, client.exit, len(test.caller.receipts))
			}
			for i, value := range held {
				if !bytes.Equal(value, make([]byte, len(values[i]))) {
					t.Fatal("a value stood in the daemon after its command")
				}
			}
			for name, stored := range test.store.shared.files {
				if len(stored) != 33 || name != sshClaimName(client.op.key) {
					t.Fatal("more than the claim was stored")
				}
			}
			test.reopen()
			if err := test.invoke(t, client, nil); err == nil || test.backend.calls != 1 {
				t.Fatal("the same private command ran twice")
			}
		}
	}
}

// Nothing runs where one part differs from what was signed and sealed, or where the guest is not the sponsor's own, and
// no refusal spends the command's key.
func TestSshPrivateCommandRefusals(t *testing.T) {
	for _, change := range []string{"sealed", "resealed key", "count", "reader", "no key held", "old guest", "root", "cwd", "stdin", "command", "values on exec", "egress", "sponsor", "limit", "no values named"} {
		test := newTestSshCommand(t)
		client := test.privateClient(t, nil, "synthetic plum")
		signatures := 0
		sign := func(statement *protocol.HarnessAttachOrigin) (*bridge.Signed, error) {
			signatures++
			result, err := test.caller.sign(statement)
			if signatures == 2 && change == "command" {
				client.op.exec.Command = "cat /dev/fd/3"
			}
			return result, err
		}
		switch change {
		case "sealed":
			client.op.private.sealed[len(client.op.private.sealed)-1] ^= 1
		case "resealed key":
			// sealed for another use of the same command
			client.op.key[0] ^= 1
		case "count":
			client.op.private.count++
		case "reader":
			client.op.private.reader[0] ^= 1
		case "no key held":
			test.caller.server.commands.(*testSshPrivateHost).reader = make([]byte, sha256.Size)
		case "old guest":
			test.caller.server.commands = test.backend
		case "root":
			client.op.user = "root"
		case "cwd":
			client.op.exec.Cwd = "/fixture"
		case "stdin":
			client.op.exec.Stdin = []byte("input")
		case "values on exec":
			client.op.operation = "exec"
		case "egress":
			client.op.egress = EnclaveEgressAuto
		case "sponsor":
			test.caller.server.target.container.(*testHarnessCrossingRole).view.sponsor = NewId()
		case "limit":
			client.op.timeout = 86401
		case "no values named":
			client.op.private.count = 0
		}
		if err := test.invoke(t, client, sign); err == nil || test.backend.calls != 0 || len(test.caller.receipts) != 0 || len(test.store.shared.files) != 0 {
			t.Errorf("%s: %v, %d commands, %d receipts, %d claims", change, err, test.backend.calls, len(test.caller.receipts), len(test.store.shared.files))
		}
	}
}
