// The enclave's wire numbers (ENC-M14-01): EVIDENCE and EVIDENCE_RESULT (Appendix D's §6.6 row), and the setup
// statement's and the attach origin's SignedTypes (Appendix D's §6.11 rows), which CARCH-M11-05 reserved once
// (CONTRACTS C-25) and which this area's messages and statements are built on. wire_lock.json holds each, so none
// moves, and TestWireLockHolds keeps every other line as it was.

package protocol

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The lock's value for name in the enum named enumName, false where the lock holds none.
func testWireLockValueOf(t *testing.T, lock *testWireLock, enumName string, name string) (int32, bool) {
	t.Helper()
	for _, enum := range lock.Enums {
		if enum.Name != enumName {
			continue
		}
		for _, value := range enum.Values {
			if value.Name == name {
				return value.Number, true
			}
		}
	}
	return 0, false
}

// EVIDENCE is 0x1406 and EVIDENCE_RESULT, its request's value + 1, 0x1407 (§6.11's RPC rule), ENCLAVE_SETTINGS and its
// result 0x1408 and 0x1409 likewise (QD-1543), each in the lock at its number, and the generated values agree.
func TestEvidenceMessageTypesLocked(t *testing.T) {
	data, err := os.ReadFile(testWireLockPath)
	if err != nil {
		t.Fatal(err)
	}
	lock := &testWireLock{}
	if err := json.Unmarshal(data, lock); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		enum      string
		name      string
		number    int32
		generated int32
	}{
		{enum: "urnetwork.sidecar.MessageType", name: "EVIDENCE", number: 0x1406, generated: int32(MessageType_EVIDENCE)},
		{enum: "urnetwork.sidecar.MessageType", name: "EVIDENCE_RESULT", number: 0x1407, generated: int32(MessageType_EVIDENCE_RESULT)},
		{enum: "urnetwork.sidecar.MessageType", name: "ENCLAVE_SETTINGS", number: 0x1408, generated: int32(MessageType_ENCLAVE_SETTINGS)},
		{enum: "urnetwork.sidecar.MessageType", name: "ENCLAVE_SETTINGS_RESULT", number: 0x1409, generated: int32(MessageType_ENCLAVE_SETTINGS_RESULT)},
		{enum: "urnetwork.sidecar.MessageType", name: "ENCLAVE_MODEL_OPEN", number: 0x140A, generated: int32(MessageType_ENCLAVE_MODEL_OPEN)},
		{enum: "urnetwork.sidecar.SignedType", name: "SIGNED_ATTACH_ORIGIN", number: 0x1808, generated: int32(bridge.SignedType_SIGNED_ATTACH_ORIGIN)},
		{enum: "urnetwork.sidecar.SignedType", name: "SIGNED_ENCLAVE_SETUP", number: 0x180A, generated: int32(bridge.SignedType_SIGNED_ENCLAVE_SETUP)},
	}
	for _, c := range cases {
		locked, ok := testWireLockValueOf(t, lock, c.enum, c.name)
		switch {
		case !ok:
			t.Errorf("%s holds no %s", testWireLockPath, c.name)
		case locked != c.number:
			t.Errorf("%s locks %s at %#x, want %#x", testWireLockPath, c.name, locked, c.number)
		}
		if c.generated != c.number {
			t.Errorf("%s is %#x, want %#x", c.name, c.generated, c.number)
		}
	}
	if int32(MessageType_EVIDENCE_RESULT) != int32(MessageType_EVIDENCE)+1 {
		t.Errorf("EVIDENCE_RESULT is not EVIDENCE's value + 1")
	}
	if int32(MessageType_ENCLAVE_SETTINGS_RESULT) != int32(MessageType_ENCLAVE_SETTINGS)+1 {
		t.Errorf("ENCLAVE_SETTINGS_RESULT is not ENCLAVE_SETTINGS's value + 1")
	}
}
