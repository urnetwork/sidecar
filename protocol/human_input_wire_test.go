// QD-2000 and RECORD §5.1. A private authorization is a local statement
// only, independent of the ordinary approval registry.
package protocol

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Check the generated registry, withdrawn slots and frozen value together.
func TestHumanInputWireNumber(t *testing.T) {
	const name = "SIGNED_HUMAN_INPUT"
	if bridge.SignedType_SIGNED_HUMAN_INPUT != 0x180C || bridge.SignedType_name[0x180C] != name || bridge.SignedType_value[name] != 0x180C {
		t.Fatal("wrong private authorization number")
	}
	for _, number := range []int32{0x1807, 0x180B} {
		if _, ok := bridge.SignedType_name[number]; ok {
			t.Errorf("assigned unused slot %#x", number)
		}
	}
	for _, enum := range testReadWireLock(t).Enums {
		if enum.Name == "urnetwork.sidecar.SignedType" {
			for _, value := range enum.Values {
				if value.Name == name && value.Number == 0x180C {
					return
				}
			}
		}
	}
	t.Fatal("wire lock is missing the private authorization number")
}
