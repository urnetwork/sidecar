package sidecar

// A record query's rows at the result guard.

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Fills message's ids, hashes and keys, and those of the messages in it, with bytes drawn from seed.
func fillRecordGuardBytes(message protoreflect.Message, seed string, byteCount int, depth int) {
	fields := message.Descriptor().Fields()
	for i := 0; i < fields.Len(); i += 1 {
		field := fields.Get(i)
		if field.IsMap() {
			continue
		}
		var value protoreflect.Value
		switch field.Kind() {
		case protoreflect.BytesKind:
			drawn := sha256.Sum256(fmt.Appendf(nil, "%s/%s", seed, field.FullName()))
			value = protoreflect.ValueOfBytes(slices.Clone(drawn[:byteCount]))
		case protoreflect.MessageKind:
			if depth == 0 {
				continue
			}
			if field.IsList() {
				value = message.Mutable(field).List().NewElement()
			} else {
				value = message.NewField(field)
			}
			fillRecordGuardBytes(value.Message(), seed, byteCount, depth-1)
		default:
			continue
		}
		if field.IsList() {
			message.Mutable(field).List().Append(value)
		} else {
			message.Set(field, value)
		}
	}
}

// A record entry's ids and hashes are public, and record_query answers them to an agent: no kind's body reads as
// holding a credential, which would refuse every page the entry is on (TEAM-8's auditor).
func TestRecordQueryRowsPassTheResultGuard(t *testing.T) {
	for _, kind := range RecordKinds() {
		refused := map[string]bool{}
		for _, byteCount := range []int{16, 32} {
			for draw := range 16 {
				seed := fmt.Sprintf("%s/%d/%d", kind, byteCount, draw)
				message, signed := proto.Message(nil), false
				if message, _, signed = kind.NewSignedBody(); !signed {
					held := false
					if message, held = kind.NewBody(); !held {
						continue
					}
				}
				fillRecordGuardBytes(message.ProtoReflect(), seed, byteCount, 3)
				body, err := proto.Marshal(message)
				if err != nil {
					t.Fatal(err)
				}
				if signed {
					if body, err = proto.Marshal(&bridge.Signed{Body: body}); err != nil {
						t.Fatal(err)
					}
				}
				for name, value := range recordQueryBodyFields(kind, body) {
					text, err := json.Marshal(map[string]any{name: value})
					if err != nil {
						t.Fatal(err)
					}
					if match := NewSecretMatcher(nil, nil).Match(text); match != nil {
						refused[name] = true
					}
				}
			}
		}
		if 0 < len(refused) {
			t.Errorf("a %s entry's %s reads as a credential", kind, slices.Sorted(maps.Keys(refused)))
		}
	}
}
