// QD-2021 fixes the private body fields independently of adoption of
// the new record writers. Record bodies are outside the §6 envelope lock.
package protocol

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
)

// Check exact order and the lack of an accidental extra private field.
func TestScrubReservedWire(t *testing.T) {
	for _, row := range []struct {
		body   proto.Message
		fields string
		kinds  string
	}{
		{body: &RedactionBody{}, fields: "value_hmac replaces epoch rule class length fingerprint first_seen_ms first_seen_run_id first_seen_place service state decided_by decided_how decided_ms postings", kinds: "bytes message uint64 string string uint32 bytes int64 bytes string string uint32 string string int64 message"},
		{body: &RedactionPosting{}, fields: "entry_id field", kinds: "bytes string"},
		{body: &RedactedBody{}, fields: "original original_kind body erasure_id first reasoning_dropped", kinds: "message uint32 bytes bytes message bool"},
		{body: &RedactionConfirmBody{}, fields: "decision_ids erasure_ids sweeps full_ids rules_version rules_read_ms", kinds: "bytes bytes message bytes uint32 int64"},
		{body: &RedactionSweep{}, fields: "decision_id confirm_ids erasure_ids place_count reasoning_count read_ms", kinds: "bytes bytes bytes uint32 uint32 int64"},
		{body: &ShownAgainBody{}, fields: "eraser_sidecar_id entry_ids", kinds: "bytes bytes"},
	} {
		fields := row.body.ProtoReflect().Descriptor().Fields()
		names := strings.Fields(row.fields)
		kinds := strings.Fields(row.kinds)
		if len(names) != fields.Len() || len(kinds) != fields.Len() {
			t.Fatalf("%s: %d fields", proto.MessageName(row.body), fields.Len())
		}
		for i, name := range names {
			field := fields.Get(i)
			if string(field.Name()) != name || int(field.Number()) != i+1 || field.Kind().String() != kinds[i] || field.IsList() != (name == "postings" || name == "sweeps" || strings.HasSuffix(name, "_ids")) {
				t.Errorf("%s: expected %s at field %d", proto.MessageName(row.body), name, i+1)
			}
		}
	}
}
