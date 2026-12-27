// Record kind 61's body (DESIGN-COMPUTE §36.5), pinned field by field as question
// thr-thread-record-end-check-thread-body recommends: §36.5's list in the order written, as QD-451 numbers such lists.

package protocol

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// Pin every field number so older devices can still decode the record.
func TestThreadBodyFieldsKeepTheirNumbers(t *testing.T) {
	testComputeMessageFields(t, testRecordProtoPath, "ThreadBody", 1, protowire.MaxValidNumber, []string{
		"1 thread_id bytes", "2 replaces bytes", "3 kind uint32", "4 what uint32", "5 source ThreadSource",
		"6 title string", "7 why string", "8 next string", "9 where ThreadWhere", "10 opened_ms int64",
		"11 activity_ms int64", "12 seen_ms int64", "13 state uint32", "14 close ThreadClose", "15 waits_on uint32",
		"16 default_choice string", "17 found bool", "18 unverified bool", "19 drop_ms int64",
		"20 joins repeated bytes",
	})
	testComputeMessageFields(t, testRecordProtoPath, "ThreadSource", 1, protowire.MaxValidNumber, []string{
		"1 kind uint32", "2 run_id bytes", "3 session string", "4 folder string", "5 sidecar_id bytes",
		"6 harness string", "7 model string", "8 agent_id bytes",
	})
	testComputeMessageFields(t, testRecordProtoPath, "ThreadWhere", 1, protowire.MaxValidNumber, []string{
		"1 repository string", "2 branch string", "3 paths repeated string", "4 pull_request string",
		"5 message string", "6 oid bytes", "7 count uint32", "8 worktree string", "9 at_risk bool",
		"10 refs_read_ms int64", "11 fingerprint bytes", "12 approval_ids repeated bytes",
	})
	testComputeMessageFields(t, testRecordProtoPath, "ThreadClose", 1, protowire.MaxValidNumber, []string{
		"1 by uint32", "2 at_ms int64", "3 evidence uint32", "4 text string", "5 who string",
	})
}

// A version's bytes read back whole, an unknown later field kept, so a reader from before a field keeps it.
func TestThreadBodyKeepsWhatItDoesNotKnow(t *testing.T) {
	body := &ThreadBody{
		ThreadId: bytes.Repeat([]byte{1}, 16), Kind: 2, What: 12, Title: "fix-login: 3 commits not in main",
		Where: &ThreadWhere{Repository: "/home/example/src/app", Branch: "fix-login", Count: 3},
		State: 1, WaitsOn: 1,
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	later := protowire.AppendTag(bytes.Clone(encoded), 40, protowire.VarintType)
	later = protowire.AppendVarint(later, 7)
	read := &ThreadBody{}
	if err := proto.Unmarshal(later, read); err != nil {
		t.Fatal(err)
	}
	if len(read.ProtoReflect().GetUnknown()) == 0 || read.GetTitle() != body.GetTitle() {
		t.Fatal("the later field was dropped")
	}
	again, err := proto.MarshalOptions{Deterministic: true}.Marshal(read)
	if err != nil || !bytes.Equal(again, later) {
		t.Fatalf("a version written again is not its bytes: %v", err)
	}
}
