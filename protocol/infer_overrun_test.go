//go:build !ios_extension

// Wire compatibility at the direct-settlement boundary (QD-1976).
package protocol

import (
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

// Use the old seven-field descriptor so the test exercises an actual old
// decoder, including the case where it discards every unknown field.
func TestDirectOverrunOldSettlementReaders(t *testing.T) {
	schema := protodesc.ToFileDescriptorProto(File_protocol_infer_proto)
	for _, message := range schema.MessageType {
		if message.GetName() == "InferSettleAnswer" {
			message.Field = slices.DeleteFunc(message.Field, func(field *descriptorpb.FieldDescriptorProto) bool { return 8 <= field.GetNumber() })
		}
	}
	file, err := protodesc.NewFile(schema, nil)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := file.Messages().ByName("InferSettleAnswer")
	if descriptor.Fields().Len() != 7 {
		t.Fatal("old settlement schema changed")
	}
	for _, overrun := range []int64{0, 1950000000} {
		answer := &InferSettleAnswer{State: InferSettleState_INFER_SETTLE_STATE_SETTLED, ChargeNanoUsd: 2000000000, ProviderChargeNanoUsd: 2000000000, OverrunNanoUsd: overrun, BindingBudget: "agent_day"}
		current, err := proto.Marshal(answer)
		if err != nil {
			t.Fatal(err)
		}
		old := dynamicpb.NewMessage(descriptor)
		if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(current, old); err != nil {
			t.Fatal(err)
		}
		wire, err := proto.Marshal(old)
		if err != nil {
			t.Fatal(err)
		}
		result := &InferSettleAnswer{}
		if err := proto.Unmarshal(wire, result); err != nil {
			t.Fatal(err)
		}
		if result.GetChargeNanoUsd() != answer.GetChargeNanoUsd() || result.GetProviderChargeNanoUsd() != answer.GetChargeNanoUsd() || result.GetCoveredNanoUsd() != 0 || result.GetOverrunNanoUsd() != 0 || result.GetBindingBudget() != "" {
			t.Fatalf("old result %v", result)
		}
	}
}
