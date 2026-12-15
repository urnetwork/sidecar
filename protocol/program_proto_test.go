package protocol

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"
)

func TestProgramProtoFields(t *testing.T) {
	for _, check := range []struct {
		message proto.Message
		name    protoreflect.Name
		number  protoreflect.FieldNumber
	}{
		{message: &CanonicalAction{}, name: "device_action", number: 90},
		{message: &CanonicalAction{}, name: "open_routes", number: 120},
		{message: &CanonicalAction{}, name: "visitor_pays", number: 121},
		{message: &ApprovalDecision{}, name: "basis", number: 17},
		{message: &SessionEntryBody{}, name: "program_id", number: 13},
		{message: &SessionEntryBody{}, name: "schedule_id", number: 14},
		{message: &ProgramBody{}, name: "manifest_sha256", number: 14},
		{message: &ProgramScheduleBody{}, name: "last_time_millis", number: 15},
		{message: &ProgramShareBody{}, name: "revoked_millis", number: 12},
	} {
		descriptor := check.message.ProtoReflect().Descriptor()
		if field := descriptor.Fields().ByName(check.name); field == nil || field.Number() != check.number {
			t.Errorf("%s.%s must take field %d", descriptor.Name(), check.name, check.number)
		}
	}
	reserved := (&CanonicalAction{}).ProtoReflect().Descriptor().ReservedRanges()
	for field := protoreflect.FieldNumber(91); field <= 119; field += 1 {
		if !reserved.Has(field) {
			t.Errorf("CanonicalAction field %d is free", field)
		}
	}
}

func TestOldSessionReaderKeepsProgramFields(t *testing.T) {
	current := &SessionEntryBody{
		NodeId: bytes.Repeat([]byte{1}, 16), ProgramId: bytes.Repeat([]byte{2}, 16), ScheduleId: bytes.Repeat([]byte{3}, 16),
	}
	original, err := proto.Marshal(current)
	if err != nil {
		t.Fatal(err)
	}
	prior := protodesc.ToFileDescriptorProto(File_protocol_record_proto)
	for _, message := range prior.GetMessageType() {
		if message.GetName() == "SessionEntryBody" {
			message.Field = message.Field[:12]
		}
	}
	descriptor, err := protodesc.NewFile(prior, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	old := dynamicpb.NewMessage(descriptor.Messages().ByName("SessionEntryBody"))
	if err := proto.Unmarshal(original, old); err != nil {
		t.Fatal(err)
	}
	kept, err := proto.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	opened := &SessionEntryBody{}
	if err := proto.Unmarshal(kept, opened); err != nil || !proto.Equal(opened, current) {
		t.Errorf("old reader lost session metadata: %v", err)
	}
}
