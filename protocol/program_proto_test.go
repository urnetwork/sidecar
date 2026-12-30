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
		{message: &CanonicalAction{}, name: "predecessor_grant_id", number: 122},
		{message: &CanonicalAction{}, name: "publish_generation", number: 123},
		{message: &CanonicalAction{}, name: "category_site", number: 124},
		{message: &CanonicalAction{}, name: "follows_label", number: 125},
		{message: &ApprovalDecision{}, name: "basis", number: 17},
		{message: &SessionEntryBody{}, name: "program_id", number: 13},
		{message: &SessionEntryBody{}, name: "schedule_id", number: 14},
		{message: &ProgramBody{}, name: "manifest_sha256", number: 14},
		{message: &ProgramBody{}, name: "work_json", number: 15},
		{message: &ProgramBody{}, name: "template_json", number: 16},
		{message: &ProgramBody{}, name: "import_json", number: 17},
		{message: &ProgramBody{}, name: "starting_prompt", number: 18},
		{message: &ProgramBody{}, name: "deadline_seconds", number: 19},
		{message: &ProgramBody{}, name: "item_deadline_seconds", number: 20},
		{message: &ProgramBody{}, name: "template_health_json", number: 21},
		{message: &ProgramBody{}, name: "question_timeout_seconds", number: 22},
		{message: &ProgramAgentBody{}, name: "plan_model_picked", number: 3},
		{message: &ProgramScheduleBody{}, name: "last_time_millis", number: 15},
		{message: &ProgramScheduleBody{}, name: "narrowed_scope_json", number: 16},
		{message: &ProgramScheduleBody{}, name: "last_result_json", number: 17},
		{message: &ProgramShareBody{}, name: "revoked_millis", number: 12},
		{message: &ProgramShareBody{}, name: "audience", number: 13},
		{message: &ProgramShareBody{}, name: "store_genesis", number: 14},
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

// A kind-59 version's narrowed scope (QD-1790) round-trips, and a reader from before field 16 keeps it whole when it
// writes the body again.
func TestOldScheduleReaderKeepsNarrowedScope(t *testing.T) {
	current := &ProgramScheduleBody{
		ScheduleId: bytes.Repeat([]byte{1}, 16), ProgramId: bytes.Repeat([]byte{2}, 16), ApprovalId: bytes.Repeat([]byte{3}, 16),
		State: 1, LastTimeMillis: 1_700_000_000_000, NarrowedScopeJson: []byte(`{"format":1,"tools":["fetch"]}`),
	}
	original, err := proto.Marshal(current)
	if err != nil {
		t.Fatal(err)
	}
	opened := &ProgramScheduleBody{}
	if err := proto.Unmarshal(original, opened); err != nil || !proto.Equal(opened, current) ||
		!bytes.Equal(opened.GetNarrowedScopeJson(), current.NarrowedScopeJson) {
		t.Fatalf("the narrowed scope does not round-trip: %v", err)
	}
	prior := protodesc.ToFileDescriptorProto(File_protocol_program_proto)
	for _, message := range prior.GetMessageType() {
		if message.GetName() == "ProgramScheduleBody" {
			message.Field = message.Field[:15]
		}
	}
	descriptor, err := protodesc.NewFile(prior, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	old := dynamicpb.NewMessage(descriptor.Messages().ByName("ProgramScheduleBody"))
	if err := proto.Unmarshal(original, old); err != nil {
		t.Fatal(err)
	}
	if len(old.GetUnknown()) == 0 {
		t.Fatal("the reader from before field 16 knows it")
	}
	kept, err := proto.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	reopened := &ProgramScheduleBody{}
	if err := proto.Unmarshal(kept, reopened); err != nil || !proto.Equal(reopened, current) {
		t.Errorf("the reader from before field 16 lost the narrowed scope: %v", err)
	}
}

func TestProgramWorkDescriptorAndPreviousReader(t *testing.T) {
	current := &ProgramBody{ProgramId: bytes.Repeat([]byte{1}, 16), ManifestSha256: bytes.Repeat([]byte{2}, 32)}
	descriptor := current.ProtoReflect().Descriptor()
	field := descriptor.Fields().ByNumber(15)
	if field == nil || field.Kind() != protoreflect.BytesKind || field.IsList() || field.HasPresence() ||
		field.HasOptionalKeyword() || field.ContainingOneof() != nil || descriptor.Oneofs().Len() != 0 {
		t.Fatalf("work must be plain singular bytes on ProgramBody: %v", field)
	}
	encode := proto.MarshalOptions{Deterministic: true}
	absent, err := encode.Marshal(current)
	if err != nil {
		t.Fatal(err)
	}
	work := []byte(`{"goal":"Review files","steps":[]}`)
	current.WorkJson = work
	present, err := encode.Marshal(current)
	if err != nil {
		t.Fatal(err)
	}
	fieldBytes := append([]byte{0x7a, byte(len(work))}, work...)
	if !bytes.Equal(present, append(bytes.Clone(absent), fieldBytes...)) {
		t.Fatalf("present work did not append field 15: %x", present)
	}

	prior := protodesc.ToFileDescriptorProto(File_protocol_program_proto)
	for _, message := range prior.GetMessageType() {
		if message.GetName() == "ProgramBody" {
			if len(message.GetField()) != 22 {
				t.Fatal("unexpected ProgramBody field count")
			}
			for index, field := range message.GetField() {
				if int(field.GetNumber()) != index+1 {
					t.Fatalf("ProgramBody field %d has number %d", index+1, field.GetNumber())
				}
			}
			message.Field = message.Field[:14]
		}
	}
	file, err := protodesc.NewFile(prior, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	old := dynamicpb.NewMessage(file.Messages().ByName("ProgramBody"))
	if err := proto.Unmarshal(absent, old); err != nil || len(old.GetUnknown()) != 0 {
		t.Fatalf("the prior descriptor changed absent work: %v", err)
	}
	if err := proto.Unmarshal(present, old); err != nil || !bytes.Equal(old.GetUnknown(), fieldBytes) {
		t.Fatalf("the prior descriptor did not hold the unknown field: %x, %v", old.GetUnknown(), err)
	}
	kept, err := encode.Marshal(old)
	if err != nil || !bytes.Equal(kept, present) {
		t.Fatalf("the prior descriptor lost stored work bytes: %v", err)
	}
	if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(present, old); err != nil {
		t.Fatal(err)
	}
	dropped, err := encode.Marshal(old)
	if err != nil || !bytes.Equal(dropped, absent) {
		t.Fatalf("dropping the unknown field did not produce the stripped body: %v", err)
	}
}

// Check that a previous reader retains field 18 byte for byte when it rewrites the message.
func TestProgramStartingPromptPreviousReader(t *testing.T) {
	current := &ProgramBody{ProgramId: bytes.Repeat([]byte{1}, 16), ManifestSha256: bytes.Repeat([]byte{2}, 32)}
	field := current.ProtoReflect().Descriptor().Fields().ByNumber(18)
	if field == nil || field.Kind() != protoreflect.StringKind || field.IsList() || field.HasPresence() {
		t.Fatalf("starting_prompt must be plain singular text: %v", field)
	}
	encode := proto.MarshalOptions{Deterministic: true}
	legacy, err := encode.Marshal(current)
	if err != nil {
		t.Fatal(err)
	}
	current.StartingPrompt = "run"
	wire, err := encode.Marshal(current)
	if err != nil {
		t.Fatal(err)
	}
	extra := []byte{0x92, 0x01, 3, 'r', 'u', 'n'}
	if !bytes.Equal(wire, append(bytes.Clone(legacy), extra...)) {
		t.Fatal("starting_prompt did not append field 18")
	}
	prior := protodesc.ToFileDescriptorProto(File_protocol_program_proto)
	for _, message := range prior.GetMessageType() {
		if message.GetName() == "ProgramBody" {
			message.Field = message.Field[:15]
		}
	}
	file, err := protodesc.NewFile(prior, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	old := dynamicpb.NewMessage(file.Messages().ByName("ProgramBody"))
	if err := proto.Unmarshal(wire, old); err != nil || !bytes.Equal(old.GetUnknown(), extra) {
		t.Fatal("prior reader did not hold the unknown prompt")
	}
	kept, err := encode.Marshal(old)
	if err != nil || !bytes.Equal(kept, wire) {
		t.Fatal("prior reader lost the stored prompt")
	}
}

// An older application can forward either kind of bound without knowing
// it. Reopening the program still verifies its standing approval digest.
func TestProgramDeadlinePreviousReader(t *testing.T) {
	prior := protodesc.ToFileDescriptorProto(File_protocol_program_proto)
	for _, message := range prior.GetMessageType() {
		if message.GetName() == "ProgramBody" {
			fields := message.Field[:0]
			for _, field := range message.Field {
				if field.GetNumber() != 19 && field.GetNumber() != 20 {
					fields = append(fields, field)
				}
			}
			message.Field = fields
		}
	}
	descriptor, err := protodesc.NewFile(prior, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	for _, current := range []*ProgramBody{{DeadlineSeconds: 1800}, {ItemDeadlineSeconds: 7200}} {
		raw, err := proto.Marshal(current)
		if err != nil || len(raw) == 0 {
			t.Fatal("no encoded deadline")
		}
		old := dynamicpb.NewMessage(descriptor.Messages().ByName("ProgramBody"))
		if err := proto.Unmarshal(raw, old); err != nil || !bytes.Equal(raw, old.GetUnknown()) {
			t.Fatalf("prior reader lost the clock: %v", err)
		}
		kept, err := proto.Marshal(old)
		reopened := &ProgramBody{}
		if err != nil || proto.Unmarshal(kept, reopened) != nil || !proto.Equal(reopened, current) {
			t.Fatalf("forwarded deadline changed %+v", reopened)
		}
	}
}

// Exercise the prior 15-field reader, including the previous nested agent.
// This is a wire round trip. A reader that drops unknown fields cannot rely
// on its resulting bytes to approve or replace a newer sealed manifest.
func TestProgramVersionPreviousReader(t *testing.T) {
	prior := protodesc.ToFileDescriptorProto(File_protocol_program_proto)
	for _, message := range prior.GetMessageType() {
		switch message.GetName() {
		case "ProgramBody":
			message.Field = message.Field[:15]
		case "ProgramAgentBody":
			message.Field = message.Field[:2]
		}
	}
	file, err := protodesc.NewFile(prior, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	encode := proto.MarshalOptions{Deterministic: true}
	for _, current := range []*ProgramBody{
		{Kind: 1, StartingPrompt: "draft", DeadlineSeconds: 1800, Agents: []*ProgramAgentBody{{Role: "entry", PlanModelPicked: true}}},
		{Kind: 4, TemplateJson: []byte("{}"), ItemDeadlineSeconds: 7200},
		{Kind: 5, ImportJson: []byte("{}")},
	} {
		want := proto.Clone(current).(*ProgramBody)
		want.StartingPrompt = ""
		want.TemplateJson = nil
		want.ImportJson = nil
		want.DeadlineSeconds = 0
		want.ItemDeadlineSeconds = 0
		for _, agent := range want.Agents {
			agent.PlanModelPicked = false
		}
		wire, err := encode.Marshal(current)
		if err != nil {
			t.Fatal(err)
		}
		for _, discard := range []bool{false, true} {
			old := dynamicpb.NewMessage(file.Messages().ByName("ProgramBody"))
			decode := proto.UnmarshalOptions{DiscardUnknown: discard}
			if err := decode.Unmarshal(wire, old); err != nil {
				t.Fatal(err)
			}
			expected := current
			if discard {
				expected = want
			}
			kept, err := encode.Marshal(old)
			reopened := &ProgramBody{}
			if err != nil || proto.Unmarshal(kept, reopened) != nil || !proto.Equal(reopened, expected) {
				t.Fatalf("prior reader changed kind %d with discard=%t", current.Kind, discard)
			}
		}
	}
}

// Field 21 must survive a legacy transport. A projection that has lost
// the private health data cannot be reused as an execution approval.
func TestProgramHealthPreviousReader(t *testing.T) {
	current := &ProgramBody{Kind: 4, TemplateJson: []byte("{}")}
	field := current.ProtoReflect().Descriptor().Fields().ByNumber(21)
	if field == nil || field.Kind() != protoreflect.BytesKind || field.IsList() || field.HasPresence() || field.ContainingOneof() != nil {
		t.Fatal("expected one implicit bytes field for private health")
	}
	prior := protodesc.ToFileDescriptorProto(File_protocol_program_proto)
	for _, message := range prior.GetMessageType() {
		if message.GetName() == "ProgramBody" {
			if len(message.GetField()) != 22 || message.GetField()[20].GetNumber() != 21 || message.GetField()[21].GetNumber() != 22 {
				t.Fatal("unexpected ProgramBody field order")
			}
			message.Field = message.Field[:20]
		}
	}
	file, err := protodesc.NewFile(prior, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	encode := proto.MarshalOptions{Deterministic: true}
	legacy, err := encode.Marshal(current)
	if err != nil {
		t.Fatal(err)
	}
	current.TemplateHealthJson = []byte(`{"rules":[]}`)
	wire, err := encode.Marshal(current)
	if err != nil {
		t.Fatal(err)
	}
	extra := append([]byte{0xaa, 0x01, byte(len(current.TemplateHealthJson))}, current.TemplateHealthJson...)
	if !bytes.Equal(wire, append(bytes.Clone(legacy), extra...)) {
		t.Fatal("private health did not append field 21")
	}
	for _, discard := range []bool{false, true} {
		old := dynamicpb.NewMessage(file.Messages().ByName("ProgramBody"))
		decode := proto.UnmarshalOptions{DiscardUnknown: discard}
		if err := decode.Unmarshal(wire, old); err != nil {
			t.Fatal(err)
		}
		expected, unknown := wire, extra
		if discard {
			expected, unknown = legacy, nil
		}
		kept, err := encode.Marshal(old)
		if err != nil || !bytes.Equal(old.GetUnknown(), unknown) || !bytes.Equal(kept, expected) {
			t.Fatalf("legacy health behavior changed with discard=%t", discard)
		}
	}
}
