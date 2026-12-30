// The version-5 action and approval extensions and attached context, read from their descriptors. Field numbers,
// types and reservations in DESIGN-COMPUTE §§7.12, 16.3, 23.9, 25.10, 27.9, 28.8 and 29.10 stay exact here as in
// the fence guard. The descriptor also keeps the version-6 publish fields from QD-1510.

package protocol

import (
	"fmt"
	"slices"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

// record.proto's path, as protoc registers it.
const testRecordProtoPath = "protocol/record.proto"

// A field as "number name type", a list's type read "repeated type", a message's by its name.
func testComputeFieldLine(field protoreflect.FieldDescriptor) string {
	typeName := field.Kind().String()
	switch field.Kind() {
	case protoreflect.MessageKind, protoreflect.GroupKind:
		typeName = string(field.Message().Name())
	case protoreflect.EnumKind:
		typeName = string(field.Enum().Name())
	}
	if field.IsList() {
		typeName = "repeated " + typeName
	}
	return fmt.Sprintf("%d %s %s", field.Number(), field.Name(), typeName)
}

// The registered message of this package named name, which the file at path declares.
func testComputeMessage(t *testing.T, path string, name string) protoreflect.MessageDescriptor {
	t.Helper()
	descriptor, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName("urnetwork.sidecar." + name))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	message, ok := descriptor.(protoreflect.MessageDescriptor)
	if !ok {
		t.Fatalf("%s is no message", name)
	}
	if message.ParentFile().Path() != path {
		t.Errorf("%s is in %s", name, message.ParentFile().Path())
	}
	return message
}

// Holds the fields of path's message name whose numbers lie in [first, last] to want, in number order, and holds that
// it nests and carries nothing a fence cannot write: no oneof, no optional field, no nested message or enum, no option.
func testComputeMessageFields(t *testing.T, path string, name string, first protoreflect.FieldNumber, last protoreflect.FieldNumber, want []string) {
	t.Helper()
	message := testComputeMessage(t, path, name)
	inRange := []protoreflect.FieldDescriptor{}
	fields := message.Fields()
	for i := range fields.Len() {
		if field := fields.Get(i); first <= field.Number() && field.Number() <= last {
			inRange = append(inRange, field)
		}
	}
	slices.SortFunc(inRange, func(a protoreflect.FieldDescriptor, b protoreflect.FieldDescriptor) int {
		return int(a.Number()) - int(b.Number())
	})
	got := []string{}
	for _, field := range inRange {
		got = append(got, testComputeFieldLine(field))
		if field.HasOptionalKeyword() || proto.Size(field.Options()) != 0 {
			t.Errorf("%s.%s is optional or sets options", name, field.Name())
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s's fields %d to %d:\n got %q\nwant %q", name, first, last, got, want)
	}
	if message.Oneofs().Len() != 0 || message.Messages().Len() != 0 || message.Enums().Len() != 0 {
		t.Errorf("%s holds a oneof or nests a declaration", name)
	}
	if proto.Size(message.Options()) != 0 {
		t.Errorf("%s sets options", name)
	}
}

// The numbers message reserves.
func testComputeReserved(message protoreflect.MessageDescriptor) []protoreflect.FieldNumber {
	numbers := []protoreflect.FieldNumber{}
	ranges := message.ReservedRanges()
	for i := range ranges.Len() {
		for number := ranges.Get(i)[0]; number < ranges.Get(i)[1]; number++ {
			numbers = append(numbers, number)
		}
	}
	slices.Sort(numbers)
	return numbers
}

// Every number from first to last.
func testComputeNumbers(first protoreflect.FieldNumber, last protoreflect.FieldNumber) []protoreflect.FieldNumber {
	numbers := []protoreflect.FieldNumber{}
	for number := first; number <= last; number++ {
		numbers = append(numbers, number)
	}
	return numbers
}

// The version-5 action fields and the two version-6 publish fields. DESIGN's fields 1 to 41 keep their
// original positions and reservations, and field 38 holds CanonicalActionDetail5 at version 5.
func TestCanonicalActionVersion5Descriptor(t *testing.T) {
	testComputeMessageFields(t, testRecordProtoPath, "CanonicalAction", 42, 79, []string{
		"42 enclave EnclaveFields",
		"43 budget BudgetFields",
		"44 url string",
		"45 tool string",
		"46 send SendFields",
		"47 context ContextFields",
		"48 taint_reasons repeated string",
		"49 took_tainted bool",
		"50 calendar_label string",
		"51 calendar_host string",
		"52 calendar_audience string",
		"53 calendar_events repeated CalendarEventAction",
		"54 calendar_link bytes",
		"55 calendar_target bytes",
		"56 calendar_name string",
		"60 service_call ServiceCallFields",
		"70 auto AutoFields",
	})
	action := testComputeMessage(t, testRecordProtoPath, "CanonicalAction")
	// §28.8's field 80, kind 27's, with 81 to 89 reserved (support-skill)
	testComputeMessageFields(t, testRecordProtoPath, "CanonicalAction", 80, 89, []string{"80 support SupportFields"})
	// Programs use field 90 for kinds 28 and 29 and reserve 91 to 119 (QD-1675).
	testComputeMessageFields(t, testRecordProtoPath, "CanonicalAction", 90, 119, []string{"90 device_action DeviceActionFields"})
	// A publish's version-6 sign-in fields (QD-1510), a version-7 re-file's predecessor and publication (QD-1867),
	// a version-9 mail category's site and the label a rotation replaces, and a version-10 request's one agent, its
	// level and its limit.
	testComputeMessageFields(t, testRecordProtoPath, "CanonicalAction", 120, 129, []string{"120 open_routes bool", "121 visitor_pays uint32",
		"122 predecessor_grant_id bytes", "123 publish_generation bytes", "124 category_site string", "125 follows_label string",
		"126 agent_id bytes", "127 agent_level uint32", "128 spend_limit_nano_usd uint64"})
	if action.Fields().Len() != 41-4+17+1+1+2+2+2+3 {
		t.Errorf("CanonicalAction holds %d fields", action.Fields().Len())
	}
	for number := protoreflect.FieldNumber(1); number <= 41; number++ {
		reserved := number == 23 || number == 24 || number == 25 || number == 34
		if (action.Fields().ByNumber(number) == nil) != reserved {
			t.Errorf("CanonicalAction's field %d", number)
		}
	}
	wantReserved := slices.Concat(
		[]protoreflect.FieldNumber{23, 24, 25, 34},
		testComputeNumbers(57, 59), testComputeNumbers(61, 69), testComputeNumbers(71, 79), testComputeNumbers(81, 89),
		testComputeNumbers(91, 119),
	)
	if got := testComputeReserved(action); !slices.Equal(got, wantReserved) {
		t.Errorf("CanonicalAction reserves %v", got)
	}

	testComputeMessageFields(t, testRecordProtoPath, "EnclaveFields", 1, protowire.MaxValidNumber, []string{
		"1 enclave_id bytes", "2 name string", "3 shape string", "4 provider string", "5 label string",
		"6 price_per_hour uint64", "7 incarnation uint64", "8 reserve_month uint32", "9 reserve_nano_usd uint64", "10 region string",
	})
	testComputeMessageFields(t, testRecordProtoPath, "BudgetFields", 1, protowire.MaxValidNumber, []string{
		"1 agent_id bytes", "2 period uint32", "3 amount uint64", "4 current uint64",
	})
	testComputeMessageFields(t, testRecordProtoPath, "SendFields", 1, protowire.MaxValidNumber, []string{
		"1 target_agent string", "2 target_agent_id bytes", "3 target_member_id bytes", "4 mode uint32", "5 text string",
		"6 stdin string", "7 cwd string", "8 refs repeated RefFields", "9 model string", "10 tools repeated string",
		"11 budget BudgetFields",
	})
	testComputeMessageFields(t, testRecordProtoPath, "RefFields", 1, protowire.MaxValidNumber, []string{"1 repo_id bytes", "2 path string", "3 version uint64"})
	testComputeMessageFields(t, testRecordProtoPath, "ContextFields", 1, protowire.MaxValidNumber, []string{
		"1 run_id bytes", "2 entry_id bytes", "3 nodes uint32", "4 flagged uint32", "5 untrusted uint32",
		"6 mail_messages uint32", "7 calendar_events uint32", "8 fetched_pages uint32", "9 service_results uint32",
		"10 act uint32",
	})
	testComputeMessageFields(t, testRecordProtoPath, "CalendarEventAction", 1, protowire.MaxValidNumber, []string{
		"1 operation uint32", "2 uid string", "3 occurrence string", "4 expected string", "5 title string",
		"6 start string", "7 end string", "8 zone string", "9 all_day bool", "10 recurrence string", "11 location string",
		"12 reminders repeated string", "13 attendees repeated string", "14 mails repeated string",
		"15 description string", "16 before CalendarEventFields", "17 source string",
	})
	testComputeMessageFields(t, testRecordProtoPath, "CalendarEventFields", 1, protowire.MaxValidNumber, []string{
		"1 title string", "2 start string", "3 end string", "4 zone string", "5 all_day bool", "6 recurrence string",
		"7 location string", "8 reminders repeated string", "9 attendees repeated string", "10 description string",
	})
	testComputeMessageFields(t, testRecordProtoPath, "ServiceCallFields", 1, protowire.MaxValidNumber, []string{
		"1 connection bytes", "2 label string", "3 service string", "4 account string", "5 method string",
		"6 path string", "7 query string", "8 content_type string", "9 body string", "10 class uint32",
		"11 feature string",
	})
	testComputeMessageFields(t, testRecordProtoPath, "AutoFields", 1, protowire.MaxValidNumber, []string{"1 basis uint32", "2 rules repeated uint32"})
	testComputeMessageFields(t, testRecordProtoPath, "SupportFields", 1, protowire.MaxValidNumber, []string{
		"1 product string", "2 entry string", "3 kind uint32", "4 text string", "5 bundle BundleManifest",
		"6 files repeated FileFields", "7 client_ref bytes", "8 readers uint32", "9 reader_scope bytes",
		"10 rating uint32", "11 worked uint32",
	})
	testComputeMessageFields(t, testRecordProtoPath, "BundleManifest", 1, protowire.MaxValidNumber, []string{
		"1 events uint32", "2 first int64", "3 last int64", "4 bytes uint64", "5 sha256 bytes", "6 codes repeated BundleCodeCount",
	})
	testComputeMessageFields(t, testRecordProtoPath, "BundleCodeCount", 1, protowire.MaxValidNumber, []string{"1 component string", "2 code string", "3 count uint32"})
	testComputeMessageFields(t, testRecordProtoPath, "FileFields", 1, protowire.MaxValidNumber, []string{"1 name string", "2 type uint32", "3 size uint64", "4 sha256 bytes"})
	testComputeMessageFields(t, testRecordProtoPath, "CanonicalActionDetail5", 1, protowire.MaxValidNumber, []string{
		"1 name string", "2 role uint32", "3 harness string", "4 grant_id bytes", "5 import ImportFields",
	})
	testComputeMessageFields(t, testRecordProtoPath, "ImportFields", 1, protowire.MaxValidNumber, []string{
		"1 source string", "2 ref string", "3 commit string", "4 tree_sha256 bytes", "5 formats repeated string", "6 harness string", "7 model string", "8 size string", "9 setup_hosts repeated string", "10 egress string", "11 runtime_hosts repeated string", "12 env repeated ImportEnv", "13 repo string", "14 on repeated string", "15 off repeated string", "16 idle_stop uint32", "17 budget_month uint64", "18 featured FeaturedRef", "19 licences repeated ImportLicence", "20 update_of string", "21 setup_minutes uint32",
	})
	testComputeMessageFields(t, testRecordProtoPath, "ImportEnv", 1, protowire.MaxValidNumber, []string{"1 name string", "2 value string"})
	testComputeMessageFields(t, testRecordProtoPath, "ImportLicence", 1, protowire.MaxValidNumber, []string{"1 path string", "2 spdx string"})
	testComputeMessageFields(t, testRecordProtoPath, "FeaturedRef", 1, protowire.MaxValidNumber, []string{
		"1 name string", "2 release string", "3 sha256 bytes",
	})

	// field 38 stays one bytes field at every version, the version telling its message
	if sealed := action.Fields().ByNumber(38); sealed == nil || sealed.Kind() != protoreflect.BytesKind || sealed.Name() != "sealed_detail" {
		t.Errorf("CanonicalAction's field 38 is %v", sealed)
	}

	// §16.3's kinds, appended to DESIGN's 1 to 18 in their order
	wantKinds := map[int32]string{
		0:  "SIDECAR_ACTION_KIND_UNSPECIFIED",
		19: "SIDECAR_ACTION_KIND_ENCLAVE_CREATE",
		20: "SIDECAR_ACTION_KIND_ENCLAVE_EGRESS_DIRECT",
		21: "SIDECAR_ACTION_KIND_COMPUTE_BUDGET_RAISE",
		22: "SIDECAR_ACTION_KIND_ENCLAVE_DELETE",
		23: "SIDECAR_ACTION_KIND_FETCH_UNLISTED_URL",
		24: "SIDECAR_ACTION_KIND_TAINTED_SEND",
		25: "SIDECAR_ACTION_KIND_CALENDAR_WRITE",
		26: "SIDECAR_ACTION_KIND_SERVICE_WRITE",
		27: "SIDECAR_ACTION_KIND_SUPPORT_SEND",
		28: "SIDECAR_ACTION_KIND_PROGRAM_SHARE",
		29: "SIDECAR_ACTION_KIND_PROGRAM_SCHEDULE",
		30: "SIDECAR_ACTION_KIND_MAIL_UNSUBSCRIBE",
		31: "SIDECAR_ACTION_KIND_DELIVERY_REVIEW",
		32: "SIDECAR_ACTION_KIND_THREADS_FINISH",
		33: "SIDECAR_ACTION_KIND_GIT_REPOSITORY_USE",
		34: "SIDECAR_ACTION_KIND_GIT_PUSH",
		35: "SIDECAR_ACTION_KIND_ASSISTANT_USE",
		36: "SIDECAR_ACTION_KIND_GIVEN_FOLDER_CHANGE",
		37: "SIDECAR_ACTION_KIND_REPOSITORY_CREATE",
	}
	for number, name := range wantKinds {
		if SidecarActionKind_name[number] != name {
			t.Errorf("kind %d is %q", number, SidecarActionKind_name[number])
		}
	}
	if len(SidecarActionKind_name) != 38 || SidecarActionKind_name[18] != "SIDECAR_ACTION_KIND_MAIL_TLS_UNAUTHENTICATED" {
		t.Errorf("SidecarActionKind holds %d values", len(SidecarActionKind_name))
	}
}

// §23.9's selected at version 2, §27.9's automatic decision at version 3 and §29.10's standing basis at version 4;
// version 5, a computer's own unlock (DESIGN.md §16.6), adds a channel and no field.
func TestApprovalDecisionVersions2Through5Descriptor(t *testing.T) {
	testComputeMessageFields(t, testRecordProtoPath, "ApprovalDecision", 1, protowire.MaxValidNumber, []string{
		"1 approval_id bytes", "2 request_sha256 bytes", "3 payload_sha256 bytes", "4 decision uint32", "5 uses uint32",
		"6 not_after_millis int64", "7 approver_member_id bytes", "8 channel uint32", "9 sshsig bytes",
		"10 evidence_sha256 bytes", "11 requester_sidecar_id bytes", "12 auth_pin AuthPin", "13 version uint32",
		"14 selected repeated uint32", "15 auto bool", "16 auto_verdict AutoVerdict", "17 basis StandingBasis",
	})
	if len(testComputeReserved(testComputeMessage(t, testRecordProtoPath, "ApprovalDecision"))) != 0 {
		t.Error("ApprovalDecision reserves a number")
	}
	if ApprovalChannel_name[4] != "APPROVAL_CHANNEL_AUTO" || ApprovalChannel_name[5] != "APPROVAL_CHANNEL_STANDING" ||
		ApprovalChannel_name[6] != "APPROVAL_CHANNEL_UNLOCK" || len(ApprovalChannel_name) != 7 {
		t.Errorf("ApprovalChannel holds %v", ApprovalChannel_name)
	}
	testComputeMessageFields(t, testRecordProtoPath, "StandingBasis", 1, protowire.MaxValidNumber, []string{
		"1 approval_id bytes", "2 payload_sha256 bytes",
	})
	// selected is packed, as every repeated scalar of proto3 is: one record, whatever the count
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(&ApprovalDecision{Selected: []uint32{0, 2, 3}, Version: 2})
	if err != nil {
		t.Fatal(err)
	}
	if want := []byte{0x68, 0x02, 0x72, 0x03, 0x00, 0x02, 0x03}; !slices.Equal(encoded, want) {
		t.Errorf("a version-2 decision encodes as %x", encoded)
	}
}

// §27.9's AutoVerdict, field for field as its fence writes it.
func TestAutoVerdictDescriptor(t *testing.T) {
	if AutoRule_AUTO_RULE_HARNESS_RUN != 17 || AutoRule_AUTO_RULE_FLOOR != 18 || AutoRule_AUTO_RULE_UNTRUSTED_TARGET != 19 ||
		AutoRule_AUTO_RULE_FIRST_IN_SESSION != 20 {
		t.Error("the attached harness, support floor, untrusted target and first change rules must remain distinct")
	}
	testComputeMessageFields(t, testRecordProtoPath, "AutoVerdict", 1, protowire.MaxValidNumber, []string{
		"1 verdict uint32", "2 reason uint32", "3 score uint32", "4 threshold uint32", "5 model string",
		"6 model_sha256 bytes", "7 inputs_sha256 bytes", "8 windows uint32", "9 run_count uint32", "10 day_count uint32",
	})
	if len(testComputeReserved(testComputeMessage(t, testRecordProtoPath, "AutoVerdict"))) != 0 {
		t.Error("AutoVerdict reserves a number")
	}
}

// A single vault-only object carries the requesting identity. The flat draft cannot reclaim a name or tag (QD-1989).
func TestRecordAttachedRunDescriptor(t *testing.T) {
	testComputeMessageFields(t, testRecordProtoPath, "ContextBody", 17, 21, []string{
		"17 prompts repeated string", "18 run AttachedRun",
	})
	testComputeMessageFields(t, testRecordProtoPath, "AttachedRun", 1, protowire.MaxValidNumber, []string{
		"1 thread_id bytes", "2 sidecar_id bytes", "3 member_id bytes", "4 agent string", "5 tainted bool",
	})
	message := testComputeMessage(t, testRecordProtoPath, "ContextBody")
	for _, number := range []protoreflect.FieldNumber{19, 20, 21} {
		if !message.ReservedRanges().Has(number) {
			t.Errorf("unreserved context tag %d", number)
		}
	}
	for _, name := range []protoreflect.Name{"run_thread", "asked_sidecar_id", "asked_agent_label", "asked_tainted"} {
		if !message.ReservedNames().Has(name) {
			t.Errorf("unreserved context name %s", name)
		}
	}
}

// The number appears in a tainted send's action and in its automatic-approval refusal.
func TestRecordHarnessRuleDescriptor(t *testing.T) {
	rule := AutoRule_AUTO_RULE_HARNESS_RUN
	if rule.Number() != 17 || rule.String() != "AUTO_RULE_HARNESS_RUN" || AutoRule_AUTO_RULE_ATTACHMENT.Number() != 16 {
		t.Fatal("attached harness rule displaced a previously assigned number")
	}
}
