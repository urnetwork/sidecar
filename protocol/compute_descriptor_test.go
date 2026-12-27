// compute.proto held to numbers written here (BAL-M13-01; DESIGN-COMPUTE §6.6, §21.5; CONTRACTS C-36): BAL holds the
// file, and the design writes five of its messages as compute.proto's, §6.6's ComputeInferHeader and §21.5's four
// search messages, which C-36 moved to INFER's infer.proto and SRCH's websearch.proto with the design's names and
// numbers, so one declaration stands for each. What compute.proto declares is BAL-M12-16's kind-21 bodies, which the
// design gives no fence (testUnfencedFence holds them as written), and this keeps their numbers too, so a change to
// both the proto and the unfenced fence at once still fails.

package protocol

import (
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

const testComputeProtoPath = "protocol/compute.proto"

// Each message compute.proto declares, its fields in declaration order: POST compute/v1/budget/raise's request and its
// stored answer (§14.3, §16.3's kind 21), numbered in the order written (BAL-M12-16).
var testComputeProtoFields = map[protoreflect.Name][]string{
	"ComputeBudgetRaiseRequest": {"1 decisions repeated bytes", "2 action bytes"},
	"ComputeBudgetRaiseAnswer": {
		"1 approval_id bytes", "2 use_index uint32", "3 subject_id bytes", "4 period uint32", "5 amount uint64",
		"6 expire_ms int64", "7 device_only bool", "8 create_ms int64",
	},
}

// The messages DESIGN-COMPUTE.md writes as compute.proto's, each with the file C-36 places it in and its fields as the
// design's fence prints them.
var testComputeDesignPlacements = []struct {
	name   protoreflect.Name
	path   string
	fields []string
	// INFER's task declares it (compute-plan-inference-small-readings); until then no file does, which the fence test
	// reports unbuilt rather than as a mismatch
	unbuiltAllowed bool
}{
	{
		name: "ComputeInferHeader", path: "protocol/infer.proto", unbuiltAllowed: true,
		fields: []string{
			"1 catalog_version uint64", "2 model string", "3 instance_id string", "4 e2e_nonce string",
			"5 max_input_tokens uint32", "6 max_output_tokens uint32", "7 request_id bytes", "8 agent_id bytes", "9 stream bool",
		},
	},
	{
		name: "ComputeSearchAuthorizeRequest", path: "protocol/websearch.proto",
		fields: []string{
			"1 catalog_version uint64", "2 request_id bytes", "3 agent_id bytes", "4 attempt uint32", "5 sealed_payee bytes",
			"6 amount uint64", "7 asset bytes", "8 network string", "9 outcomes SearchOutcomes", "10 engine string",
		},
	},
	{name: "SearchPayee", path: "protocol/websearch.proto", fields: []string{"1 pay_to bytes", "2 nonce bytes"}},
	{
		name: "SearchOutcomes", path: "protocol/websearch.proto",
		fields: []string{"1 ok uint32", "2 provider_error uint32", "3 timeout uint32", "4 refused uint32", "5 engines repeated SearchEngineOutcomes"},
	},
	{
		name: "SearchEngineOutcomes", path: "protocol/websearch.proto",
		fields: []string{
			"1 engine string", "2 ok uint32", "3 provider_error uint32", "4 timeout uint32", "5 refused uint32", "6 passed_unavailable uint32",
			"7 passed_refused uint32", "8 passed_rate_limited uint32", "9 passed_price uint32", "10 passed_payee uint32", "11 passed_offer uint32",
			"12 passed_closed uint32",
		},
	},
	{
		name: "ComputeSearchAuthorization", path: "protocol/websearch.proto",
		fields: []string{
			"1 from bytes", "2 to bytes", "3 value uint64", "4 valid_after_s int64", "5 valid_before_s int64", "6 nonce bytes",
			"7 signature bytes",
		},
	},
}

// A message's fields as their lines read.
func testComputeFieldLines(message protoreflect.MessageDescriptor) []string {
	lines := []string{}
	for i := range message.Fields().Len() {
		lines = append(lines, testFieldLine(message.Fields().Get(i)))
	}
	return lines
}

// compute.proto registers by its root-relative path in the one package, declares the messages listed at their numbers
// and in their order, with no oneof, nothing nested, no enum, no service and no reservation, and none of the five the
// design writes as compute.proto's; each of those stands once, in the file C-36 places it in, with the design's
// numbers, ComputeInferHeader alone allowed to be unbuilt until INFER declares it.
func TestComputeProtoFieldNumbers(t *testing.T) {
	file := testFile(t, testComputeProtoPath)
	if file.Package() != testProtoPackage {
		t.Errorf("%s is package %s", testComputeProtoPath, file.Package())
	}
	if file.Enums().Len() != 0 || file.Services().Len() != 0 || file.Extensions().Len() != 0 {
		t.Errorf("%s declares an enum, a service or an extension", testComputeProtoPath)
	}
	messages := file.Messages()
	if messages.Len() != len(testComputeProtoFields) {
		t.Errorf("%s declares %d messages, and %d are listed", testComputeProtoPath, messages.Len(), len(testComputeProtoFields))
	}
	for i := range messages.Len() {
		message := messages.Get(i)
		want, ok := testComputeProtoFields[message.Name()]
		if !ok {
			t.Errorf("%s declares %s, which is not listed (CONTRACTS C-36 places the design's compute.proto messages elsewhere)", testComputeProtoPath, message.Name())
			continue
		}
		if got := testComputeFieldLines(message); !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", message.Name(), got, want)
		}
		if message.Oneofs().Len() != 0 || message.Messages().Len() != 0 || message.Enums().Len() != 0 {
			t.Errorf("%s holds a oneof or nests a declaration", message.Name())
		}
		if message.ReservedRanges().Len() != 0 || message.ReservedNames().Len() != 0 {
			t.Errorf("%s reserves numbers", message.Name())
		}
	}

	for _, placement := range testComputeDesignPlacements {
		descriptor, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName(testProtoPackage + "." + string(placement.name)))
		if errors.Is(err, protoregistry.NotFound) {
			if !placement.unbuiltAllowed {
				t.Errorf("%s is declared nowhere: %s holds it (CONTRACTS C-36)", placement.name, placement.path)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", placement.name, err)
		}
		message, ok := descriptor.(protoreflect.MessageDescriptor)
		if !ok {
			t.Errorf("%s is no message", placement.name)
			continue
		}
		if path := message.ParentFile().Path(); path != placement.path {
			t.Errorf("%s is declared in %s, and CONTRACTS C-36 places it in %s", placement.name, path, placement.path)
		}
		if got := testComputeFieldLines(message); !slices.Equal(got, placement.fields) {
			t.Errorf("%s does not carry the design's numbers:\n got %q\nwant %q", placement.name, got, placement.fields)
		}
		if message.Oneofs().Len() != 0 {
			t.Errorf("%s holds a oneof, which the design's fence does not", placement.name)
		}
	}
}

// Each message round-trips deterministically: the broker decodes the very decisions and action the device built, and
// the same answer encodes to the same bytes, which a repeat under one effect key answers again (§16.3's lookup).
func TestComputeProtoRoundTrips(t *testing.T) {
	for _, message := range []proto.Message{
		&ComputeBudgetRaiseRequest{Decisions: [][]byte{{1, 2, 3}, {4, 5}}, Action: []byte{6, 7, 8, 9}},
		&ComputeBudgetRaiseAnswer{
			ApprovalId: make([]byte, 16), UseIndex: 2, SubjectId: make([]byte, 16), Period: 1, Amount: 7_500_000_000,
			ExpireMs: 1_764_115_200_000, DeviceOnly: true, CreateMs: 1_764_028_800_000,
		},
		// the zero values: every field unspecified, encoding to nothing
		&ComputeBudgetRaiseRequest{},
		&ComputeBudgetRaiseAnswer{},
	} {
		encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		again, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
		if err != nil || !slices.Equal(encoded, again) {
			t.Fatalf("two encodings of %T differ: %v", message, err)
		}
		decoded := message.ProtoReflect().New().Interface()
		if err := proto.Unmarshal(encoded, decoded); err != nil {
			t.Fatal(err)
		}
		if !proto.Equal(message, decoded) {
			t.Errorf("decoded %v, want %v", decoded, message)
		}
	}
	if encoded, err := proto.Marshal(&ComputeBudgetRaiseAnswer{}); err != nil || len(encoded) != 0 {
		t.Errorf("the zero answer encodes to %x, %v", encoded, err)
	}
}
