//go:build !ios_extension && !js

// The signed region on the own-cloud card. A reader predating field 10
// must reject the entire nested action, not display a partial card.

package sidecar

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/urnetwork/sidecar/protocol"
)

// A clear, cloud-specific create with the tests' sealed name and role.
func testApprovalCloudAction(t *testing.T, provider, region string, price uint64) *StoredCanonicalAction {
	t.Helper()
	create := testComputeActions(t)[SidecarActionEnclaveCreate]
	create.Enclave.Provider = provider
	create.Enclave.Region = region
	create.Enclave.PricePerHour = price
	return testComputeBuilt(t, create, testComputeDetails()[SidecarActionEnclaveCreate])
}

// The region is read from the action, covered by the detail seal and
// included in both estimated and unavailable-price cards.
func TestCloudRegionApprovalCard(t *testing.T) {
	for provider, region := range map[string]string{EnclaveProviderGcp: "us-central1", EnclaveProviderAws: "eu-west-1"} {
		for _, price := range []uint64{0, 71_000_000} {
			stored := testApprovalCloudAction(t, provider, region, price)
			render := testComputeRender(t, stored, testApprovalDisclosureLines{"enclave:" + provider: "Your own cloud."})
			if !render.Whole() || !strings.Contains(render.Meaning, region) || !strings.Contains(render.Meaning, "billed by your cloud") ||
				strings.Contains(render.Meaning, "price unavailable") != (price == 0) {
				t.Fatalf("wrong cloud card: %s", render.Text())
			}
			if CheckCanonicalActionForServer(stored) == nil {
				t.Fatal("a broker accepted an own-cloud instruction")
			}
			if _, err := EnclaveReserveChoice(stored.Action.GetEnclave(), int64(price)); err == nil {
				t.Fatal("a cloud purchase was interpreted as a UR purchase")
			}
			changed := proto.Clone(stored.Action).(*protocol.CanonicalAction)
			changed.Enclave.Region = "us-east-2"
			other, err := NewCanonicalAction(changed)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := (testComputeDetailOpener{}).OpenActionDetail5(other); err == nil {
				t.Fatal("a changed region opened the original seal")
			}
		}
	}
}

// Decode real action bytes through the immediately preceding descriptor,
// omitting only the region. The same recursive check as the old reader's
// finds the unknown field in the nested message.
func TestCloudRegionOlderReaderRefuses(t *testing.T) {
	stored := testApprovalCloudAction(t, EnclaveProviderAws, "eu-west-1", 1)
	desc := protodesc.ToFileDescriptorProto(stored.Action.ProtoReflect().Descriptor().ParentFile())
	for _, message := range desc.MessageType {
		if message.GetName() == "EnclaveFields" {
			last := len(message.Field) - 1
			if message.Field[last].GetNumber() != 10 {
				t.Fatal("expected the signed region at 10")
			}
			message.Field = message.Field[:last]
		}
	}
	older, err := protodesc.NewFile(desc, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	message := dynamicpb.NewMessage(older.Messages().ByName("CanonicalAction"))
	if err := proto.Unmarshal(stored.Bytes, message); err != nil {
		t.Fatal(err)
	}
	if !protoMessageHoldsUnknown(message.ProtoReflect()) || len(message.GetUnknown()) != 0 {
		t.Fatal("the old nested-field check did not reject the new descriptor")
	}
	historic := testComputeStored(t, SidecarActionEnclaveCreate)
	if err := proto.Unmarshal(historic.Bytes, message); err != nil || protoMessageHoldsUnknown(message.ProtoReflect()) {
		t.Fatalf("historic kind 19 no longer parses: %v", err)
	}
}

// No change to a UR offer or to other actions can include a region.
func TestCloudRegionScope(t *testing.T) {
	for _, kind := range []SidecarActionKind{SidecarActionEnclaveCreate, SidecarActionEnclaveDelete, SidecarActionEnclaveEgressDirect, SidecarActionTaintedSend} {
		raw := testComputeChanged(t, kind, func(action *protocol.CanonicalAction) {
			action.Enclave.Region = "us-central1"
			if kind != SidecarActionEnclaveCreate {
				action.Enclave.Provider = EnclaveProviderGcp
			}
		})
		if _, err := ParseStoredCanonicalAction(raw); err == nil {
			t.Errorf("accepted a region on %v", kind)
		}
	}
	for _, region := range []string{"US-East", "east 1", "-east", "east-", "east/2", "east\n"} {
		raw := testComputeChanged(t, SidecarActionEnclaveCreate, func(action *protocol.CanonicalAction) {
			action.Enclave.Provider = EnclaveProviderGcp
			action.Enclave.Region = region
		})
		if _, err := ParseStoredCanonicalAction(raw); err == nil {
			t.Errorf("accepted region %q", region)
		}
	}
	raw := testComputeChanged(t, SidecarActionEnclaveCreate, func(action *protocol.CanonicalAction) {
		action.Enclave.Provider = EnclaveProviderGcp
		action.Enclave.Region = "us-central1"
		action.Enclave.ReserveMonth = enclaveReserveOff
	})
	if _, err := ParseStoredCanonicalAction(raw); err == nil {
		t.Fatal("a cloud action carried a UR reserve choice")
	}
}
