package device

import (
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The pre-2105 reader knows exactly fields 1 through 12. Exercise the
// same recursive unknown-field rejection against that descriptor.
func TestBridgeHarnessOldReader(t *testing.T) {
	current := (&bridge.BridgeRules{}).ProtoReflect().Descriptor()
	file := protodesc.ToFileDescriptorProto(current.ParentFile())
	for _, message := range file.MessageType {
		if message.GetName() == "BridgeRules" {
			if len(message.Field) != 15 || message.Field[12].GetNumber() != 13 || message.Field[13].GetNumber() != 14 ||
				message.Field[14].GetNumber() != 15 {
				t.Fatal("unexpected witness field allocation")
			}
			message.Field = message.Field[:12]
		}
	}
	old, err := protodesc.NewFile(file, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"none", "caller", "target", "paired address"} {
		rules := &bridge.BridgeRules{Block: &bridge.BridgeIpv4Prefix{Address: 0x64500000, Length: 16}}
		if role == "caller" {
			rules.HarnessCallers = []*bridge.BridgeRuleSubject{{}}
		}
		if role == "target" {
			rules.HarnessTargets = []*bridge.BridgeRuleEntry{{}}
		}
		if role == "paired address" {
			rules.PairedSshAddress = 0x64500102
		}
		data, err := proto.Marshal(rules)
		if err != nil {
			t.Fatal(err)
		}
		previous := dynamicpb.NewMessage(old.Messages().ByName("BridgeRules"))
		if err := proto.Unmarshal(data, previous); err != nil {
			t.Fatal(err)
		}
		if bridgeRulesHoldUnknown(previous) != (role != "none") {
			t.Fatalf("old reader failed to distinguish %s", role)
		}
	}
}
