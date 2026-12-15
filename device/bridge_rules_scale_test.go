// §17.8's rules at a 5,000-device network (DESIGN-DETAILS 12.4's team; owner decision 821): every device addressed in
// the block and linked, each link as the compiler writes it, pinning its target's identity key by the key's 32-byte
// hash (D-TEAM-44). The device role takes them whole under its default bounds, which the same rules with the whole
// 1,984-byte double key in each link would pass.

package device_test

import (
	"crypto/sha256"
	"fmt"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestBridgeRulesOfFiveThousandLinkedDevicesParse(t *testing.T) {
	const deviceCount = 5_000
	// the host's own address above every device's
	rules := (&sidecartest.BridgeRulesFixture{Block: "100.80.0.0/16", Addresses: []string{"100.80.100.1"}}).Rules()
	id := func(label string, i int) []byte {
		digest := sha256.Sum256(fmt.Appendf(nil, "%s %d", label, i))
		return digest[:16]
	}
	for i := range deviceCount {
		// lower /17 host bits from 1.1 on, never .0, .255 or the services /24, as the compile benchmark addresses them
		hostBits := uint32(256 + i/250*256 + i%250 + 1)
		// any key's bytes: the link holds only the hash
		keyHash := bridge.SigningKeyHash(fmt.Appendf(nil, "identity key %d", i))
		rules.Entries = append(rules.Entries, &bridge.BridgeRuleEntry{
			Prefix: &bridge.BridgeIpv4Prefix{Address: 100<<24 | 80<<16 | hostBits, Length: 32},
			Kind:   bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK,
			Links: []*bridge.BridgeRuleLink{{
				TargetClientId:          id("client", i),
				TargetSidecarId:         id("sidecar", i),
				TargetIdentityKeySha256: keyHash[:],
				TargetMemberId:          id("member", i),
				Weight:                  1,
			}},
		})
		rules.Subjects = append(rules.Subjects, &bridge.BridgeRuleSubject{
			SidecarId: id("sidecar", i),
			MemberId:  id("member", i),
			ClientIds: [][]byte{id("client", i)},
		})
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(rules)
	if err != nil {
		t.Fatal(err)
	}
	settings := device.DefaultBridgeSettings()
	t.Logf("%d linked devices: rules of %d bytes, the bound %d", deviceCount, len(encoded), settings.RulesMaxByteCount)
	parsed, err := device.ParseBridgeRules(encoded, settings)
	if err != nil {
		t.Fatalf("the device role refuses %d bytes of rules: %v", len(encoded), err)
	}
	if len(parsed.GetEntries()) != deviceCount || len(parsed.GetSubjects()) != deviceCount {
		t.Fatalf("%d entries and %d subjects parsed", len(parsed.GetEntries()), len(parsed.GetSubjects()))
	}
	// the same rules holding each whole key would be past the bound, which is why a link holds the key's hash
	wholeKeys := len(encoded) + deviceCount*(bridge.SigningPublicKeySize-bridge.SigningKeyHashSize)
	if wholeKeys <= settings.RulesMaxByteCount {
		t.Errorf("whole keys would be %d bytes, inside the bound the hash is for", wholeKeys)
	}
}
