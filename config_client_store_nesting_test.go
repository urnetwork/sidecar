//go:build !js

// The legacy config document's nesting bound, on the native legs: a 10,000-deep document recurses past the call
// stack a js Worker has, which the bound itself cannot change.

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The legacy decoder's depth bound includes every containing object and
// array. A valid unknown value can reach exactly that depth and no further.
func TestConfigClientStoreWholeDocumentNesting(t *testing.T) {
	net := newTestConfigNet(t)
	doc := &configClientDocument{Version: 1, NetworkId: net.networkId, SignedGenesis: net.signedGenesis,
		Pin: &sidecarConfigPinReply{N: net.n, Chain: net.chain[:]}}
	prefix, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []struct {
		depth  int
		member string
	}{
		{depth: 1, member: `"future":%s`},
		{depth: 2, member: `"pin":{"future":%s}`},
		{depth: 3, member: `"verified_heads":[{"future":%s}]`},
		{depth: 5, member: `"verified_heads":[{"recovery":[{"future":%s}]}]`},
	} {
		for _, depth := range []int{10_000, 10_001} {
			arrays := depth - field.depth
			value := strings.Repeat("[", arrays) + "0" + strings.Repeat("]", arrays)
			raw := []byte(string(prefix[:len(prefix)-1]) + "," + fmt.Sprintf(field.member, value) + "}")
			accepted := json.Unmarshal(raw, &configClientDocument{}) == nil
			if accepted != (depth == 10_000) {
				t.Fatalf("legacy result at depth %d in %s: %t", depth, field.member, accepted)
			}
			store := newTestConfigClientStore()
			store.files[configClientFileName] = raw
			client := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId, GenesisChain: bridge.GenesisChain(net.signedGenesis), Store: store}}
			err := client.restoreFromStore()
			if accepted {
				if err != nil || !proto.Equal(client.floorPin(), net.log.Pin()) {
					t.Fatalf("lost the floor at depth %d in %s: %v", depth, field.member, err)
				}
			} else if !errors.Is(err, errConfigClientDocument) || client.floorPin() != nil {
				t.Fatalf("trusted a file past the nesting limit in %s: %v", field.member, err)
			}
		}
	}
}
