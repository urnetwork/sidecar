//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"bytes"
	"context"
	"io"
	"runtime"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

type configLogHeapCluster struct {
	BlobCluster
	body []byte
}

func (self configLogHeapCluster) Get(context.Context, string) (*BlobObject, error) {
	return &BlobObject{
		BlobInfo: BlobInfo{ByteCount: int64(len(self.body))},
		Body:     io.NopCloser(bytes.NewReader(self.body)),
	}, nil
}

func TestConfigSequencerImmutableReadBackWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	// The request and store already each have their body. Resolving an
	// uncertain immutable create must never allocate a copy of the object.
	body := bytes.Repeat([]byte{'x'}, 8*evsTestWorkingSetByteCount)
	cluster := configLogHeapCluster{body: bytes.Clone(body)}
	sequencer := NewConfigSequencer(cluster, nil, nil)
	growth := evsHeapGrowthWhile(t, func() {
		if err := sequencer.immutableMatch(t.Context(), "fixture/authorization-log", body); err != nil {
			t.Error(err)
		}
	})
	runtime.KeepAlive(body)
	runtime.KeepAlive(cluster)
	if evsTestWorkingSetByteCount < growth {
		t.Fatalf("immutable read-back grew the working set by %d bytes", growth)
	}
}

func TestConfigSequencerNeverOpensBridgeBodies(t *testing.T) {
	net := newTestConfigNet(t)
	_, laptop, _ := testBridgeCast(net)
	body := testBridgeSubnet(testBridgePrefix(192, 168, 7, 0, 24), "site")
	route := net.bridgeRoute(laptop, testBridgeRuleId("holder"), body)
	entry := net.makeEntry(bridge.AuthEntryKindStatement, net.sign(laptop, bridge.SignedType_SIGNED_BRIDGE_ROUTE, route))
	retained := net.log.Retained()

	keyReads := 0
	settings := DefaultConfigSequencerSettings()
	settings.Verifier.BridgeBodyJudge = &BridgeBodyJudge{
		RepoKeyAt: func(uint64) *EvsRepoKey {
			keyReads++
			return nil
		},
	}
	sequencer := NewConfigSequencer(nil, settings, nil)
	for _, keyless := range []bool{true, false} {
		verifier := settings.Verifier
		if keyless {
			verifier = sequencer.settings.Verifier
		}
		log, err := RestoreConfigLogRowsOnly(verifier, retained, net.rowsOnlySource(), nil)
		if err != nil {
			t.Fatal(err)
		}
		verdict, err := log.Apply(entry, net.rowsOnlySource())
		if err != nil || !verdict.Accepted() {
			t.Fatalf("the bridge route did not apply: %v, %v", verdict.Refusal, err)
		}
		if (keyReads == 0) != keyless {
			t.Fatalf("keyless=%t attempted %d key reads", keyless, keyReads)
		}
	}
}
