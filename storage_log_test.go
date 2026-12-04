//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"bytes"
	"context"
	"io"
	"runtime"
	"testing"
)

type configLogHeapCluster struct {
	BlobCluster
	body []byte
}

func (self configLogHeapCluster) Get(context.Context, string) (*BlobObject, error) {
	return &BlobObject{
		BlobInfo: BlobInfo{ByteCount: int64(len(self.body))},
		Body: io.NopCloser(bytes.NewReader(self.body)),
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
