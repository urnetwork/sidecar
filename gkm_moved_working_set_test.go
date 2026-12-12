//go:build !js

package sidecar

import (
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestGkmMovedLadderWorkingSet(t *testing.T) {
	mode, parent := evsHeapProbeCaseInChild(t, []string{"paged", "whole"})
	if parent {
		return
	}
	const recordCount = 1024
	// A double-signature envelope and a GenRotate with a drop key can reach this size.
	record := &bridge.Signed{Type: uint32(bridge.SignedType_SIGNED_GEN_ROTATE), Body: make([]byte, 6000)}
	transport := &gkmTestTransport{serve: func(request *gkmTestRequest) (int, http.Header, []byte) {
		values, err := url.ParseQuery(request.query)
		if err != nil {
			t.Error(err)
			return http.StatusBadRequest, nil, nil
		}
		since, err := strconv.Atoi(values.Get("since"))
		if err != nil {
			t.Error(err)
			return http.StatusBadRequest, nil, nil
		}
		count := recordCount - since
		if text := values.Get("limit"); text != "" {
			limit, err := strconv.Atoi(text)
			if err != nil {
				t.Error(err)
				return http.StatusBadRequest, nil, nil
			}
			count = min(count, limit)
		}
		generations := make([]*bridge.Signed, count)
		for index := range generations {
			generations[index] = record
		}
		raw, err := proto.Marshal(&protocol.GkmGenerationsReply{Generations: generations})
		if err != nil {
			t.Error(err)
			return http.StatusBadRequest, nil, nil
		}
		return http.StatusOK, nil, raw
	}}
	api := newGkmTestApi(t, transport, newGkmTestTokens(), newGkmTestClock())
	repoId, groupId := NewId(), NewId()
	if mode == "paged" {
		growth := evsHeapGrowthWhile(t, func() {
			for since := 0; since < recordCount; {
				page, err := api.MovedLadderPage(t.Context(), repoId, groupId, uint64(since))
				if err != nil || len(page.GetGenerations()) == 0 {
					t.Errorf("moved ladder at %d: %v", since, err)
					return
				}
				since += len(page.GetGenerations())
			}
		})
		if growth >= evsTestWorkingSetByteCount {
			t.Fatalf("bounded pages grew the heap %d bytes", growth)
		}
	} else {
		var reply *protocol.GkmGenerationsReply
		growth := evsHeapGrowthWhile(t, func() {
			var err error
			reply, err = api.Generations(t.Context(), repoId, groupId, 0)
			if err != nil || len(reply.GetGenerations()) != recordCount {
				t.Errorf("whole ladder: %v", err)
			}
		})
		runtime.KeepAlive(reply)
		if growth < evsTestWorkingSetByteCount {
			t.Fatalf("whole ladder grew the heap only %d bytes", growth)
		}
	}
}
