//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A sealed record's write is held to a head and to nothing else of its first build. A key the repo's readers changed
// meanwhile, or an upload evs no longer holds, has it built again at the same head, as any other write is: it ended at the
// first, and a person's act with it.
func TestDeviceSealExactWriteIsBuiltAgainAtItsHead(t *testing.T) {
	refusal := func(code protocol.EvsRefusalCode) *evsTestRefusal {
		return &evsTestRefusal{status: evsRefusalStatuses[code], reply: &protocol.EvsRefusalReply{Code: code, Recorded: true}}
	}
	for _, code := range []protocol.EvsRefusalCode{
		protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED, protocol.EvsRefusalCode_EVS_REFUSAL_SEGMENT_GONE,
		protocol.EvsRefusalCode_EVS_REFUSAL_SEGMENT_STALE, protocol.EvsRefusalCode_EVS_REFUSAL_TIME_STALE,
	} {
		writer, before := sealExactWriter(t)
		client := writer.test.client
		posted, ensured := len(writer.server.postedPushIds(t)), writer.gkm.ensured
		write := func() error {
			return writeDeviceSealPaths(t.Context(), client, writer.world.repoId,
				[]*deviceSealWrite{{Path: sealTestPath, Content: []byte("updated"), IfVersion: before.Version, Versionless: true}}, &before.head)
		}
		writer.server.pushRefusals = []*evsTestRefusal{refusal(code)}
		if err := write(); err != nil {
			t.Fatalf("%s: %v", code, err)
		}
		pushIds := writer.server.postedPushIds(t)[posted:]
		if len(pushIds) != 2 || pushIds[0] == pushIds[1] || writer.gkm.ensured-ensured != 2 {
			t.Fatalf("%s: pushes %v with %d keys asked for", code, pushIds, writer.gkm.ensured-ensured)
		}
		for _, encoded := range writer.server.postedStatements[posted:] {
			statement, err := ParseEvsStatement(encoded)
			if err != nil || statement.Push.GetBaseVersion() != before.head.version || !bytes.Equal(statement.Push.GetBaseChain(), before.head.chain[:]) ||
				statement.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_EXACT_HEAD) == 0 {
				t.Fatalf("%s: a push of another head: %v", code, err)
			}
		}
		after, err := readDeviceSealFile(t.Context(), client, writer.world.repoId, sealTestPath, 1024)
		if err != nil || after == nil || string(after.Content) != "updated" {
			t.Fatalf("%s: the record after: %+v, %v", code, after, err)
		}
	}

	// no further than any write is
	writer, before := sealExactWriter(t)
	posted := len(writer.server.postedPushIds(t))
	buildCount := writer.test.client.settings.PushRebuildCount + 1
	for range buildCount {
		writer.server.pushRefusals = append(writer.server.pushRefusals, refusal(protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED))
	}
	err := writeDeviceSealPaths(t.Context(), writer.test.client, writer.world.repoId,
		[]*deviceSealWrite{{Path: sealTestPath, Content: []byte("updated"), IfVersion: before.Version, Versionless: true}}, &before.head)
	if pushes := len(writer.server.postedPushIds(t)) - posted; !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED) || pushes != buildCount {
		t.Fatalf("past the bound: %d pushes, %v", pushes, err)
	}
}
