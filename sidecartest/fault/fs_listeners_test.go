//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension && !js

package fault

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest"
)

func TestFs133ListenersMerge(t *testing.T) {
	RunRegisteredClause(t, "FS-133", "listeners merge", nil)
}

func TestFs148ListenersAnswer(t *testing.T) {
	RunRegisteredClause(t, "FS-148", "listeners answer", nil)
}

// A barrier alone would run all seeds. Require the host and the last close each to win the baton.
func TestFs148ListenersAnswerOrders(t *testing.T) {
	var replyFirst, closeFirst []int64
	for _, seed := range MergeSeeds() {
		result := runBuilt(t.Context(), Fs148ListenersAnswer, nil, func(schedule *Schedule) { schedule.Seed = seed })
		if result.Err != nil {
			t.Fatalf("%s", result)
		}
		release := slices.IndexFunc(result.Events, func(event *sidecartest.BarrierEvent) bool {
			return event.Kind == sidecartest.BarrierReleased && event.Name == fs148ListenersReply
		})
		if release < 0 || len(result.Events) <= release+1 || result.Events[release+1].Kind != sidecartest.BarrierRan {
			t.Fatalf("missing the choice after the held reply\n%s", result)
		}
		switch result.Events[release+1].Actor {
		case "host":
			replyFirst = append(replyFirst, seed)
		case "viewer":
			closeFirst = append(closeFirst, seed)
		default:
			t.Fatalf("unexpected actor after the held reply\n%s", result)
		}
	}
	t.Logf("reply before last close %v, close and reopen before reply %v", replyFirst, closeFirst)
	if len(replyFirst) == 0 || len(closeFirst) == 0 {
		t.Fatal("the explorer missed one order of reply and last close")
	}
}
