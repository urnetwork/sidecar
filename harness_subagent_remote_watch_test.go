//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"testing"
	"time"
)

// A read of a run on another device takes what restricts the run along, at every step, and never less than before.
func TestHarnessRemoteWatchKeepsTheRunsMarks(t *testing.T) {
	watch := newHarnessRemoteWatch(nil, HarnessMarkLimitedUse)
	read := func(state string, tools int, marks HarnessMark) *HarnessSubagentProgress {
		t.Helper()
		progress, err := watch.Wait(t.Context(), 0)
		if err != nil {
			t.Fatal(err)
		}
		if progress.State != state || len(progress.Tools) != tools || progress.Marks != marks {
			t.Fatalf("the run is %s with %d tools and marks %v, not %s, %d and %v", progress.State, len(progress.Tools), progress.Marks, state, tools, marks)
		}
		return progress
	}
	read(HarnessSubagentWorking, 0, HarnessMarkLimitedUse)

	// a call that waits for something else than an approval has its words alone
	watch.heard([]string{"read"}, &HarnessSubagentPrompt{Text: "an answer", At: HarnessSubagentPromptAtDevices}, HarnessMarkPrivate)
	if progress, err := watch.Wait(t.Context(), time.Hour); err != nil || progress.Prompt == nil || progress.Prompt.Text != "an answer" ||
		progress.Marks != HarnessMarkLimitedUse|HarnessMarkPrivate || len(progress.Tools) != 1 {
		t.Fatalf("news waits for its deadline, or isn't whole: %+v (%v)", progress, err)
	}
	read(HarnessSubagentWaiting, 0, HarnessMarkLimitedUse|HarnessMarkPrivate)
	watch.heard(nil, nil, 0)
	read(HarnessSubagentWorking, 0, HarnessMarkLimitedUse|HarnessMarkPrivate)

	watch.end("", HarnessStopLinkLost, "the link to the other device was lost")
	// nothing that comes later replaces how it ended
	watch.heard([]string{"write"}, nil, 0)
	watch.end("late", HarnessStopEnded, "")
	if progress := read(HarnessSubagentDone, 0, HarnessMarkLimitedUse|HarnessMarkPrivate); progress.Result != "" || progress.StopReason != HarnessStopLinkLost || progress.Failure == "" {
		t.Fatalf("how the run ended: %+v", progress)
	}
}
