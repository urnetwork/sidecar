//go:build !ios_extension && !sidecar_http

// The later list outlives a stopped run as one open thread, so the next plan
// starts from it (§35.9, §36.7).

package sidecar

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// Files the later items the stop left, in ranked order, or returns nil where
// it left none. A second stop of one prompt finds the same thread.
func (self *harnessAgent) fileLaterList(ctx context.Context) *HarnessThreadView {
	threads, state := self.harness.threads, &self.deadline
	if threads == nil || self.parent != nil {
		return nil
	}
	state.lock.Lock()
	reading, scope := state.current, state.scope
	results := slices.Clone(self.delivery.results)
	state.lock.Unlock()
	left := harnessLeftForLater(scope, results, nil)
	if !reading.Stopped || len(left) == 0 {
		return nil
	}
	for i, text := range left {
		left[i] = HarnessSanitizeLine(text)
	}
	settings := threads.store.Settings()
	thread := &Thread{
		Kind: ThreadKindWork, What: ThreadWhatLaterList, Source: harnessThreadSourceOf(self.run.Id(), self.id, self),
		State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson, Found: true,
		Title: threadTextCut(fmt.Sprintf("%d left for later", len(left)), settings.TitleMaxCharCount),
		Why:   "The run stopped before these later items.",
		Next:  harnessLaterListNext(left, settings.NextMaxCharCount),
		Where: ThreadWhere{Message: fmt.Sprintf("later/%d", reading.Requested.UnixMilli())},
	}
	for _, result := range results {
		if result.Stage == "tried, not kept" && result.Branch != "" {
			thread.Where.Branch = result.Branch
		}
	}
	ctx, cancel := context.WithTimeout(threadRunContext(ctx, settings), settings.EndCheckTimeout)
	defer cancel()
	filing, err := threads.store.File(ctx, &ThreadFileArgs{Thread: thread, Source: RecordSourceObserved})
	if err != nil {
		self.harness.log.Warningf("[harness]the later list could not be filed: %v", err)
		return nil
	}
	return harnessThreadViewOf(filing.Version)
}

// The next step the later list's thread shows, which an agent reads before its
// next plan. It names whole items in ranked order while they fit, then how many
// more the run's card lists, so no item is cut short without a word.
func harnessLaterListNext(left []string, maxCharCount int) string {
	next := "Plan these next, in order: " + strings.Join(left, "; ")
	for shown := len(left) - 1; shown > 0 && utf8.RuneCountInString(next) > maxCharCount; shown-- {
		next = fmt.Sprintf("Plan these next, in order: %s; and %d more on the run's card", strings.Join(left[:shown], "; "), len(left)-shown)
	}
	return threadTextCut(next, maxCharCount)
}
