//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// A store that showed two histories is told as such in the support log, by whichever check found it and also where a cancel
// is joined to the finding; a cancel or no answer alone is not.
func TestSupportLogTellsAForkFromAFailedRead(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{err: ErrEvsPinLower, want: "integrity"},
		{err: ErrEvsPinFork, want: "integrity"},
		{err: ErrEvsChainBroken, want: "integrity"},
		{err: errors.Join(context.Canceled, fmt.Errorf("main: %w", ErrEvsHeadForked)), want: "integrity"},
		{err: ErrEvsEntryRefused, want: "integrity"},
		{err: context.Canceled, want: "canceled"},
		{err: ErrEvsUnauthorized, want: "access"},
		{err: errors.New("no answer"), want: "unavailable"},
	} {
		log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
		vaultSupport{log: log}.evsResult(c.err, false)
		events := testSupportLogEvents(testSupportLogBundle(t, log, &SupportLogBundleHost{Version: "2026.11.24+1234", Channel: "stable"}).Document, "evs.sync_refused")
		if len(events) != 1 || events[0].Fields["evs_refusal"] != c.want {
			t.Errorf("%v is told as %+v, want %s", c.err, events, c.want)
		}
	}
}
