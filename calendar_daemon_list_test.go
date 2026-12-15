//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's calendar.list (MAILCAL-M13-10, D-MCP-23) on the calendar tools' stand (calendar_tools_test.go): the
// daemon's methods build only where the daemon does (calendar_daemon.go), so this test builds there too.

package sidecar_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// calendar.list (MAILCAL-M13-10, D-MCP-23): the daemon taints the caller's runs by the pid the system reported for the
// call, before the provider sees any request, and answers the person's events with no agent's rate spent; a caller
// whose pid is unread, and a taint that fails, read nothing; no link answers its code as a refusal.
func TestDaemonCalendarListTaintsBeforeRead(t *testing.T) {
	stand := newTestCalendarStand(t)
	tools, links := stand.tools(nil)
	var stateLock sync.Mutex
	taintedPids, requestsAtTaint := []int{}, []int{}
	var taintErr error
	methods := sidecar.DaemonCalendarListMethods(&sidecar.DaemonCalendarListBackends{
		Tools: func(*sidecar.Sidecar) (*sidecar.CalendarTools, error) { return tools, nil },
		TaintAncestors: func(ctx context.Context, _ *sidecar.Sidecar, pid int) error {
			stateLock.Lock()
			defer stateLock.Unlock()
			taintedPids = append(taintedPids, pid)
			requestsAtTaint = append(requestsAtTaint, len(stand.fake.Requests()))
			return taintErr
		},
	})
	if len(methods) != 1 || methods[0].Name != sidecar.DaemonMethodCalendarList || methods[0].Confirm || !methods[0].Network {
		t.Fatalf("the methods: %+v", methods)
	}
	call := func(pid int) (any, error) {
		params, err := json.Marshal(&sidecar.DaemonCalendarListParams{CalendarListRequest: sidecar.CalendarListRequest{
			Start: stand.clock.Now().UTC().Format(time.RFC3339), End: stand.clock.Now().UTC().AddDate(0, 0, 3).Format(time.RFC3339)}})
		if err != nil {
			t.Fatal(err)
		}
		return methods[0].Handler(context.Background(), &sidecar.DaemonCall{Hello: &sidecar.DaemonHello{PeerPid: int64(pid)},
			Params: params, Sidecar: &sidecar.Sidecar{}})
	}
	before := len(stand.fake.Requests())
	answer, err := call(4242)
	result, ok := answer.(*sidecar.CalendarListResult)
	if err != nil || !ok || len(result.Calendars) != 1 || result.Calendars[0].Error != "" {
		t.Fatalf("the listing: %+v %v", answer, err)
	}
	if !slices.Equal(taintedPids, []int{4242}) || requestsAtTaint[0] != before || len(stand.fake.Requests()) == before {
		t.Fatalf("tainted %v at %v requests, from %d", taintedPids, requestsAtTaint, before)
	}

	before = len(stand.fake.Requests())
	if _, err := call(0); err == nil || len(stand.fake.Requests()) != before || len(taintedPids) != 1 {
		t.Fatalf("an unread caller: %v", err)
	}
	taintErr = errors.New("the run file did not sync")
	if answer, err := call(4242); err == nil || answer != nil || len(stand.fake.Requests()) != before {
		t.Fatalf("a failed taint: %+v %v", answer, err)
	}
	taintErr = nil
	links.entries = nil
	answer, err = call(4242)
	refusal, ok := answer.(*sidecar.DaemonCalendarRefusalReply)
	if err != nil || !ok || refusal.Refusal.Code != string(sidecar.CalendarCodeNoLink) {
		t.Fatalf("no link: %+v %v", answer, err)
	}
}
