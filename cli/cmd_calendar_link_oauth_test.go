package main

// ur calendar link set --google|--microsoft (cmd_calendar_link.go; MAILCAL-M13-12; DESIGN-COMPUTE §25.13): no secret is
// asked; the check names the connection, the calendar is picked by its id on the terminal and saved by the Confirm
// method, sent confirmed, with the form and the connection's label; the person's no saves nothing. On a stand-in
// daemon's calendar methods; synthetic values only.

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A stand whose check finds a microsoft connection's two calendars, and whose save answers the first saved.
func newTestUrCalendarOauthStand() *testUrCalendarStand {
	stand := newTestUrCalendarStand()
	calendars := []*sidecar.CalendarLinkCheckCalendar{
		{Id: "calendar-one", Name: "Calendar", Writable: true, Summary: "Calendar (Microsoft): reads and adds events"},
		{Id: "calendar-two", Name: "Birthdays", Summary: "Birthdays (Microsoft): reads only"},
	}
	check := &sidecar.CalendarLinkCheck{Label: "outlook", Form: sidecar.CalendarLinkFormMicrosoft, Host: "graph.microsoft.example",
		Provider: "Microsoft", Hosts: []string{"graph.microsoft.example"}, Calendars: calendars, Connection: "work",
		Notice: "This link names your connection to the provider."}
	stand.replies[sidecar.DaemonMethodCalendarLinkCheck] = check
	stand.replies[sidecar.DaemonMethodCalendarLinkSet] = &sidecar.CalendarLinkSaveResult{Check: check,
		Link: &sidecar.CalendarLinkView{Label: "outlook", Form: sidecar.CalendarLinkFormMicrosoft, Calendar: "Calendar", Writable: true}}
	return stand
}

// The OAuth form asks no secret, picks the calendar by its id and saves it confirmed with the connection named.
func TestUrCalendarLinkSetOauth(t *testing.T) {
	stand := newTestUrCalendarOauthStand()
	cli, output, _ := testUrCalendarCli(t, stand, []string{"1", "yes"})
	if code := cli.main(context.Background(), []string{"ur", "calendar", "link", "set", "outlook", "--microsoft", "--connection=work"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, output.stderr.String())
	}
	calls, confirmed, params := stand.recorded()
	if !slices.Equal(calls, []string{sidecar.DaemonMethodCalendarLinkCheck, sidecar.DaemonMethodCalendarLinkSet}) ||
		!slices.Equal(confirmed, []bool{false, true}) {
		t.Fatalf("the calls: %v %v", calls, confirmed)
	}
	set := &sidecar.DaemonCalendarLinkParams{}
	if err := json.Unmarshal(params[1], set); err != nil || set.Form != sidecar.CalendarLinkFormMicrosoft || set.Connection != "work" ||
		set.Calendar != "calendar-one" || set.Secret != "" || set.Label != "outlook" {
		t.Fatalf("the save's params: %s", params[1])
	}
	if !strings.Contains(output.stdout.String(), "outlook") {
		t.Fatalf("the output: %q", output.stdout.String())
	}

	declined := newTestUrCalendarOauthStand()
	cli, output, _ = testUrCalendarCli(t, declined, []string{"2", "no"})
	if code := cli.main(context.Background(), []string{"ur", "calendar", "link", "set", "outlook", "--google"}); code != urExitFailed {
		t.Fatalf("a declined save: exit %d", code)
	}
	if calls, _, _ := declined.recorded(); !slices.Equal(calls, []string{sidecar.DaemonMethodCalendarLinkCheck}) {
		t.Fatalf("a declined save called %v", calls)
	}
}
