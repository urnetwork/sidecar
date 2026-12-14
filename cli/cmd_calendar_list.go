// ur calendar with no subcommand (DESIGN-COMPUTE §15.1, §23.8; D-MCP-23; MAILCAL-M13-10): the person's events as
// calendar_list reads them, over the daemon's calendar.list (the root's DaemonCalendarListMethods):
//
//	ur calendar [--from=<date>] [--to=<date>] [--calendar=<label>] [--json] [--network=<net>]
//	    each linked calendar's events from --from to --to, or the one link --calendar names; a date is the person's
//	    local midnight, a time RFC 3339's; with neither, from this midnight for CalendarListWindow
//
// The daemon taints each run whose harness process is among this process's ancestors, fsynced, before any calendar is
// read, by the pid the system reports for ur's socket (D-MCP-23, as ur search does): an agent's shell that prints events
// has its run tainted first, since an invitation from anyone puts text in a calendar. Every string an event carries is
// untrusted, so the text output goes through HarnessSanitizeLine and --json through HarnessJsonTerminalSafe.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

var (
	// A --from or --to that is neither a date nor an RFC 3339 time.
	errUrCalendarListTime = errors.New("--from and --to take a date (2006-01-02) or an RFC 3339 time")
	// --to before --from.
	errUrCalendarListWindow = errors.New("--to must come after --from")
)

// The layout of a date the person types.
const urCalendarListDateLayout = "2006-01-02"

// The listing's method, beside the link methods: not guarded, since a harness's shell may read the person's events
// once its run is tainted, which the method does first.
func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urCalendarListMethods)
}

// calendar.list over target, where it hosts Sidecars.
func urCalendarListMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	if _, ok := target.(*urDaemonNetwork); !ok {
		return nil
	}
	return sidecar.DaemonCalendarListMethods(nil)
}

// A time the person typed: a date as their local midnight, else an RFC 3339 time.
func urCalendarListTime(text string, zone *time.Location) (time.Time, error) {
	text = strings.TrimSpace(text)
	if at, err := time.ParseInLocation(urCalendarListDateLayout, text, zone); err == nil {
		return at, nil
	}
	at, err := time.Parse(time.RFC3339, text)
	if err != nil {
		return time.Time{}, errUrCalendarListTime
	}
	return at, nil
}

// The request the options name, the window's ends as RFC 3339 times; now and zone fill what the person left out.
func urCalendarListRequest(options docopt.Opts, now time.Time, zone *time.Location, window time.Duration) (*sidecar.CalendarListRequest, error) {
	year, month, day := now.In(zone).Date()
	start := time.Date(year, month, day, 0, 0, 0, 0, zone)
	if from := urOptionString(options, "--from"); from != "" {
		at, err := urCalendarListTime(from, zone)
		if err != nil {
			return nil, err
		}
		start = at
	}
	end := start.Add(window)
	if to := urOptionString(options, "--to"); to != "" {
		at, err := urCalendarListTime(to, zone)
		if err != nil {
			return nil, err
		}
		end = at
	}
	if !start.Before(end) {
		return nil, errUrCalendarListWindow
	}
	return &sidecar.CalendarListRequest{
		Start:    start.Format(time.RFC3339),
		End:      end.Format(time.RFC3339),
		Calendar: urOptionString(options, "--calendar"),
	}, nil
}

// ur calendar: the events, printed after the daemon tainted the caller's runs and read them.
func runUrCalendarList(ctx context.Context, cli *urCli, options docopt.Opts) error {
	request, err := urCalendarListRequest(options, time.Now(), time.Local, cli.settings.CalendarListWindow)
	if err != nil {
		return err
	}
	params := &sidecar.DaemonCalendarListParams{Network: urOptionString(options, "--network"), CalendarListRequest: *request}
	result := &sidecar.CalendarListResult{}
	if err := callUrCalendar(ctx, cli, sidecar.DaemonMethodCalendarList, params, false, result); err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		data, err := json.Marshal(result)
		if err != nil {
			return err
		}
		cli.stdout.Write(append(sidecar.HarnessJsonTerminalSafe(data), '\n'))
		return nil
	}
	for _, calendar := range result.Calendars {
		if calendar.Error == "" {
			continue
		}
		line := fmt.Sprintf("%s: not read: %s", calendar.Label, calendar.Error)
		if text := sidecar.CalendarErrorText(calendar.Error); text != "" {
			line += ": " + text
		}
		fmt.Fprintln(cli.stderr, sidecar.HarnessSanitizeLine(line))
	}
	if len(result.Events) == 0 {
		fmt.Fprintln(cli.stdout, "no events")
	}
	for _, event := range result.Events {
		when := event.Start + " to " + event.End
		if event.AllDay {
			when = event.Start + " (all day)"
		}
		line := when + "  " + event.Title
		if event.Location != "" {
			line += " @ " + event.Location
		}
		if event.Recurrence != "" {
			line += " (" + event.Recurrence + ")"
		}
		line += "  [" + event.Calendar + "]"
		fmt.Fprintln(cli.stdout, sidecar.HarnessSanitizeLine(line))
	}
	if result.Truncated {
		fmt.Fprintln(cli.stderr, "more events than shown: name a shorter window or a calendar")
	}
	return nil
}
