// ur calendar (DESIGN-COMPUTE §15.1, §23.6; MAILCAL-M13-04): the person's calendar links from the terminal, over the
// daemon's calendar.link methods (the root's calendar_daemon.go, registered by cmd_calendar_methods.go):
//
//	ur calendar [--from=<date>] [--to=<date>] [--calendar=<label>] [--json]
//	    the person's events, the runs above this process tainted first (cmd_calendar_list.go, MAILCAL-M13-10)
//	ur calendar link set <label> --caldav=<url-or-host> --user=<name> [--egress=direct] [--default]
//	    the app password read on /dev/tty with echo off, then discovery through the egress and what it found shown
//	    there: the calendar's name and the person's privileges, each host, what else the password opens, a private
//	    name's key to pin, the words of what a link is and who holds it; the person picks the calendar and confirms,
//	    and only then the Confirm method calendar.link.set saves it
//	ur calendar link set <label> --ics [--egress=direct] [--default]
//	    the same, the address read on /dev/tty, never shown again but by its host
//	ur calendar link set <label> --google|--microsoft [--connection=<label>]
//	    a calendar of a connection's account (§25.13, MAILCAL-M13-12): the member's connection of that service carrying
//	    the calendar feature, by its label or the only one, its calendars listed through it for the person to pick on
//	    /dev/tty; the link keeps the connection's repo id and the calendar's id, never a token
//	ur calendar link ls [--json]
//	    label, provider host, form, writable, default and egress: never a secret, a user name or an ics path or query
//	ur calendar link rm <label>
//	    confirmed on /dev/tty; the repo deleted, and the provider's page where the app password is revoked named
//	ur calendar link default <label>
//	    confirmed on /dev/tty
//	ur calendar proposed <run> [<event> (--add | --no | --undo | --out=<file>)]
//	    the events a session's agent proposed and no calendar took, and the person's answer (cmd_calendar_proposed.go)
//
// A secret is never taken from argv, the environment or stdin, which a pipe or another process could fill or read:
// only from /dev/tty, so with no terminal nothing is asked or saved. The daemon refuses set, rm, default and the
// check to a caller with a harness process among its ancestors, so an agent's shell can neither save, remove nor
// redirect a link. Every string the daemon answers reaches the terminal through HarnessSanitizeLine.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// ur calendar's forms.
const urCalendarUsage = "  ur calendar [--from=<date>] [--to=<date>] [--calendar=<label>] [--json] [--network=<net>]\n" +
	"  ur calendar link set <label> --caldav=<url-or-host> --user=<name> [--egress=<mode>] [--default] [--network=<net>]\n" +
	"  ur calendar link set <label> --ics [--egress=<mode>] [--default] [--network=<net>]\n" +
	"  ur calendar link set <label> (--google | --microsoft) [--connection=<label>] [--network=<net>]\n" +
	"  ur calendar link ls [--json] [--network=<net>]\n" +
	"  ur calendar link rm <label> [--network=<net>]\n" +
	"  ur calendar link default <label> [--network=<net>]\n" +
	"  ur calendar proposed <run> [--json] [--network=<net>]\n" +
	"  ur calendar proposed <run> <event> (--add | --no | --undo | --out=<file>) [--network=<net>]\n" +
	"  ur calendar reconcile <approval-id> <event> (--applied | --send) [--network=<net>]"

var (
	// A daemon that answers the OAuth forms unbuilt: one older than MAILCAL-M13-12.
	errUrCalendarFormUnbuilt = errors.New("this daemon does not save google and microsoft calendars yet: use --caldav or --ics")
	// An egress other than auto or direct.
	errUrCalendarEgress = errors.New("--egress takes direct, or auto, the default")
	// Nothing typed at the terminal.
	errUrCalendarNoSecret = errors.New("nothing was typed: no link was saved")
	// The person answered other than yes.
	errUrCalendarNotSaved   = errors.New("not saved: no link was written")
	errUrCalendarNotRemoved = errors.New("not removed: the link stands")
	errUrCalendarNotChanged = errors.New("not changed: the default stands")
)

// Registers ur calendar.
func init() {
	registerUrCommand(&urCommand{
		name:    "calendar",
		usage:   urCalendarUsage,
		summary: "the person's events, and the calendar links only sidecar's calendar tools read",
		run:     runUrCalendar,
	})
}

// ur calendar link: the form docopt matched.
func runUrCalendar(ctx context.Context, cli *urCli, options docopt.Opts) error {
	switch {
	case urOptionBool(options, "set"):
		return runUrCalendarLinkSet(ctx, cli, options)
	case urOptionBool(options, "ls"):
		return runUrCalendarLinkLs(ctx, cli, options)
	case urOptionBool(options, "rm"):
		return runUrCalendarLinkRm(ctx, cli, options)
	case urOptionBool(options, "default"):
		return runUrCalendarLinkDefault(ctx, cli, options)
	case urOptionBool(options, "proposed"):
		return runUrCalendarProposed(ctx, cli, options)
	case urOptionBool(options, "reconcile"):
		return runUrCalendarReconcile(ctx, cli, options)
	case urOptionBool(options, "link"):
		return errors.New("ur calendar: a form its usage does not name")
	}
	return runUrCalendarList(ctx, cli, options)
}

// A refusal the daemon answered: its code, with the check of a save that waits on the person.
type urCalendarRefusalError struct {
	code  string
	check *sidecar.CalendarLinkCheck
}

func (self *urCalendarRefusalError) Error() string {
	text := "refused: " + self.code
	if fix := urCalendarRefusalFix(self.code); fix != "" {
		text += ": " + fix
	}
	return text
}

// What a person does about a refusal's code.
func urCalendarRefusalFix(code string) string {
	switch code {
	case sidecar.DaemonCalendarCodeRefused:
		return "only the member's own device that is not read_only keeps calendar links"
	case sidecar.DaemonCalendarCodeMaxCount:
		return "a member keeps at most 8 links: remove one with ur calendar link rm"
	case sidecar.DaemonCalendarCodeNotFound:
		return "no link of that label: ur calendar link ls lists them"
	case sidecar.DaemonCalendarCodeUnconfirmed:
		return "a link changes only by the person's own confirmation"
	case sidecar.DaemonCalendarCodeUnbuilt:
		return errUrCalendarFormUnbuilt.Error()
	case sidecar.DaemonCalendarCodeNoConnection:
		return "connect the service with its calendar feature first (ur connect), or name the connection with --connection"
	case string(sidecar.CalendarCodeLinkRejected):
		return "the provider refused the user name or app password"
	case string(sidecar.CalendarCodeAddressRefused):
		return "the address is not an https calendar URL or host URnetwork's network reaches"
	case string(sidecar.CalendarCodePrivateName):
		return "the address is a private name of your network, and this device's way into the network does not stand now"
	}
	if text := sidecar.CalendarErrorText(sidecar.CalendarErrorCode(code)); text != "" {
		return text
	}
	return ""
}

// One calendar method through the daemon: a refusal reply as an *urCalendarRefusalError, else the answer into result.
func callUrCalendar(ctx context.Context, cli *urCli, method string, params any, confirmed bool, result any) error {
	raw := json.RawMessage{}
	if err := cli.callDaemon(ctx, method, params, confirmed, &raw); err != nil {
		return err
	}
	refusal := &sidecar.DaemonCalendarRefusalReply{}
	if json.Unmarshal(raw, refusal) == nil && refusal.Refusal != nil && refusal.Refusal.Code != "" {
		return &urCalendarRefusalError{code: refusal.Refusal.Code, check: refusal.Check}
	}
	if err := json.Unmarshal(raw, result); err != nil {
		return fmt.Errorf("%s answered out of shape: %w", method, err)
	}
	return nil
}
