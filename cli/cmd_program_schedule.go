// The person's schedule review and filing, with the same terms and
// kind 29 approval as T18. Keep the sheet on the controlling terminal.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The same bounded polling interval and cancelable wait as program share.
var (
	urProgramScheduleSettings = defaultUrProgramShareSettings()
	urProgramScheduleWait     = urProgramShareWait
)

// Register program schedule and unschedule on the local control leg.
func init() {
	registerUrProgramSubcommand(&urProgramSubcommand{words: []string{"schedule"},
		usage: "  ur program schedule <program> <trigger> [--runner=<device>] [--zone=<zone>] [--run-nano-usd=<amount>] [--month-nano-usd=<amount>] [--network=<net>]",
		run:   runUrProgramSchedule})
	registerUrProgramSubcommand(&urProgramSubcommand{words: []string{"unschedule"},
		usage: "  ur program unschedule <program> [--network=<net>]", run: runUrProgramUnschedule})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, func(target urDaemonTarget) []*sidecar.DaemonMethod {
		network, ok := target.(*urDaemonNetwork)
		if !ok {
			return nil
		}
		return sidecar.ProgramScheduleDaemonMethods(network.daemon)
	})
}

// Use a portable zone name from the device. A missing name calls for an
// explicit choice. Never interpret a local offset as a portable zone.
func urProgramScheduleZone(zone string) string {
	if zone != "" {
		return zone
	}
	if local := time.Local.String(); local != "Local" {
		return local
	}
	path, err := os.Readlink("/etc/localtime")
	if err == nil {
		if _, name, ok := strings.Cut(path, "/zoneinfo/"); ok {
			return name
		}
	}
	return ""
}

// The CLI starts with no preapproved outward scope, and the daemon asks
// for the program's own tools. The person can select a run and monthly
// ceiling. All of them appear on the review.
func urProgramScheduleDraft(options docopt.Opts) (*sidecar.ProgramPageScheduleRequest, error) {
	draft := &sidecar.ProgramPageScheduleRequest{Trigger: urOptionString(options, "<trigger>"), Runner: urOptionString(options, "--runner"),
		Zone: urProgramScheduleZone(urOptionString(options, "--zone"))}
	if _, err := sidecar.ParseProgramTrigger(draft.Trigger, draft.Zone, nil); err != nil {
		return nil, fmt.Errorf("%w. Give a quoted trigger and an IANA zone with --zone", err)
	}
	if draft.Runner != "" {
		if id, err := sidecar.ParseId(draft.Runner); err != nil || id == (sidecar.Id{}) {
			return nil, errors.New("--runner needs a device id")
		}
	}
	for _, choice := range []struct {
		key  string
		dest *uint64
	}{
		{key: "--run-nano-usd", dest: &draft.RunBudgetNanoUsd}, {key: "--month-nano-usd", dest: &draft.MonthBudgetNanoUsd},
	} {
		if number := urOptionString(options, choice.key); number != "" {
			amount, err := strconv.ParseUint(number, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("%s needs a whole amount in nano-USD", choice.key)
			}
			*choice.dest = amount
		}
	}
	return draft, nil
}

// Show all standing terms, including exact budgets. The review handle
// never appears on stdout or the terminal.
func urProgramScheduleText(program sidecar.Id, sheet *sidecar.ProgramPageScheduleReview) (string, error) {
	if sheet == nil || sheet.ReviewId == "" || sheet.Approval == nil || sheet.Approval.Schedule.ProgramId != program {
		return "", sidecar.ErrProgramStandingInvalid
	}
	if _, err := sidecar.NewProgramScheduleAction(sheet.Approval, nil); err != nil {
		return "", err
	}
	var text strings.Builder
	for _, line := range sheet.Approval.Lines() {
		fmt.Fprintln(&text, sidecar.HarnessSanitizeLine(line))
	}
	fmt.Fprintf(&text, "Up to %d nano-USD per run and %d per month.\n", sheet.Approval.RunBudget.Amount, sheet.Approval.MonthBudget.Amount)
	fmt.Fprintln(&text, "Missed runs outside the catch-up window are skipped. Actions outside this approval and outward actions after untrusted input wait for you.")
	return text.String(), nil
}

// Only the person's typed confirmation submits the held review. A
// pending reply keeps its original id through the eventual approval.
func runUrProgramSchedule(ctx context.Context, cli *urCli, options docopt.Opts) error {
	program, err := urProgramId(options)
	if err != nil {
		return err
	}
	draft, err := urProgramScheduleDraft(options)
	if err != nil {
		return err
	}
	network := urOptionString(options, "--network")
	sheet := &sidecar.ProgramPageScheduleReview{}
	reviewed, err := callUrProgramPersonAct(ctx, cli, sidecar.DaemonMethodProgramScheduleReview,
		&sidecar.DaemonProgramScheduleReviewParams{Network: network, Program: program.String(), Schedule: draft, Own: true},
		fmt.Sprintf("Review a schedule for program %s?", program), sheet)
	if err != nil {
		return err
	}
	if !reviewed {
		cli.printf("Nothing scheduled.\n")
		return nil
	}
	text, err := urProgramScheduleText(program, sheet)
	if err != nil {
		return err
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	_, err = fmt.Fprint(tty, text)
	tty.Close()
	if err != nil {
		return err
	}
	confirmed, err := confirmOnTty(cli, "Submit this schedule for approval on your devices?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("Nothing scheduled.\n")
		return nil
	}
	pending := sidecar.Id{}
	for {
		result := &sidecar.ProgramPageScheduleFiled{}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodProgramSchedule,
			&sidecar.DaemonProgramScheduleParams{Network: network, Review: sheet.ReviewId}, true, result); err != nil {
			return err
		}
		switch result.State {
		case sidecar.ProgramPageStateFiled:
			if result.ScheduleId == nil || *result.ScheduleId != sheet.Approval.Schedule.ScheduleId || result.ScheduleEntryId == nil {
				return sidecar.ErrProgramVersionConflict
			}
			cli.printf("Scheduled program %s with schedule %s.\n", program, *result.ScheduleId)
			return nil
		case sidecar.ProgramPageStatePending:
			if result.ApprovalId == nil || *result.ApprovalId == (sidecar.Id{}) || pending != (sidecar.Id{}) && pending != *result.ApprovalId {
				return sidecar.ErrProgramVersionConflict
			}
			if pending == (sidecar.Id{}) {
				pending = *result.ApprovalId
				fmt.Fprintf(cli.stderr, "Waiting for approval %s on your devices.\n", pending)
			}
		default:
			return sidecar.ErrProgramStandingInvalid
		}
		if err := urProgramScheduleWait(ctx, urProgramScheduleSettings.PollInterval); err != nil {
			return err
		}
	}
}

// A narrowing is the person's act and needs no second standing approval.
func runUrProgramUnschedule(ctx context.Context, cli *urCli, options docopt.Opts) error {
	program, err := urProgramId(options)
	if err != nil {
		return err
	}
	result := &sidecar.ProgramUnscheduleResult{}
	done, err := callUrProgramPersonAct(ctx, cli, sidecar.DaemonMethodProgramUnschedule,
		&sidecar.DaemonProgramUnscheduleParams{Network: urOptionString(options, "--network"), Program: program.String()},
		fmt.Sprintf("Turn off the schedule for program %s?", program), result)
	if err != nil {
		return err
	}
	if !done {
		cli.printf("Schedule unchanged.\n")
		return nil
	}
	if result.ScheduleId == (sidecar.Id{}) || result.ScheduleEntryId == (sidecar.Id{}) {
		return sidecar.ErrProgramVersionConflict
	}
	cli.printf("Turned off schedule %s for program %s.\n", result.ScheduleId, program)
	return nil
}
