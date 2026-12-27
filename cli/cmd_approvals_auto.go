package cli

// ur approvals (DESIGN-COMPUTE §27.10, §27.11; SAFE-M13-10): the person's one switch for automatic approvals and their
// acknowledgment of approvals:auto, as the daemon reads them from the member's vault (approvals.settings), and the
// switch's change (approvals.mode, DESIGN §5.8's Confirm method), which this command sends only once the person said
// yes on /dev/tty. The daemon refuses the change to a caller with a harness process among its ancestors, so an agent
// running ur cannot set it; without a terminal nothing is asked and nothing changes. `ur approvals --auto` prints the
// plain history of automatic decisions (approvals.history; SAFE-M13-11, QD-1676): each as "approved automatically by
// this device's check", naming the device and the model, never the person, with what the record holds of what the
// check read. What was approved for longer than one time is ur approvals lasting (cmd_approvals_lasting.go).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const urApprovalsUsage = "  ur approvals [--json] [--network=<net>]\n" +
	"  ur approvals --auto [--since=<time>] [--json] [--network=<net>]\n" +
	"  ur approvals mode (auto | ask) [--network=<net>]\n" +
	"  ur approvals check [get | cancel] [--json] [--network=<net>]\n" +
	"  ur approvals mark <id> [--network=<net>]\n" +
	"  ur approvals lasting [--json] [--network=<net>]\n" +
	"  ur approvals take-back <id> [--network=<net>]"

func init() {
	registerUrCommand(&urCommand{
		name:    "approvals",
		usage:   urApprovalsUsage,
		summary: "show or set your automatic approvals switch, and list or take back what you approved for longer than one time",
		run:     runUrApprovals,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urApprovalsSettingsMethods)
}

// The approval settings read and the switch's Confirm method over the target that hosts the selected network.
func urApprovalsSettingsMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	if _, ok := target.(*urDaemonNetwork); !ok {
		return nil
	}
	return append([]*sidecar.DaemonMethod{
		sidecar.DaemonSafetyApprovalSettingsMethod(), sidecar.DaemonSafetyApprovalHistoryMethod(), sidecar.DaemonSafetyApprovalModeMethod(),
	}, sidecar.DaemonSafetyCheckMethods()...)
}

// Reads the stored selection and the member's acknowledgment from the daemon, or changes the selection.
func runUrApprovals(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	if urOptionBool(options, "mode") {
		return runUrApprovalsMode(ctx, cli, network, options)
	}
	if urOptionBool(options, "check") {
		return runUrApprovalsCheck(ctx, cli, network, options)
	}
	if urOptionBool(options, "mark") {
		return runUrApprovalsMark(ctx, cli, network, options)
	}
	if urOptionBool(options, "lasting") {
		return runUrApprovalsLasting(ctx, cli, network, options)
	}
	if urOptionBool(options, "take-back") {
		return runUrApprovalsTakeBack(ctx, cli, network, options)
	}
	if urOptionBool(options, "--auto") {
		return runUrApprovalsHistory(ctx, cli, network, options)
	}
	settings, err := urApprovalsSettings(ctx, cli, network)
	if err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		return json.NewEncoder(cli.printed()).Encode(settings)
	}
	return urApprovalsPrint(cli, settings)
}

// One approvals.settings read, checked whole.
func urApprovalsSettings(ctx context.Context, cli *urCli, network string) (*sidecar.SafetyApprovalOverview, error) {
	params := &sidecar.DaemonApprovalsSettingsParams{Network: network}
	reply := &urApprovalsSettingsReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodApprovalsSettings, params, false, reply); err != nil {
		return nil, err
	}
	return reply.settings()
}

// The daemon's settings, the acknowledgment required even where it is false.
type urApprovalsSettingsReply struct {
	sidecar.SafetyApprovalOverview
	Acknowledged *bool `json:"acknowledged"`
}

// The settings, or an error where the daemon left one out.
func (self *urApprovalsSettingsReply) settings() (*sidecar.SafetyApprovalOverview, error) {
	if self.Acknowledged == nil || self.DisclosureVersion == 0 || (self.Preference != "ask" && self.Preference != "auto") {
		return nil, errors.New("the daemon returned incomplete approval settings")
	}
	settings := self.SafetyApprovalOverview
	settings.Acknowledged = *self.Acknowledged
	return &settings, nil
}

// The settings in the person's words, and beside them what the daemon could read of the network's say, today's count
// and the summary line.
func urApprovalsPrint(cli *urCli, settings *sidecar.SafetyApprovalOverview) error {
	acknowledgment := "not acknowledged"
	if settings.Acknowledged {
		acknowledgment = "acknowledged"
	}
	_, err := fmt.Fprintf(cli.printed(), "Stored approval preference  %s\nPersonal acknowledgment of approvals:auto (version %d)  %s\n",
		settings.Preference, settings.DisclosureVersion, acknowledgment)
	if err != nil {
		return err
	}
	if settings.NetworkAllows != nil {
		network := "no: every taint-driven approval goes to you"
		if *settings.NetworkAllows {
			network = "yes"
		}
		cli.printf("The network lets the check decide  %s\n", network)
	}
	if settings.TodayCount != nil {
		cli.printf("Automatic approvals today on this device  %d\n", *settings.TodayCount)
	}
	if settings.TodayAskedCount != nil {
		cli.printf("Left to you today by this device's check  %d\n", *settings.TodayAskedCount)
	}
	if settings.Summary != "" {
		cli.printf("approvals:auto: %s\n", sidecar.ApprovalPrintable(settings.Summary))
	}
	return nil
}

// ur approvals mode: the change shown on /dev/tty, a yes taken there, then the Confirm method; refused without a
// terminal, and nothing sent on any answer but yes.
func runUrApprovalsMode(ctx context.Context, cli *urCli, network string, options docopt.Opts) error {
	mode := "ask"
	if urOptionBool(options, "auto") {
		mode = "auto"
	}
	now, err := urApprovalsSettings(ctx, cli, network)
	if err != nil {
		return err
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	lines := fmt.Sprintf("automatic approvals  %s -> %s\n", now.Preference, mode)
	switch {
	case mode == "ask":
		lines += "every approval not yet decided goes to you, from now on\n"
	case !now.Acknowledged:
		lines += fmt.Sprintf("until you acknowledge approvals:auto (version %d) every taint-driven approval still goes to you: ur disclosures ack approvals:auto\n",
			now.DisclosureVersion)
	case now.NetworkAllows != nil && !*now.NetworkAllows:
		lines += "the network sends every taint-driven approval to you, whatever this says\n"
	default:
		lines += "the device's check decides from the next taint-driven approval on\n"
	}
	_, err = fmt.Fprint(tty, lines)
	tty.Close()
	if err != nil {
		return err
	}
	confirmed, err := confirmOnTty(cli, "set automatic approvals to "+mode+"?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &urApprovalsSettingsReply{}
	params := &sidecar.DaemonApprovalsModeParams{Network: network, Mode: mode}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodApprovalsMode, params, true, reply); err != nil {
		return err
	}
	written, err := reply.settings()
	if err != nil {
		return err
	}
	return urApprovalsPrint(cli, written)
}

// ur approvals --auto: the history newest first, as JSON or in the person's words.
func runUrApprovalsHistory(ctx context.Context, cli *urCli, network string, options docopt.Opts) error {
	params := &sidecar.DaemonApprovalsHistoryParams{Network: network}
	if since := urOptionString(options, "--since"); since != "" {
		at, err := time.Parse(time.RFC3339, since)
		if err != nil {
			return fmt.Errorf("--since is an RFC 3339 time: %w", err)
		}
		params.SinceMillis = at.UnixMilli()
	}
	history := &sidecar.SafetyHistory{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodApprovalsHistory, params, false, history); err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		return json.NewEncoder(cli.printed()).Encode(history)
	}
	if len(history.Items) == 0 {
		cli.printf("no automatic approvals\n")
	}
	for _, item := range history.Items {
		if item.Note == nil {
			return errors.New("the daemon returned a history item without its note")
		}
		cli.printf("%s  %s  approval %s\n", time.UnixMilli(item.TimeMillis).UTC().Format(time.RFC3339), urSafetyHistoryTitle(item), item.ApprovalId)
		if item.Asked {
			cli.printf("  it came to you:\n")
			for _, note := range item.Notes {
				cli.printf("    %s\n", sidecar.ApprovalPrintable(note.Text))
			}
		} else {
			cli.printf("  %s\n", sidecar.ApprovalPrintable(item.Note.Line()))
		}
		if item.MarkedMillis != 0 {
			cli.printf("  you said that this should have been asked\n")
		}
		if item.RunId != nil {
			run := fmt.Sprintf("  run %s", item.RunId)
			if item.AgentId != nil {
				run += fmt.Sprintf(", agent %s", item.AgentId)
			}
			cli.printf("%s; %d in the run, %d that day on the device\n", run, item.RunCount, item.DayCount)
		}
		cli.printf("  %s\n", sidecar.ApprovalPrintable(item.Review))
		for _, input := range item.Inputs {
			what := "the action's text"
			if input.EntryId != nil {
				what = "entry " + input.EntryId.String()
			}
			line := fmt.Sprintf("    %s, %d bytes, sha256 %s, score %d, held %s", what, input.ByteCount, input.Sha256, input.ScoreBasisPoints, input.Held)
			if !input.Opens {
				line += ": " + input.Why
			}
			cli.printf("%s\n", sidecar.ApprovalPrintable(line))
		}
	}
	if history.Summary != "" {
		cli.printf("approvals:auto: %s\n", sidecar.ApprovalPrintable(history.Summary))
	}
	if !history.Complete {
		cli.printf("this device has not read the whole vault yet, so the history may lack decisions\n")
	}
	if 0 < history.UncheckedCount {
		cli.printf("%d more automatic decisions could not be checked: the device that wrote them was removed before this one read them\n",
			history.UncheckedCount)
	}
	return nil
}
