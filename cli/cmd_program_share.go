// ur program share, ur program unshare and ur program narrow (DESIGN-COMPUTE §29.11, §15.1; PROG-M13-15): the person's
// acts, through the daemon's program.share.review, program.share, program.unshare and program.share.narrow
// (program_share_daemon.go), which this file registers on ur daemon.
//
//	review   program.share.review, called unconfirmed first and, where the daemon finds a harness process among ur's
//	         ancestors, asked on /dev/tty and called again confirmed, as every ur program act is (cmd_program.go)
//	sheet    printed on /dev/tty alone, never stdout, every text sanitized: the program, its agents and models, what the
//	         share holds, what the scans removed, who sees what, the link, the devices that will serve it and the
//	         warning where none of them is always on; then the question, on the same terminal
//	file     program.share, confirmed only by a yes typed there: kind 28 goes to the person's approval-capable devices,
//	         and ur waits, calling program.share again with the review every PollInterval, until it is approved and
//	         written, refused, or the review expires; only then does stdout print the link
//	unshare  program.unshare for one share, or --all of a program's: a revocation, no approval since it narrows
//	narrow   program.share.narrow: one share for the network's members alone from now on, by the same link, no approval
//
// --audience=anyone lets any URnetwork account sign in to the graph and the file, team, the default, the network's
// members alone. With --history too, a question of its own asks whether every such account may read the history.
// --goal and --history use export's separate model, proposal, citation and binary choices before the approval.

package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// ur program share's settings, which a test replaces.
type urProgramShareSettings struct {
	// How often ur asks the daemon again while kind 28 waits for its approval: 2 s.
	PollInterval time.Duration
}

// The defaults, the only place one is set.
func defaultUrProgramShareSettings() *urProgramShareSettings {
	return &urProgramShareSettings{
		PollInterval: 2 * time.Second,
	}
}

// ur program share's settings and how it lets an interval pass, each of which a test replaces.
var (
	urProgramShareCommandSettings = defaultUrProgramShareSettings()
	urProgramShareWait            = func(ctx context.Context, timeout time.Duration) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(timeout):
			return nil
		}
	}
)

// Registers ur program share and unshare and the daemon's share methods.
func init() {
	registerUrProgramSubcommand(&urProgramSubcommand{
		words: []string{"share"},
		usage: "  ur program share <program> [--goal=<text>] [--history] [--audience=<who>] [--description=<text>] [--network=<net>]",
		run:   runUrProgramShare,
	})
	registerUrProgramSubcommand(&urProgramSubcommand{
		words: []string{"unshare"},
		usage: "  ur program unshare (<share> | --all=<program>) [--network=<net>]",
		run:   runUrProgramUnshare,
	})
	registerUrProgramSubcommand(&urProgramSubcommand{
		words: []string{"narrow"},
		usage: "  ur program narrow <share> [--network=<net>]",
		run:   runUrProgramNarrow,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urProgramShareMethods)
}

// Registers the share methods on the daemon that hosts the selected member's Sidecar.
func urProgramShareMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok {
		return nil
	}
	return sidecar.ProgramShareDaemonMethods(network.daemon)
}

// ur program share: the review, the sheet and question on /dev/tty, the filing and its wait, and the link.
func runUrProgramShare(ctx context.Context, cli *urCli, options docopt.Opts) error {
	id, err := urProgramId(options)
	if err != nil {
		return err
	}
	audience := urOptionString(options, "--audience")
	switch audience {
	case "", sidecar.ProgramShareAudienceNameTeam, sidecar.ProgramShareAudienceNameAnyone:
	default:
		return fmt.Errorf("ur program share --audience takes team, your network's members, or anyone, any URnetwork account")
	}
	network := urOptionString(options, "--network")
	selection, err := urProgramSelect(ctx, cli, network, id, urOptionString(options, "--goal"), urOptionBool(options, "--history"))
	if err != nil {
		return err
	}
	if selection == nil {
		cli.printf("Nothing shared.\n")
		return nil
	}
	id = selection.program
	sheet := &sidecar.ProgramShareReview{}
	params := &sidecar.DaemonProgramShareReviewParams{Network: network, Program: id.String(), History: selection.history, Proposal: selection.proposal, Citations: selection.citations, Audience: audience,
		Description: urOptionString(options, "--description")}
	reviewed, err := callUrProgramPersonAct(ctx, cli, sidecar.DaemonMethodProgramShareReview, params, fmt.Sprintf("Review program %s for a share?", id), sheet)
	if err != nil {
		return err
	}
	if !reviewed {
		cli.printf("Nothing shared.\n")
		return nil
	}
	again, err := selection.chooseFiles(cli, sheet.Binary)
	if err != nil {
		return err
	}
	if again {
		params.Binary = selection.binary
		sheet = &sidecar.ProgramShareReview{}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodProgramShareReview, params, true, sheet); err != nil {
			return err
		}
	}
	if sheet.ProgramId != id || sheet.ReviewId == "" || !selection.matches(sheet.History, sheet.Goal, sheet.Binary) {
		return fmt.Errorf("share sheet differs from the selected file")
	}
	if wide := audience == sidecar.ProgramShareAudienceNameAnyone; wide != (sheet.Audience == sidecar.ProgramShareAudienceNameAnyone) {
		return fmt.Errorf("share sheet differs from the selected audience")
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	fmt.Fprint(tty, urProgramShareSheetText(sheet))
	tty.Close()
	if sheet.History && sheet.Audience == sidecar.ProgramShareAudienceNameAnyone {
		history, err := confirmOnTty(cli, "Let anyone with a URnetwork account read this program's history too?")
		if err != nil {
			return err
		}
		if !history {
			cli.printf("Nothing shared.\n")
			return nil
		}
	}
	confirmed, err := confirmOnTty(cli, "Share this program? Your approval-capable devices will be asked to approve it.")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("Nothing shared.\n")
		return nil
	}
	settings := urProgramShareCommandSettings
	asked := false
	for {
		result := &sidecar.ProgramShareResult{}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodProgramShare,
			&sidecar.DaemonProgramShareParams{Network: network, Review: sheet.ReviewId}, true, result); err != nil {
			return err
		}
		switch result.State {
		case sidecar.ProgramShareStateShared:
			if result.Warning == sidecar.ProgramCommunityServingProofRequired {
				cli.printf("Saved the share for program %s. The link is unavailable until its host can be verified.\n%s\n", id, sidecar.HarnessSanitizeLine(result.Link))
				return nil
			}
			cli.printf("Shared program %s: %s\n", id, sidecar.HarnessSanitizeLine(result.Link))
			return nil
		case sidecar.ProgramShareStatePending:
			if !asked && result.ApprovalId != nil {
				asked = true
				where, err := urApproveInPlace(ctx, cli, *result.ApprovalId, nil)
				if err != nil {
					return err
				}
				if where != "" {
					fmt.Fprintf(cli.stderr, "Waiting for approval %s: run %s.\n", *result.ApprovalId, where)
				}
			}
		default:
			return fmt.Errorf("the daemon answered program.share with state %q", sidecar.HarnessSanitizeLine(result.State))
		}
		if err := urProgramShareWait(ctx, settings.PollInterval); err != nil {
			return err
		}
	}
}

// ur program unshare: the person's act, one share or --all of a program's.
func runUrProgramUnshare(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &sidecar.DaemonProgramUnshareParams{Network: urOptionString(options, "--network")}
	question := ""
	if program := urOptionString(options, "--all"); program != "" {
		id, err := sidecar.ParseId(program)
		if err != nil || id == (sidecar.Id{}) {
			return fmt.Errorf("ur program unshare --all needs a program id")
		}
		params.Program, params.All = id.String(), true
		question = fmt.Sprintf("Revoke every share of program %s?", id)
	} else {
		share := urOptionString(options, "<share>")
		if share == "" {
			return fmt.Errorf("ur program unshare needs a share id or --all=<program>")
		}
		params.Share = share
		question = fmt.Sprintf("Revoke share %s?", sidecar.HarnessSanitizeLine(share))
	}
	result := &sidecar.ProgramUnshareResult{}
	done, err := callUrProgramPersonAct(ctx, cli, sidecar.DaemonMethodProgramUnshare, params, question, result)
	if err != nil {
		return err
	}
	if !done {
		cli.printf("Nothing revoked.\n")
		return nil
	}
	if len(result.Revoked) == 0 {
		cli.printf("No active share to revoke.\n")
		return nil
	}
	for _, share := range result.Revoked {
		cli.printf("Revoked share %s.\n", sidecar.HarnessSanitizeLine(share))
	}
	return nil
}

// ur program narrow: the person's act on one share, whose link stays.
func runUrProgramNarrow(ctx context.Context, cli *urCli, options docopt.Opts) error {
	share := urOptionString(options, "<share>")
	if share == "" {
		return fmt.Errorf("ur program narrow needs a share id")
	}
	params := &sidecar.DaemonProgramShareNarrowParams{Network: urOptionString(options, "--network"), Share: share}
	result := &sidecar.ProgramShareNarrowResult{}
	done, err := callUrProgramPersonAct(ctx, cli, sidecar.DaemonMethodProgramShareNarrow, params,
		fmt.Sprintf("Let only your network's members open share %s from now on? You can't open it to other accounts again.", sidecar.HarnessSanitizeLine(share)), result)
	if err != nil {
		return err
	}
	if !done {
		cli.printf("Nothing changed.\n")
		return nil
	}
	if !result.Narrowed {
		cli.printf("Only your network's members can open share %s already.\n", sidecar.HarnessSanitizeLine(result.ShareId))
		return nil
	}
	cli.printf("Only your network's members can open share %s from now on. What someone already opened or saved can't be taken back.\n",
		sidecar.HarnessSanitizeLine(result.ShareId))
	return nil
}

// The sheet as the terminal shows it, each text the program's writer chose sanitized.
func urProgramShareSheetText(sheet *sidecar.ProgramShareReview) string {
	var text strings.Builder
	fmt.Fprintf(&text, "Share of program %s: %s\n", sheet.ProgramId, sidecar.HarnessSanitizeLine(sheet.Name))
	description := sidecar.HarnessSanitizeLine(sheet.Description)
	if description == "" {
		description = "none"
	}
	fmt.Fprintf(&text, "Description: %s\n", description)
	fmt.Fprintf(&text, "Agents (%d):\n", len(sheet.Agents))
	for _, agent := range sheet.Agents {
		fmt.Fprintf(&text, "  %s  %s\n", sidecar.HarnessSanitizeLine(agent.Name), sidecar.HarnessSanitizeLine(agent.Model))
	}
	counts := []string{}
	for _, count := range sheet.Counts {
		counts = append(counts, fmt.Sprintf("%s %d", sidecar.HarnessSanitizeLine(count.Category), count.Count))
	}
	fmt.Fprintf(&text, "Holds: %s\n", strings.Join(counts, ", "))
	if sheet.Goal != "" {
		fmt.Fprintf(&text, "Goal %s\n", sidecar.HarnessSanitizeLine(sheet.Goal))
	}
	urProgramBinaryLines(&text, sheet.Binary)
	if sheet.History {
		text.WriteString("History: included\n")
	} else {
		text.WriteString("History: not included, the manifest alone\n")
	}
	if sheet.RemovedCount == 0 {
		text.WriteString("Removed: nothing matched a held credential or a redaction rule\n")
	} else {
		rules := []string{}
		for _, removed := range sheet.Removed {
			rules = append(rules, fmt.Sprintf("%s %d", sidecar.HarnessSanitizeLine(removed.Rule), removed.Count))
		}
		fmt.Fprintf(&text, "Removed: %d matches, each replaced by [removed] (%s)\n", sheet.RemovedCount, strings.Join(rules, ", "))
	}
	text.WriteString("Anyone with the link sees the name, the description, the number of agents, when it was shared and your network's name\n")
	if sheet.Audience == "team" {
		text.WriteString("Who sees the graph and the file: your network's members, signed in\n")
	} else {
		text.WriteString("Who sees the graph and the file: anyone signed in with a URnetwork account, in any network\n")
		for _, line := range sheet.StrangerLines {
			fmt.Fprintf(&text, "%s\n", sidecar.HarnessSanitizeLine(line))
		}
	}
	fmt.Fprintf(&text, "Link: %s\n", sidecar.HarnessSanitizeLine(sheet.Link))
	fmt.Fprintf(&text, "File: %d bytes, sha256 %s\n", sheet.AgentxByteCount, sidecar.HarnessSanitizeLine(sheet.AgentxSha256))
	servers := []string{}
	for _, device := range sheet.Serving {
		name := device.SidecarId.String()
		if device.Enclave {
			name += " (your agents' enclave)"
		}
		servers = append(servers, name)
	}
	if len(servers) != 0 {
		fmt.Fprintf(&text, "Served by: %s\n", strings.Join(servers, ", "))
	}
	switch sheet.Warning {
	case sidecar.ProgramCommunityServingProofRequired:
		text.WriteString("The share will be saved. The link is unavailable until its host can be verified.\n")
	case sidecar.ProgramCommunityServingNoneAlwaysOn:
		text.WriteString("Warning: no device that is always on serves this share, so the link answers only while one of these is online\n")
	case sidecar.ProgramCommunityServingNone:
		if sheet.UntilIndexer {
			text.WriteString("Warning: nothing will serve this share until a store indexer gathers it\n")
		} else {
			text.WriteString("Warning: no device of yours serves this share yet, so the link will not answer\n")
		}
	}
	fmt.Fprintf(&text, "This review expires at %s.\n", sheet.Expires.Local().Format("15:04:05"))
	return text.String()
}

// Whom a share is open to, and what holds it back now.
func urProgramShareWho(share *sidecar.ProgramListShare) string {
	who := "your network's members"
	if share.Audience == sidecar.ProgramShareAudienceNameAnyone {
		who = "any URnetwork account"
	}
	switch {
	case share.State == sidecar.ProgramStateOffUnchecked:
		return fmt.Sprintf("%s, closed to everyone since %s changed it, which was removed. Share the program again for a new link", who, share.UncheckedDevice)
	case share.AudienceNow == "":
		return who + ", closed to everyone while your network's sharing is off or unread"
	case share.AudienceNow != share.Audience:
		return who + ", held to your network's members by its setting"
	}
	return who
}
