// The person's link imports (§43.17). Detect is read-only. A yes on the terminal
// submits exactly the reference that was reviewed, never a new branch resolution.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Registers the command and its local control operations. No MCP method installs an import.
func init() {
	registerUrCommand(&urCommand{name: "import", summary: "review a public skill pack and run it in its own enclave", usage: `  ur import list [--json] [--network=<net>]
  ur import featured [--category=<category>] [--json] [--network=<net>]
  ur import update <import> [--keep=<item>]... [--dry-run] [--json] [--network=<net>]
  ur import remove <import> [--network=<net>]
  ur import keep <import> [--network=<net>]
  ur import show <import> [--json] [--network=<net>]
` + urImportControlUsage + `
  ur import <source> [--harness=<h>] [--model=<model>] [--ref=<ref>] [--name=<name>] [--size=<shape>] [--egress=<mode>] [--repo=<repo> | --no-repo] [--on=<item>]... [--off=<item>]... [--env=<pair>]... [--idle=<minutes>] [--setup-minutes=<minutes>] [--budget=<usd>] [--dry-run] [--json] [--network=<net>]
  ur import [--network=<net>]`, run: runUrImport})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, func(target urDaemonTarget) []*sidecar.DaemonMethod {
		if network, ok := target.(*urDaemonNetwork); ok {
			return sidecar.ProgramPackDaemonMethods(network.daemon)
		}
		return nil
	})
}

// Errors never echo a source or environment string that could contain credentials.
func urImportRequest(options docopt.Opts) (*sidecar.ProgramPackRequest, error) {
	request := &sidecar.ProgramPackRequest{
		Network: urOptionString(options, "--network"), Input: urOptionString(options, "<source>"), Ref: urOptionString(options, "--ref"),
		Options: sidecar.ProgramImportOptions{
			Name: urOptionString(options, "--name"), Harness: urOptionString(options, "--harness"), Model: urOptionString(options, "--model"),
			Size: urOptionString(options, "--size"), Repo: urOptionString(options, "--repo"), Egress: urOptionString(options, "--egress"),
			Items: map[string]bool{}, Env: map[string]string{},
		},
	}
	values := &request.Options
	if urOptionBool(options, "--no-repo") {
		values.Repo = "none"
	}
	if hosts, ok := strings.CutPrefix(values.Egress, "hosts:"); ok {
		values.Egress = "hosts"
		values.RuntimeHosts = strings.Split(hosts, ",")
	}
	for flag, value := range map[string]*uint32{"--idle": &values.IdleStop, "--setup-minutes": &values.SetupMinutes} {
		if raw := urOptionString(options, flag); raw != "" {
			minutes, err := strconv.ParseUint(raw, 10, 32)
			if err != nil || minutes == 0 {
				return nil, sidecar.ErrProgramImportTree
			}
			*value = uint32(minutes)
		}
	}
	if raw := urOptionString(options, "--budget"); raw != "" {
		nano, err := parseUrComputeUsd(raw)
		if err != nil || nano <= 0 {
			return nil, sidecar.ErrProgramImportTree
		}
		values.BudgetMonth = uint64(nano)
	}
	for _, flag := range []string{"--on", "--off"} {
		for _, name := range urOptionStrings(options, flag) {
			if _, exists := values.Items[name]; exists || name == "" {
				return nil, sidecar.ErrProgramImportTree
			}
			values.Items[name] = flag == "--on"
		}
	}
	for _, pair := range urOptionStrings(options, "--env") {
		name, value, ok := strings.Cut(pair, "=")
		if _, exists := values.Env[name]; exists || !ok || name == "" {
			return nil, sidecar.ErrProgramImportTree
		}
		values.Env[name] = value
	}
	return request, nil
}

// Every remote value prints as terminal-safe data. A missing licence remains conspicuous.
func urImportText(review *sidecar.ProgramPackReview) string {
	ref := review.Reference
	fields := ref.Fields
	var text strings.Builder
	fmt.Fprintf(&text, "%s  %s\n%s  %s\nCommit %s\nTree %x\n", ref.Name, strings.Join(fields.Formats, ", "), fields.Source, fields.Ref, fields.Commit, fields.TreeSha256)
	if review.Offer != nil {
		fmt.Fprintf(&text, "%s  %s  %s per running hour\n", review.Offer.Provider, review.Offer.Label, sidecar.EnclavePriceText(review.Offer.PricePerHour))
		price := review.Offer.ModelPrice
		if price.Model != "" && price.Model == fields.Model && price.InputNanoUsdPerMillion > 0 && price.OutputNanoUsdPerMillion > 0 && price.CachedInputNanoUsdPerMillion >= 0 {
			fmt.Fprintf(&text, "Per million tokens %s\n", price.Text())
		}
	}
	fmt.Fprintf(&text, "%s on %s  %s\nIdle stop %d minutes, %s a month, nothing while stopped\nSetup at most %d minutes\n", fields.Harness, fields.Model, fields.Size, fields.IdleStop, urProgramBudgetUsd(fields.BudgetMonth), ref.SetupMinutes())
	for _, item := range review.Items {
		state := "off"
		if item.Enabled {
			state = "on"
		}
		words := slices.DeleteFunc([]string{state, item.Kind, item.Name, item.Path, item.Reason}, func(word string) bool { return word == "" })
		fmt.Fprintln(&text, strings.Join(words, "  "))
	}
	for _, host := range fields.SetupHosts {
		fmt.Fprintf(&text, "Setup host %s  %s\n", host, review.Hosts[host])
	}
	fmt.Fprintf(&text, "Runtime network %s %s\nRepository %s\n", fields.Egress, strings.Join(fields.RuntimeHosts, ", "), fields.Repo)
	for _, entry := range fields.Env {
		fmt.Fprintf(&text, "%s=%s\n", entry.Name, entry.Value)
	}
	for _, entry := range fields.Licences {
		fmt.Fprintf(&text, "Licence %s  %s\n", entry.Path, entry.Spdx)
	}
	for _, notice := range review.Notices {
		fmt.Fprintln(&text, notice)
	}
	var safe strings.Builder
	for line := range strings.Lines(text.String()) {
		safe.WriteString(sidecar.HarnessSanitizeLine(strings.TrimSuffix(line, "\n")) + "\n")
	}
	return safe.String()
}

// An installed import's items as its approval has them: each by its path, on or off.
func urImportChoices(ref *sidecar.ProgramImportReference) []sidecar.ProgramImportItem {
	var items []sidecar.ProgramImportItem
	for _, path := range ref.Fields.On {
		items = append(items, sidecar.ProgramImportItem{Path: path, Enabled: true})
	}
	for _, path := range ref.Fields.Off {
		items = append(items, sidecar.ProgramImportItem{Path: path})
	}
	return items
}

// Shows installed states or requests a read-only preview, then takes the person's answer from the tty.
func runUrImport(ctx context.Context, cli *urCli, options docopt.Opts) error {
	if urOptionBool(options, "featured") || urOptionBool(options, "update") || urOptionBool(options, "remove") || urOptionBool(options, "keep") {
		return runUrPackChange(ctx, cli, options)
	}
	if action := urImportControlAction(options); action != "" {
		return runUrImportControl(ctx, cli, options, action)
	}
	asJson := urOptionBool(options, "--json")
	if urOptionBool(options, "list") || urOptionBool(options, "show") {
		request := &sidecar.ProgramPackRequest{Network: urOptionString(options, "--network"), Input: urOptionString(options, "<import>")}
		var rows []*sidecar.ProgramImportProgress
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodPackList, request, false, &rows); err != nil {
			return err
		}
		if asJson {
			return printUrProgramJson(cli, rows)
		}
		for _, row := range rows {
			if row == nil || row.Reference == nil || row.Reference.Fields == nil {
				return sidecar.ErrProgramImportTree
			}
			ref := row.Reference
			if ref.Fields.Featured != nil && !ref.Removed {
				var notice *sidecar.ProgramImportNotice
				lookup := &sidecar.ProgramPackChange{Network: request.Network, Input: ref.Name}
				if err := cli.callDaemon(ctx, sidecar.DaemonMethodPackWarning, lookup, false, &notice); err != nil {
					return err
				}
				if notice != nil {
					text := notice.Withdrawal.Line() + "  " + notice.Withdrawal.Advice
					if notice.Update != "" {
						text += "  A later release features " + notice.Update + ", which ur import update " + ref.Name + " shows."
					}
					if notice.Waits != "" {
						text += "  The warning waits for " + notice.Waits + "."
					}
					cli.printf("%s\n", sidecar.HarnessSanitizeLine(text))
				}
			}
			if ref.Removed {
				cli.printf("%s\n", sidecar.HarnessSanitizeLine(fmt.Sprintf("%s  removed  %s  %s  %s", ref.Name, ref.Fields.Harness, ref.Fields.Model, ref.Fields.Commit)))
				cli.printf("%s", urImportBranchText(row))
				continue
			}
			cli.printf("%s\n", sidecar.HarnessSanitizeLine(fmt.Sprintf("%s  %s  %s  %s  %s  %s this month", ref.Name, row.Phase, ref.Fields.Harness, ref.Fields.Model, ref.Fields.Commit, urProgramBudgetUsd(row.MonthSpentNanoUsd))))
			if row.Live != nil && row.Live.Log != "" {
				cli.printf("%s\n", sidecar.HarnessSanitizeLine(row.Live.SetupStep+": "+row.Live.Log))
			}
			if request.Input != "" {
				cli.printf("%s%s", urImportText(&sidecar.ProgramPackReview{Reference: ref, Items: urImportChoices(ref)}), urImportLiveText(row))
				// how its setup went, or how far one that runs or failed came (§43.9)
				for _, line := range row.SetupLog {
					cli.printf("%s\n", sidecar.HarnessSanitizeLine(line.Phase+": "+line.Text))
				}
				cli.printf("%s", urImportBranchText(row))
			}
		}
		return nil
	}
	if urOptionString(options, "<source>") == "" {
		return cli.chooseSkill(ctx, urOptionString(options, "--network"))
	}
	request, err := urImportRequest(options)
	if err != nil {
		return err
	}
	review := &sidecar.ProgramPackReview{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodPackDetect, request, false, review); err != nil {
		return err
	}
	if review.Reference == nil || review.Reference.Fields == nil {
		return sidecar.ErrProgramImportTree
	}
	if urOptionBool(options, "--dry-run") {
		if asJson {
			return printUrProgramJson(cli, review)
		}
		cli.printf("%s", urImportText(review))
		return nil
	}
	return confirmUrImport(ctx, cli, request.Network, review, asJson)
}

// What the import pushed, a line each: its pull request, or that one waits for a yes to its card, and how the person gets
// the branch.
func urImportBranchText(row *sidecar.ProgramImportProgress) string {
	waits := map[string]bool{}
	if row.Live != nil {
		for _, action := range row.Live.Actions {
			if action.Pull != nil {
				waits[action.Pull.Branch] = true
			}
		}
	}
	var text strings.Builder
	for _, branch := range row.Branches {
		line := branch.Branch + "  " + branch.State
		if branch.PullRequest != "" {
			line += "  pull request " + branch.PullRequest
		} else if waits[branch.Branch] {
			line += "  a pull request waits for your approval"
		}
		if branch.Fetch != "" {
			line += "  " + branch.Fetch
		}
		text.WriteString(sidecar.HarnessSanitizeLine(line) + "\n")
	}
	if row.BranchesUnread {
		text.WriteString("Your records can't be reached now, so its branches may not all be here.\n")
	}
	return text.String()
}

// Both a public link and a received reference use the same private
// disclosures, displayed offer, terminal question and pinned Get.
func confirmUrImport(ctx context.Context, cli *urCli, network string, review *sidecar.ProgramPackReview, asJson bool) error {
	if review.Offer == nil {
		// no provider, so nothing to ask: the review says why, and Get is closed
		cli.printf("%s", urImportText(review))
		return sidecar.ErrProgramImportUnavailable
	}
	if err := urImportNotices(ctx, cli, network, review.Offer); err != nil {
		return err
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	_, err = fmt.Fprint(tty, urImportText(review))
	tty.Close()
	if err != nil {
		return err
	}
	confirmed, err := confirmOnTty(cli, "Import "+sidecar.HarnessSanitizeLine(review.Reference.Name)+" into its own enclave?")
	if err != nil || !confirmed {
		return err
	}
	state := &sidecar.ProgramImportProgress{}
	exact := &sidecar.ProgramPackRequest{Network: network, Reference: review.Reference, Offer: review.Offer}
	cli.importWaits(review.Reference.Name)
	if err := cli.awaitDaemon(ctx, sidecar.DaemonMethodPackGet, exact, true, state); err != nil {
		return err
	}
	if asJson {
		return printUrProgramJson(cli, state)
	}
	cli.printf("%s\n", sidecar.HarnessSanitizeLine(state.Phase))
	return nil
}

// What follows the yes: the approval, which another device gives where this one can't, then the setup. On stderr, so
// --json stays whole.
func (self *urCli) importWaits(names ...string) {
	fmt.Fprintf(self.stderr, "%s: waiting for your approval where a device asks for it, then setting up. Ctrl-C leaves it running.\n", sidecar.HarnessSanitizeLine(strings.Join(names, ", ")))
}

// Whether the person said no to the import, so nothing of it is left to look for.
func urImportDeclined(err error) bool {
	var rpcErr *sidecar.DaemonRpcError
	return errors.As(err, &rpcErr) && rpcErr.Code == sidecar.DaemonRpcFailed && rpcErr.Message == sidecar.ErrProgramImportDeclined.Error()
}

// Only a verified current policy can supply either first-use notice. The
// enclave gate independently checks coverage at the time of the action.
func urImportNotices(ctx context.Context, cli *urCli, network string, offer *sidecar.ProgramImportOffer) error {
	if offer == nil || offer.Provider == "" || offer.PricePerHour == 0 {
		return sidecar.ErrProgramImportChanged
	}
	for _, id := range []string{"import:enclave", "enclave:" + offer.Provider} {
		if err := urAskDisclosureOnTty(ctx, cli, network, id); err != nil {
			return err
		}
	}
	return nil
}
