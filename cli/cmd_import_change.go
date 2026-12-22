// Personal lifecycle commands use the same local admission as Get. Only the
// controlling terminal can answer an approval question.
package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Every element can contain upstream data. A commit message occupies only
// its own line, even when the author stored markup or terminal controls.
func urImportChangeText(review *sidecar.ProgramImportUpdate) string {
	var text strings.Builder
	line := func(format string, values ...any) {
		text.WriteString(sidecar.HarnessSanitizeLine(fmt.Sprintf(format, values...)))
		text.WriteByte('\n')
	}
	line("Update %s from %s to %s", review.Before.Name, review.Before.Fields.Commit, review.After.Reference.Fields.Commit)
	for _, commit := range review.Commits {
		line("Commit %s  %s  %s  %s", commit.Commit, commit.Date, commit.Author, commit.Message)
	}
	for _, file := range review.Files {
		status := "changed"
		if file.Before == "" {
			status = "added"
		} else if file.After == "" {
			status = "removed"
		}
		line("%s %s  %s  %s  %s", status, file.Area, file.Path, file.Before, file.After)
	}
	for _, host := range review.Hosts {
		switch {
		case !host.Added:
			line("Setup host no longer open %s", host.Host)
		case host.Allowed:
			line("New setup host %s  %s", host.Host, host.Reason)
		default:
			line("New setup host %s  %s, closed unless you add --keep=host:%s", host.Host, host.Reason, host.Host)
		}
	}
	for _, licence := range review.Licences {
		line("Licence change in %s from %s to %s", licence.Folder, licence.Before, licence.After)
	}
	if review.Stop != "" {
		line("%s", review.Stop)
	}
	line("Current settings")
	text.WriteString(urImportText(&sidecar.ProgramPackReview{Reference: review.Before}))
	line("New settings")
	text.WriteString(urImportText(review.After))
	return text.String()
}

// Refuse redirected input. A failed review display never prompts for consent.
func urImportConfirm(cli *urCli, display, question string) (bool, error) {
	tty, err := cli.openTty()
	if err != nil {
		return false, fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	_, err = fmt.Fprint(tty, display)
	tty.Close()
	if err != nil {
		return false, err
	}
	return confirmOnTty(cli, sidecar.HarnessSanitizeLine(question))
}

// The previous pin keeps running until all four steps of the new setup pass.
func runUrPackUpdate(ctx context.Context, cli *urCli, options docopt.Opts, request *sidecar.ProgramPackChange) error {
	request.Keep = urOptionStrings(options, "--keep")
	review := &sidecar.ProgramImportUpdate{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodPackChanges, request, false, review); err != nil {
		return err
	}
	if review.Before == nil || review.Before.Name != request.Input || review.Before.Fields == nil ||
		review.After == nil || review.After.Reference == nil || review.After.Reference.Fields == nil || review.After.Reference.Name != request.Input ||
		review.After.Reference.Fields.UpdateOf != review.Before.Fields.Commit || review.Digest == (sidecar.ProgramSha256{}) {
		return sidecar.ErrProgramImportChanged
	}
	text := urImportChangeText(review)
	if urOptionBool(options, "--dry-run") {
		if urOptionBool(options, "--json") {
			return printUrProgramJson(cli, review)
		}
		cli.printf("%s", text)
		return nil
	}
	if err := urImportNotices(ctx, cli, request.Network, review.After.Offer); err != nil {
		return err
	}
	question := "Update " + review.Before.Name + " in a new enclave?"
	if review.NeedsLicenceReview {
		if len(review.Licences) == 0 {
			return sidecar.ErrProgramImportChanged
		}
		question = "Accept the changed licences shown above and update " + review.Before.Name + " in a new enclave?"
	}
	yes, err := urImportConfirm(cli, text, question)
	if err != nil || !yes {
		return err
	}
	request.LicenceReviewed = review.NeedsLicenceReview
	request.Reviewed = review.Digest
	result := &sidecar.ProgramImportProgress{}
	cli.importWaits(review.Before.Name)
	if err := cli.awaitDaemon(ctx, sidecar.DaemonMethodPackUpdate, request, true, result); err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		return printUrProgramJson(cli, result)
	}
	cli.printf("%s\n", sidecar.HarnessSanitizeLine(result.Phase))
	return nil
}

// Keep binds the exact local reason, while Remove needs a distinct kind 22.
func runUrPackDecision(ctx context.Context, cli *urCli, request *sidecar.ProgramPackChange, keep bool) error {
	method := sidecar.DaemonMethodPackRemove
	var text, question string
	if keep {
		method = sidecar.DaemonMethodPackKeep
		var warning *sidecar.ProgramImportNotice
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodPackWarning, request, false, &warning); err != nil {
			return err
		}
		if warning == nil || warning.Withdrawal.Name != request.Input || warning.Withdrawal.Reason == "" {
			return sidecar.ErrProgramImportChanged
		}
		request.Reason = warning.Withdrawal.Reason
		request.Reviewed = warning.Digest
		text = sidecar.HarnessSanitizeLine(warning.Commit+"  "+warning.Withdrawal.Advice) + "\n"
		question = "Keep " + request.Input + " despite this warning (“" + request.Reason + "”)?"
	} else {
		review := &sidecar.ProgramImportRemoval{}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodPackRemoval, request, false, review); err != nil {
			return err
		}
		if review.Name != request.Input || review.Enclave == "" || review.Commit == "" || review.Line == "" {
			return sidecar.ErrProgramImportChanged
		}
		request.Reviewed = review.Digest
		text = sidecar.HarnessSanitizeLine(review.Name+"  "+review.Commit+"  "+review.Enclave) + "\n" + sidecar.HarnessSanitizeLine(review.Line) + "\n"
		question = "Remove " + review.Name + "?"
	}
	if request.Reviewed == (sidecar.ProgramSha256{}) {
		return sidecar.ErrProgramImportChanged
	}
	yes, err := urImportConfirm(cli, text, question)
	if err != nil || !yes {
		return err
	}
	var done bool
	if keep {
		err = cli.callDaemon(ctx, method, request, true, &done)
	} else {
		// the removal waits for the person's approval, which another device may give
		fmt.Fprintf(cli.stderr, "%s: waiting for your approval where a device asks for it.\n", sidecar.HarnessSanitizeLine(request.Input))
		err = cli.awaitDaemon(ctx, method, request, true, &done)
	}
	if err != nil {
		return err
	}
	if !done {
		return sidecar.ErrProgramImportChanged
	}
	return nil
}

// Featured cards come from the authenticated public catalogue only.
func runUrPackChange(ctx context.Context, cli *urCli, options docopt.Opts) error {
	request := &sidecar.ProgramPackChange{Network: urOptionString(options, "--network"), Input: urOptionString(options, "<import>")}
	if urOptionBool(options, "featured") {
		request.Category = urOptionString(options, "--category")
		var rows []sidecar.ProgramImportCard
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodPackFeatured, request, false, &rows); err != nil {
			return err
		}
		if urOptionBool(options, "--json") {
			return printUrProgramJson(cli, rows)
		}
		for _, row := range rows {
			cli.printf("%s\n", sidecar.HarnessSanitizeLine(fmt.Sprintf("%s  %s  %s  %s/hour", row.Skill.Category, row.Skill.Name, row.Skill.Summary, sidecar.EnclavePriceText(row.PricePerHour))))
		}
		return nil
	}
	if urOptionBool(options, "update") {
		return runUrPackUpdate(ctx, cli, options, request)
	}
	return runUrPackDecision(ctx, cli, request, urOptionBool(options, "keep"))
}
