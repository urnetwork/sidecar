// ur program export (DESIGN-COMPUTE §29.7, §15.1; PROG-M13-08): the person's act, through the daemon's
// program.export.review and program.export (program_export_daemon.go), which this file registers on ur daemon.
//
//	review  program.export.review, called unconfirmed first and, where the daemon finds a harness process among ur's
//	        ancestors, asked on /dev/tty and called again confirmed, as every ur program act is (cmd_program.go)
//	sheet   printed on /dev/tty alone, never stdout, every text sanitized: the program, its agents and models, what
//	        the scans removed by rule, and that the history is not included; then the question, on the same terminal
//	write   program.export, confirmed only by a yes typed there, to <file> made absolute against ur's working
//	        directory; the daemon publishes it where no file stands, and stdout names the file, its size and SHA-256
//
// --history is passed through and refused by the daemon until history export is built. ur program export --goal is
// PROG-M13-09's and is not built.

package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Registers ur program export and the daemon's export methods.
func init() {
	registerUrProgramSubcommand(&urProgramSubcommand{
		words: []string{"export"},
		usage: "  ur program export <program> -o <file> [--history] [--network=<net>]",
		run:   runUrProgramExport,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urProgramExportMethods)
}

// Registers the export methods on the daemon that hosts the selected member's Sidecar.
func urProgramExportMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok {
		return nil
	}
	return sidecar.ProgramExportDaemonMethods(network.daemon)
}

// ur program export: the review, the sheet and question on /dev/tty, and the write.
func runUrProgramExport(ctx context.Context, cli *urCli, options docopt.Opts) error {
	id, err := urProgramId(options)
	if err != nil {
		return err
	}
	file := urOptionString(options, "<file>")
	if !urOptionBool(options, "-o") || file == "" {
		return fmt.Errorf("ur program export needs -o <file>")
	}
	path := file
	if !filepath.IsAbs(path) {
		directory, err := cli.cwd()
		if err != nil {
			return err
		}
		path = filepath.Join(directory, path)
	}
	path = filepath.Clean(path)
	network := urOptionString(options, "--network")
	sheet := &sidecar.ProgramExportReview{}
	reviewed, err := callUrProgramPersonAct(ctx, cli, sidecar.DaemonMethodProgramExportReview,
		&sidecar.DaemonProgramExportReviewParams{Network: network, Program: id.String(), History: urOptionBool(options, "--history")},
		fmt.Sprintf("Review program %s for export?", id), sheet)
	if err != nil {
		return err
	}
	if !reviewed {
		cli.printf("Nothing exported.\n")
		return nil
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	fmt.Fprint(tty, urProgramExportSheetText(sheet))
	tty.Close()
	confirmed, err := confirmOnTty(cli, "Write this export to "+sidecar.HarnessSanitizeLine(path)+"?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("Nothing exported.\n")
		return nil
	}
	result := &sidecar.ProgramExportResult{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodProgramExport,
		&sidecar.DaemonProgramExportParams{Network: network, Review: sheet.ReviewId, Path: path}, true, result); err != nil {
		return err
	}
	cli.printf("Exported program %s to %s (%d bytes, sha256 %s).\n", id, sidecar.HarnessSanitizeLine(result.Path),
		result.ByteCount, result.Sha256)
	return nil
}

// The sheet as the terminal shows it, each text the program's writer chose sanitized.
func urProgramExportSheetText(sheet *sidecar.ProgramExportReview) string {
	var text strings.Builder
	fmt.Fprintf(&text, "Export of program %s, %s: %s\n", sheet.ProgramId, sidecar.HarnessSanitizeLine(string(sheet.Kind)),
		sidecar.HarnessSanitizeLine(sheet.Name))
	fmt.Fprintf(&text, "Agents (%d), each with its instructions as written:\n", len(sheet.Agents))
	for _, agent := range sheet.Agents {
		fmt.Fprintf(&text, "  %s  %s\n", sidecar.HarnessSanitizeLine(agent.Name), sidecar.HarnessSanitizeLine(agent.Model))
	}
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
	fmt.Fprintf(&text, "This review expires at %s.\n", sheet.Expires.Local().Format("15:04:05"))
	return text.String()
}
