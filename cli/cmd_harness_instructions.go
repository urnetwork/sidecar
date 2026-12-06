// ur harness instructions [show|edit] (DESIGN-COMPUTE §15.1 and §33.7).
// The editor and its confirmation use the controlling terminal. The daemon
// checks the caller's ancestry and holds the save to the vault and text opened.

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/docopt/docopt-go"
	"github.com/urnetwork/sidecar"
)

// Registers the instructions command and its desktop daemon methods.
func init() {
	registerUrHarnessSubcommand(&urHarnessSubcommand{
		name: "instructions",
		// A positional value keeps the nested "show" distinct from "ur harness show" in docopt.
		usage: "  ur harness instructions [<show_or_edit>] [--network=<net>]",
		run:   runUrHarnessInstructions,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urHarnessInstructionsMethods)
}

// The control methods for a daemon that hosts member networks.
func urHarnessInstructionsMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok {
		return nil
	}
	return sidecar.HarnessInstructionsDaemonMethods(func(ctx context.Context, call *sidecar.DaemonCall) bool {
		return network.daemon == nil || urSupportUnderHarness(ctx, network.daemon, call)
	})
}

// Reads the current text or invokes the editor with the selected network's text.
func runUrHarnessInstructions(ctx context.Context, cli *urCli, options docopt.Opts) error {
	return runUrHarnessInstructionsOn(ctx, cli, options, editUrHarnessInstructionsOnTty)
}

// Uses the same read for display and as the starting point of a confirmed edit.
func runUrHarnessInstructionsOn(ctx context.Context, cli *urCli, options docopt.Opts,
	editOnTty func(context.Context, string, string) error) error {
	action, _ := options.String("<show_or_edit>")
	if action != "" && action != "show" && action != "edit" {
		return errors.New("ur harness instructions takes show or edit")
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	network, _ := options.String("--network")
	current := &sidecar.HarnessInstructions{}
	if err := cli.callDaemon(ctx, sidecar.HarnessDaemonMethodInstructionsShow,
		&sidecar.HarnessInstructionsShowParams{Network: network}, false, current); err != nil {
		return err
	}
	if action != "edit" {
		if current.Text == "" {
			_, err := fmt.Fprintln(tty, "No standing instructions.")
			return err
		}
		return printUrHarnessInstructions(tty, current.Text)
	}
	if current.VaultId == (sidecar.Id{}) {
		return sidecar.ErrHarnessConfigNoVault
	}
	text, err := editUrHarnessInstructions(ctx, cli.getenv("EDITOR"), current, editOnTty)
	if err != nil {
		return err
	}
	if text == current.Text {
		return nil
	}
	question := "Save these instructions for new runs?"
	if text == "" {
		question = "Clear the standing instructions for new runs?"
	} else if err := printUrHarnessInstructions(tty, text); err != nil {
		return err
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil || !confirmed {
		return err
	}
	params := &sidecar.HarnessInstructionsSetParams{Network: network, VaultId: current.VaultId, Before: &current.Text, Text: &text}
	return cli.callDaemon(ctx, sidecar.HarnessDaemonMethodInstructionsSet, params, true, nil)
}

// Writes printable instruction text to the terminal and completes its last line.
func printUrHarnessInstructions(tty io.Writer, text string) error {
	printable := sidecar.HarnessSanitize(text)
	if !strings.HasSuffix(printable, "\n") {
		printable += "\n"
	}
	_, err := io.WriteString(tty, printable)
	return err
}

// Edits in a private temporary directory and removes the file and any editor
// backups even if the editor or validation fails.
func editUrHarnessInstructions(ctx context.Context, editor string, current *sidecar.HarnessInstructions,
	editOnTty func(context.Context, string, string) error) (string, error) {
	dir, err := os.MkdirTemp("", "ur-harness-instructions-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "instructions.txt")
	if err := os.WriteFile(path, []byte(current.Text), 0o600); err != nil {
		return "", err
	}
	if err := editOnTty(ctx, editor, path); err != nil {
		return "", err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("the instructions editor must leave a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	text, err := io.ReadAll(io.LimitReader(file, int64(current.MaxByteCount)+1))
	if err != nil {
		return "", err
	}
	if len(text) > current.MaxByteCount {
		return "", fmt.Errorf("%w: limit is %d bytes", sidecar.ErrHarnessInstructionsInvalid, current.MaxByteCount)
	}
	if !utf8.Valid(text) {
		return "", fmt.Errorf("%w: expected UTF-8", sidecar.ErrHarnessInstructionsInvalid)
	}
	return string(text), nil
}

// Launches $EDITOR, with its arguments if supplied, on /dev/tty. The file's
// name is a separate shell argument, independent of the editor expression.
func editUrHarnessInstructionsOnTty(ctx context.Context, editor, path string) error {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	if strings.TrimSpace(editor) == "" {
		editor = "vi"
	}
	command := exec.CommandContext(ctx, "/bin/sh", "-c", `exec `+editor+` "$1"`, "ur harness instructions edit", path)
	command.Stdin, command.Stdout, command.Stderr = tty, tty, tty
	if err := command.Run(); err != nil {
		return fmt.Errorf("the standing instructions editor failed: %w", err)
	}
	return nil
}
