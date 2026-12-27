// ur program run (DESIGN-COMPUTE §29.4, §29.6, §15.1; PROG-M13-05): Run again, the person's act, through the daemon's
// program.run, which starts a run from the program's manifest on the daemon's Harness and opens its entry agent's view.
//
//	ur program run <program> [--input=<name>=<value>...] [--deadline=<time>] [--enclave=<name>] [--json] [--network=<net>]
//
// Each input the program asks for (its page's inputs, read first through program.show) is the person's: given with
// --input, or, where it is not and a terminal is there, asked on /dev/tty with the program's prompt for it. A file
// input's value is a path, whose text ur reads, at most ProgramSettings.RunInputMaxByteCount bytes; a date is
// YYYY-MM-DD, which the daemon checks. An input not given with no terminal to ask fails here, naming what the program
// asks; the daemon refuses the rest, a missing, unknown or invalid input and an agent a check refuses, naming it.
// A named enclave needs an explicit person on /dev/tty before the only program.run call. The daemon checks the
// person and the live management target independently. Local runs keep the same rule as other program acts. The program's own words
// (its prompts, its agents' names) print sanitized, and --json prints terminal-safe JSON.
// An installed template runs in the enclave its schedule names (§41.7), so its run is always confirmed there too,
// whether or not --enclave names it. The template's id names its program where the person has one alone.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Registers ur program run.
func init() {
	registerUrProgramSubcommand(&urProgramSubcommand{
		words: []string{"run"},
		usage: "  ur program run <program> [--input=<input>...] [--deadline=<time>] [--enclave=<name>] [--json] [--network=<net>]",
		run:   runUrProgramRun,
	})
}

// ur program run: the person's act.
func runUrProgramRun(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	id, err := urProgramTemplateProgram(ctx, cli, options, network)
	if err != nil {
		return err
	}
	var deadline time.Time
	if value := urOptionString(options, "--deadline"); value != "" {
		deadline, err = time.Parse(time.RFC3339, value)
		if err != nil || deadline.IsZero() {
			return fmt.Errorf("%w: --deadline takes a timestamp with its time zone", sidecar.ErrProgramInvalid)
		}
	}
	inputs := map[string]string{}
	for _, raw := range urOptionStrings(options, "--input") {
		name, value, ok := strings.Cut(raw, "=")
		if !ok || strings.TrimSpace(name) == "" {
			return fmt.Errorf("%w: --input takes <name>=<value>", sidecar.ErrProgramInvalid)
		}
		if _, repeated := inputs[name]; repeated {
			return fmt.Errorf("%w: input %s is given twice", sidecar.ErrProgramInvalid, sidecar.HarnessSanitizeLine(name))
		}
		inputs[name] = value
	}
	enclave := urOptionString(options, "--enclave")
	if options["--enclave"] != nil && !sidecar.ValidProgramEnclaveTarget(enclave) {
		return fmt.Errorf("%w: --enclave takes one enclave name", sidecar.ErrProgramInvalid)
	}
	if enclave != "" && !deadline.IsZero() {
		return fmt.Errorf("%w: --deadline cannot be sent to an enclave", sidecar.ErrProgramInvalid)
	}
	// Check the same inputs for both entries. A remote run names the enclave at confirmation. An import says where it is
	// talked to before anything is asked.
	page := &sidecar.ProgramPage{}
	show := &sidecar.DaemonProgramParams{Network: network, Program: id.String()}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodProgramShow, show, false, page); err != nil {
		return err
	}
	if page.Import != "" {
		return urProgramRunRefusal(&sidecar.ProgramRunRefusedError{Code: sidecar.ProgramRunRefusedImport, Import: page.Import,
			Message: "a skill's import has no ordinary run"}, id)
	}
	if inputs, err = urProgramRunInputs(cli, page.Inputs, inputs); err != nil {
		return err
	}
	params := &sidecar.DaemonProgramRunParams{Deadline: deadline, Network: network, Program: id.String(), Inputs: inputs, Enclave: enclave}
	result := &sidecar.ProgramRunResult{}
	var done bool
	template := page.Program != nil && page.Program.Kind == sidecar.ProgramKindTemplate
	if enclave != "" || template {
		question := fmt.Sprintf("Run program %s with these inputs on enclave %s?", id, sidecar.HarnessSanitizeLine(enclave))
		if enclave == "" {
			question = fmt.Sprintf("Run template %s now, in the enclave its schedule names and within its budget?", sidecar.HarnessSanitizeLine(page.Program.Name))
		}
		done, err = confirmOnTty(cli, question)
		if err == nil && done {
			err = cli.callDaemon(ctx, sidecar.DaemonMethodProgramRun, params, true, result)
		}
	} else {
		done, err = callUrProgramPersonAct(ctx, cli, sidecar.DaemonMethodProgramRun, params, fmt.Sprintf("Run program %s?", id), result)
	}
	if err != nil {
		return urProgramRunRefusal(err, id)
	}
	if !done {
		cli.printf("Nothing started.\n")
		return nil
	}
	if urOptionBool(options, "--json") {
		return printUrProgramJson(cli, result)
	}
	name := sidecar.HarnessSanitizeLine(result.Name)
	if result.Schedule != nil {
		cli.printf("Started template %s on enclave %s, run %s.\nWhat it comes to shows in ur program status %s; its schedule stays as it is.\n",
			name, sidecar.HarnessSanitizeLine(result.Enclave), result.Run, result.Program)
		return nil
	}
	cli.printf("Started program %s: agent %s on %s, run %s.\n", result.Program, name,
		sidecar.HarnessSanitizeLine(result.Model), result.Run)
	if result.Tainted {
		cli.printf("The program is not trusted, so its run started tainted: every outward action asks you first.\n")
	}
	if enclave != "" {
		cli.printf("Started on enclave %s.\n", sidecar.HarnessSanitizeLine(enclave))
	} else {
		cli.printf("Follow it with ur harness --agent=%s\n", name)
	}
	return nil
}

// The inputs to send: each the program asks for, given or asked on the terminal, a file input's path replaced by the
// text read from it; those it does not ask for pass as given, for the daemon to refuse.
func urProgramRunInputs(cli *urCli, asked []sidecar.ProgramInput, given map[string]string) (map[string]string, error) {
	settings := sidecar.DefaultProgramSettings()
	inputs := map[string]string{}
	for name, value := range given {
		inputs[name] = value
	}
	for _, input := range asked {
		value, ok := inputs[input.Name]
		if !ok {
			var err error
			if value, err = urProgramAskInput(cli, input); err != nil {
				return nil, err
			}
		}
		if input.Kind == sidecar.ProgramInputFile {
			text, err := urProgramReadInputFile(value, settings.RunInputMaxByteCount)
			if err != nil {
				return nil, fmt.Errorf("%w: input %s: %w", sidecar.ErrProgramInvalid, sidecar.HarnessSanitizeLine(input.Name), err)
			}
			value = text
		}
		inputs[input.Name] = value
	}
	return inputs, nil
}

// One input the person did not give, asked on /dev/tty with the program's prompt for it.
func urProgramAskInput(cli *urCli, input sidecar.ProgramInput) (string, error) {
	name := sidecar.HarnessSanitizeLine(input.Name)
	tty, err := cli.openTty()
	if err != nil {
		return "", fmt.Errorf("%w: input %s is missing (%s): give it with --input=%s=<value>", sidecar.ErrProgramInvalid, name,
			sidecar.HarnessSanitizeLine(input.Prompt), name)
	}
	defer tty.Close()
	hint := ""
	switch input.Kind {
	case sidecar.ProgramInputDate:
		hint = ", YYYY-MM-DD"
	case sidecar.ProgramInputFile:
		hint = ", a file's path"
	}
	fmt.Fprintf(tty, "%s (%s%s): ", sidecar.HarnessSanitizeLine(input.Prompt), name, hint)
	return tty.readLine()
}

// A file input's text, read from path: at most maxByteCount bytes of UTF-8.
func urProgramReadInputFile(path string, maxByteCount int) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("no file named")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	file, err := os.Open(absolute)
	if err != nil {
		return "", err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, int64(max(maxByteCount, 0))+1))
	if err != nil {
		return "", err
	}
	if maxByteCount < len(data) {
		return "", fmt.Errorf("the file is longer than %d bytes", max(maxByteCount, 0))
	}
	if !utf8.Valid(data) {
		return "", errors.New("the file is not text")
	}
	return string(data), nil
}
