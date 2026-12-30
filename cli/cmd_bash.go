// ur bash runs a script here, over the network's files (cmd_bash_here.go, DESIGN-COMPUTE
// §61). With --enclave it forwards a single command to an attested enclave (§37.16), where
// the invoking terminal can neither answer a prompt nor supply a value.
package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar"
)

// The method of the enclave form, which is separate from the shell here. The daemon
// serves it (sidecar.Daemon.HumanBashMethod) and binds it to its caller.
const urBashMethod = sidecar.HumanBashMethod

const urBashUsage = `Usage:
  ur bash [--network=<net>]
  ur bash [--network=<net>] <script> [<argument>...]
  ur bash [--network=<net>] -c <script> [<name> [<argument>...]]
  ur bash [--network=<net>] <file> [<argument>...]
  ur bash [--network=<net>] < <file>
  ur bash --enclave[=<name>] [--network=<net>] [--] <command>
  ur bash --missing[=(on|off)] [--network=<net>]

Runs a bash script inside ur. Its files are the network's: /evs/<name> is a repository, and /tmp is this computer's
own /tmp. It has the Unix commands and every command of ur by its plain name, and starts no program.

Without a script, in a terminal, it is a shell to type in: help lists what is there, and exit leaves.

  buffer ... sync   hold the changes between them, and save them together

With --enclave it runs one command with real bash in your enclave, which a script that asks you for a value has to.

--missing=on tells URnetwork which commands your scripts asked for that ur bash doesn't have, once a day: public names
like ffmpeg and how often, never an argument, a script or who you are. It is off until you turn it on, for the session
you are in or else for new ones. --missing alone shows what waits and what was sent.
`

// Registers the same caller and daemon path on every desktop.
func init() {
	registerUrCommand(&urCommand{
		name:    "bash",
		usage:   "  ur bash [--network=<net>]\n  ur bash [--network=<net>] [-c] <script> [<argument>...]\n  ur bash --enclave[=<name>] [--network=<net>] [--] <command>\n  ur bash --missing[=(on|off)] [--network=<net>]",
		summary: "run a bash script over the network's files, here with ur's own commands, or in your enclave",
		raw:     runUrBash,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, func(target urDaemonTarget) []*sidecar.DaemonMethod {
		network, ok := target.(*urDaemonNetwork)
		if !ok || network.daemon == nil {
			return nil
		}
		return append(sidecar.DaemonScriptMethods(sidecar.DefaultScriptSettings()), urBashMissingMethods(network)...)
	})
}

// What the words of ur bash ask for.
type urBashArgs struct {
	network string
	// In the person's enclave, "" for the one their agents work in.
	enclave   bool
	place     string
	script    string
	hasScript bool
	// The script is a text, and no file's name.
	isText bool
	name   string
	words  []string
	help   bool
	// Shows the report of missing commands, and with a word turns it on or off.
	missing    bool
	missingSet string
}

func parseUrBash(args []string) (*urBashArgs, error) {
	parsed := &urBashArgs{name: "bash"}
	for 0 < len(args) && strings.HasPrefix(args[0], "-") && args[0] != "-" {
		word := args[0]
		args = args[1:]
		name, value, joined := strings.Cut(word, "=")
		switch {
		case name == "--network" && joined:
			parsed.network = value
		case name == "--network" && 0 < len(args):
			parsed.network, args = args[0], args[1:]
		case name == "--enclave":
			parsed.enclave, parsed.place = true, value
		case name == "--missing" && (!joined || value == "on" || value == "off"):
			parsed.missing, parsed.missingSet = true, value
		case word == "--help" || word == "-h":
			parsed.help = true
		case word == "--":
			parsed.isText = true
		case word == "-c":
			parsed.isText = true
			if len(args) == 0 {
				return nil, errors.New("-c needs a script")
			}
			parsed.script, parsed.hasScript, args = args[0], true, args[1:]
			if 0 < len(args) && !parsed.enclave {
				parsed.name, args = args[0], args[1:]
			}
			parsed.words = args
			return parsed, nil
		default:
			return nil, fmt.Errorf("no option %s", word)
		}
		if word == "--" {
			break
		}
	}
	if 0 < len(args) {
		parsed.script, parsed.hasScript, parsed.words = args[0], true, args[1:]
	}
	return parsed, nil
}

func runUrBash(ctx context.Context, cli *urCli, args []string) int {
	parsed, err := parseUrBash(args)
	if err != nil {
		fmt.Fprintf(cli.stderr, "ur bash: %s\n\n%s", err, urBashUsage)
		return urExitUsage
	}
	if parsed.help {
		fmt.Fprint(cli.stdout, urBashUsage)
		return urExitOk
	}
	if parsed.missing {
		return cli.commandExit("bash", runUrBashMissing(ctx, cli, parsed))
	}
	if parsed.enclave {
		if !parsed.hasScript || 0 < len(parsed.words) {
			fmt.Fprint(cli.stderr, urBashUsage)
			return urExitUsage
		}
		return cli.commandExit("bash", runUrBashInEnclave(ctx, cli, &sidecar.HumanBashParams{Network: parsed.network, Enclave: parsed.place, Command: parsed.script}))
	}
	return runUrBashHere(ctx, cli, parsed)
}

// Asks the person on their controlling terminal, never on stdin, before
// a command that will show them no dialog of ur's own.
func confirmUrBash(cli *urCli, params *sidecar.HumanBashParams) error {
	tty, err := cli.openTty()
	if err != nil {
		return err
	}
	defer tty.Close()
	place := "your enclave"
	if params.Enclave != "" {
		place = "enclave " + urCommandText(params.Enclave)
	}
	if _, err := fmt.Fprintf(tty, "Run in %s, where your agents work:\n%s\nConfirm this one command [y/N] ", place, urCommandText(params.Command)); err != nil {
		return err
	}
	answer, err := tty.readLine()
	if err != nil {
		return err
	}
	if !strings.EqualFold(answer, "y") && !strings.EqualFold(answer, "yes") {
		return errors.New("declined")
	}
	return nil
}

// Prints only the redacted result supplied by the enclave call.
func runUrBashInEnclave(ctx context.Context, cli *urCli, params *sidecar.HumanBashParams) error {
	reply := &sidecar.DaemonHumanBashReply{}
	if err := cli.awaitDaemon(ctx, urBashMethod, params, false, reply); err != nil {
		return err
	}
	if reply.NeedsTerminal {
		if err := confirmUrBash(cli, params); err != nil {
			return err
		}
		reply = &sidecar.DaemonHumanBashReply{}
		if err := cli.awaitDaemon(ctx, urBashMethod, params, true, reply); err != nil {
			return err
		}
		if reply.NeedsTerminal {
			return sidecar.ErrHumanInputEnclave
		}
	}
	if err := urWriteCommandOutput(cli.stdout, reply.Stdout); err != nil {
		return err
	}
	if err := urWriteCommandOutput(cli.stderr, reply.Stderr); err != nil {
		return err
	}
	if reply.Truncated {
		if err := urWriteCommandOutput(cli.stderr, "\nCommand output was truncated.\n"); err != nil {
			return err
		}
	}
	if reply.TimedOut {
		return errors.New("the enclave stopped the command at its time limit")
	}
	if reply.ExitCode != 0 {
		code := reply.ExitCode
		if code < 1 || code > 255 {
			code = urExitFailed
		}
		return &urExitError{code: code, err: fmt.Errorf("enclave command exited with status %d", reply.ExitCode)}
	}
	return nil
}
