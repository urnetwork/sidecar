// Personal management of saved human-only inputs (§37.18). A harness
// cannot even list choices. Read a value only after the daemon admits
// the caller and the person chooses the account and origin on the tty.
package cli

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The command line names an entry, never its value or destination.
const urSecretsUsage = "  ur secrets [ls] [--network=<net>]\n" +
	"  ur secrets (add | rm) <name> [--network=<net>]\n" +
	"  ur secrets answer [--decline] [--network=<net>]"

// Install both sides on daemon builds with the personal control methods.
func init() {
	registerUrCommand(&urCommand{
		name:    "secrets",
		usage:   urSecretsUsage,
		summary: "list, save or erase private inputs for approved destinations, and answer an agent that asks for one",
		run:     runUrSecrets,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urSecretsMethods)
}

// Check ancestry across every hosted network, including for reads.
func urSecretsMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	person, ok := target.(urRedactionsTarget)
	if !ok {
		return nil
	}
	return sidecar.HumanSecretsDaemonMethods(person.redactionsUnderHarness)
}

// A saved input may target a service or a particular enclave lifetime.
func urSecretDestination(destination sidecar.HumanDestination) string {
	if destination.EnclaveId != (sidecar.Id{}) {
		return fmt.Sprintf("enclave %s, instance %s, provider %q, egress %q", destination.EnclaveId, destination.IncarnationId, destination.Provider, destination.Egress)
	}
	return fmt.Sprintf("%q on connection %s", destination.Origin, destination.ConnectionId)
}

// The list and removal confirmation show only metadata and the specific
// destination. A changed last-use time will invalidate a stale removal.
func runUrSecrets(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	name := urOptionString(options, "<name>")
	if urOptionBool(options, "answer") {
		return urSecretAnswer(ctx, cli, network, urOptionBool(options, "--decline"))
	}
	if urOptionBool(options, "add") {
		return urSecretAdd(ctx, cli, network, name)
	}
	remove := urOptionBool(options, "rm")
	var entries []sidecar.HumanSecret
	if err := cli.callDaemon(ctx, sidecar.HumanSecretsMethodList, &sidecar.HumanSecretsParams{Network: network}, false, &entries); err != nil {
		return err
	}
	// Two devices may have saved one name at the same moment, and until one of the two is erased neither is used. Each is
	// asked about by where it goes and when it was saved.
	kept := false
	for _, entry := range entries {
		where, saved := urSecretDestination(entry.Destination), time.UnixMilli(entry.SavedAtMs).Format(time.RFC3339)
		if !remove {
			last := "never"
			if entry.LastUsedAtMs != 0 {
				last = time.UnixMilli(entry.LastUsedAtMs).Format(time.RFC3339)
			}
			cli.printf("%q  %s  saved %s  last used %s\n", entry.Name, where, saved, last)
			continue
		}
		if name != entry.Name {
			continue
		}
		ok, err := confirmOnTty(cli, fmt.Sprintf("Erase %q for %s, saved %s, and keep its redaction?", entry.Name, where, saved))
		if err != nil {
			return err
		}
		if !ok {
			kept = true
			continue
		}
		params := &sidecar.HumanSecretRemoveParams{Network: network, Shown: entry}
		if err := cli.callDaemon(ctx, sidecar.HumanSecretsMethodRemove, params, true, &struct{}{}); err != nil {
			return err
		}
		cli.printf("Erased %q. Its redaction stays in place.\n", entry.Name)
		return nil
	}
	if remove && kept {
		return nil
	}
	if remove {
		return errors.New("there is no saved input with that name")
	}
	if len(entries) == 0 {
		cli.printf("No saved inputs.\n")
	}
	return nil
}

// Select one of the daemon's current bindings. There is no typed URL or
// unbound fallback. An enclave can be chosen in its own verified dialog.
func urSecretChoose(cli *urCli, choices []sidecar.HumanSecretChoice) (*sidecar.HumanSecretChoice, error) {
	if len(choices) == 0 {
		return nil, errors.New("no service destinations are available. Save enclave inputs in the enclave dialog")
	}
	tty, err := cli.openTty()
	if err != nil {
		return nil, errUrNoTty
	}
	defer tty.Close()
	for i, choice := range choices {
		fmt.Fprintf(tty, "%d. %q  %s\n", i+1, choice.Label, urSecretDestination(choice.Destination))
		if choice.Destination.Warning != "" {
			fmt.Fprintf(tty, "   %q\n", choice.Destination.Warning)
		}
	}
	fmt.Fprint(tty, "Choose a destination number: ")
	line, err := tty.readLine()
	if err != nil {
		return nil, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || n < 1 || n > len(choices) {
		return nil, errors.New("choose one of the listed destinations")
	}
	return &choices[n-1], nil
}

// A value comes from the terminal with echo disabled. Release the
// original buffer on every path and never include it in a message.
func urSecretAdd(ctx context.Context, cli *urCli, network string, name string) error {
	var choices []sidecar.HumanSecretChoice
	if err := cli.callDaemon(ctx, sidecar.HumanSecretsMethodChoices, &sidecar.HumanSecretsParams{Network: network}, false, &choices); err != nil {
		return err
	}
	choice, err := urSecretChoose(cli, choices)
	if err != nil {
		return err
	}
	ok, err := confirmOnTty(cli, fmt.Sprintf("Save %q for %q at %s and redact it on this device?", name, choice.Label, urSecretDestination(choice.Destination)))
	if err != nil || !ok {
		return err
	}
	value, err := readPassFromTty(cli, "Value (hidden, no one-time codes): ")
	defer clear(value)
	if err != nil {
		return err
	}
	params := &sidecar.HumanSecretAddParams{Network: network, Name: name, Choice: *choice, Value: value}
	if err := cli.callDaemon(ctx, sidecar.HumanSecretsMethodAdd, params, true, &struct{}{}); err != nil {
		return err
	}
	cli.printf("Saved %q. Using it requires confirmation for each run.\n", name)
	return nil
}
