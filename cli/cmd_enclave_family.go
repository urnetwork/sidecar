// ur enclave's subcommands (DESIGN-COMPUTE §15.1, §11): one command, enclave, whose usage is its subcommands', each
// registered from its own file at init through registerUrEnclaveSubcommand, so ENC's tasks add theirs without a shared
// file: boot, the enclave build's measured init (cmd_enclave_boot.go, linux && ur_enclave; ENC-M14-10), and the
// person's create, ls, show, stop, start, rm, egress, keeper and the rest (ENC-M14-27). The command registers with its
// first subcommand, so a build with none, every build but the enclave's until ENC-M14-27 lands, has no ur enclave.

package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"
)

// One `ur enclave` subcommand.
type urEnclaveSubcommand struct {
	// The words after enclave that select it, which docopt reads as commands.
	words []string
	// Its docopt usage lines, each starting "ur enclave <words>", without the "Usage:" heading.
	usage string
	run   func(ctx context.Context, cli *urCli, options docopt.Opts) error
}

// The subcommands, the longest words first. Written only at init.
var urEnclaveSubcommands = []*urEnclaveSubcommand{}

// ur enclave itself: its usage is its subcommands', rebuilt as each registers.
var urEnclaveCommand = &urCommand{
	name:    "enclave",
	summary: "secure enclaves: their measured init, and the person's own commands for them",
	run:     runUrEnclave,
}

// Adds a subcommand at init, registering ur enclave with the first. One whose words another holds, or with no words,
// usage or run, is a programming error, found at start.
func registerUrEnclaveSubcommand(subcommand *urEnclaveSubcommand) {
	if subcommand == nil || len(subcommand.words) == 0 || subcommand.usage == "" || subcommand.run == nil {
		panic("a ur enclave subcommand registered without its words, usage or run")
	}
	for _, other := range urEnclaveSubcommands {
		if slices.Equal(other.words, subcommand.words) {
			panic(fmt.Sprintf("ur enclave %s registered twice", strings.Join(subcommand.words, " ")))
		}
	}
	if len(urEnclaveSubcommands) == 0 {
		registerUrCommand(urEnclaveCommand)
	}
	urEnclaveSubcommands = append(urEnclaveSubcommands, subcommand)
	slices.SortStableFunc(urEnclaveSubcommands, func(a *urEnclaveSubcommand, b *urEnclaveSubcommand) int {
		return len(b.words) - len(a.words)
	})
	usages := []string{}
	for _, registered := range urEnclaveSubcommands {
		usages = append(usages, registered.usage)
	}
	urEnclaveCommand.usage = strings.Join(usages, "\n")
}

// Runs the subcommand whose words docopt matched.
func runUrEnclave(ctx context.Context, cli *urCli, options docopt.Opts) error {
	for _, subcommand := range urEnclaveSubcommands {
		matched := true
		for _, word := range subcommand.words {
			if on, _ := options[word].(bool); !on {
				matched = false
				break
			}
		}
		if matched {
			return subcommand.run(ctx, cli, options)
		}
	}
	return errors.New("no enclave subcommand matched")
}
