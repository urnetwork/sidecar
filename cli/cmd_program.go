// ur program ls --favorites reads the selected member's saved favorites (DESIGN-COMPUTE §29.6).

package main

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrCommand(&urCommand{
		name:    "program",
		usage:   "  ur program ls --favorites [--json]",
		summary: "list your saved favorite programs",
		run:     runUrProgramFavorites,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urProgramMethods)
}

// Registers the Favorites read on the daemon that hosts the selected member's Sidecar.
func urProgramMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok {
		return nil
	}
	return sidecar.ProgramDaemonMethods(network.daemon)
}

// Lists the saved favorites in text or JSON.
func runUrProgramFavorites(ctx context.Context, cli *urCli, options docopt.Opts) error {
	var rows []sidecar.ProgramFavoriteRow
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodProgramList, &sidecar.DaemonProgramListParams{Favorites: true}, false, &rows); err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		encoded, err := json.Marshal(rows)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(cli.stdout, string(sidecar.HarnessJsonTerminalSafe(encoded)))
		return err
	}
	if len(rows) == 0 {
		_, err := fmt.Fprintln(cli.stdout, "No favorite programs.")
		return err
	}
	for _, row := range rows {
		if _, err := fmt.Fprintf(cli.stdout, "%s  %s  %s\n", row.Id, row.Kind, sidecar.HarnessSanitizeLine(row.Name)); err != nil {
			return err
		}
	}
	return nil
}
