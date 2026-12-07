// ur install codex writes ur's entries to Codex's user or project files through the sealed install plan.

package main

import (
	"context"

	"github.com/docopt/docopt-go"
)

// Registers the Codex user and project installs.
func init() {
	registerUrCommand(&urCommand{
		name:    "install",
		usage:   "  ur install codex [--project]",
		summary: "install ur's MCP entry, hooks and skill in Codex",
		run: func(ctx context.Context, cli *urCli, options docopt.Opts) error {
			return runUrInstallHarness(ctx, cli, docopt.Opts{
				"<harness>": "codex",
				"--project": urOptionBool(options, "--project"),
			})
		},
	})
}
