// ur install codex writes ur's entries to the person's Codex files through the sealed install plan.

package main

import (
	"context"

	"github.com/docopt/docopt-go"
)

// Registers the Codex user install.
func init() {
	registerUrCommand(&urCommand{
		name:    "install",
		usage:   "  ur install codex",
		summary: "install ur's MCP entry, hooks and skill in Codex",
		run: func(ctx context.Context, cli *urCli, _ docopt.Opts) error {
			return runUrInstallHarness(ctx, cli, docopt.Opts{"<harness>": "codex"})
		},
	})
}
