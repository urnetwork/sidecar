// ur install <harness> writes ur's entries to a harness's user or project files through the sealed install plan:
// Codex's, and Gemini CLI's, which this release refuses as not in it until its conformance run passes (mcp's
// harnesses.go; QD-1589), and whose --project is refused until §16.7 names its project files (QD-1594).

package main

import (
	"context"

	"github.com/docopt/docopt-go"
)

// Registers the Codex and Gemini CLI installs.
func init() {
	registerUrCommand(&urCommand{
		name:    "install",
		usage:   "  ur install codex [--project]\n  ur install gemini [--project]",
		summary: "install ur's MCP entry, hooks and skill in Codex, or in Gemini CLI once a release holds it",
		run: func(ctx context.Context, cli *urCli, options docopt.Opts) error {
			harness := "codex"
			if urOptionBool(options, "gemini") {
				harness = "gemini"
			}
			return runUrInstallHarness(ctx, cli, docopt.Opts{
				"<harness>": harness,
				"--project": urOptionBool(options, "--project"),
			})
		},
	})
}
