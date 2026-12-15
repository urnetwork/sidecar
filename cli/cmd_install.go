// ur install <harness> writes ur's entries to a harness's user or project files through the sealed install plan:
// Codex's, and Gemini CLI's, Copilot CLI's and Antigravity's, which this release refuses as not in it until each one's
// conformance run passes (mcp's harnesses.go; QD-1589), and whose --project is refused until §16.7 names their project
// files (QD-1594).

package main

import (
	"context"

	"github.com/docopt/docopt-go"
)

// Registers the Codex, Gemini CLI, Copilot CLI and Antigravity installs.
func init() {
	registerUrCommand(&urCommand{
		name:    "install",
		usage:   "  ur install codex [--project]\n  ur install gemini [--project]\n  ur install copilot [--project]\n  ur install agy [--project]",
		summary: "install ur's MCP entry, hooks and skill in Codex, or in Gemini CLI, Copilot CLI or Antigravity once a release holds it",
		run: func(ctx context.Context, cli *urCli, options docopt.Opts) error {
			harness := "codex"
			switch {
			case urOptionBool(options, "gemini"):
				harness = "gemini"
			case urOptionBool(options, "agy"):
				harness = "agy"
			}
			if urOptionBool(options, "copilot") {
				harness = "copilot"
			}
			return runUrInstallHarness(ctx, cli, docopt.Opts{
				"<harness>": harness,
				"--project": urOptionBool(options, "--project"),
			})
		},
	})
}
