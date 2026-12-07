// `ur status`'s harness lines (D-MCP-5; MCP-M6-04; plan-MCP-record-required): each harness ur installed the
// fail-closed form into, read from the instance's seals (mcp.ReadHarnessSeals), since a fail-closed hook stops a
// person's work while the daemon is down, and what the form does there: Claude Code and Cursor stop, Codex only while
// each hook runs. The warning names the harness and the project's directory. A separate line shows the install's
// sealed skills and drift, identifying projects by their paths relative to home.

package main

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar/mcp"
)

func init() {
	urStatusSections = append(urStatusSections, printUrStatusHarnesses)
}

// The instance's fail-closed harnesses and the skills installed for this executable and home.
func printUrStatusHarnesses(ctx context.Context, cli *urCli) {
	stateDirectory, err := cli.stateDirectory(cli.instance)
	if err != nil {
		return
	}
	seals, unreadable, err := mcp.ReadHarnessSeals(stateDirectory, cli.ingest.HarnessConfigByteCount)
	if err != nil {
		fmt.Fprintf(cli.stdout, "harnesses:  not read: %s\n", err)
		return
	}
	for _, seal := range seals {
		note := mcp.HarnessFailClosedNote(seal)
		if note == "" {
			continue
		}
		where := "your own files"
		if seal.ProjectDirectory != "" {
			where = seal.ProjectDirectory
		}
		fmt.Fprintf(cli.stdout, "harness:    %s in %s: %s\n", seal.Harness, where, note)
	}
	if 0 < unreadable {
		fmt.Fprintf(cli.stdout, "harnesses:  %d seals do not read: run ur install-harness again\n", unreadable)
	}
	if len(seals) == 0 {
		return
	}
	home, homeErr := urHarnessHome()
	executable, executableErr := urHarnessExecutable()
	if homeErr != nil || executableErr != nil {
		return
	}
	for _, seal := range seals {
		if ctx.Err() != nil {
			return
		}
		status := mcp.InspectHarnessSkills(seal, home, executable, cli.ingest)
		if status == nil {
			continue
		}
		where := "your own files"
		if status.Project != "" {
			where = "project " + strconv.QuoteToASCII(status.Project)
		}
		fmt.Fprintf(cli.stdout, "skills:     %s in %s, %d installed", seal.Harness, where, len(status.Installed))
		if len(status.Installed) != 0 {
			fmt.Fprintf(cli.stdout, " (%s)", strings.Join(status.Installed, ", "))
		}
		if len(status.Changed) != 0 {
			fmt.Fprintf(cli.stdout, ", changed (%s)", strings.Join(status.Changed, ", "))
		}
		if len(status.Unsealed) != 0 {
			fmt.Fprintf(cli.stdout, ", missing from seal (%s)", strings.Join(status.Unsealed, ", "))
		}
		fmt.Fprintln(cli.stdout)
	}
}
