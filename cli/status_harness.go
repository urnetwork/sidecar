// `ur status`'s harness lines (D-MCP-5; MCP-M6-04; plan-MCP-record-required): each harness ur installed the fail-closed
// form into, read from the instance's seals (mcp.ReadHarnessSeals), since a fail-closed hook stops a person's work
// while the daemon is down, and what the form does there: Claude Code and Grok Build stop, Codex, Gemini CLI and
// Antigravity only while each hook runs. The warning names the harness and the project's directory. Separate skill
// lines describe the files visible to each adapter and identify projects by their paths relative to home (QD-1643);
// a harness keeping a copy of its skills in more than one directory, Antigravity's ~/.agents/skills and its IDE's
// ~/.gemini/config/skills (D-SKILL-16), has a line per copy, naming its directory. A harness's line names the skills of
// this release's set (sidecar.SkillSet, as ur install takes it) its install lacks: a project's, which the daemon never
// rewrites (cmd_install_refresh.go), until it is installed again, and a person's where the daemon left a file.

package main

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

func init() {
	urStatusSections = append(urStatusSections, printUrStatusHarnesses)
}

// The instance's fail-closed harnesses and the skill files installed under home.
func printUrStatusHarnesses(ctx context.Context, cli *urCli) {
	stateDirectory, err := cli.stateDirectory(cli.instance)
	if err == nil {
		printUrStatusHarnessWarnings(cli, stateDirectory)
	} else {
		stateDirectory = ""
	}
	home, err := urHarnessHome()
	if err != nil {
		return
	}
	executable, _ := urHarnessExecutable()
	release := sidecar.SkillSet(urHarnessSkillSettings())
	for _, status := range mcp.InspectHarnessSkills(ctx, home, executable, stateDirectory, cli.ingest) {
		if ctx.Err() != nil {
			return
		}
		where := "your own files"
		if status.Project != "" {
			where = "project " + strconv.QuoteToASCII(status.Project)
		}
		if status.Copy != "" {
			// which of the harness's copies, as Antigravity's IDE's beside ~/.agents/skills: a path ur names, under home
			// or the project
			copyDirectory := filepath.ToSlash(status.Copy)
			if status.Project == "" {
				copyDirectory = "~/" + copyDirectory
			}
			where += " at " + copyDirectory
		}
		harness := status.Harness
		if harness == "" {
			harness = "shared skills"
		}
		fmt.Fprintf(cli.stdout, "skills:     %s in %s, %d installed", harness, where, len(status.Installed))
		if len(status.Installed) != 0 {
			fmt.Fprintf(cli.stdout, " (%s)", strings.Join(status.Installed, ", "))
		}
		if len(status.Changed) != 0 {
			fmt.Fprintf(cli.stdout, ", changed (%s)", strings.Join(status.Changed, ", "))
		}
		if len(status.Different) != 0 {
			fmt.Fprintf(cli.stdout, ", differs from this release (%s)", strings.Join(status.Different, ", "))
		}
		if len(status.Missing) != 0 {
			fmt.Fprintf(cli.stdout, ", missing (%s)", strings.Join(status.Missing, ", "))
		}
		if lacks := urStatusSkillsLacked(status, release); status.Harness != "" && len(lacks) != 0 {
			fmt.Fprintf(cli.stdout, ", lacks this release's (%s)", strings.Join(lacks, ", "))
		}
		fmt.Fprintln(cli.stdout)
	}
}

// The names of release's skills status's line names in none of its lists, in release's order.
func urStatusSkillsLacked(status mcp.HarnessSkillStatus, release []*sidecar.SidecarSkill) []string {
	lacks := []string{}
	for _, skill := range release {
		named := false
		for _, names := range [][]string{status.Installed, status.Changed, status.Different, status.Missing} {
			named = named || slices.Contains(names, skill.Name)
		}
		if !named {
			lacks = append(lacks, skill.Name)
		}
	}
	return lacks
}

func printUrStatusHarnessWarnings(cli *urCli, stateDirectory string) {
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
}
