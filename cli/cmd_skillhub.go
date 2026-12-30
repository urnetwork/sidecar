// ur skillhub: short guides for agents by people who have done the work before, some 2,000 of them, searched on this
// device with the person's own (DESIGN-COMPUTE §60.4):
//
//	search <what the work needs>    the ones that fit best, and whose each is
//	show <name> [<file>]            one whole, or one of its files
//	get <name>, remove <name>       makes it one of the person's own skills, which every session finds, and undoes that
//	on, off                         whether this session uses the library; --session names another, --default new ones
//	status                          the switch, the library's date and size, and the person's own skills
//	update                          looks for a newer library now
//	delete                          takes the library off this device, until update brings it back
//
// An agent searches, shows and turns the library off for its own session. The rest is the person's.

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrCommand(&urCommand{
		name: "skillhub",
		usage: "  ur skillhub search [--json] [--network=<net>] <words>...\n" +
			"  ur skillhub show [--json] [--network=<net>] <name> [<file>]\n" +
			"  ur skillhub (get|remove) [--network=<net>] <name>\n" +
			"  ur skillhub (on|off) [--default] [--session=<run>] [--network=<net>]\n" +
			"  ur skillhub (status|update) [--json] [--session=<run>] [--network=<net>]\n" +
			"  ur skillhub delete [--json] [--network=<net>]",
		summary: "find a guide for the work at hand, show it, and choose whether your sessions use the library",
		run:     runUrSkillhub,
	})
}

func runUrSkillhub(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network, name := urOptionString(options, "--network"), urOptionString(options, "<name>")
	is := func(word string) bool { return urOptionBool(options, word) }
	switch {
	case is("search"), is("show"):
		params := &sidecar.DaemonSkillsFindParams{Network: network, Name: name, File: urOptionString(options, "<file>"), Library: true}
		if is("search") {
			params.Needed = strings.Join(urOptionStrings(options, "<words>"), " ")
		}
		reply := &sidecar.DaemonSkillsFindReply{}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodSkillsFind, params, false, reply); err != nil {
			return err
		}
		if reply.Absent {
			// the first look brings the library, which stays then
			fmt.Fprintln(cli.stderr, "Getting SkillHub's library, about 50 MB. It stays on this device until ur skillhub delete.")
			if err := cli.awaitDaemon(ctx, sidecar.DaemonMethodSkillsUpdate, &sidecar.DaemonSkillsLibraryParams{Network: network}, false, &sidecar.SkillsView{}); err != nil {
				return err
			}
			reply = &sidecar.DaemonSkillsFindReply{}
			if err := cli.callDaemon(ctx, sidecar.DaemonMethodSkillsFind, params, false, reply); err != nil {
				return err
			}
		}
		return printUrSkills(cli, reply, is("--json"))
	case is("get"), is("remove"):
		method := sidecar.DaemonMethodSkillsGet
		if is("remove") {
			method = sidecar.DaemonMethodSkillsRemove
		}
		skill := &sidecar.SkillFound{}
		if err := cli.callDaemon(ctx, method, &sidecar.DaemonSkillsNameParams{Network: network, Name: name}, true, skill); err != nil {
			return err
		}
		said := "%s is one of your own skills now. Every session finds it, on all your devices.\n"
		if is("remove") {
			said = "%s is no longer one of your own skills.\n"
		}
		_, err := fmt.Fprintf(cli.stdout, said, sidecar.HarnessSanitizeLine(skill.Name))
		return err
	}
	params := &sidecar.DaemonSkillsLibraryParams{Network: network, Run: urOptionString(options, "--session"), Default: is("--default"), On: is("on")}
	method := sidecar.DaemonMethodSkillsStatus
	switch {
	case is("on"), is("off"):
		method = sidecar.DaemonMethodSkillsLibrary
	case is("update"):
		method = sidecar.DaemonMethodSkillsUpdate
	}
	reply := &sidecar.SkillsView{}
	if is("delete") {
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodSkillsKeep, &sidecar.DaemonSkillsKeepParams{Network: network}, false, reply); err != nil {
			return err
		}
		return printUrSkillsStatus(cli, reply, is("--json"))
	}
	if err := cli.callDaemon(ctx, method, params, false, reply); err != nil {
		return err
	}
	return printUrSkillsStatus(cli, reply, is("--json"))
}

func printUrSkillsJson(cli *urCli, value any) error {
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(cli.stdout, "%s\n", sidecar.HarnessJsonTerminalSafe(encoded))
	return err
}

func printUrSkills(cli *urCli, reply *sidecar.DaemonSkillsFindReply, asJson bool) error {
	if asJson {
		return printUrSkillsJson(cli, reply)
	}
	if reply.Opened != nil {
		if reply.Opened.File != "SKILL.md" {
			// a file of a skill goes out as it is, to a program or into a file
			_, err := cli.stdout.Write(reply.Opened.Content)
			return err
		}
		return printUrSkillsLines(cli, reply.Opened.Text())
	}
	if len(reply.Found) == 0 {
		return printUrSkillsLines(cli, "No skill fits.")
	}
	for _, skill := range reply.Found {
		if err := printUrSkillsLines(cli, fmt.Sprintf("%s\n  %s\n  %s", skill.Name, skill.Description, skill.From())); err != nil {
			return err
		}
	}
	return printUrSkillsLines(cli, "Show one with: ur skillhub show <name>")
}

// The text of a skill is somebody else's, so no line of it moves the terminal.
func printUrSkillsLines(cli *urCli, text string) error {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lines[i] = sidecar.HarnessSanitizeLine(line)
	}
	_, err := fmt.Fprintln(cli.stdout, strings.Join(lines, "\n"))
	return err
}

func printUrSkillsStatus(cli *urCli, reply *sidecar.SkillsView, asJson bool) error {
	if asJson {
		return printUrSkillsJson(cli, reply)
	}
	onOff := func(on bool) string {
		if on {
			return "on"
		}
		return "off"
	}
	lines := []string{}
	if reply.On != nil {
		lines = append(lines, "This session:  "+onOff(*reply.On))
	}
	lines = append(lines, "New sessions:  "+onOff(reply.DefaultOn))
	switch library := reply.Library; {
	case library == nil:
		lines = append(lines, "Library:       this device keeps none")
	case !library.Kept:
		lines = append(lines, "Library:       not on this device; ur skillhub update gets it")
	case library.Counter == 0:
		lines = append(lines, "Library:       not here yet")
	default:
		lines = append(lines, fmt.Sprintf("Library:       %d skills of %s, %.0f MB", library.SkillCount, time.UnixMilli(library.MadeMillis).Format(time.DateOnly), float64(library.ByteCount)/1e6))
	}
	if library := reply.Library; library != nil && library.Problem != "" {
		lines = append(lines, "Last look:     "+library.Problem)
	}
	own := "none"
	if 0 < len(reply.Own) {
		own = strings.Join(slices.Sorted(slices.Values(reply.Own)), ", ")
	} else if reply.OwnProblem != "" {
		own = "can't be read now: " + urSearchSafe(reply.OwnProblem)
	}
	return printUrSkillsLines(cli, strings.Join(append(lines, "Your own:      "+own), "\n"))
}
