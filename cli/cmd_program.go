// ur program (DESIGN-COMPUTE §29.6, §15.1; PROG-M13-04): the person's programs through the daemon's program.* methods.
//
//	ls        the list's parts (Running, Scheduled, Favorites, Recent, All, External), or one of them; --favorites
//	          reads the saved Favorites alone, from one verified definition view
//	show      a program's page
//	favorite  the person's act: stars a program, or with --off unstars it
//	stop      the person's act: aborts the program's agents on this device, and lists those running elsewhere
//	run       the person's act, from its own file (cmd_program_run.go, PROG-M13-05): starts a run from the manifest
//
// urProgramSubcommands is the table every later ur program subcommand registers into from its own file (export,
// import, trust, run, share, unshare, schedule, unschedule). A person's act is called unconfirmed first; where the
// daemon finds a harness process among ur's ancestors it refuses (person_act), and ur then asks on /dev/tty and calls
// again confirmed, as ur support send does (§28.8). Every text a card's or a program's writer chose prints sanitized,
// and --json prints terminal-safe JSON.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// One ur program subcommand.
type urProgramSubcommand struct {
	// The words after program that select it, which docopt reads as commands.
	words []string
	// Its docopt usage lines, each starting "ur program <words>", without the "Usage:" heading.
	usage string
	run   func(ctx context.Context, cli *urCli, options docopt.Opts) error
}

// The subcommands, the longest words first. Written only at init.
var urProgramSubcommands = []*urProgramSubcommand{}

// ur program itself: its usage is its subcommands', rebuilt as each registers.
var urProgramCommand = &urCommand{
	name:    "program",
	summary: "your programs: list, show, run, favorite and stop",
	run:     runUrProgram,
}

// Adds a subcommand at init. One whose words another holds, or with no words, usage or run, is a programming error,
// found at start.
func registerUrProgramSubcommand(subcommand *urProgramSubcommand) {
	if subcommand == nil || len(subcommand.words) == 0 || subcommand.usage == "" || subcommand.run == nil {
		panic("a ur program subcommand registered without its words, usage or run")
	}
	for _, other := range urProgramSubcommands {
		if slices.Equal(other.words, subcommand.words) {
			panic(fmt.Sprintf("ur program %s registered twice", strings.Join(subcommand.words, " ")))
		}
	}
	urProgramSubcommands = append(urProgramSubcommands, subcommand)
	slices.SortStableFunc(urProgramSubcommands, func(a *urProgramSubcommand, b *urProgramSubcommand) int {
		return len(b.words) - len(a.words)
	})
	usages := []string{}
	for _, registered := range urProgramSubcommands {
		usages = append(usages, registered.usage)
	}
	urProgramCommand.usage = strings.Join(usages, "\n")
}

// Registers ur program, its subcommands and the daemon's methods.
func init() {
	registerUrCommand(urProgramCommand)
	for _, subcommand := range []*urProgramSubcommand{
		{
			words: []string{"ls"},
			usage: "  ur program ls [--running | --scheduled | --favorites] [--search=<text>] [--json] [--network=<net>]",
			run:   runUrProgramLs,
		},
		{words: []string{"show"}, usage: "  ur program show <program> [--json] [--network=<net>]", run: runUrProgramShow},
		{words: []string{"favorite"}, usage: "  ur program favorite <program> [--off] [--network=<net>]", run: runUrProgramFavorite},
		{words: []string{"stop"}, usage: "  ur program stop <program> [--json] [--network=<net>]", run: runUrProgramStop},
	} {
		registerUrProgramSubcommand(subcommand)
	}
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urProgramMethods)
}

// Registers the program methods on the daemon that hosts the selected member's Sidecar.
func urProgramMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok {
		return nil
	}
	return sidecar.ProgramDaemonMethods(network.daemon)
}

// Runs the subcommand whose words docopt matched.
func runUrProgram(ctx context.Context, cli *urCli, options docopt.Opts) error {
	for _, subcommand := range urProgramSubcommands {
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
	return errors.New("no program subcommand matched")
}

// Prints value as terminal-safe JSON.
func printUrProgramJson(cli *urCli, value any) error {
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(cli.stdout, string(sidecar.HarnessJsonTerminalSafe(encoded)))
	return err
}

// ur program ls: the saved Favorites alone with --favorites, else the list's parts.
func runUrProgramLs(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	asJson := urOptionBool(options, "--json")
	search := urOptionString(options, "--search")
	if urOptionBool(options, "--favorites") {
		if search != "" {
			return fmt.Errorf("%w: --search narrows the list's Recent and All, not the saved Favorites", sidecar.ErrProgramInvalid)
		}
		return runUrProgramFavorites(ctx, cli, network, asJson)
	}
	part := sidecar.ProgramListPart("")
	switch {
	case urOptionBool(options, "--running"):
		part = sidecar.ProgramListPartRunning
	case urOptionBool(options, "--scheduled"):
		part = sidecar.ProgramListPartScheduled
	}
	params := &sidecar.DaemonProgramListParams{Network: network, Part: string(part), Search: search}
	view := &sidecar.ProgramListView{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodProgramList, params, false, view); err != nil {
		return err
	}
	if asJson {
		if part == sidecar.ProgramListPartRunning {
			return printUrProgramJson(cli, view.Running)
		}
		if part == sidecar.ProgramListPartScheduled {
			return printUrProgramJson(cli, view.Scheduled)
		}
		return printUrProgramJson(cli, view)
	}
	sections := []struct {
		title string
		part  sidecar.ProgramListPart
		rows  []*sidecar.ProgramListRow
	}{
		{title: "Running", part: sidecar.ProgramListPartRunning, rows: view.Running},
		{title: "Scheduled", part: sidecar.ProgramListPartScheduled, rows: view.Scheduled},
		{title: "Favorites", part: sidecar.ProgramListPartFavorites, rows: view.Favorites},
		{title: "Recent", part: sidecar.ProgramListPartRecent, rows: view.Recent},
		{title: "All", part: sidecar.ProgramListPartAll, rows: view.All},
	}
	for _, section := range sections {
		if part != "" && part != section.part {
			continue
		}
		cli.printf("%s\n", section.title)
		if len(section.rows) == 0 {
			cli.printf("  none\n")
		}
		for _, row := range section.rows {
			cli.printf("  %s\n", urProgramRowText(row))
		}
	}
	if part == "" {
		cli.printf("External\n")
		if len(view.External) == 0 {
			cli.printf("  none\n")
		}
		for _, agent := range view.External {
			line := agent.Name + "  " + agent.Harness + "  " + agent.Model
			if agent.Running && agent.Place != nil {
				line += "  running on " + urProgramPlaceText(*agent.Place)
			}
			cli.printf("  %s\n", sidecar.HarnessSanitizeLine(line))
		}
	}
	urProgramPrintUnavailable(cli, view.Unavailable)
	return nil
}

// Lists the saved favorites in text or JSON.
func runUrProgramFavorites(ctx context.Context, cli *urCli, network string, asJson bool) error {
	var rows []sidecar.ProgramFavoriteRow
	params := &sidecar.DaemonProgramListParams{Network: network, Favorites: true}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodProgramList, params, false, &rows); err != nil {
		return err
	}
	if asJson {
		if rows == nil {
			rows = []sidecar.ProgramFavoriteRow{}
		}
		return printUrProgramJson(cli, rows)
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

// One row's line: its id, kind, name, agents running of its total, where they run, today's spend and next run.
func urProgramRowText(row *sidecar.ProgramListRow) string {
	parts := []string{row.Id.String(), string(row.Kind), row.Name,
		fmt.Sprintf("%d of %d running", row.AgentsRunning, row.AgentsTotal)}
	places := []string{}
	for _, place := range row.Places {
		places = append(places, urProgramPlaceText(place))
	}
	if 0 < len(places) {
		parts = append(parts, "on "+strings.Join(places, ", "))
	}
	if row.SpendTodayNanoUsd != nil {
		parts = append(parts, urProgramUsd(*row.SpendTodayNanoUsd)+" today")
	}
	if row.Schedule != nil {
		if row.Schedule.Paused {
			parts = append(parts, "paused: "+row.Schedule.WaitsOn)
		} else if !row.Schedule.NextRun.IsZero() {
			parts = append(parts, "next "+row.Schedule.NextRun.UTC().Format("2006-01-02 15:04Z"))
		}
	}
	if row.Favorite {
		parts = append(parts, "favorite")
	}
	if !row.Trusted {
		parts = append(parts, "untrusted")
	}
	return sidecar.HarnessSanitizeLine(strings.Join(parts, "  "))
}

// Where a place is: this device, another device by its name or id, an enclave.
func urProgramPlaceText(place sidecar.ProgramListPlace) string {
	name := place.Name
	if name == "" {
		name = place.SidecarId.String()
	}
	switch place.Kind {
	case sidecar.ProgramPlaceThisDevice:
		return "this device"
	case sidecar.ProgramPlaceEnclave:
		return "enclave " + name
	}
	return name
}

// An amount of nano-USD in dollars, exactly: at least two places, more only where the amount needs them.
func urProgramUsd(nanoUsd int64) string {
	sign := ""
	magnitude := uint64(nanoUsd)
	if nanoUsd < 0 {
		sign, magnitude = "-", uint64(-nanoUsd)
	}
	fraction := strings.TrimRight(fmt.Sprintf("%09d", magnitude%1_000_000_000), "0")
	for len(fraction) < 2 {
		fraction += "0"
	}
	return sign + "$" + strconv.FormatUint(magnitude/1_000_000_000, 10) + "." + fraction
}

// Names the sources an answer could not read, so its parts are not taken as complete.
func urProgramPrintUnavailable(cli *urCli, unavailable []sidecar.ProgramListUnavailable) {
	if len(unavailable) == 0 {
		return
	}
	missing := []string{}
	for _, source := range unavailable {
		reason := "unavailable"
		if source.Reason == "not_built" {
			reason = "not built yet"
		}
		missing = append(missing, source.Source+" ("+reason+")")
	}
	cli.printf("Not shown: %s\n", sidecar.HarnessSanitizeLine(strings.Join(missing, ", ")))
}

// A program's id as the person typed it.
func urProgramId(options docopt.Opts) (sidecar.Id, error) {
	id, err := sidecar.ParseId(urOptionString(options, "<program>"))
	if err != nil || id == (sidecar.Id{}) {
		return sidecar.Id{}, fmt.Errorf("%w: give a program's id, as ur program ls shows it", sidecar.ErrProgramInvalid)
	}
	return id, nil
}

// ur program show: the program's page.
func runUrProgramShow(ctx context.Context, cli *urCli, options docopt.Opts) error {
	id, err := urProgramId(options)
	if err != nil {
		return err
	}
	params := &sidecar.DaemonProgramParams{Network: urOptionString(options, "--network"), Program: id.String()}
	page := &sidecar.ProgramPage{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodProgramShow, params, false, page); err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		return printUrProgramJson(cli, page)
	}
	if page.Program == nil {
		return errors.New("program.show answered no program")
	}
	cli.printf("%s\n", urProgramRowText(page.Program))
	if page.Program.Source != "" {
		cli.printf("Source: %s\n", sidecar.HarnessSanitizeLine(page.Program.Source))
	}
	for _, line := range strings.Split(page.Description, "\n") {
		if line != "" {
			cli.printf("  %s\n", sidecar.HarnessSanitizeLine(line))
		}
	}
	cli.printf("Agents (entry %s)\n", sidecar.HarnessSanitizeLine(page.Entry))
	for _, node := range page.Nodes {
		line := node.Name + "  " + node.Model
		if node.Role != "" {
			line += "  " + node.Role
		}
		if node.State != "" {
			line += "  " + node.State
		}
		if node.Running && node.Place != nil {
			line += "  on " + urProgramPlaceText(*node.Place)
		}
		cli.printf("  %s\n", sidecar.HarnessSanitizeLine(line))
	}
	for _, edge := range page.Edges {
		cli.printf("  %s\n", sidecar.HarnessSanitizeLine(edge.From+" "+edge.Kind+" "+edge.To))
	}
	cli.printf("Runs\n")
	if len(page.Runs) == 0 {
		cli.printf("  none\n")
	}
	for _, run := range page.Runs {
		line := run.Started.UTC().Format("2006-01-02 15:04Z") + "  " + run.Entry + fmt.Sprintf("  %d agents", len(run.Agents))
		if run.Running {
			line += "  running"
		}
		if run.SpendWindowNanoUsd != nil {
			line += "  " + urProgramUsd(*run.SpendWindowNanoUsd)
		}
		cli.printf("  %s\n", sidecar.HarnessSanitizeLine(line))
	}
	if page.Schedule != nil {
		cli.printf("Schedule: %s\n", sidecar.HarnessSanitizeLine(page.Schedule.Trigger+" on "+page.Schedule.Runner))
	}
	for _, share := range page.Shares {
		cli.printf("Shared at %s\n", sidecar.HarnessSanitizeLine(share.Host))
	}
	cli.printf("Actions: %s\n", strings.Join(page.Actions, ", "))
	urProgramPrintUnavailable(cli, page.Unavailable)
	return nil
}

// Calls a person's act: unconfirmed, then, where the daemon finds ur under a harness, confirmed once the person says
// yes on /dev/tty. False where they said no.
func callUrProgramPersonAct(ctx context.Context, cli *urCli, method string, params any, question string, result any) (bool, error) {
	err := cli.callDaemon(ctx, method, params, false, result)
	var rpcErr *sidecar.DaemonRpcError
	if err == nil || !errors.As(err, &rpcErr) || rpcErr.Message != sidecar.ErrProgramPersonAct.Error() {
		return err == nil, err
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil || !confirmed {
		return false, err
	}
	return true, cli.callDaemon(ctx, method, params, true, result)
}

// ur program favorite: the person's act.
func runUrProgramFavorite(ctx context.Context, cli *urCli, options docopt.Opts) error {
	id, err := urProgramId(options)
	if err != nil {
		return err
	}
	favorite := !urOptionBool(options, "--off")
	params := &sidecar.DaemonProgramFavoriteParams{Network: urOptionString(options, "--network"), Program: id.String(), Favorite: &favorite}
	question := fmt.Sprintf("Add program %s to your favorites?", id)
	if !favorite {
		question = fmt.Sprintf("Remove program %s from your favorites?", id)
	}
	reply := &sidecar.DaemonProgramFavoriteReply{}
	done, err := callUrProgramPersonAct(ctx, cli, sidecar.DaemonMethodProgramFavorite, params, question, reply)
	if err != nil {
		return err
	}
	switch {
	case !done:
		cli.printf("Nothing changed.\n")
	case favorite:
		cli.printf("Program %s is in your favorites.\n", id)
	default:
		cli.printf("Program %s is not in your favorites.\n", id)
	}
	return nil
}

// ur program stop: the person's act.
func runUrProgramStop(ctx context.Context, cli *urCli, options docopt.Opts) error {
	id, err := urProgramId(options)
	if err != nil {
		return err
	}
	params := &sidecar.DaemonProgramParams{Network: urOptionString(options, "--network"), Program: id.String()}
	result := &sidecar.ProgramStopResult{}
	done, err := callUrProgramPersonAct(ctx, cli, sidecar.DaemonMethodProgramStop, params,
		fmt.Sprintf("Stop program %s's agents?", id), result)
	if err != nil {
		return err
	}
	if !done {
		cli.printf("Nothing stopped.\n")
		return nil
	}
	if urOptionBool(options, "--json") {
		return printUrProgramJson(cli, result)
	}
	cli.printf("Stopped %d agents on this device.\n", len(result.Stopped))
	for _, agent := range result.Elsewhere {
		cli.printf("  %s\n", sidecar.HarnessSanitizeLine(agent.Name+" is running on "+urProgramPlaceText(agent.Place)))
	}
	urProgramPrintUnavailable(cli, result.Unavailable)
	return nil
}
