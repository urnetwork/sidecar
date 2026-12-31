// ur program (DESIGN-COMPUTE §29.6, §15.1; PROG-M13-04): the person's programs through the daemon's program.* methods.
//
//	ls        the list's parts (Running, Scheduled, Favorites, Recent, All, External), or one of them, each row with
//	          its busy dot, its bar and its words (DESIGN-UI.md "Program progress and activity"); --favorites reads the
//	          saved Favorites alone, from one verified definition view
//	show      a program's page: its status, the shown run's plan as a checklist with each item list's counts and
//	          failed items, and each run's state; --items <step> pages that step's whole list from the device that
//	          runs it, --state and --search narrowing it and --cursor taking the next page; --json prints the page,
//	          its versioned status object (v 1) in status, or with --items the page of items
//	favorite  the person's act: stars a program, or with --off unstars it
//	stop      the person's act: aborts the program's agents on this device, and lists those running elsewhere
//	run       the person's act, from its own file (cmd_program_run.go, PROG-M13-05): starts a run from the manifest
//
// urProgramSubcommands is the table every later ur program subcommand registers into from its own file (export,
// import, trust, run, share, unshare, schedule, unschedule). A person's act is called unconfirmed first; where the
// daemon reads a harness process among ur's ancestors it refuses (person_act), and ur then asks on /dev/tty and calls
// again confirmed. That yes serves the person while a hosted network's keys are lost and every caller reads as a
// harness's; an agent's shell gets the refusal again, since its confirmation counts for nothing (DESIGN §16.6). Every
// text a card's or a program's writer chose prints sanitized, and --json prints terminal-safe JSON.

package cli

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
			usage: "  ur program ls [--running | --scheduled | --favorites] [--json] [--network=<net>]\n" +
				"  ur program ls --search=<text> [--json] [--network=<net>]",
			run: runUrProgramLs,
		},
		{
			words: []string{"show"},
			usage: "  ur program show <program> [--items=<step> [--state=<state>] [--search=<text>] [--cursor=<cursor>]] [--json] [--network=<net>]",
			run:   runUrProgramShow,
		},
		{words: []string{"favorite"}, usage: "  ur program favorite <program> [--off] [--network=<net>]", run: runUrProgramFavorite},
		{words: []string{"stop"}, usage: "  ur program stop <program> [--json] [--network=<net>]", run: runUrProgramStop},
		{
			words: []string{"keep"},
			usage: "  ur program keep <program> <version> [--model=<choice>...] [--json] [--network=<net>]",
			run:   runUrProgramKeep,
		},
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
		return runUrProgramFavorites(ctx, cli, network, asJson)
	}
	part := sidecar.ProgramListPart("")
	switch {
	case urOptionBool(options, "--running"):
		part = sidecar.ProgramListPartRunning
	case urOptionBool(options, "--scheduled"):
		part = sidecar.ProgramListPartScheduled
	}
	params := &sidecar.DaemonProgramListParams{Network: network, Part: string(part), Search: search, Status: true}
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
			if note := urProgramScheduleNote(row); note != "" {
				cli.printf("    %s\n", note)
			}
			if note := urProgramScheduleOvertaken(row.Schedule); note != "" {
				cli.printf("    %s\n", note)
			}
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
	if row.ProblemCount == 1 {
		parts = append(parts, "1 problem")
	} else if row.ProblemCount > 1 {
		parts = append(parts, fmt.Sprintf("%d problems", row.ProblemCount))
	}
	if row.SpendTodayNanoUsd != nil {
		parts = append(parts, urProgramUsd(*row.SpendTodayNanoUsd)+" today")
	}
	if row.State == sidecar.ProgramStateOffUnchecked {
		parts = append(parts, urProgramUncheckedText("Its newest text is from", row.UncheckedDevice))
	} else if row.Schedule != nil {
		if off := urProgramScheduleOffText(row.Schedule); off != "" {
			parts = append(parts, "schedule: "+off)
		} else if row.Schedule.Paused {
			parts = append(parts, "paused")
		} else if !row.Schedule.NextRun.IsZero() {
			parts = append(parts, urProgramNextRun(row.Schedule.NextRun))
		}
		if last := urProgramOutcomeText(row.Schedule.LastOutcome); last != "" {
			parts = append(parts, last)
		}
	}
	if row.Favorite {
		parts = append(parts, "favorite")
	}
	if row.Removed {
		parts = append(parts, "removed")
	}
	if !row.Trusted {
		parts = append(parts, "untrusted")
	}
	if row.Status != nil {
		parts = append(parts, urProgramStatusText(row.Status))
	}
	return sidecar.HarnessSanitizeLine(strings.Join(parts, "  "))
}

// Why a schedule doesn't run, empty while it does. A state this ur doesn't know reads as off, never as on.
func urProgramScheduleOffText(schedule *sidecar.ProgramListSchedule) string {
	switch schedule.State {
	case "", sidecar.ProgramStateActive, sidecar.ProgramStatePaused:
		return ""
	case sidecar.ProgramStateOffUnchecked:
		return urProgramUncheckedText("Set up on", schedule.UncheckedDevice) + " Turn it on again to use it."
	}
	return "Off."
}

// What a schedule's last run came to where it didn't run to its end, the skipped ones among them, which the list says
// (DESIGN-COMPUTE §29.10); empty for one that did, that is still going or that never came due.
func urProgramOutcomeText(outcome string) string {
	switch outcome {
	case sidecar.ProgramScheduleSkippedLate:
		return "last run skipped, its runner was off"
	case sidecar.ProgramScheduleSkippedBusy:
		return "last run skipped, the one before was still going"
	case sidecar.ProgramScheduleSkippedLimit:
		return "last run skipped, the day's limit was reached"
	case sidecar.ProgramSchedulePausedTimeout:
		return "last run stopped, nobody answered in time"
	case sidecar.ProgramScheduleStopped:
		return "last run stopped before its end"
	case sidecar.ProgramScheduleInterrupted:
		return "last run was interrupted, its runner stopped"
	case sidecar.ProgramScheduleStoppedPlanLimit:
		return "last run stopped, your plan reached its limit"
	case sidecar.ProgramScheduleStoppedPlanEnded:
		return "last run stopped, your plan's login or model was unavailable"
	}
	return ""
}

// The busy dot and its word: a pulsing dot while it works, hollow while it waits, a grey one idle, one with a slash
// offline (DESIGN-UI.md's busy indicator).
func urProgramBusyText(busy sidecar.AgentState) string {
	switch busy {
	case sidecar.AgentStateWorking:
		return "● Working"
	case sidecar.AgentStateWaiting, sidecar.AgentStateBlocked:
		return "○ Waiting"
	case sidecar.AgentStateIdle:
		return "· Idle"
	case sidecar.AgentStateOffline:
		return "ø Offline"
	}
	return "? Unknown"
}

// The progress object as the Harness's own work view takes it, so ur program and ur harness word the same numbers
// alike.
func urProgramWorkProgress(progress *sidecar.ProgramStatusProgress) *sidecar.AgentWorkProgress {
	work := &sidecar.AgentWorkProgress{
		Kind: progress.Kind, Done: progress.Done, Failed: progress.Failed, Skipped: progress.Skipped, Open: progress.Open,
		Total: progress.Total, Fraction: progress.Fraction, Added: progress.Added, Done24h: progress.Done24h,
		TimeLeftS: progress.TimeLeftS, Ended: progress.Ended,
	}
	if progress.Goal != nil {
		work.Goal = *progress.Goal
	}
	if progress.Unit != nil {
		work.Unit = *progress.Unit
	}
	return work
}

// The bar and its words (DESIGN-UI.md's table): steps and counts fill, an open-ended goal and no goal stay striped,
// an ended run stays where it stopped; then failed steps, steps added, done in 24 h and the guess of the time left.
// A run without a goal shows what it did so far beside its stripes, and nothing in its place where the run's device doesn't say.
func urProgramProgressText(progress *sidecar.ProgramStatusProgress, needsYou int, counts *sidecar.AgentWorkCounts, isPage bool) string {
	work := urProgramWorkProgress(progress)
	parts := []string{}
	if progress.Kind == sidecar.AgentWorkProgressNone {
		words := "[//////////]"
		if did := urHarnessCountsText(counts, isPage); did != "" {
			words += " " + did
		}
		switch {
		case progress.Ended != nil:
			words += " · " + string(*progress.Ended)
		case 0 < progress.Open:
			words += fmt.Sprintf(" · %d agents running", progress.Open)
		}
		parts = append(parts, words)
	} else {
		parts = append(parts, urHarnessWorkBar(work))
	}
	if 0 < progress.Failed {
		parts = append(parts, fmt.Sprintf("%d failed", progress.Failed))
	}
	if 0 < progress.Added {
		parts = append(parts, fmt.Sprintf("%d added", progress.Added))
	}
	if progress.Done24h != nil {
		parts = append(parts, fmt.Sprintf("%d done in 24 h", *progress.Done24h))
	}
	if progress.TimeLeftS != nil && 0 < *progress.TimeLeftS && progress.Ended == nil && needsYou == 0 {
		seconds := *progress.TimeLeftS
		if seconds < 3600 {
			parts = append(parts, fmt.Sprintf("about %d min left", max(1, seconds/60)))
		} else {
			parts = append(parts, fmt.Sprintf("about %d h left", seconds/3600))
		}
	}
	return strings.Join(parts, " · ")
}

// Show only a bounded description and UTC minute from the status. No arbitrary value from
// a daemon, even an older or unknown kind, is a terminal label or an approval target.
func urProgramWaitText(hint *sidecar.AgentStatusWait) string {
	if hint == nil || hint.At.IsZero() {
		return ""
	}
	var kind string
	switch hint.Kind {
	case sidecar.AgentWorkAttentionApproval:
		kind = "approval"
	case sidecar.AgentWorkAttentionQuestion:
		kind = "question"
	case sidecar.AgentWorkAttentionHarnessPrompt:
		kind = "harness prompt"
	case sidecar.AgentWorkAttentionPlanLimit:
		kind = "plan limit"
	case sidecar.AgentWorkAttentionSettings:
		kind = "model settings to confirm"
	default:
		return ""
	}
	return " · oldest " + kind + " since " + hint.At.UTC().Format("2006-01-02 15:04Z")
}

// A status in one line: its dot, its bar and words, how many runs run, and Needs you with its count.
func urProgramStatusText(status *sidecar.ProgramStatus) string {
	parts := []string{urProgramBusyText(status.Busy), urProgramProgressText(&status.Progress, status.NeedsYou, status.Counts, false)}
	parts = append(parts, urHarnessParallelStatus(status.RunningCount, status.NeedsYou, status.Waits)...)
	if 1 < status.RunsRunning {
		parts = append(parts, fmt.Sprintf("%d runs running", status.RunsRunning))
	}
	if 0 < status.DevicesOffline && status.Busy != sidecar.AgentStateOffline {
		noun := "devices"
		if status.DevicesOffline == 1 {
			noun = "device"
		}
		parts = append(parts, fmt.Sprintf("%d %s offline", status.DevicesOffline, noun))
	}
	if 0 < status.NeedsYou {
		parts = append(parts, fmt.Sprintf("needs you (%d)", status.NeedsYou))
	}
	return strings.Join(parts, "  ")
}

// The shown run's plan as a checklist, the program's claim: each step with its state, and each item list's failed and
// blocked items its status carries.
func urProgramChecklist(plan *sidecar.AgentWorkSnapshot) []string {
	label := "Reported by the program"
	if plan.Source == "manifest" {
		label = "Declared by the program"
	}
	lines := []string{label + " · " + sidecar.HarnessSanitizeLine(plan.Goal)}
	rows := urHarnessWorkRows(plan)
	for _, step := range plan.Steps {
		lines = append(lines, rows[step.Id])
		if step.Items == nil {
			continue
		}
		for _, item := range step.Items.ProblemItems {
			line := "      [" + urHarnessWorkStateWord(item.State) + "] " + sidecar.HarnessSanitizeLine(item.Name)
			if item.Note != "" {
				line += " · " + sidecar.HarnessSanitizeLine(item.Note)
			}
			lines = append(lines, line)
		}
	}
	if 0 < plan.OmittedSteps {
		lines = append(lines, fmt.Sprintf("  %d steps omitted", plan.OmittedSteps))
	}
	return append(lines, urProgramGraph(plan)...)
}

// The plan's graph by step id: the steps of each lane, which can run at once, what each step needs or is blocked by,
// and the critical path with its estimate. Empty for a plan whose steps say nothing of when they can run.
func urProgramGraph(plan *sidecar.AgentWorkSnapshot) []string {
	graph := plan.Graph
	if graph == nil {
		return nil
	}
	lines := []string{}
	for i, lane := range graph.Lanes {
		lines = append(lines, fmt.Sprintf("Lane %d · %s", i+1, sidecar.HarnessSanitizeLine(strings.Join(lane, " · "))))
	}
	for _, step := range plan.Steps {
		if 0 < len(step.After) {
			lines = append(lines, "  "+sidecar.HarnessSanitizeLine(step.Id+" needs "+strings.Join(step.After, ", ")))
		}
		if blocker := graph.BlockedBy[step.Id]; blocker != "" {
			lines = append(lines, "  "+sidecar.HarnessSanitizeLine(step.Id+" is blocked by "+blocker))
		}
	}
	if 0 < len(graph.CriticalPath) {
		line := "Critical path · " + sidecar.HarnessSanitizeLine(strings.Join(graph.CriticalPath, " → "))
		if 0 < graph.Estimate {
			line += fmt.Sprintf(" · %d min", graph.Estimate)
		}
		lines = append(lines, line)
	}
	return lines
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
		missing = append(missing, source.Source)
	}
	cli.printf("Not shown: %s couldn't be read just now.\n", sidecar.HarnessSanitizeLine(strings.Join(missing, ", ")))
}

// A program's id as the person typed it.
func urProgramId(options docopt.Opts) (sidecar.Id, error) {
	id, err := sidecar.ParseId(urOptionString(options, "<program>"))
	if err != nil || id == (sidecar.Id{}) {
		return sidecar.Id{}, fmt.Errorf("%w: give a program's id, as ur program ls shows it", sidecar.ErrProgramInvalid)
	}
	return id, nil
}

// ur program show: the program's page, or with --items a page of one step's items.
func runUrProgramShow(ctx context.Context, cli *urCli, options docopt.Opts) error {
	id, err := urProgramId(options)
	if err != nil {
		return err
	}
	if step := urOptionString(options, "--items"); step != "" {
		return runUrProgramItems(ctx, cli, options, id, step)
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
	if note := urProgramScheduleNote(page.Program); note != "" {
		cli.printf("%s\n", note)
	}
	if status := page.Status; status != nil {
		line := urProgramStatusText(status)
		if activity := sidecar.HarnessSanitizeLine(status.Activity); activity != "" {
			line += "  " + activity
		}
		cli.printf("Status: %s\n", sidecar.HarnessSanitizeLine(line))
	}
	if 0 < len(page.Unreachable) {
		names := []string{}
		for _, place := range page.Unreachable {
			names = append(names, urProgramPlaceText(place))
		}
		cli.printf("Can't reach: %s\n", sidecar.HarnessSanitizeLine(strings.Join(names, ", ")))
	}
	if page.Work != nil {
		for _, line := range urProgramChecklist(page.Work) {
			cli.printf("%s\n", line)
		}
	}
	if page.Schedule != nil {
		for _, line := range urProgramResultLines(page.Schedule.LastResult) {
			cli.printf("%s\n", sidecar.HarnessSanitizeLine(line))
		}
	}
	if page.Program.TemplateOrigin != "" {
		cli.printf("%s\n", sidecar.HarnessSanitizeLine(page.Program.TemplateOrigin))
	}
	if update := page.TemplateUpdate; update != nil {
		label := "Update"
		if update.Proposal {
			label = "Proposal"
		}
		cli.printf("%s to %s %s for %s\n", label, sidecar.HarnessSanitizeLine(update.Template), sidecar.HarnessSanitizeLine(update.Version), sidecar.HarnessSanitizeLine(update.Repository))
	}
	for _, problem := range page.Problems {
		if problem == nil {
			continue
		}
		trust := ""
		if problem.Untrusted {
			trust = " (untrusted text)"
		}
		runs := ""
		if count := len(problem.ProblemRunIds); count == 1 {
			runs = " (1 run)"
		} else if count > 1 {
			runs = fmt.Sprintf(" (%d runs)", count)
		}
		cli.printf("Problem%s: %s — %s%s\n", trust, sidecar.HarnessSanitizeLine(problem.Title), sidecar.HarnessSanitizeLine(problem.Why), runs)
	}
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
		if run.Busy != "" && run.Progress != nil {
			line += "  " + urProgramBusyText(run.Busy) + "  " + urProgramProgressText(run.Progress, run.NeedsYou, run.Counts, true)
		}
		if 0 < run.NeedsYou {
			line += fmt.Sprintf("  needs you (%d)", run.NeedsYou) + urProgramWaitText(run.Oldest)
		}
		if run.Check != nil {
			line += "  " + run.Check.Text()
		}
		cli.printf("  %s\n", sidecar.HarnessSanitizeLine(line))
	}
	if page.Schedule != nil {
		line := page.Schedule.Trigger + " on " + page.Schedule.Runner
		if off := urProgramScheduleOffText(page.Schedule); off != "" {
			line += ". " + off
		}
		cli.printf("Schedule: %s\n", sidecar.HarnessSanitizeLine(line))
		if note := urProgramScheduleOvertaken(page.Schedule); note != "" {
			cli.printf("  %s\n", note)
		}
	}
	if 0 < len(page.Keep) {
		cli.printf("%s Keep one of these texts: ur program keep %s <version>\n",
			sidecar.HarnessSanitizeLine(urProgramUncheckedText("Its newest text is from", page.Program.UncheckedDevice)), page.Program.Id)
	}
	for _, text := range page.Keep {
		checked := "checked"
		if text.Unchecked {
			checked = "not checked"
		}
		cli.printf("  %s\n", sidecar.HarnessSanitizeLine(fmt.Sprintf("%s  %s  %s  from %s, %s", text.Version, text.Name,
			text.Saved.UTC().Format("2006-01-02 15:04Z"), text.SidecarId, checked)))
	}
	for _, share := range page.Shares {
		cli.printf("Shared at %s with %s: %s\n", sidecar.HarnessSanitizeLine(share.Host), urProgramShareWho(share), sidecar.HarnessSanitizeLine(share.ShareId))
		if share.Unavailable {
			cli.printf("  unavailable: a piece of its file was removed, so its link answers 404\n")
		}
	}
	cli.printf("Actions: %s\n", strings.Join(page.Actions, ", "))
	urProgramPrintUnavailable(cli, page.Unavailable)
	return nil
}

// ur program show --items: a page of one step's whole item list, from the device that runs the program's run.
func runUrProgramItems(ctx context.Context, cli *urCli, options docopt.Opts, id sidecar.Id, step string) error {
	params := &sidecar.DaemonProgramItemsParams{
		Network: urOptionString(options, "--network"), Program: id.String(), Step: step,
		State: urOptionString(options, "--state"), Search: urOptionString(options, "--search"),
		Cursor: urOptionString(options, "--cursor"),
	}
	page := &sidecar.ProgramItemsPage{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodProgramItems, params, false, page); err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		return printUrProgramJson(cli, page)
	}
	if page.Page == nil {
		return errors.New("program.items answered no page")
	}
	header := "Items of " + step + " in run " + page.Run.String()
	if summary := page.Page.Summary; summary != nil {
		counts := summary.Counts
		header += fmt.Sprintf(" · %d of %d finished", counts.Done+counts.Failed+counts.Skipped, summary.Total)
		if 0 < counts.Failed {
			header += fmt.Sprintf(" · %d failed", counts.Failed)
		}
		if 0 < counts.Blocked {
			header += fmt.Sprintf(" · %d blocked", counts.Blocked)
		}
	}
	cli.printf("%s\n", sidecar.HarnessSanitizeLine(header))
	if len(page.Page.Items) == 0 {
		cli.printf("  none\n")
	}
	for _, item := range page.Page.Items {
		line := "  [" + urHarnessWorkStateWord(item.State) + "] " + item.Name
		if item.Note != "" {
			line += " · " + item.Note
		}
		if deadline, ok := page.Page.Deadlines[item.Id]; ok {
			line += " · " + deadline.CardLine()
		}
		cli.printf("%s\n", sidecar.HarnessSanitizeLine(line))
	}
	if page.Page.Cursor != "" {
		cli.printf("More: ur program show %s --items=%s --cursor=%s\n", id, sidecar.HarnessSanitizeLine(step),
			sidecar.HarnessSanitizeLine(page.Page.Cursor))
	}
	return nil
}

// Calls a person's act: unconfirmed, then, where the daemon reads ur as under a harness, confirmed once the person says
// yes on /dev/tty (see the file header). False where they said no.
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

// Why a program, a schedule or a share is off while its state is off_unchecked: device is the one the state names.
func urProgramUncheckedText(what string, device string) string {
	return fmt.Sprintf("Off. %s %s, which was removed.", what, device)
}

// ur program keep: the person's act, on one of the texts ur program show lists.
func runUrProgramKeep(ctx context.Context, cli *urCli, options docopt.Opts) error {
	id, err := urProgramId(options)
	if err != nil {
		return err
	}
	version, err := sidecar.ParseId(urOptionString(options, "<version>"))
	if err != nil {
		return errors.New("a version is an id ur program show lists under Keep one of these texts")
	}
	params := &sidecar.DaemonProgramKeepParams{Network: urOptionString(options, "--network"), Program: id.String(), Version: version.String()}
	if params.PlanModels, err = urProgramModelChoices(options); err != nil {
		return err
	}
	reply := &sidecar.DaemonProgramKeepReply{}
	done, err := callUrProgramPersonAct(ctx, cli, sidecar.DaemonMethodProgramKeep, params,
		fmt.Sprintf("Save text %s of program %s as your own?", version, id), reply)
	if err != nil {
		return err
	}
	if !done {
		cli.printf("Nothing saved.\n")
		return nil
	}
	if urOptionBool(options, "--json") {
		return printUrProgramJson(cli, reply)
	}
	cli.printf("Program %s runs that text from now on. Its schedule stays off until you approve it again.\n", id)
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
