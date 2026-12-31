// ur tune finds the Harness settings that serve a model best, on this computer and with a credential the person
// connected (DESIGN-THIRD-PASS entry 4, §55.10), over the daemon's tune methods (package tuning):
//
//	ur tune models                      which models can be tuned here, what pays, and why the others can't
//	ur tune <model> --estimate          the cost and time, without starting
//	ur tune <model> [--limit=<usd>]     shows the estimate, asks, and starts; --runs for a plan or a local model
//	ur tune status [<id>] [--watch]     where the tunings are
//	ur tune stop <id>, ur tune go <id>  stop, and go on without paying twice
//	ur tune show <id>                   one tuning's result
//	ur tune use <id>                    asks, then uses the settings on the person's devices
//	ur tune back <model>                asks, then the release's settings count again
//	ur tune send <id>                   prints everything that goes, asks, and sends it to Support
//	ur tune send <id> --out=<file>      writes the same file and sends nothing
//	ur tune forget <id>                 removes a tuning and its ledger from this computer
//
// Whatever spends, changes settings, sends or removes asks on /dev/tty, and the daemon refuses it under a harness.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/tuning"
)

const urTuneUsage = "  ur tune models [--json] [--network=<net>]\n" +
	"  ur tune status [<id>] [--watch] [--json] [--network=<net>]\n" +
	"  ur tune show <id> [--json] [--network=<net>]\n" +
	"  ur tune stop <id> [--json] [--network=<net>]\n" +
	"  ur tune go <id> [--limit=<usd>] [--runs=<n>] [--json] [--network=<net>]\n" +
	"  ur tune use <id> [--network=<net>]\n" +
	"  ur tune back <model> [--network=<net>]\n" +
	"  ur tune send <id> [--text=<words>] [--out=<file>] [--json] [--network=<net>]\n" +
	"  ur tune forget <id> [--network=<net>]\n" +
	"  ur tune <model> [--estimate] [--limit=<usd>] [--runs=<n>] [--json] [--network=<net>]"

// A limit that is no amount or count.
var errUrTuneLimit = errors.New("--limit takes dollars, such as 25, and --runs a number of runs")

// How long the daemon holds a status call open for a change, under the cli's own call timeout.
const urTuneWatchWait = 10 * time.Second

// Registers ur tune and the daemon's tuning methods.
func init() {
	registerUrCommand(&urCommand{
		name:    "tune",
		usage:   urTuneUsage,
		summary: "find the settings that serve a model best, and send the result to URnetwork if you like",
		run:     runUrTune,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urTuneMethods)
}

// The instance's tuning service, whose runs' throwaway folders lie in its state directory.
func newUrTuning(stateDirectory string) *tuning.Service {
	return tuning.NewService(&tuning.ServiceArgs{StateDirectory: stateDirectory, Version: sidecar.Version, WatchWait: urTuneWatchWait})
}

// The daemon's tuning methods.
func urTuneMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok || network.tuning == nil {
		return nil
	}
	return network.tuning.Methods(func(ctx context.Context, call *sidecar.DaemonCall) bool {
		return network.daemon == nil || urSupportUnderHarness(ctx, network.daemon, call)
	})
}

// Runs the form docopt found.
func runUrTune(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &tuning.Params{Network: urOptionString(options, "--network"), Id: urOptionString(options, "<id>"), Model: urOptionString(options, "<model>")}
	form := func(name string) bool { return urOptionBool(options, name) }
	limit, err := urTuneLimit(urOptionString(options, "--limit"), urOptionString(options, "--runs"))
	if err != nil {
		return err
	}
	params.Limit = limit
	asJson := form("--json")
	switch {
	case form("models"):
		return runUrTuneModels(ctx, cli, params, asJson)
	case form("status"), form("show"):
		return runUrTuneStatus(ctx, cli, params, form("--watch"), asJson)
	case form("stop"):
		return runUrTuneAct(ctx, cli, tuning.MethodStop, params, asJson)
	case form("go"):
		confirmed, err := confirmUrTune(cli, "Go on with this tuning?", "Nothing started.")
		if err != nil || !confirmed {
			return err
		}
		return runUrTuneAct(ctx, cli, tuning.MethodGo, params, asJson)
	case form("use"):
		return runUrTuneUse(ctx, cli, params)
	case form("back"):
		confirmed, err := confirmUrTune(cli, sidecar.HarnessSanitize(fmt.Sprintf("Use the release's settings for %s again?", params.Model)), "Nothing changed.")
		if err != nil || !confirmed {
			return err
		}
		if err := cli.callDaemon(ctx, tuning.MethodBack, params, true, nil); err != nil {
			return err
		}
		cli.printf("The release's settings count for new runs.\n")
		return nil
	case form("send"):
		params.Text = urOptionString(options, "--text")
		return runUrTuneSend(ctx, cli, params, urOptionString(options, "--out"), asJson)
	case form("forget"):
		confirmed, err := confirmUrTune(cli, "Remove this tuning and its runs from this computer? Settings in use stay in use.", "Nothing removed.")
		if err != nil || !confirmed {
			return err
		}
		if err := cli.callDaemon(ctx, tuning.MethodForget, params, true, nil); err != nil {
			return err
		}
		cli.printf("Removed.\n")
		return nil
	}
	return runUrTuneStart(ctx, cli, params, form("--estimate"), asJson)
}

// Asks on the terminal, and prints declined after a no.
func confirmUrTune(cli *urCli, question string, declined string) (bool, error) {
	confirmed, err := confirmOnTty(cli, question)
	if err == nil && !confirmed {
		cli.printf("%s\n", declined)
	}
	return confirmed, err
}

// The limit from the two options, nil for none given.
func urTuneLimit(dollars string, runs string) (*tuning.Limit, error) {
	limit := &tuning.Limit{}
	if dollars != "" {
		amount, err := strconv.ParseFloat(strings.TrimPrefix(dollars, "$"), 64)
		// a million dollars is a slip of the keyboard
		if err != nil || !(0 < amount && amount < 1e6) {
			return nil, errUrTuneLimit
		}
		limit.NanoUsd = uint64(math.Round(amount * 1e9))
	}
	if runs != "" {
		count, err := strconv.Atoi(runs)
		if err != nil || count <= 0 {
			return nil, errUrTuneLimit
		}
		limit.Runs = count
	}
	if *limit == (tuning.Limit{}) {
		return nil, nil
	}
	return limit, nil
}

// Prints a value as JSON on stdout.
func urTuneJson(cli *urCli, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	cli.printf("%s\n", data)
	return nil
}

// ur tune models.
func runUrTuneModels(ctx context.Context, cli *urCli, params *tuning.Params, asJson bool) error {
	views := []*tuning.ModelView{}
	if err := cli.callDaemon(ctx, tuning.MethodModels, params, false, &views); err != nil {
		return err
	}
	if asJson {
		return urTuneJson(cli, views)
	}
	for _, view := range views {
		pays := map[string]string{"computer": "free, on this computer", "balance": "your compute balance", "key": "your own key", "plan": "your " + view.Plan + " plan"}[view.Pays]
		line := view.Model + "  " + pays
		if view.Why != "" {
			line = view.Model + "  can't be tuned: " + view.Why
		}
		if view.Tuned != nil {
			line += "\n    " + urTunedLine(view.Tuned)
		}
		cli.printf("%s\n", sidecar.HarnessSanitize(line))
	}
	return nil
}

// A person's own settings for a model on one line, wherever the model's settings are listed.
func urTunedLine(row *sidecar.HarnessTunedView) string {
	line := ""
	switch {
	case row.Stale == sidecar.HarnessTunedStaleDevice:
		line = "yours were last changed on a device that can no longer change them, so the release's settings are used"
	case row.Stale == sidecar.HarnessTunedStaleOther:
		line = "yours were last changed by something other than your devices, so the release's settings are used"
	case row.Stale != "":
		line = "yours no longer fit, so the release's settings are used. Tune again: ur tune " + row.Model
	default:
		choices := []string{}
		for _, name := range row.Settings.Fields() {
			choice := name + "=off"
			if name == "effort" {
				choice = "effort=" + string(row.Settings.Effort)
			} else if on, _ := (sidecar.HarnessTunedSettings{}).With(name, true); row.Settings.Join(on) == row.Settings {
				choice = name + "=on"
			}
			choices = append(choices, choice)
		}
		line = "yours, tuned " + row.MeasuredOn + ": " + strings.Join(choices, ", ") + ". Go back: ur tune back " + row.Model
	}
	return sidecar.HarnessSanitizeLine(line)
}

// The one time that ur says that a person's own settings for a model ended (§55.6), "" for none.
func urTunedEndText(end *sidecar.HarnessTunedEnd) string {
	if end == nil {
		return ""
	}
	text := ""
	switch end.Stale {
	case sidecar.HarnessTunedStaleDevice:
		text = "Your settings for " + end.Model + " were last changed on a device that can no longer change them. The release's settings are used."
	case sidecar.HarnessTunedStaleOther:
		text = "Your settings for " + end.Model + " were last changed by something other than your devices. The release's settings are used."
	default:
		text = "Your settings for " + end.Model + " no longer fit this version. The release's settings are used again. Tune again: ur tune " + end.Model
	}
	return sidecar.HarnessSanitizeLine(text)
}

// The estimate, the question and the start.
func runUrTuneStart(ctx context.Context, cli *urCli, params *tuning.Params, onlyEstimate bool, asJson bool) error {
	view := &tuning.EstimateView{}
	if err := cli.callDaemon(ctx, tuning.MethodEstimate, params, false, view); err != nil {
		return err
	}
	if onlyEstimate {
		if asJson {
			return urTuneJson(cli, view)
		}
		cli.printf("%s\n", urTuneEstimateText(view))
		return nil
	}
	if params.Limit == nil {
		params.Limit = &view.Estimate.Limit
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	fmt.Fprintf(tty, "%s\n", sidecar.HarnessSanitize(urTuneEstimateText(view)))
	tty.Close()
	confirmed, err := confirmUrTune(cli, fmt.Sprintf("Start, and spend at most %s?", params.Limit), "Nothing started.")
	if err != nil || !confirmed {
		return err
	}
	return runUrTuneAct(ctx, cli, tuning.MethodStart, params, asJson)
}

// An estimate in words.
func urTuneEstimateText(view *tuning.EstimateView) string {
	estimate := view.Estimate
	lines := []string{view.Subject.Model, fmt.Sprintf("About %d runs, at most %d.", estimate.LikelyRuns, estimate.MostRuns)}
	switch {
	case estimate.PriceUnknown:
		lines = append(lines, "The price isn't known.")
	case view.Subject.Charged() && estimate.Limit == (tuning.Limit{}):
		// an agent asked, which hears of no amount
		lines = append(lines, "The person's own key pays.")
	case view.Subject.Charged():
		lines = append(lines, fmt.Sprintf("About %s, at most %s.", tuning.Dollars(estimate.LikelyNanoUsd), tuning.Dollars(estimate.MostNanoUsd)))
	case view.Subject.Counting == tuning.CountEntered:
		lines = append(lines, "It costs nothing, by the price you entered.")
	case view.Subject.Counting == tuning.CountTime:
		lines = append(lines, "Free, on this computer.")
	default:
		lines = append(lines, "Your plan pays. It costs nothing more, and counts against the plan's own limits.")
	}
	lines = append(lines, fmt.Sprintf("About %s, at most %s.", urTuneTime(estimate.LikelySeconds), urTuneTime(estimate.MostSeconds)))
	if estimate.MeasuredRuns == 0 {
		lines = append(lines, "These are guesses until the first runs are in.")
	}
	return strings.Join(lines, "\n")
}

// A length of time, rounded the way a person says it.
func urTuneTime(seconds int64) string {
	if minutes := (seconds + 59) / 60; minutes < 100 {
		return fmt.Sprintf("%d minutes", minutes)
	}
	return strconv.FormatFloat(math.Round(float64(seconds)/1800)/2, 'f', -1, 64) + " hours"
}

// A confirmed call that answers a tuning.
func runUrTuneAct(ctx context.Context, cli *urCli, method string, params *tuning.Params, asJson bool) error {
	view := &tuning.View{}
	if err := cli.callDaemon(ctx, method, params, true, view); err != nil {
		return err
	}
	if asJson {
		return urTuneJson(cli, view)
	}
	cli.printf("%s\n", urTuneViewText(view, ""))
	return nil
}

// ur tune status and show, again at each change with --watch until nothing runs.
func runUrTuneStatus(ctx context.Context, cli *urCli, params *tuning.Params, watch bool, asJson bool) error {
	for {
		view := &tuning.StatusView{}
		if err := cli.callDaemon(ctx, tuning.MethodStatus, params, false, view); err != nil {
			return err
		}
		changed := params.After == nil || *params.After != view.Revision
		running := false
		for _, shown := range view.Tunings {
			running = running || shown.State == tuning.StateRunning
		}
		switch {
		case !changed:
		case asJson:
			if err := urTuneJson(cli, view); err != nil {
				return err
			}
		case len(view.Tunings) == 0:
			cli.printf("No tunings on this computer.\n")
		default:
			for _, shown := range view.Tunings {
				cli.printf("%s\n", urTuneViewText(shown, view.Summaries[shown.Id.String()]))
			}
		}
		if !watch || !running {
			return nil
		}
		params.After = &view.Revision
	}
}

// Why a tuning stands still, in words.
var urTunePauses = map[tuning.Pause]string{
	tuning.PauseStopped:   "Stopped. Nothing paid is lost.",
	tuning.PauseRestarted: "ur ended while it ran. Nothing paid is lost.",
	tuning.PauseLimit:     "It reached your limit. Go on with a higher one.",
	tuning.PausePlanLimit: "Your plan reached its limit.",
	tuning.PauseBalance:   "The balance is used up.",
	tuning.PauseKeyLimit:  "Your key reached its limit: the one you set, or its account's at the provider.",
	tuning.PauseLost:      "The last try was lost and may have been charged. Going on plays it again.",
	tuning.PauseTurn:      "It waits for the other tuning, and goes on after it.",
	tuning.PauseAway:      "The app was left. It goes on when you are back.",
	tuning.PauseRefused:   "The provider refused the model or the credential.",
	tuning.PauseOutage:    "The model gives no answer.",
	tuning.PauseComputer:  "This computer couldn't go on. Check its disk and that ur is unlocked.",
	tuning.PauseChanged:   "The model, ur or the tasks changed. Start a new tuning. ur tune send still sends what was measured.",
}

// A tuning in words.
func urTuneViewText(view *tuning.View, summary string) string {
	lines := []string{fmt.Sprintf("%s  %s", view.Id, view.Subject.Model)}
	used := fmt.Sprintf("Used %d of %s.", view.Tries, view.Limit)
	switch {
	case view.Limit == (tuning.Limit{}):
		// an agent asked, which hears of no amount of a person's own key
		used = "The person's own key pays."
	case view.Subject.Charged():
		used = fmt.Sprintf("Used %s of %s.", tuning.Dollars(view.SpentNanoUsd), view.Limit)
	}
	switch view.State {
	case tuning.StateRunning:
		lines = append(lines, fmt.Sprintf("Running. %d runs done, about %d to go. %s", view.Runs, view.Left.LikelyRuns, used),
			"About "+urTuneTime(view.Left.LikelySeconds)+" left.")
	case tuning.StatePaused:
		line := urTunePauses[view.Pause]
		if 0 < view.UntilMs {
			line += " Goes on at " + time.UnixMilli(view.UntilMs).Local().Format("15:04") + "."
		}
		if view.Updated {
			line += " ur was updated since. The runs done still count."
		}
		lines = append(lines, line, fmt.Sprintf("%d runs done. %s", view.Runs, used), "Go on with ur tune go "+view.Id.String())
	case tuning.StateEnded:
		lines = append(lines, urTunePauses[view.Pause])
	}
	if summary != "" {
		lines = append(lines, summary)
	}
	if view.State == tuning.StateDone {
		lines = append(lines, fmt.Sprintf("%d runs, %s", view.Runs, strings.ToLower(used[:1])+used[1:]))
	}
	if view.SentDay != "" {
		lines = append(lines, "Sent on "+view.SentDay+".")
	}
	return sidecar.HarnessSanitize(strings.Join(lines, "\n"))
}

// The settings that change, the question and their use.
func runUrTuneUse(ctx context.Context, cli *urCli, params *tuning.Params) error {
	status := &tuning.StatusView{}
	if err := cli.callDaemon(ctx, tuning.MethodStatus, params, false, status); err != nil {
		return err
	}
	if len(status.Tunings) != 1 || status.Tunings[0].Result == nil || status.Tunings[0].Result.Tuned == nil {
		return errors.New("this tuning found no settings to use")
	}
	view := status.Tunings[0]
	confirmed, err := confirmUrTune(cli, sidecar.HarnessSanitize(fmt.Sprintf("%s\nUse these settings for %s on your devices: %s?",
		status.Summaries[view.Id.String()], view.Subject.Model, view.Result.Tuned.Arm)), "Nothing changed.")
	if err != nil || !confirmed {
		return err
	}
	if err := cli.callDaemon(ctx, tuning.MethodUse, params, true, nil); err != nil {
		return err
	}
	cli.printf("New runs use them. Go back with ur tune back %s\n", view.Subject.Model)
	return nil
}

// Prints the file, asks, and sends exactly it, or writes it to out.
func runUrTuneSend(ctx context.Context, cli *urCli, params *tuning.Params, out string, asJson bool) error {
	file := &tuning.FileView{}
	if err := cli.callDaemon(ctx, tuning.MethodFile, params, false, file); err != nil {
		return err
	}
	if file.OwnName != "" {
		confirmed, err := confirmOnTty(cli, sidecar.HarnessSanitize(fmt.Sprintf("This name goes with the result: %s\nIt isn't in our list, so it may be your own word. Without it, the result can't become a setting for others. Send the name along?", file.OwnName)))
		if err != nil {
			return err
		}
		if confirmed {
			params.WithName = true
			file = &tuning.FileView{}
			if err := cli.callDaemon(ctx, tuning.MethodFile, params, false, file); err != nil {
				return err
			}
		}
	}
	if out != "" {
		if err := os.WriteFile(out, []byte(file.Text), 0o600); err != nil {
			return err
		}
		cli.printf("Written to %s. Nothing was sent.\n", out)
		return nil
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	fmt.Fprintf(tty, "%s\n%s\n\nThis is everything that is sent, as %s:\n\n%s\n", file.Summary, params.Text, file.Name, file.Text)
	tty.Close()
	confirmed, err := confirmOnTty(cli, "Send this to URnetwork's support, whose team and the subprocessors its disclosure names will read it?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("Nothing sent.\n")
		return nil
	}
	params.Sha256 = file.Sha256
	answer := &sidecar.SupportSendAnswer{}
	if err := cli.callDaemon(ctx, tuning.MethodSend, params, true, answer); err != nil {
		return err
	}
	if answer.Refusal == string(sidecar.SupportRefusalSecretWarned) {
		confirmed, err := confirmOnTty(cli, "It looks like this holds a secret ("+answer.Detail+"). Send it anyway?")
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("Nothing sent.\n")
			return nil
		}
		params.SecretConfirmed = true
		answer = &sidecar.SupportSendAnswer{}
		if err := cli.callDaemon(ctx, tuning.MethodSend, params, true, answer); err != nil {
			return err
		}
	}
	if answer.Refusal != "" {
		return errors.New(answer.Detail)
	}
	if asJson {
		if answer.Result != nil {
			urWriteIds(&answer.Result.ClientRef)
		}
		return urTuneJson(cli, answer)
	}
	cli.printf("Queued. It goes out as soon as URnetwork's support can be reached. Thank you.\n")
	return nil
}
