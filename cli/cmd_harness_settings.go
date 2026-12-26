// ur harness settings: how the person's agents run, the apps' Settings > Agents (DESIGN-UI.md A1, T72; DESIGN-COMPUTE
// §34.9, §34.11, §35.5, §36.9 and §36.14; owner decision 1430). With no option it shows them. A change is asked on
// /dev/tty and saved by what was shown: where another device changed the setting meanwhile, the daemon refuses and
// nothing is written. The instructions and the default mentor have commands of their own, which this one names.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrHarnessSubcommand(&urHarnessSubcommand{
		name: "settings",
		usage: "  ur harness settings [--when-busy=<choice>] [--hedge=<choice>] [--deadline-minutes=<n>] [--proposal-minutes=<n>] " +
			"[--first-pass=<on_or_off>] [--digest=<day_and_time>] [--network=<net>]",
		run: runUrHarnessSettings,
	})
}

// The settings as the daemon answers them now.
type urHarnessSettings struct {
	defaults *sidecar.HarnessInstructions
	mentors  *sidecar.HarnessMentors
	// nil for no weekly digest
	digest *sidecar.ThreadWeekly
	// what is left open couldn't be read, and the digest with it
	digestErr error
}

func readUrHarnessSettings(ctx context.Context, cli *urCli, network string) (*urHarnessSettings, error) {
	settings := &urHarnessSettings{defaults: &sidecar.HarnessInstructions{}, mentors: &sidecar.HarnessMentors{}}
	if err := cli.callDaemon(ctx, sidecar.HarnessDaemonMethodInstructionsShow, &sidecar.HarnessInstructionsShowParams{Network: network}, false, settings.defaults); err != nil {
		return nil, err
	}
	if err := cli.callDaemon(ctx, sidecar.HarnessDaemonMethodMentor, &sidecar.HarnessMentorParams{Network: network, Read: true}, true, settings.mentors); err != nil {
		return nil, err
	}
	settings.digest, settings.digestErr = readUrHarnessDigest(ctx, cli, network)
	return settings, nil
}

func readUrHarnessDigest(ctx context.Context, cli *urCli, network string) (*sidecar.ThreadWeekly, error) {
	review := &sidecar.ThreadReview{}
	if err := cli.callDaemon(ctx, sidecar.ThreadDaemonList, &sidecar.ThreadDaemonParams{Network: network}, false, review); err != nil {
		return nil, err
	}
	if review.Cursor == "" {
		return nil, errors.New("what is left open isn't read yet")
	}
	return review.Weekly, nil
}

// One line for each setting, its name in the apps' words.
func (self *urHarnessSettings) lines() []string {
	line := func(name string, value string) string { return fmt.Sprintf("%-40s %s", name, value) }
	update := "not known to this ur: ur update"
	busy, hedge, deadline, proposal, firstPass := update, update, update, update, update
	if parallel := self.defaults.Parallel; parallel != nil {
		busy, hedge = string(parallel.WhenBusy), string(parallel.Hedge)
	}
	if limits := self.defaults.Deadline; limits != nil {
		deadline, proposal = fmt.Sprintf("%d minutes", limits.DefaultMinutes), fmt.Sprintf("%d minutes", limits.ProposalCapMinutes)
		firstPass = urOnOffText(limits.NotifyFirstPass)
	}
	digest := urHarnessDigestText(self.digest)
	if self.digestErr != nil {
		digest = "unavailable: " + sidecar.HarnessSanitizeLine(self.digestErr.Error())
	}
	mentor := "none"
	if self.mentors.Default != "" {
		mentor = sidecar.HarnessSanitizeLine(self.mentors.Default)
	}
	instructions := "none"
	if 0 < len(self.defaults.Text) {
		instructions = fmt.Sprintf("%d bytes", len(self.defaults.Text))
	}
	return []string{
		line("When a harness session is busy", busy),
		line("Hedge slow first tokens", hedge),
		line("A run's deadline where it has none", deadline),
		line("The longest deadline an agent proposes", proposal),
		line("Tell me when the first pass is ready", firstPass),
		line("Weekly digest of what's left open", digest),
		line("Default mentor", mentor+" (ur harness mentor <mentor_model> --default)"),
		line("Instructions", instructions+" (ur harness instructions edit)"),
	}
}

func urOnOffText(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

func urHarnessDigestText(weekly *sidecar.ThreadWeekly) string {
	if weekly == nil {
		return "off"
	}
	return fmt.Sprintf("%s %02d:%02d", weekly.Day, weekly.Hour, weekly.Minute)
}

// --digest's value: off, or a day and a time of this device, such as "monday 09:00" or mon-09:00.
func parseUrHarnessDigest(text string) (*sidecar.ThreadWeekly, error) {
	refused := fmt.Errorf(`--digest takes off, or a day and a time such as "monday 09:00": %q`, text)
	words := strings.FieldsFunc(strings.ToLower(text), func(char rune) bool { return char == ' ' || char == '-' || char == ',' })
	if len(words) == 1 && words[0] == "off" {
		return nil, nil
	}
	if len(words) != 2 || len(words[0]) < 3 {
		return nil, refused
	}
	at, err := time.Parse("15:04", words[1])
	if err != nil {
		return nil, refused
	}
	for day := time.Sunday; day <= time.Saturday; day++ {
		if strings.HasPrefix(strings.ToLower(day.String()), words[0]) {
			return &sidecar.ThreadWeekly{Day: day, Hour: at.Hour(), Minute: at.Minute()}, nil
		}
	}
	return nil, refused
}

func parseUrHarnessMinutes(name string, text string) (int64, error) {
	minutes, err := strconv.ParseInt(text, 10, 64)
	if err != nil || minutes <= 0 {
		return 0, fmt.Errorf("%s takes minutes, a whole number above 0: %q", name, text)
	}
	return minutes, nil
}

// What a command changes: nil for a group that no option names.
type urHarnessSettingsChange struct {
	parallel *sidecar.HarnessParallelDefaults
	deadline *sidecar.HarnessDeadlineDefaults
	// setsDigest with a nil digest turns it off
	setsDigest bool
	digest     *sidecar.ThreadWeekly
	// one for each setting that gets another value, as the terminal shows it
	lines []string
}

func newUrHarnessSettingsChange(options docopt.Opts, now *urHarnessSettings) (*urHarnessSettingsChange, error) {
	change := &urHarnessSettingsChange{}
	differs := func(name string, before string, after string) bool {
		if before != after {
			change.lines = append(change.lines, fmt.Sprintf("%s: %s → %s", name, before, after))
		}
		return before != after
	}
	choice := func(name string, choices ...string) (string, error) {
		text := urOptionString(options, name)
		if text != "" && !slices.Contains(choices, text) {
			return "", fmt.Errorf("%s takes %s: %q", name, strings.Join(choices, ", "), text)
		}
		return text, nil
	}
	busy, err := choice("--when-busy", string(sidecar.HarnessWhenBusyAuto), string(sidecar.HarnessWhenBusyNew), string(sidecar.HarnessWhenBusyQueue))
	if err != nil {
		return nil, err
	}
	hedge, err := choice("--hedge", string(sidecar.HarnessHedgeAuto), string(sidecar.HarnessHedgeOn), string(sidecar.HarnessHedgeOff))
	if err != nil {
		return nil, err
	}
	if busy != "" || hedge != "" {
		if now.defaults.Parallel == nil {
			return nil, errors.New("this ur doesn't know the setting as it is now, and changes nothing: ur update")
		}
		next := *now.defaults.Parallel
		if busy != "" {
			next.WhenBusy = sidecar.HarnessWhenBusy(busy)
		}
		if hedge != "" {
			next.Hedge = sidecar.HarnessHedge(hedge)
		}
		busyDiffers := differs("When a harness session is busy", string(now.defaults.Parallel.WhenBusy), string(next.WhenBusy))
		if hedgeDiffers := differs("Hedge slow first tokens", string(now.defaults.Parallel.Hedge), string(next.Hedge)); hedgeDiffers || busyDiffers {
			change.parallel = &next
		}
		if next.Hedge != now.defaults.Parallel.Hedge && next.Hedge != sidecar.HarnessHedgeOff {
			change.lines = append(change.lines, "  A slow call also goes to another copy of the model, and you pay for both.")
		}
	}
	firstPass, err := choice("--first-pass", "on", "off")
	if err != nil {
		return nil, err
	}
	deadline, proposal := urOptionString(options, "--deadline-minutes"), urOptionString(options, "--proposal-minutes")
	if deadline != "" || proposal != "" || firstPass != "" {
		if now.defaults.Deadline == nil {
			return nil, errors.New("this ur doesn't know the setting as it is now, and changes nothing: ur update")
		}
		before, next := *now.defaults.Deadline, *now.defaults.Deadline
		if deadline != "" {
			if next.DefaultMinutes, err = parseUrHarnessMinutes("--deadline-minutes", deadline); err != nil {
				return nil, err
			}
			differs("A run's deadline where it has none", fmt.Sprintf("%d minutes", before.DefaultMinutes), fmt.Sprintf("%d minutes", next.DefaultMinutes))
		}
		if proposal != "" {
			if next.ProposalCapMinutes, err = parseUrHarnessMinutes("--proposal-minutes", proposal); err != nil {
				return nil, err
			}
			differs("The longest deadline an agent proposes", fmt.Sprintf("%d minutes", before.ProposalCapMinutes), fmt.Sprintf("%d minutes", next.ProposalCapMinutes))
		}
		if firstPass != "" {
			next.NotifyFirstPass = firstPass == "on"
			differs("Tell me when the first pass is ready", urOnOffText(before.NotifyFirstPass), urOnOffText(next.NotifyFirstPass))
		}
		if next != before {
			change.deadline = &next
		}
	}
	if text := urOptionString(options, "--digest"); text != "" {
		digest, err := parseUrHarnessDigest(text)
		if err != nil {
			return nil, err
		}
		if now.digestErr != nil {
			return nil, fmt.Errorf("the weekly digest can't be read, so it isn't changed: %w", now.digestErr)
		}
		if differs("Weekly digest of what's left open", urHarnessDigestText(now.digest), urHarnessDigestText(digest)) {
			change.setsDigest, change.digest = true, digest
		}
	}
	return change, nil
}

func runUrHarnessSettings(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	asks := slices.ContainsFunc([]string{"--when-busy", "--hedge", "--deadline-minutes", "--proposal-minutes", "--first-pass", "--digest"},
		func(name string) bool { return urOptionString(options, name) != "" })
	now, err := readUrHarnessSettings(ctx, cli, network)
	if err != nil {
		return err
	}
	if !asks {
		for _, line := range now.lines() {
			cli.printf("%s\n", line)
		}
		return nil
	}
	change, err := newUrHarnessSettingsChange(options, now)
	if err != nil {
		return err
	}
	if len(change.lines) == 0 {
		cli.printf("Nothing changes: it is set so already.\n")
		return nil
	}
	if (change.parallel != nil || change.deadline != nil) && now.defaults.VaultId == (sidecar.Id{}) {
		return sidecar.ErrHarnessConfigNoVault
	}
	for _, line := range change.lines {
		cli.printf("%s\n", line)
	}
	confirmed, err := confirmOnTty(cli, "Save this for new runs?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("Nothing changed.\n")
		return nil
	}
	return change.save(ctx, cli, network, now)
}

// Saves each group by itself, as the apps do. One that isn't kept says which were.
func (self *urHarnessSettingsChange) save(ctx context.Context, cli *urCli, network string, now *urHarnessSettings) error {
	saved := []string{}
	failed := func(what string, err error) error {
		if len(saved) == 0 {
			return err
		}
		return fmt.Errorf("saved: %s. Not saved: %s: %w", strings.Join(saved, ", "), what, err)
	}
	if self.parallel != nil {
		params := &sidecar.HarnessInstructionsSetParams{Network: network, VaultId: now.defaults.VaultId, BeforeParallel: now.defaults.Parallel, Parallel: self.parallel}
		if err := cli.callDaemon(ctx, sidecar.HarnessDaemonMethodInstructionsSet, params, true, nil); err != nil {
			return failed("sessions", err)
		}
		saved = append(saved, "sessions")
	}
	if self.deadline != nil {
		params := &sidecar.HarnessInstructionsSetParams{Network: network, VaultId: now.defaults.VaultId, BeforeDeadline: now.defaults.Deadline, Deadline: self.deadline}
		if err := cli.callDaemon(ctx, sidecar.HarnessDaemonMethodInstructionsSet, params, true, nil); err != nil {
			return failed("deadlines", err)
		}
		saved = append(saved, "deadlines")
	}
	if self.setsDigest {
		// the method takes no earlier value, so it is read once more right before
		digest, err := readUrHarnessDigest(ctx, cli, network)
		if err != nil {
			return failed("the weekly digest", err)
		}
		if urHarnessDigestText(digest) != urHarnessDigestText(now.digest) {
			return failed("the weekly digest", fmt.Errorf("it was changed on another device and is %s now", urHarnessDigestText(digest)))
		}
		if err := cli.callDaemon(ctx, sidecar.ThreadDaemonWeekly, &sidecar.ThreadDaemonParams{Network: network, Weekly: self.digest}, true, nil); err != nil {
			return failed("the weekly digest", err)
		}
	}
	cli.printf("Change saved.\n")
	return nil
}
