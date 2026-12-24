package main

// ur settings (owner decision 1135): what a device that was removed left open in the person's settings. A version it
// wrote last isn't used, but a limit it set holds until the person answers. `ur settings` lists the devices and each
// setting with the value that counts until then (settings.review). `ur settings confirm` shows those values on /dev/tty,
// takes a yes there, and writes them as the person's own (settings.confirm). Another value is set where it always is:
// ur models set, ur approvals mode. The daemon refuses the answer to a caller under a harness process, and without a
// terminal nothing is asked and nothing changes.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const urSettingsUsage = "  ur settings [--json] [--network=<net>]\n" +
	"  ur settings confirm [<name>...] [--network=<net>]"

func init() {
	registerUrCommand(&urCommand{
		name:    "settings",
		usage:   urSettingsUsage,
		summary: "show or confirm the settings a removed device left open",
		run:     runUrSettings,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urSettingsMethods)
}

// The read and the Confirm method over the target that hosts the selected network.
func urSettingsMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	if _, ok := target.(*urDaemonNetwork); !ok {
		return nil
	}
	return sidecar.DaemonMemberSettingsMethods()
}

func runUrSettings(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	review := &sidecar.MemberSettingsReview{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodSettingsReview, &sidecar.DaemonSettingsReviewParams{Network: network}, false, review); err != nil {
		return err
	}
	if urOptionBool(options, "confirm") {
		return runUrSettingsConfirm(ctx, cli, network, review, urOptionStrings(options, "<name>"))
	}
	if urOptionBool(options, "--json") {
		return json.NewEncoder(cli.stdout).Encode(review)
	}
	for _, line := range urSettingsLines(review) {
		cli.printf("%s\n", line)
	}
	return nil
}

// The review in the person's words.
func urSettingsLines(review *sidecar.MemberSettingsReview) []string {
	lines := []string{}
	for _, device := range review.PassedOver {
		if device != nil {
			lines = append(lines, fmt.Sprintf("Settings from %s aren't used since it was removed. It changed them last on %s.",
				device.SidecarId, urSettingsDay(device.TimeMillis)))
		}
	}
	if len(review.NotUsed) != 0 {
		lines = append(lines, "These choices of it aren't used any more. Set them again where you want them:")
		for _, choice := range review.NotUsed {
			if choice != nil {
				lines = append(lines, "  "+sidecar.HarnessSanitizeLine(choice.Name)+"  "+urSettingsValue(choice.Value))
			}
		}
	}
	if len(review.Unconfirmed) == 0 {
		return append(lines, "No setting waits for you.")
	}
	lines = append(lines, "These count until you confirm them with ur settings confirm, or set another value:")
	lines = append(lines, sidecar.MemberSettingsLines(review.Unconfirmed, urSettingsDevice(review))...)
	asked := []string{}
	for _, entry := range review.Unconfirmed {
		if entry != nil && entry.Ask {
			asked = append(asked, sidecar.HarnessSanitizeLine(entry.Name))
		}
	}
	switch {
	case len(asked) == 0:
	case slices.Equal(asked, []string{urSettingsEgress}):
		lines = append(lines, "No text leaves for a model until you confirm "+urSettingsEgress+". Models on this device go on.")
	default:
		lines = append(lines, "No model is used until you confirm "+strings.Join(asked, ", ")+".")
	}
	return lines
}

// How model calls leave this device: the one setting a model on it doesn't wait for.
const urSettingsEgress = "models.egress"

// The device a line names where the setting itself has none: the newest whose settings aren't used.
func urSettingsDevice(review *sidecar.MemberSettingsReview) *sidecar.Id {
	for _, device := range review.PassedOver {
		if device != nil {
			return &device.SidecarId
		}
	}
	return nil
}

// A value on one line, none being the default.
func urSettingsValue(value json.RawMessage) string {
	compact := &bytes.Buffer{}
	if len(value) == 0 || json.Compact(compact, value) != nil {
		return "the default"
	}
	return sidecar.HarnessSanitizeLine(compact.String())
}

func urSettingsDay(timeMillis int64) string {
	if timeMillis <= 0 {
		return "an unknown day"
	}
	return time.UnixMilli(timeMillis).UTC().Format(time.DateOnly)
}

// The named settings, or all of them, shown on /dev/tty and written as shown on a yes.
func runUrSettingsConfirm(ctx context.Context, cli *urCli, network string, review *sidecar.MemberSettingsReview, names []string) error {
	answers, asked := []sidecar.MemberSettingAnswer{}, []*sidecar.MemberHarnessConfigUnconfirmed{}
	for _, entry := range review.Unconfirmed {
		if entry == nil || len(names) != 0 && !slices.Contains(names, entry.Name) {
			continue
		}
		answers = append(answers, sidecar.MemberSettingAnswer{Name: entry.Name, Value: entry.Value})
		asked = append(asked, entry)
	}
	for _, name := range names {
		if !slices.ContainsFunc(answers, func(answer sidecar.MemberSettingAnswer) bool { return answer.Name == name }) {
			return fmt.Errorf("%s doesn't wait for you: ur settings lists what does", sidecar.HarnessSanitizeLine(name))
		}
	}
	if len(answers) == 0 {
		cli.printf("No setting waits for you.\n")
		return nil
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	_, err = fmt.Fprintln(tty, strings.Join(sidecar.MemberSettingsLines(asked, urSettingsDevice(review)), "\n"))
	tty.Close()
	if err != nil {
		return err
	}
	confirmed, err := confirmOnTty(cli, "keep these as your own settings?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	written := &sidecar.MemberSettingsReview{}
	params := &sidecar.DaemonSettingsConfirmParams{Network: network, Answers: answers}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodSettingsConfirm, params, true, written); err != nil {
		return err
	}
	for _, line := range urSettingsLines(written) {
		cli.printf("%s\n", line)
	}
	return nil
}

// The person's yes to the settings a run asks about, written as their own before the run hears of it: only those that the
// daemon says wait, each with the value that counts now and that the dialog showed, so that no question can widen one.
// Where that fails the run is told all the same: its call is refused again, and it asks again.
func (self *urHarnessView) confirmSettings(ctx context.Context, dialog *sidecar.HarnessUiRequest, response *sidecar.HarnessUiResponse) {
	if !self.person || dialog == nil || dialog.Purpose != sidecar.HarnessUiPurposeSettings || dialog.Facts == nil ||
		response.Value == nil || *response.Value != sidecar.HarnessSettingsConfirmed {
		return
	}
	review := &sidecar.MemberSettingsReview{}
	err := self.cli.callDaemon(ctx, sidecar.DaemonMethodSettingsReview, &sidecar.DaemonSettingsReviewParams{Network: self.network}, false, review)
	answers := []sidecar.MemberSettingAnswer{}
	for _, shown := range dialog.Facts.Settings {
		if shown != nil && slices.ContainsFunc(review.Unconfirmed, func(entry *sidecar.MemberHarnessConfigUnconfirmed) bool {
			return entry != nil && entry.Name == shown.Name && bytes.Equal(entry.Value, shown.Value)
		}) {
			answers = append(answers, sidecar.MemberSettingAnswer{Name: shown.Name, Value: shown.Value})
		}
	}
	if err == nil && len(answers) != 0 {
		params := &sidecar.DaemonSettingsConfirmParams{Network: self.network, Answers: answers}
		err = self.cli.callDaemon(ctx, sidecar.DaemonMethodSettingsConfirm, params, true, review)
	}
	if err != nil {
		self.notice("Your settings weren't saved: " + err.Error())
	}
}
