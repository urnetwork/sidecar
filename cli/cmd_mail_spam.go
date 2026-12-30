// The person's spam model and the switches of their spam reports from a terminal (§15.9), over mail.spam and
// mail.report_settings, which the daemon takes from the person alone. A report itself is a tap in an app: no command
// makes one.
//
//	ur mail spam [--json] [--network=<net>]
//	    which model reads new mail for spam, the models that can be chosen, and whom a report can tell
//	ur mail spam model <model> [--network=<net>]
//	    chooses it: off for the filter alone, device for this device's own model, or a name from the list. A model off
//	    this device is confirmed on /dev/tty, with who reads what it gets
//	ur mail spam report (on | off) [--provider] [--network=<net>]
//	    whether a report tells URnetwork of spam that was sent through it, or with --provider the sender's provider of
//	    the rest. Turning either on says what is sent and is confirmed on /dev/tty

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

var errUrMailSpamAnswer = errors.New("the daemon did not answer: ur mail spam shows what is chosen")

// What sidecar.MailSpamReportNotice leaves to say of a report to the sender's provider.
const urMailSpamProviderWords = " You approve each of those reports before it goes."

// When any of them goes, once a switch is on.
const urMailSpamReportWhen = "a message is reported when you report it in an app, never by itself"

// Why the chosen model doesn't answer on this device, or why one wasn't chosen (sidecar.MailSpamResult).
var urMailSpamNotHereWords = map[string]string{
	sidecar.MailSpamNoModel:       "this device can't run a model, so your devices that can do it",
	sidecar.MailSpamModelNotReady: "this device's model isn't downloaded: ur models pull gets it",
	sidecar.MailSpamModelUnread:   "the models of this device could not be read",
	sidecar.MailSpamDisclosure:    "you haven't accepted who can read what it gets: ur disclosures shows it",
	sidecar.MailSpamNoBalance:     "the balance or the limit it is paid from is used up",
	sidecar.MailSpamNotAllowed:    "your settings or your network's don't allow it: ur models shows them",
	sidecar.MailSpamNotReached:    "it could not be reached, and is asked again",
	sidecar.MailSpamDayLimit:      "it read as many messages today as it may, and goes on tomorrow",
}

func urMailSpamWhy(id string) string {
	if words := urMailSpamNotHereWords[id]; words != "" {
		return words
	}
	return sidecar.HarnessSanitizeLine(id)
}

func callUrMailSpam(ctx context.Context, cli *urCli, request *sidecar.MailSpamRequest) (*sidecar.MailSpamResult, error) {
	result := &sidecar.MailSpamResult{}
	if err := cli.callDaemon(ctx, urMethodMailSpam, request, true, result); err != nil {
		return nil, err
	}
	return result, nil
}

// What ur mail spam --json prints: the model's page and the switches of reports.
type urMailSpamJson struct {
	*sidecar.MailSpamResult
	Reports *sidecar.MailSpamReportPreference `json:"reports,omitempty"`
}

// The switches as they stand.
func callUrMailSpamReports(ctx context.Context, cli *urCli, network string) (*sidecar.MailSpamReportPreference, error) {
	reports := &sidecar.MailSpamReportPreference{}
	if err := cli.callDaemon(ctx, urMethodMailReportSettings, &urMailNetworkParams{Network: network}, true, reports); err != nil {
		return nil, err
	}
	return reports, nil
}

// Who reads what a model of this entry gets, for a line beside its name. A protected model is read by nobody else only
// where the device's check covers all the code that reads the mail.
func urMailSpamReader(entry *sidecar.InferModelsEntry) string {
	switch {
	case entry.Kind == sidecar.InferCatalogKindTee && entry.Tier == sidecar.ModelTierEnterprise:
		return "sealed: nobody else can read it"
	case entry.Kind == sidecar.InferCatalogKindKey:
		return "your own key: " + entry.Provider + " can read it"
	}
	return entry.Provider + " can read it"
}

func runUrMailSpam(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	switch {
	case urOptionBool(options, "model"):
		return chooseUrMailSpam(ctx, cli, network, urOptionString(options, "<model>"))
	case urOptionBool(options, "report"):
		return reportUrMailSpam(ctx, cli, network, urOptionBool(options, "on"), urOptionBool(options, "--provider"))
	}
	result, err := callUrMailSpam(ctx, cli, &sidecar.MailSpamRequest{Network: network, Action: "status"})
	if err != nil {
		return err
	}
	reports, err := callUrMailSpamReports(ctx, cli, network)
	// a device that reads its mail through another has no switches: they are kept there
	paired := err != nil && strings.Contains(err.Error(), sidecar.ErrMailSpamReportPaired.Error())
	if err != nil && !paired {
		return err
	}
	if urOptionBool(options, "--json") {
		return printUrMailJson(cli, &urMailSpamJson{MailSpamResult: result, Reports: reports})
	}
	switch result.Model {
	case "":
		cli.printf("spam model: off, the filter alone\n")
	case sidecar.MailSpamModelDevice:
		cli.printf("spam model: this device's own\n")
	default:
		cli.printf("spam model: %s\n", sidecar.HarnessSanitizeLine(result.Model))
	}
	if result.NotHere != "" {
		cli.printf("  %s\n", urMailSpamWhy(result.NotHere))
	}
	cli.printf("can be chosen with ur mail spam model:\n  off\n")
	switch {
	case result.DeviceModel != nil:
		cli.printf("  device  %s, nothing leaves this device\n", sidecar.HarnessSanitizeLine(result.DeviceModel.Alias))
	default:
		cli.printf("  device  %s\n", urMailSpamWhy(result.DeviceNotHere))
	}
	for _, entry := range result.Models {
		line := fmt.Sprintf("  %s  %s", entry.Alias, urMailSpamReader(entry))
		if entry.Unavailable != "" {
			line += "  (" + entry.Unavailable + ")"
		}
		cli.printf("%s\n", sidecar.HarnessSanitizeLine(line))
	}
	onOff := func(on bool) string {
		if on {
			return "on"
		}
		return "off"
	}
	if paired {
		cli.printf("reports: set on the device that receives your mail\n")
		return nil
	}
	toNetwork := onOff(reports.ToNetwork)
	if reports.ToNetwork && !reports.NoticeSeen {
		toNetwork = "on, waits for you to read what a report sends: ur mail spam report on"
	}
	cli.printf("reports to URnetwork: %s\nreports to a sender's provider: %s\n", toNetwork, onOff(reports.ToProvider))
	if reports.ToNetwork || reports.ToProvider {
		cli.printf("  %s\n", urMailSpamReportWhen)
	}
	return nil
}

func chooseUrMailSpam(ctx context.Context, cli *urCli, network string, model string) error {
	if strings.EqualFold(model, "off") {
		model = ""
	}
	if model != "" && model != sidecar.MailSpamModelDevice {
		result, err := callUrMailSpam(ctx, cli, &sidecar.MailSpamRequest{Network: network, Action: "status"})
		if err != nil {
			return err
		}
		reader := ""
		for _, entry := range result.Models {
			if entry.Alias == model {
				reader = urMailSpamReader(entry)
			}
		}
		if reader == "" {
			return fmt.Errorf("%s is no model that can read mail for spam: ur mail spam lists them", sidecar.HarnessSanitizeLine(model))
		}
		confirmed, err := confirmOnTty(cli, sidecar.HarnessSanitizeLine(fmt.Sprintf("%s reads the sender, the subject and the start of new mail (%s). It is paid from your compute balance or your key. Choose it?", model, reader)))
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing changed\n")
			return nil
		}
	}
	result, err := callUrMailSpam(ctx, cli, &sidecar.MailSpamRequest{Network: network, Action: "choose", Model: &model})
	switch {
	case err != nil:
		return err
	case result.Refused != "":
		return errors.New("not chosen: " + urMailSpamWhy(result.Refused))
	case model == "" && result.Model != "" || model != "" && result.Model == "":
		return errUrMailSpamAnswer
	case model == "":
		cli.printf("spam model: off, on all of your devices\n")
		return nil
	}
	cli.printf("spam model: %s, for new mail on all of your devices\n", sidecar.HarnessSanitizeLine(result.Model))
	if result.NotHere != "" {
		cli.printf("  %s\n", urMailSpamWhy(result.NotHere))
	}
	return nil
}

func reportUrMailSpam(ctx context.Context, cli *urCli, network string, on bool, provider bool) error {
	params := &urMailReportSettingsParams{Network: network}
	words, name := sidecar.MailSpamReportNotice, "reports to URnetwork"
	if provider {
		words, name = words+urMailSpamProviderWords, "reports to a sender's provider"
		params.ToProvider = &on
	} else {
		params.ToNetwork = &on
	}
	if on {
		confirmed, err := confirmOnTty(cli, words+" Turn it on?")
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing changed\n")
			return nil
		}
		// they stood above the question
		params.NoticeSeen = true
	}
	if err := cli.callDaemon(ctx, urMethodMailReportSettingsSet, params, true, &urMailDoneReply{}); err != nil {
		return err
	}
	reports, err := callUrMailSpamReports(ctx, cli, network)
	if err != nil {
		return err
	}
	stands := reports.ToNetwork
	if provider {
		stands = reports.ToProvider
	}
	if stands != on {
		return errUrMailSpamAnswer
	}
	state := "off"
	if on {
		state = "on"
	}
	cli.printf("%s: %s, on all of your devices\n", name, state)
	if on {
		cli.printf("  %s\n", urMailSpamReportWhen)
	}
	return nil
}
