// ur redact and ur redactions (DESIGN-COMPUTE §37.7, §37.12; D-SCRUB-3, D-SCRUB-9, D-SCRUB-10, Q-SCRUB-9,
// Q-SCRUB-12, Q-SCRUB-16):
//
//	ur redact [<string>] [--network=<net>]
//	ur redactions [--network=<net>]
//	ur redactions (redact | keep) <entry>... [--network=<net>]
//	ur redactions drop <ask> [--network=<net>]
//	ur redactions rotate [--network=<net>]
//	ur redactions stores <entry>... [--network=<net>]
//
// ur redact with no argument reads the string from /dev/tty with echo off, so it never reaches the shell's history
// file; with one, it warns that the shell may keep it. It shows what the list will do, asks once, then the string joins
// the person's redaction list as redact. The preview counts only locally readable history and names earlier
// disclosures. It does not promise a purge. The list keeps the keyed hash, length and fingerprint.
//
// ur redactions lists the open questions, each run's card ("2 new secrets in run …: redact them from history?") with
// its values masked, then every entry and its decision; redact and keep answer for entries named by 8 or more
// characters of their ids, and drop closes a question keeping its values as written. Each change is asked on the
// terminal. After a redaction, and with stores for one made before, each file an attached harness keeps itself that
// holds the value is named and asked about (cmd_redact_stores.go). rotate starts a new key for what is decided next,
// after a suspected leak of the one in use (§37.6's epochs row).
//
// Only the person redacts: the daemon refuses every one of these from a process with a harness among its ancestors,
// and no agent tool, MCP tool or classifier reaches them.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const urRedactUsage = "  ur redact [<string>] [--network=<net>]"

const urRedactionsUsage = "  ur redactions [--json] [--network=<net>]\n" +
	"  ur redactions (redact | keep) <entry>... [--network=<net>]\n" +
	"  ur redactions drop <ask> [--network=<net>]\n" +
	"  ur redactions rotate [--network=<net>]\n" +
	"  ur redactions stores <entry>... [--network=<net>]"

// Register both terminal actions with their matching local daemon methods.
func init() {
	registerUrCommand(&urCommand{
		name:    "redact",
		usage:   urRedactUsage,
		summary: "redact a string from your history from now on: typed with echo off, never kept",
		run:     runUrRedact,
	})
	registerUrCommand(&urCommand{
		name:    "redactions",
		usage:   urRedactionsUsage,
		summary: "show redaction decisions and answer open questions",
		run:     runUrRedactions,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urRedactionsMethods)
}

// What the redaction methods act on: a network target, which reads whether a harness is among a caller's ancestors.
type urRedactionsTarget interface {
	redactionsUnderHarness(ctx context.Context, call *sidecar.DaemonCall) bool
}

// Whether a harness process is among the caller's ancestors, on any network the daemon hosts.
func (self *urDaemonNetwork) redactionsUnderHarness(ctx context.Context, call *sidecar.DaemonCall) bool {
	return self.daemon == nil || urSupportUnderHarness(ctx, self.daemon, call)
}

// The redaction methods over target, where it hosts networks.
func urRedactionsMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	redactions, ok := target.(urRedactionsTarget)
	if !ok {
		return nil
	}
	return sidecar.RedactionsDaemonMethods(redactions.redactionsUnderHarness)
}

// What stands where the caveats would for a string that only this person's devices and local models met (§37.10's token row).
const urRedactionNeverLeft = "It never left your devices in the clear."

// The warning a string in argv gets (§37.12's reads row).
const urRedactArgvWarning = "Your shell may keep this in its history file"

// Reads the string, shows what the list will do, asks once, then has the daemon add it as redact.
func runUrRedact(ctx context.Context, cli *urCli, options docopt.Opts) error {
	text := urOptionString(options, "<string>")
	if text != "" {
		fmt.Fprintf(cli.stderr, "%s.\n", urRedactArgvWarning)
	}
	return urRedact(ctx, cli, urOptionString(options, "--network"), text)
}

// The terminal and console share the same preview and confirmation. An omitted
// value is always read from the controlling terminal with echo disabled.
func urRedact(ctx context.Context, cli *urCli, network string, text string) error {
	var value []byte
	if text != "" {
		value = []byte(text)
	} else {
		read, err := readPassFromTty(cli, "String to redact (not shown): ")
		if err != nil {
			if errors.Is(err, errUrNoTty) {
				return errors.New("ur redact reads the string from a terminal, with echo off, or takes it as an argument")
			}
			return err
		}
		value = read
	}
	defer clear(value)
	if len(value) == 1 && value[0] == 0x1b {
		return nil
	}
	preview := &sidecar.RedactionPreview{}
	if err := cli.callDaemon(ctx, sidecar.RedactionsDaemonMethodPreview, &sidecar.RedactionsValueParams{Network: network, Value: value}, false, preview); err != nil {
		return err
	}
	found := 0 < preview.PlaceCount || 0 < preview.MemoryCount
	if preview.PlacesCounted || found {
		cli.printf("%s\n", preview.Found())
	}
	for _, place := range preview.Places {
		cli.printf("  %s  %s  %s\n", place.EntryId, place.Kind, time.UnixMilli(place.AtMs).UTC().Format(time.RFC3339))
	}
	left := map[sidecar.Id]bool{}
	for _, export := range preview.Exports {
		left[export.DisclosureId] = true
		cli.printf("%s\n", urRedactionExport(export))
	}
	for _, repo := range preview.FileRepositories {
		cli.printf("Also in a file's name in %s. The name will stay the same.\n", repo)
	}
	sent := map[string]bool{}
	for _, caveat := range preview.Caveats {
		line := urRedactionCaveat(caveat)
		sent[line] = true
		cli.printf("%s\n", line)
	}
	if preview.NeverLeft {
		cli.printf("%s\n", urRedactionNeverLeft)
	}
	question := fmt.Sprintf("Redact this %d-character string wherever it is met from now on?", preview.Length)
	if found {
		question = "Redact all, and wherever it is met from now on?"
	}
	switch {
	case preview.Listed == sidecar.RedactionStateRedact:
		cli.printf("It is on your redaction list already, as redact. To look for it in connected harnesses' own files, run ur redactions stores with its entry from ur redactions.\n")
		return nil
	case preview.Listed == sidecar.RedactionStateKept:
		question = fmt.Sprintf("You kept this %d-character string. Redact it from now on instead?", preview.Length)
	}
	if preview.Standalone {
		cli.printf("It is short, so it is matched only where it stands alone.\n")
	} else if preview.Sample {
		why := "short"
		if sidecar.DefaultScrubSettings().SamplePlaceCount < preview.PlaceCount {
			why = "in many places"
		}
		cli.printf("It is %s, so it may be part of other text.\n", why)
	}
	if !preview.PlacesCounted {
		cli.printf("Some earlier history could not be checked.\n")
	}
	cli.printf("Search and exports on this device will mask earlier matches. Original copies may still contain this text.\n")
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing was redacted\n")
		return nil
	}
	decided := &sidecar.RedactionDecided{}
	if err := cli.callDaemon(ctx, sidecar.RedactionsDaemonMethodRedact, &sidecar.RedactionsValueParams{Network: network, Value: value}, true, decided); err != nil {
		return err
	}
	cli.printf("Added to the redaction list on this device.\n%s\n", sidecar.RedactionUnreached)
	for _, repo := range decided.FileRepositories {
		if !slices.Contains(preview.FileRepositories, repo) {
			cli.printf("Also in a file's name in %s. The name has not changed.\n", repo)
		}
	}
	// a copy that left while the person was deciding
	for _, caveat := range decided.Caveats {
		if line := urRedactionCaveat(caveat); !sent[line] {
			cli.printf("%s\n", line)
		}
	}
	for _, export := range decided.Exports {
		if !left[export.DisclosureId] {
			cli.printf("%s\n", urRedactionExport(export))
		}
	}
	if decided.HistoryRewritePending {
		cli.printf("Earlier history has not been rewritten. %s\n", urRedactionRewrites)
	}
	err = urRedactionStores(ctx, cli, network, decided.EntryIds, decided.Stores)
	cli.printf("%s\n", urRedactionCommits)
	return err
}

// What follows an answer that turned a value to redact (DESIGN-COMPUTE §37.9): the rewrite runs behind it.
const urRedactionRewrites = "The devices that hold it rewrite it next, and `ur redactions` says how far they came."

// One earlier copy as its disclosure entry names it. The record holds no file's name.
func urRedactionExport(export sidecar.RedactionExport) string {
	what := "export"
	if export.Act == sidecar.RecordDisclosureActPacket || export.Act == sidecar.RecordDisclosureActOpening {
		what = "disclosure packet"
		if export.Recipient != "" {
			what += " for " + sidecar.HarnessSanitizeLine(export.Recipient)
		}
	}
	return fmt.Sprintf("The %s recorded on %s (%s) may still contain this text.", what, time.UnixMilli(export.AtMs).UTC().Format(time.RFC3339), export.DisclosureId)
}

// Lists the list, or answers for entries or a question after asking on the terminal.
func runUrRedactions(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	switch {
	case urOptionBool(options, "stores"):
		// asks until every file is read
		return urRedactionStores(ctx, cli, network, urOptionStrings(options, "<entry>"), &sidecar.RedactionStoresView{})
	case urOptionBool(options, "drop"):
		ask := urOptionString(options, "<ask>")
		confirmed, err := confirmOnTty(cli, fmt.Sprintf("Drop the question %s, keeping its values as written, kept by you?", ask))
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing was changed\n")
			return nil
		}
		decided := &sidecar.RedactionDecided{}
		if err := cli.callDaemon(ctx, sidecar.RedactionsDaemonMethodDrop, &sidecar.RedactionsDropParams{Network: network, Ask: ask}, true, decided); err != nil {
			return err
		}
		cli.printf("dropped: %d kept as written\n", len(decided.EntryIds))
		return nil
	case urOptionBool(options, "rotate"):
		return urRedactionRotate(ctx, cli, network)
	case urOptionBool(options, "redact"), urOptionBool(options, "keep"):
		answer, verb := sidecar.RedactionAnswerKeep, "Keep"
		if urOptionBool(options, "redact") {
			answer, verb = sidecar.RedactionAnswerRedact, "Redact"
		}
		params := &sidecar.RedactionsDecideParams{Network: network}
		for _, entry := range urOptionStrings(options, "<entry>") {
			params.Decisions = append(params.Decisions, &sidecar.RedactionDecision{EntryId: entry, Answer: answer})
		}
		confirmed, err := confirmOnTty(cli, fmt.Sprintf("%s %d value(s)?", verb, len(params.Decisions)))
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing was changed\n")
			return nil
		}
		decided := &sidecar.RedactionDecided{}
		if err := cli.callDaemon(ctx, sidecar.RedactionsDaemonMethodDecide, params, true, decided); err != nil {
			return err
		}
		cli.printf("%d decided", len(decided.EntryIds))
		if 0 < len(decided.ClosedAskIds) {
			cli.printf(", closing %s", strings.Join(decided.ClosedAskIds, ", "))
		}
		cli.printf("\n")
		// Several values may have gone to one destination.
		sent := map[string]bool{}
		for _, caveat := range decided.Caveats {
			if line := urRedactionCaveat(caveat); !sent[line] {
				sent[line] = true
				cli.printf("%s\n", line)
			}
		}
		if decided.HistoryRewritePending {
			cli.printf("Redacted from now on. Earlier history has not been rewritten. %s\n%s\n", urRedactionRewrites, sidecar.RedactionUnreached)
		}
		err = urRedactionStores(ctx, cli, network, decided.EntryIds, decided.Stores)
		if answer == sidecar.RedactionAnswerRedact {
			cli.printf("%s\n", urRedactionCommits)
		}
		return err
	}
	view := &sidecar.RedactionListView{}
	if err := cli.callDaemon(ctx, sidecar.RedactionsDaemonMethodList, &sidecar.RedactionsListParams{Network: network}, false, view); err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		encoded, err := json.MarshalIndent(view, "", "  ")
		if err != nil {
			return err
		}
		cli.printf("%s\n", sidecar.HarnessJsonTerminalSafe(encoded))
		return nil
	}
	printUrRedactions(cli, view)
	return nil
}

// Starts a new epoch of the person's redaction key after asking on the terminal: what they do once they suspect that the
// one in use leaked. The entries made so far stay under the key they were made with, since no value is kept to make them
// again (§37.6), so whoever holds the old key can still test guesses at those.
func urRedactionRotate(ctx context.Context, cli *urCli, network string) error {
	confirmed, err := confirmOnTty(cli, "Start a new redaction key? Everything decided so far stays as it is, under the old key.")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing was changed\n")
		return nil
	}
	if err := cli.callDaemon(ctx, sidecar.RedactionsDaemonMethodRotate, &sidecar.RedactionsListParams{Network: network}, true, &struct{}{}); err != nil {
		return err
	}
	cli.printf("A new redaction key is in use for what you decide from now on. Your other devices take it as they connect.\n%s\n", urRedactionOldKey)
	return nil
}

// What a new key does not undo.
const urRedactionOldKey = "The old key still matches what was decided before. If it leaked, someone holding it could test guesses at those values: change any token among them."

// The list as the person reads it: open questions first, each a run's card, then every entry.
func printUrRedactions(cli *urCli, view *sidecar.RedactionListView) {
	entries := map[string]*sidecar.RedactionEntry{}
	for _, entry := range view.Entries {
		entries[entry.Id] = entry
	}
	open := 0
	for _, ask := range view.Asks {
		if !ask.Open() {
			continue
		}
		open += 1
		runName := ""
		if ask.RunId != nil {
			runName = view.RunName(*ask.RunId)
		}
		cli.printf("question %s: %s\n", ask.Id, ask.CardTitle(runName))
		for _, id := range ask.EntryIds {
			if entry := entries[id]; entry != nil && entry.State == sidecar.RedactionStateAsked {
				cli.printf("  %s\n", urRedactionLine(view, entry))
			}
		}
	}
	if open == 0 {
		cli.printf("no open questions\n")
	}
	if view.HistoryRewritePending && !slices.ContainsFunc(view.Entries, func(entry *sidecar.RedactionEntry) bool { return view.Progress[entry.Id] != nil }) {
		// once some device has said how far a value came, its own line says it
		cli.printf("Earlier history has not been rewritten.\n")
	}
	if view.RescanPending {
		cli.printf("Checking older history on this device for new matches.\n")
	}
	if view.TeamDeliveryPending {
		cli.printf("Team notices are pending: %d entries of the Team's record hold a value you redacted, and not everyone who is to know has been told.\n", view.TeamNoticeCount)
	} else if 0 < view.TeamNoticeCount {
		cli.printf("The Team was told of %d entries of its record that hold a value you redacted: its Owners and Admins, who can erase them, and their authors.\n", view.TeamNoticeCount)
	}
	for _, flag := range view.TeamFlags {
		cli.printf("%s\n", flag.Text())
	}
	if 0 < view.TeamFlagMoreCount {
		cli.printf("%d more follow once these are erased.\n", view.TeamFlagMoreCount)
	}
	cli.printf("%d entries (rules version %d)", len(view.Entries), view.RulesVersion)
	if view.DeviceOnly {
		cli.printf(", kept on this device alone")
	}
	cli.printf(":\n")
	for _, entry := range view.Entries {
		cli.printf("  %s\n", urRedactionLine(view, entry))
	}
	for _, store := range view.Stores {
		cli.printf("%s\n", urRedactionStoreLine(store))
	}
}

// One entry as the person reads it: its id's first 12 characters, kind, state, surroundings masked, a vendor token's
// last characters, where it went as written and the other runs it was met in. Never the value.
func urRedactionLine(view *sidecar.RedactionListView, entry *sidecar.RedactionEntry) string {
	id := entry.Id
	if 12 < len(id) {
		id = id[:12]
	}
	state := string(entry.State)
	if entry.State == sidecar.RedactionStateKept {
		state = "kept by you"
	}
	line := fmt.Sprintf("%s  %s (%s)  %s", id, entry.Rule, entry.Class, state)
	if entry.State == sidecar.RedactionStateAsked && entry.RedactRecommended() {
		line += ", Redact recommended"
	}
	if entry.DecidedHow != "" {
		line += fmt.Sprintf(" by %s, %s", entry.DecidedHow, time.UnixMilli(entry.DecidedMs).UTC().Format(time.RFC3339))
	}
	if entry.Surroundings != "" {
		line += fmt.Sprintf("  %q", entry.Surroundings)
	}
	if entry.LastCharacters != "" {
		line += "  ends " + entry.LastCharacters
	}
	if progress := view.Progress[entry.Id]; progress != nil {
		line += "  " + sidecar.HarnessSanitizeLine(progress.Text()) + "."
		if reasoning := progress.ReasoningText(); reasoning != "" {
			line += " " + reasoning
		}
	}
	// Several runs may have sent it to one destination in one second.
	sent := map[string]bool{}
	for _, caveat := range entry.Caveats() {
		if where := urRedactionCaveat(caveat); !sent[where] {
			sent[where] = true
			line += "  " + where
		}
	}
	if 0 < len(entry.SeenAgainRunIds) {
		names := []string{}
		for _, runId := range entry.SeenAgainRunIds {
			names = append(names, view.RunName(runId))
		}
		line += "  seen again in run " + strings.Join(names, ", ")
	}
	return line
}

// Quotes destination names before printing them on a terminal. A push takes the stronger advice: this device cannot tell a
// public remote from a private one without asking it, and what a public one holds is found in seconds.
func urRedactionCaveat(caveat sidecar.RedactionCaveat) string {
	sent := caveat.Sent
	verb, rotate := "Sent to", "Rotate it."
	if caveat.Possible {
		verb = "May have been sent to"
	}
	label := ""
	if sent.Kind == sidecar.RedactionSentToModel && sent.Label == "none" {
		label = " (no TEE)"
	}
	where := fmt.Sprintf("%s %q %q%s", verb, sent.Provider, sent.Model, label)
	switch sent.Kind {
	case sidecar.RedactionSentToPush:
		where, rotate = fmt.Sprintf("Pushed to %q", sent.Provider), "Rotate it now."
	case sidecar.RedactionSentToHarness:
		company := ""
		if sent.Provider != "" {
			company = fmt.Sprintf("%q, ", sent.Provider)
		}
		where = fmt.Sprintf("Read by %q's model (%sno TEE)", sent.Model, company)
	case sidecar.RedactionSentToSync:
		where = fmt.Sprintf("Synced by %q to your %q account", sent.Model, sent.Provider)
		if caveat.Possible {
			where = fmt.Sprintf("May have been synced by %q to your %q account", sent.Model, sent.Provider)
		}
	case sidecar.RedactionSentToFeedback:
		where = fmt.Sprintf("%s %q with %q's feedback command", verb, sent.Provider, sent.Model)
	}
	line := fmt.Sprintf("%s on %s. %s", where, time.UnixMilli(sent.AtMs).UTC().Format(time.RFC3339), caveat.Notice)
	if caveat.Rotate {
		line += " " + rotate
	}
	return line
}
