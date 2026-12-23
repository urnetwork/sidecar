// The files attached harnesses keep themselves, after a redaction (DESIGN-COMPUTE §37.13; D-SCRUB-8, Q-SCRUB-4;
// DESIGN-UI T39): each one that holds the value is named, and the person is asked about each, every time. One their
// harness still has open is rewritten when its session ends, and `ur redactions` says when that is done.
//
//	ur redactions stores <entry>... [--network=<net>]

package main

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// What a store is, in the words of the sentence it stands in.
var urRedactionStoreWords = map[string]string{
	sidecar.RedactionStoreTranscript:    "session transcript",
	sidecar.RedactionStoreSubagent:      "subagent's transcript",
	sidecar.RedactionStoreSpill:         "saved tool output",
	sidecar.RedactionStoreSnapshot:      "file snapshot",
	sidecar.RedactionStorePaste:         "saved paste",
	sidecar.RedactionStoreDebug:         "log",
	sidecar.RedactionStoreHistory:       "prompt history",
	sidecar.RedactionStoreShellSnapshot: "shell snapshot",
	sidecar.RedactionStoreDatabase:      "database",
	sidecar.RedactionStoreOther:         "session file",
}

// Why a file stays as it is.
var urRedactionStoreReasons = map[string]string{
	sidecar.RedactionStoreReasonVersion:    "it is from a version ur doesn't know",
	sidecar.RedactionStoreReasonFormat:     "ur can't mask it and keep its format",
	sidecar.RedactionStoreReasonDatabase:   "ur can't mask a database",
	sidecar.RedactionStoreReasonLinked:     "it is linked from another place",
	sidecar.RedactionStoreReasonSize:       "it is too large",
	sidecar.RedactionStoreReasonPermission: "ur may not replace it",
	sidecar.RedactionStoreReasonSealed:     "after you answered it came to stand in a model's reasoning, which its provider sealed, so that session may not resume once it is masked",
}

// A store as the person reads it: whose it is, what it is, and where.
func urRedactionStoreName(store *sidecar.RedactionStore) string {
	kind := urRedactionStoreWords[store.Kind]
	if kind == "" {
		kind = "file"
	}
	return fmt.Sprintf("%s's %s %q", store.Name, kind, store.Path)
}

// A count of places in words.
func urRedactionPlaces(count int) string {
	if count == 1 {
		return "1 place"
	}
	return fmt.Sprintf("%d places", count)
}

// One store's line: where the value is, or what became of it.
func urRedactionStoreLine(store *sidecar.RedactionStore) string {
	line := urRedactionStoreName(store)
	switch store.State {
	case sidecar.RedactionStoreRedacted:
		line = fmt.Sprintf("Redacted in %s: %s.", line, urRedactionPlaces(store.Count))
	case sidecar.RedactionStoreWaiting:
		if store.Reason == "" {
			return fmt.Sprintf("Next: %s.", line)
		}
		return fmt.Sprintf("Waiting: %s is in use. It will be rewritten once its session ends.", line)
	case sidecar.RedactionStoreRefused:
		switch store.Reason {
		case sidecar.RedactionStoreReasonGone:
			return fmt.Sprintf("Not changed: %s was moved or removed before it could be rewritten. If it was moved, it still holds it: run %s to look again.",
				line, urRedactionStoresCommand(store.EntryIds))
		case sidecar.RedactionStoreReasonSealed:
			return fmt.Sprintf("Not changed: %s still holds it, and %s. To answer for that, run %s.", line, urRedactionStoreReasons[store.Reason], urRedactionStoresCommand(store.EntryIds))
		}
		return fmt.Sprintf("Not changed: %s still holds it, and %s.", line, urRedactionStoreReasons[store.Reason])
	default:
		line = fmt.Sprintf("Also in %s: %s.", line, urRedactionPlaces(store.Count))
	}
	if 0 < store.Left {
		line += fmt.Sprintf(" %s will keep it, in ids, paths or numbers the harness reads itself.", urRedactionPlaces(store.Left))
	}
	if store.Sealed {
		line += " It stands in a model's reasoning, which its provider sealed, so that session may not resume."
	}
	if store.Kind == sidecar.RedactionStoreSnapshot && store.State == sidecar.RedactionStoreOffered {
		line += " Going back to that snapshot would write the marker into your file."
	}
	return line
}

// Names the harnesses' own files that hold what entryIds redacted, asks about each that can be rewritten, and has the
// daemon rewrite the ones the person says yes to. view is what the redaction's own answer named, nil for none.
func urRedactionStores(ctx context.Context, cli *urCli, network string, entryIds []string, view *sidecar.RedactionStoresView) error {
	if view == nil {
		return nil
	}
	for looks := 0; !view.Checked && (0 < view.Remaining || view.Stores == nil); looks += 1 {
		next := &sidecar.RedactionStoresView{}
		if looks == 0 {
			cli.printf("Looking through the harnesses' own files on this device.\n")
		}
		if err := cli.callDaemon(ctx, sidecar.RedactionsDaemonMethodStores, &sidecar.RedactionsStoresParams{Network: network, EntryIds: entryIds}, false, next); err != nil {
			return err
		}
		if next.Stores == nil {
			next.Stores = []*sidecar.RedactionStore{}
		}
		stuck := 0 < view.Remaining && view.Remaining <= next.Remaining
		if view = next; stuck {
			break
		}
	}
	offered := map[string][]*sidecar.RedactionStore{}
	names := []string{}
	for _, store := range view.Stores {
		cli.printf("%s\n", urRedactionStoreLine(store))
		if store.State != sidecar.RedactionStoreOffered {
			continue
		}
		if offered[store.Name] == nil {
			names = append(names, store.Name)
		}
		offered[store.Name] = append(offered[store.Name], store)
	}
	for _, name := range view.Unsearched {
		cli.printf("%s keeps its own session files, which ur can't search here. They may still hold it.\n", name)
	}
	if !view.Checked {
		cli.printf("Some of the harnesses' files could not be read, so more may hold it.\n")
	}
	accepted := []string{}
	questionCount := sidecar.DefaultScrubStoreSettings().QuestionCount
	for _, name := range names {
		stores := offered[name]
		if questionCount < len(stores) {
			confirmed, err := confirmOnTty(cli, fmt.Sprintf("Redact there too, in all %d of %s's files above?", len(stores), name))
			if err != nil {
				return err
			}
			if confirmed {
				for _, store := range stores {
					accepted = append(accepted, store.Id)
				}
			}
			continue
		}
		for _, store := range stores {
			confirmed, err := confirmOnTty(cli, fmt.Sprintf("Redact there too, in %s?", urRedactionStoreName(store)))
			if err != nil {
				return err
			}
			if confirmed {
				accepted = append(accepted, store.Id)
			}
		}
	}
	if len(names) == 0 {
		return nil
	}
	if len(accepted) == 0 {
		cli.printf("No harness's file was changed.\n")
		return nil
	}
	done := &sidecar.RedactionStoresView{}
	if err := cli.callDaemon(ctx, sidecar.RedactionsDaemonMethodStoresRedact,
		&sidecar.RedactionsStoresRedactParams{Network: network, EntryIds: entryIds, StoreIds: accepted}, true, done); err != nil {
		return err
	}
	for _, store := range done.Stores {
		if slices.Contains(accepted, store.Id) {
			cli.printf("%s\n", urRedactionStoreLine(store))
		} else if store.State == sidecar.RedactionStoreOffered {
			cli.printf("Not changed: %s still holds it.\n", urRedactionStoreName(store))
		}
	}
	cli.printf("Backups of these files may still hold it.\n")
	return nil
}

// The command that looks again, for the entries named.
func urRedactionStoresCommand(entryIds []string) string {
	ids := []string{}
	for _, id := range entryIds {
		ids = append(ids, id[:min(12, len(id))])
	}
	return "ur redactions stores " + strings.Join(ids, " ")
}
