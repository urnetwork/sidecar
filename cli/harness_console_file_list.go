// Expand file previews only on the person's request. Group the names
// by location without opening or transferring the remaining files.
package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar"
)

// A list preserves the best match's location first. Within a group,
// preserve the rank supplied by the names index.
func urConsoleFileRows(cards []*sidecar.FileCard, filter string) []*sidecar.FileCard {
	var locations []string
	groups := map[string][]*sidecar.FileCard{}
	filter = strings.ToLower(filter)
	for _, card := range cards {
		if card == nil || card.Path == "" || !strings.Contains(strings.ToLower(card.Path+" "+card.Location+" "+card.Why), filter) {
			continue
		}
		if _, ok := groups[card.Location]; !ok {
			locations = append(locations, card.Location)
		}
		groups[card.Location] = append(groups[card.Location], card)
	}
	var rows []*sidecar.FileCard
	for _, location := range locations {
		rows = append(rows, groups[location]...)
	}
	return rows
}

// A short result is already a set of cards. A long result only holds
// names. Verify an explicit selection again before displaying its preview.
func (self *urFileEditor) chooseConsoleCard(ctx context.Context, selection sidecar.FileOpenArgs, result *sidecar.FileCardResult) (*sidecar.FileCard, error) {
	if result == nil || result.More <= 0 {
		return self.chooseCard(ctx, result)
	}
	if len(result.Cards) == 1 {
		// one strong match, which shows its card as the only match does
		fmt.Fprintf(self.tty, "%d more. Use /open with more words to find them.\n", result.More)
		return self.chooseCard(ctx, result)
	}
	for _, gap := range result.Coverage {
		fmt.Fprintln(self.tty, urSearchSafe(gap))
	}
	for i, card := range result.Cards {
		fmt.Fprintf(self.tty, "%d. %s  %s\n", i+1, urSearchSafe(card.Path), urSearchSafe(card.Why))
	}
	response, err := self.ask(ctx, fmt.Sprintf("%d more. Open number, m for more, Esc to the prompt ", result.More))
	if err != nil {
		return nil, err
	}
	switch strings.TrimSpace(response) {
	case "q", "":
		return nil, nil
	case "m":
	default:
		number, err := strconv.Atoi(strings.TrimSpace(response))
		if err != nil || number < 1 || number > len(result.Cards) {
			return nil, errors.New("no file selected")
		}
		return result.Cards[number-1], nil
	}
	selection.NamesOnly = true
	reply, err := self.call(ctx, "files.card", &sidecar.FileEditorCall{FileOpenArgs: selection})
	if err != nil {
		return nil, err
	}
	if reply == nil || reply.Card == nil {
		return nil, errors.New("file list unavailable")
	}
	for _, gap := range reply.Card.Coverage {
		fmt.Fprintln(self.tty, urSearchSafe(gap))
	}
	if reply.Card.More > 0 {
		fmt.Fprintf(self.tty, "%d beyond the list. Use /open with more words to narrow the search.\n", reply.Card.More)
	}
	page := sidecar.DefaultFileFindSettings().ResultCount
	start := 0
	rows := urConsoleFileRows(reply.Card.Cards, "")
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		end := min(start+page, len(rows))
		if len(rows) == 1 {
			fmt.Fprintln(self.tty, "1 match")
		} else {
			fmt.Fprintf(self.tty, "%d matches\n", len(rows))
		}
		for i := start; i < end; i++ {
			card := rows[i]
			if i == start || rows[i-1].Location != card.Location {
				fmt.Fprintln(self.tty, urSearchSafe(card.Location))
			}
			fmt.Fprintf(self.tty, "%d. %s  %s\n", i+1, urSearchSafe(card.Path), urSearchSafe(card.Why))
		}
		line, err := self.ask(ctx, "Number · n next · p previous · /words filter · / clear · Esc prompt ")
		if err != nil {
			return nil, err
		}
		line = strings.TrimSpace(line)
		switch {
		case line == "q" || line == "":
			return nil, nil
		case line == "n":
			if end < len(rows) {
				start = end
			}
		case line == "p":
			start = max(0, start-page)
		case strings.HasPrefix(line, "/"):
			rows = urConsoleFileRows(reply.Card.Cards, strings.TrimSpace(line[1:]))
			start = 0
		default:
			number, err := strconv.Atoi(line)
			if err != nil || number <= start || number > end {
				fmt.Fprintln(self.tty, "Choose a displayed number.")
				continue
			}
			selection.NamesOnly = false
			selection.Query = ""
			selection.Path = rows[number-1].Path
			fresh, err := self.call(ctx, "files.card", &sidecar.FileEditorCall{FileOpenArgs: selection})
			if err != nil {
				return nil, err
			}
			if fresh == nil || fresh.Card == nil || len(fresh.Card.Cards) != 1 || fresh.Card.Cards[0] == nil || fresh.Card.Cards[0].Path != selection.Path {
				return nil, sidecar.ErrFileVersionChanged
			}
			return fresh.Card.Cards[0], nil
		}
	}
}
