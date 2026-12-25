// What else is left behind beside the open threads and the folders with unsaved work: a message that a run would send and
// that waits for the person's yes. "Nothing left behind" is said only where all three were read and none is there (owner
// decision 1273; DESIGN-UI.md T1).

package cli

import (
	"context"
	"fmt"
)

// The kind of the request that such a message waits as.
const urHeldMessageKind = "delivery_review"

// How many messages of runs wait for the person's yes. The zero value isn't none: they weren't read.
type urHeldCount struct {
	read  bool
	count int
	// It isn't an agent's to read, so nothing is said of it.
	refused bool
}

func urHeldMessages(ctx context.Context, cli *urCli) urHeldCount {
	items, err := urPendingRequests(ctx, cli)
	if err != nil {
		return urHeldCount{refused: isUrPersonOnly(err)}
	}
	held := urHeldCount{read: true}
	for _, item := range items {
		if item != nil && item.Kind == urHeldMessageKind {
			held.count += 1
		}
	}
	return held
}

// Whether it is known that none waits.
func (self urHeldCount) none() bool {
	return self.read && self.count == 0
}

// In a sentence with what to run, "" for none.
func (self urHeldCount) line() string {
	switch {
	case self.none() || self.refused:
		return ""
	case !self.read:
		return "Couldn't check for messages that wait for your yes. ur approve tries again"
	case self.count == 1:
		return "1 message that a run would send waits for your yes. ur approve shows it"
	}
	return fmt.Sprintf("%d messages that runs would send wait for your yes. ur approve shows them", self.count)
}

// What is kept on this computer or waits for the person, beside the open threads.
type urLeftHere struct {
	kept urKeptCount
	held urHeldCount
}

func urLeftHereOf(ctx context.Context, cli *urCli, network string) urLeftHere {
	return urLeftHere{kept: urKeptCounts(ctx, cli, []string{network})[0], held: urHeldMessages(ctx, cli)}
}

// Whether it is known that there is none of it.
func (self urLeftHere) none() bool {
	return self.kept.none() && self.held.none()
}

func (self urLeftHere) lines() []string {
	lines := []string{}
	for _, line := range []string{self.kept.line(), self.held.line()} {
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}
