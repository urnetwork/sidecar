//go:build !ios_extension

package sidecar

import (
	"encoding/json"
	"fmt"
	"strings"
)

// What a pull request's card reads of its proposal (programPullProposal).
type programPullCard struct {
	ImportName     string   `json:"import_name"`
	Repository     string   `json:"repository"`
	Target         string   `json:"target"`
	Branch         string   `json:"branch"`
	NewHead        string   `json:"new_head"`
	Pull           string   `json:"pull"`
	Commits        []string `json:"commits"`
	CommitMessages []string `json:"commit_messages"`
	Files          []string `json:"files"`
	Title          string   `json:"title"`
	Body           string   `json:"body"`
	Difference     string   `json:"difference"`
}

// How a proposal's canonical JSON begins, which a template's summary holds after the line of its tap.
const programPullCardBegins = `{"action":"`

// A service_write's summary for a person where it is a pull request's proposal: its line, then its description whole,
// its branch, its commits and the files they change (DESIGN-COMPUTE §43.12), then what a parked install changes that its
// preview didn't list (§41.29). Nil for any other summary, which is shown as it came. Whoever filed the request wrote it, so it stays under the card's untrusted heading, each line after a bar
// that no text in it can leave.
func programPullCardLines(summary string) []string {
	card := &programPullCard{}
	lead, _, found := strings.Cut(summary, programPullCardBegins)
	if !found {
		lead = ""
	}
	if json.Unmarshal([]byte(summary[len(lead):]), card) != nil || card.Title == "" || card.Repository == "" || card.Target == "" || card.Branch == "" ||
		len(card.Commits) == 0 || len(card.Files) == 0 || card.NewHead != card.Commits[len(card.Commits)-1] {
		return nil
	}
	verb, name := "Open", ""
	if card.Pull != "" {
		verb = "Update"
	}
	if card.ImportName != "" {
		name = card.ImportName + ", "
	}
	lines := []string{ApprovalPrintable(fmt.Sprintf("%s pull request: %s%s in %s", verb, name, card.Title, card.Repository))}
	if lead = ApprovalPrintable(lead); lead != "" {
		lines[0] = lead
	}
	add := func(indent string, text string) {
		for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
			lines = append(lines, "  | "+indent+ApprovalPrintable(line))
		}
	}
	add("", card.Body)
	add("", "")
	add("", fmt.Sprintf("from %s into %s", card.Branch, card.Target))
	add("", programPullCardCount(len(card.Commits), "commit"))
	for i, commit := range card.Commits {
		add("  ", commit)
		if i < len(card.CommitMessages) {
			add("    ", card.CommitMessages[i])
		}
	}
	add("", programPullCardCount(len(card.Files), "file"))
	for _, file := range card.Files {
		add("  ", file)
	}
	if card.Difference != "" {
		add("", "what the preview didn't list:")
		add("  ", card.Difference)
	}
	return lines
}

// A heading that counts, its noun in the plural past one.
func programPullCardCount(count int, noun string) string {
	if count == 1 {
		return "1 " + noun + ":"
	}
	return fmt.Sprintf("%d %ss:", count, noun)
}
