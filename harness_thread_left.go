//go:build !ios_extension && !sidecar_http

// The closing lines a run's result ends with (DESIGN-COMPUTE §36.10's result, DESIGN-UI T29): what it left open in one
// line, then each item with its next step. A run that leaves nothing says nothing of it.

package sidecar

import (
	"fmt"
	"strings"
)

// What the line calls one kind of open work, and more than one of it.
type harnessThreadLeftName struct {
	whats []string
	one   string
	more  string
}

// The kinds of open work, in the order the line names them.
var harnessThreadLeftNames = []harnessThreadLeftName{
	{whats: []string{"unmerged"}, one: "branch not merged", more: "branches not merged"},
	{whats: []string{"unpushed"}, one: "branch not pushed", more: "branches not pushed"},
	{whats: []string{"child branch", "workspace"}, one: "agent's branch not merged", more: "agents' branches not merged"},
	{whats: []string{"uncommitted"}, one: "change not committed", more: "changes not committed"},
	{whats: []string{"change"}, one: "jj change not pushed", more: "jj changes not pushed"},
	{whats: []string{"worktree"}, one: "worktree with work", more: "worktrees with work"},
	{whats: []string{"stash"}, one: "stash", more: "stashes"},
	{whats: []string{"pull request"}, one: "pull request open", more: "pull requests open"},
	{whats: []string{"later list"}, one: "later list", more: "later lists"},
	{whats: []string{"parked call"}, one: "action waiting", more: "actions waiting"},
	{whats: []string{"job result"}, one: "result not read", more: "results not read"},
	{whats: []string{"checkpoint"}, one: "checkpoint not delivered", more: "checkpoints not delivered"},
	{whats: []string{"unreadable"}, one: "repository not checked", more: "repositories not checked"},
}

// The lines for what a run left open, none where it left nothing. A problem has its own line, and a question from the
// last message is counted and not repeated: the result just asked it.
func HarnessThreadsLeftOpenLines(views []*HarnessThreadView) []string {
	questions, others := 0, 0
	counts := make([]int, len(harnessThreadLeftNames))
	items := []string{}
	for _, view := range views {
		if view == nil || view.Kind == harnessThreadKindNames[ThreadKindProblem] {
			continue
		}
		if view.Kind == harnessThreadKindNames[ThreadKindQuestion] {
			questions++
			if view.What == harnessThreadWhatNames[ThreadWhatProse] {
				continue
			}
		} else {
			named := false
			for at, name := range harnessThreadLeftNames {
				for _, what := range name.whats {
					if view.What == what {
						counts[at]++
						named = true
					}
				}
			}
			if !named {
				others++
			}
		}
		item := view.Title
		if view.Next != "" {
			item += " · " + view.Next
		}
		if view.Unverified {
			item += " (not verified)"
		}
		if view.Untrusted {
			item += " (untrusted text)"
		}
		items = append(items, item)
	}
	parts := []string{}
	add := func(count int, one string, more string) {
		switch {
		case count == 1:
			parts = append(parts, "1 "+one)
		case 1 < count:
			parts = append(parts, fmt.Sprintf("%d %s", count, more))
		}
	}
	add(questions, "question", "questions")
	for at, name := range harnessThreadLeftNames {
		add(counts[at], name.one, name.more)
	}
	add(others, "other item", "other items")
	if len(parts) == 0 {
		return nil
	}
	return append([]string{"Left open: " + strings.Join(parts, ", ")}, items...)
}
