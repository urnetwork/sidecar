// ur threads (§36.11, §36.12, §36.13). A successful preview grants nothing. All answers and
// confirmation come from the controlling terminal, never from argv, stdin or the displayed words.
package cli

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const urThreadsUsage = `  ur threads [--network=<net>]
  ur threads finish (<id> | --all [--repo=<dir>]) [--network=<net>]
  ur threads drop <id> [--not-a-question] [--network=<net>]
  ur threads restore <id> [--network=<net>]
  ur threads (add | remove) <dir> [--network=<net>]
  ur threads folders [--network=<net>]
  ur threads unsaved [--network=<net>]
  ur threads unsaved push <id> [--repo=<dir>] [--network=<net>]
  ur threads unsaved delete <id> [--network=<net>]`

func init() {
	registerUrCommand(&urCommand{name: "threads", usage: urThreadsUsage, summary: "review open questions and work, finish, drop or restore them, and what isn't saved yet", run: runUrThreads})
}

// Keep every untrusted label on a single line. The daemon supplies distinct group ids and counts.
func urThreadText(text string) string {
	return strings.Join(strings.Fields(sidecar.HarnessSanitize(text)), " ")
}

func urThreadsLines(review *sidecar.ThreadReview, left urLeftHere) []string {
	lines := left.lines()
	if left.none() && review.Questions+review.Work+review.Problems == 0 {
		lines = append(lines, "Nothing left behind")
	}
	for _, group := range review.Groups {
		lines = append(lines, fmt.Sprintf("%s (%d)", urThreadText(group.Name), len(group.Rows)))
		for _, row := range group.Rows {
			label, reports := urThreadText(row.Title), ""
			if row.Kind == "problem" {
				label = "Problem: " + label
				if reports = fmt.Sprintf("%d reports", len(row.ProblemRunIds)); len(row.ProblemRunIds) == 1 {
					reports = "1 report"
				}
			}
			if row.Untrusted {
				label = "[untrusted] " + label
			}
			age := row.Age()
			if row.Amber {
				age = "• " + age
			}
			where := strings.TrimSpace(strings.Join([]string{row.Repository, row.Branch, row.Worktree}, " "))
			details := []string{}
			for _, word := range []string{row.Next, where, strings.Join(row.Marks(), " · "), reports, age, row.Source, row.Closed} {
				if text := urThreadText(word); text != "" {
					details = append(details, text)
				}
			}
			lines = append(lines, "  "+sidecar.ToolIdTextOf(row.Id)+"  "+label, "    "+strings.Join(details, " · "))
		}
	}
	return lines
}

// The weekly summary's one line (§36.15): what changed since the last one and is still open, "" for none.
func urThreadsWeeklyLine(review *sidecar.ThreadReview) string {
	if review.Digest == nil {
		return ""
	}
	open := map[string]bool{}
	for _, group := range review.Groups {
		for _, row := range group.Rows {
			open[row.Id] = row.ClosedMillis == 0
		}
	}
	count := func(ids []string) int {
		counted := 0
		for _, id := range ids {
			if open[id] {
				counted += 1
			}
		}
		return counted
	}
	parts := []string{}
	if fresh := count(review.Digest.New); 0 < fresh {
		parts = append(parts, fmt.Sprintf("%d new", fresh))
	}
	if amber := count(review.Digest.Amber); 0 < amber {
		parts = append(parts, fmt.Sprintf("%d waiting for over a week", amber))
	}
	if len(parts) == 0 {
		return ""
	}
	return "Since the last weekly summary: " + strings.Join(parts, ", ")
}

func runUrThreads(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network, _ := options.String("--network")
	args := &sidecar.ThreadDaemonParams{Network: network}
	on := func(key string) bool { enabled, _ := options.Bool(key); return enabled }
	switch {
	case on("unsaved"):
		id, _ := options.String("<id>")
		directory, _ := options.String("--repo")
		return runUrThreadsUnsaved(ctx, cli, network, on("push"), on("delete"), id, directory)
	case on("add") || on("remove"):
		directory, _ := options.String("<dir>")
		if directory == "" {
			return sidecar.ErrThreadFolderRefused
		}
		folder, err := filepath.Abs(directory)
		if err != nil {
			return err
		}
		args.Folder, args.Remove = folder, on("remove")
		prompt := "Watch this folder for open work?"
		if args.Remove {
			prompt = "Stop watching this folder?"
		}
		yes, err := confirmOnTty(cli, fmt.Sprintf("%s\n%s", urThreadText(folder), prompt))
		if err != nil || !yes {
			return err
		}
		return cli.callDaemon(ctx, sidecar.ThreadDaemonFolder, args, true, nil)
	case on("folders"):
		var folders []string
		if err := cli.callDaemon(ctx, sidecar.ThreadDaemonFolders, args, false, &folders); err != nil {
			return err
		}
		for _, folder := range folders {
			cli.printf("%s\n", urThreadText(folder))
		}
		return nil
	case on("finish") || on("drop") || on("restore"):
		id, _ := options.String("<id>")
		choice := &sidecar.ThreadChoice{Id: sidecar.ToolIdDigits(id), All: on("--all"), NotOpen: on("--not-a-question")}
		for _, verb := range []string{sidecar.ThreadFinish, sidecar.ThreadDrop, sidecar.ThreadRestore} {
			if on(verb) {
				choice.Verb = verb
			}
		}
		if folder, _ := options.String("--repo"); folder != "" {
			path, err := filepath.Abs(folder)
			if err != nil {
				return err
			}
			choice.Repository = path
		}
		args.Choice = choice
		return urThreadConfirm(ctx, cli, args)
	}
	review := &sidecar.ThreadReview{}
	if err := cli.callDaemon(ctx, sidecar.ThreadDaemonList, args, false, review); err != nil {
		return err
	}
	if line := urThreadsWeeklyLine(review); line != "" {
		cli.printf("%s\n", line)
	}
	for _, line := range urThreadsLines(review, urLeftHereOf(ctx, cli, network)) {
		cli.printf("%s\n", line)
	}
	// a person saw it: a script leaves the notice to them
	if review.Digest != nil && cli.stdoutIsTerminal != nil && cli.stdoutIsTerminal() {
		// one that an app settled meanwhile is no failure, and one that stays is said again
		args.Notice = review.Digest.Id
		cli.callDaemon(ctx, sidecar.ThreadDaemonAck, args, false, nil)
	}
	return nil
}

// A live ask_person card keeps its original option ids and provenance. Other contains only what was typed.
func urThreadAnswers(tty urTty, q *sidecar.HarnessQuestionRequest) ([]sidecar.HarnessQuestionAnswer, error) {
	var answers []sidecar.HarnessQuestionAnswer
	for i, question := range q.Questions {
		fmt.Fprintln(tty, urThreadText(question.Question))
		for j, option := range question.Options {
			label := urThreadText(option.Label)
			if question.Recommended != nil && *question.Recommended == j {
				label += " (recommended)"
			}
			fmt.Fprintf(tty, "  %d. %s  %s\n", j+1, label, urThreadText(option.Description))
		}
		fmt.Fprint(tty, "Choose a number or enter an answer. Leave blank to cancel. ")
		raw, err := tty.readLine()
		if err != nil {
			return nil, err
		}
		value := strings.TrimSpace(raw)
		if value == "" {
			return nil, nil
		}
		answer := sidecar.HarnessQuestionAnswer{Question: i}
		if number, err := strconv.Atoi(value); err == nil {
			if number < 1 || number > len(question.Options) {
				return nil, sidecar.ErrHarnessQuestionAnswer
			}
			answer.Choices = []int{number - 1}
		} else {
			answer.Other = &value
		}
		answers = append(answers, answer)
	}
	return answers, nil
}

// The user sees the full effect on the same terminal that confirms it, even when stdout is redirected.
func urThreadConfirm(ctx context.Context, cli *urCli, args *sidecar.ThreadDaemonParams) error {
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	preview := &sidecar.ThreadPreview{}
	if err := cli.callDaemon(ctx, sidecar.ThreadDaemonPreview, args, false, preview); err != nil {
		return err
	}
	fmt.Fprintln(tty, urThreadText(preview.Title))
	switch preview.Need {
	case "answers":
		if preview.Question == nil {
			return sidecar.ErrThreadInvalid
		}
		args.Choice.Answers, err = urThreadAnswers(tty, preview.Question)
		if err != nil || len(args.Choice.Answers) == 0 {
			return err
		}
	case "answer":
		fmt.Fprint(tty, "Enter your answer or leave blank to cancel. ")
		raw, err := tty.readLine()
		if err != nil || strings.TrimSpace(raw) == "" {
			return err
		}
		args.Choice.Answer = raw
	case "practice":
		fmt.Fprintln(tty, urThreadText(preview.Blocked))
		fmt.Fprint(tty, "Choose merge or pull. Leave blank to cancel. ")
		raw, err := tty.readLine()
		if err != nil {
			return err
		}
		switch strings.TrimSpace(raw) {
		case "merge":
			args.Choice.Practice = sidecar.ThreadFinishMerge
		case "pull":
			args.Choice.Practice = sidecar.ThreadFinishPull
		default:
			return nil
		}
	}
	if preview.ClosePullAvailable {
		for _, line := range preview.Lines {
			fmt.Fprintln(tty, "  "+urThreadText(line))
		}
		fmt.Fprint(tty, "Ask separately to close the pull request too? [y/N] ")
		raw, err := tty.readLine()
		if err != nil {
			return err
		}
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "y", "yes":
			args.Choice.ClosePull = true
		}
	}
	if preview.Need != "" || args.Choice.ClosePull {
		preview = &sidecar.ThreadPreview{}
		if err := cli.callDaemon(ctx, sidecar.ThreadDaemonPreview, args, false, preview); err != nil {
			return err
		}
	}
	if preview.Blocked != "" {
		return errors.New(urThreadText(preview.Blocked))
	}
	if preview.Digest == "" {
		return sidecar.ErrThreadReviewChanged
	}
	if preview.Untrusted {
		fmt.Fprintln(tty, "The run supplied untrusted text.")
	}
	for _, line := range preview.Lines {
		fmt.Fprintln(tty, "  "+urThreadText(line))
	}
	fmt.Fprintf(tty, "Confirm %s? [y/N] ", args.Choice.Verb)
	raw, err := tty.readLine()
	if err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "y", "yes":
		args.Digest = preview.Digest
		return cli.callDaemon(ctx, sidecar.ThreadDaemonApply, args, true, nil)
	default:
		return nil
	}
}
