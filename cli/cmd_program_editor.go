// The local terminal flow for a reviewed program editor. Only the terminal shows private input,
// the model, its disclosure and a proposed diff. A choice to read history cannot add it to the file.
package main

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// One exact file review, shared by export and share. Only this process holds the proposal token.
type urProgramSelection struct {
	program   sidecar.Id
	proposal  string
	goal      string
	history   bool
	citations []string
	binary    []string
}

// Present untrusted text on the controlling terminal alone. Never ask through a pipeline.
func urProgramEditorText(cli *urCli, text string) error {
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	_, err = fmt.Fprint(tty, text)
	return err
}

// Show every graph node and the complete diff, including agents the proposal would omit.
func urProgramEditorPreviewText(preview *sidecar.ProgramEditorPreview) string {
	clean := sidecar.HarnessSanitizeLine
	var text strings.Builder
	fmt.Fprintf(&text, "Proposed program %s\n%s\nModel %s\nEntry agent %s\n", clean(preview.Name), clean(preview.Description), clean(preview.Model), clean(preview.Entry))
	if preview.Untrusted {
		text.WriteString("This proposal uses untrusted material. Review it before saving.\n")
	}
	for _, agent := range preview.Agents {
		fmt.Fprintf(&text, "  %s  %s  %s  %s\n", clean(agent.Name), clean(agent.Profile), clean(agent.Model), clean(agent.Role))
	}
	for _, edge := range preview.Edges {
		fmt.Fprintf(&text, "  %s %s %s\n", clean(edge.From), clean(edge.Kind), clean(edge.To))
	}
	for _, diff := range preview.Diff {
		fmt.Fprintf(&text, "Instructions for %s\n", clean(diff.Agent))
		for _, line := range strings.Split(diff.Before, "\n") {
			fmt.Fprintf(&text, "- %s\n", clean(line))
		}
		for _, line := range strings.Split(diff.After, "\n") {
			fmt.Fprintf(&text, "+ %s\n", clean(line))
		}
	}
	for _, citation := range preview.Citations {
		fmt.Fprintf(&text, "Source %s  %s  untrusted %t\n", clean(citation.Agent), clean(citation.Id), citation.Untrusted)
	}
	return text.String()
}

// Review the model and exact masked goal, then run the restricted editor once. A blank answer
// discards the displayed version. Each edit is separately previewed and never counts as acceptance.
func urProgramSelect(ctx context.Context, cli *urCli, network string, id sidecar.Id, goal string, history bool) (*urProgramSelection, error) {
	selection := &urProgramSelection{program: id, history: history}
	if goal == "" {
		return selection, nil
	}
	if goal == "-" {
		value, err := readLineOnTty(cli, "Goal for the editor? ")
		if err != nil {
			return nil, err
		}
		goal = value
	}
	if strings.TrimSpace(goal) == "" {
		return nil, fmt.Errorf("a program goal must contain text")
	}
	allow, err := confirmOnTty(cli, "Let the editor model read this program's projected history? You choose the file contents separately.")
	if err != nil {
		return nil, err
	}
	params := &sidecar.DaemonProgramEditorParams{Network: network, Program: id.String(), Goal: goal, AllowHistory: allow}
	review := &sidecar.ProgramEditorReview{}
	ok, err := callUrProgramPersonAct(ctx, cli, sidecar.DaemonMethodProgramEditor, params, "Review this editor and model?", review)
	if err != nil || !ok {
		return nil, err
	}
	if review.ReviewId == "" || review.ProgramId != id || review.AllowHistory != allow || review.Model == "" {
		return nil, fmt.Errorf("editor review does not match the requested program")
	}
	clean := sidecar.HarnessSanitizeLine
	var text strings.Builder
	fmt.Fprintf(&text, "Editor model %s\nGoal %s\nModel may read history %t\n", clean(review.Model), clean(review.Goal), allow)
	if review.DisclosureId != "" {
		fmt.Fprintf(&text, "Disclosure %s version %d\n", clean(review.DisclosureId), review.DisclosureVersion)
		for _, line := range strings.Split(review.Statement, "\n") {
			fmt.Fprintln(&text, clean(line))
		}
	}
	if err := urProgramEditorText(cli, text.String()); err != nil {
		return nil, err
	}
	if review.AcknowledgmentRequired {
		return nil, fmt.Errorf("acknowledge the model disclosure before requesting a proposal")
	}
	start, err := confirmOnTty(cli, "Send this goal and the program to this model for a proposal? Ordinary model charges apply.")
	if err != nil || !start {
		return nil, err
	}
	params.EditorReview = review.ReviewId
	preview := &sidecar.ProgramEditorPreview{}
	// as long as the model works: one given up would have spent the review and the model's charges
	if err := cli.awaitDaemon(ctx, sidecar.DaemonMethodProgramPropose, params, true, preview); err != nil {
		return nil, err
	}
	for {
		if preview.Proposal == "" || preview.ParentId != id || preview.Accepted || preview.Discarded || preview.Goal != review.Goal || preview.Model != review.Model {
			return nil, fmt.Errorf("the program proposal differs from the editor review")
		}
		if err := urProgramEditorText(cli, urProgramEditorPreviewText(preview)); err != nil {
			return nil, err
		}
		choice, err := readLineOnTty(cli, "Type accept to save this program, edit to revise instructions, or press Enter to discard. ")
		if err != nil {
			return nil, err
		}
		decision := &sidecar.DaemonProgramDecisionParams{Network: network, Proposal: preview.Proposal, Decision: "discard"}
		switch choice {
		case "accept":
			decision.Decision = "accept"
			decision.PlanModels = map[string]string{}
			for _, agent := range preview.Agents {
				if !agent.PlanModel {
					continue
				}
				confirmed, err := confirmOnTty(cli, fmt.Sprintf("Choose personal model %s for agent %s of program %s?", clean(agent.Model), clean(agent.Name), preview.ProgramId))
				if err != nil || !confirmed {
					return nil, err
				}
				decision.PlanModels[agent.Name] = agent.Model
			}
		case "edit":
			name, err := readLineOnTty(cli, "Agent name? ")
			if err != nil {
				return nil, err
			}
			if !slices.ContainsFunc(preview.Agents, func(agent sidecar.ProgramEditorAgent) bool { return agent.Name == name }) {
				return nil, fmt.Errorf("unknown agent for this proposal")
			}
			instructions, err := readLineOnTty(cli, "Replacement instructions? ")
			if err != nil {
				return nil, err
			}
			decision.Decision = "edit"
			decision.Instructions = map[string]string{name: instructions}
		}
		next := &sidecar.ProgramEditorPreview{}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodProgramDecide, decision, true, next); err != nil {
			return nil, err
		}
		if decision.Decision == "discard" {
			return nil, nil
		}
		if next.ProgramId != preview.ProgramId || next.Proposal == "" || next.Proposal == preview.Proposal || next.ParentId != id || next.Goal != review.Goal || next.Discarded {
			return nil, fmt.Errorf("the editor returned a different program")
		}
		if decision.Decision == "edit" {
			preview = next
			continue
		}
		if !next.Accepted || !slices.Equal(next.Agents, preview.Agents) || !slices.Equal(next.Citations, preview.Citations) {
			return nil, fmt.Errorf("the reviewed program was not accepted")
		}
		selection.program, selection.proposal, selection.goal, selection.history = next.ProgramId, next.Proposal, next.Goal, false
		if history {
			for _, citation := range next.Citations {
				include, err := confirmOnTty(cli, fmt.Sprintf("Include cited history %s from %s in the file?", clean(citation.Id), clean(citation.Agent)))
				if err != nil {
					return nil, err
				}
				if include {
					selection.citations = append(selection.citations, citation.Id)
				}
			}
			selection.history = len(selection.citations) != 0
		}
		return selection, nil
	}
}

// Binary input has no text scan. Each inclusion requires an individual choice and a fresh whole-file
// review. A refusal leaves that binary out of the originally reviewed selection.
func (self *urProgramSelection) chooseFiles(cli *urCli, files []sidecar.ProgramExportBinary) (bool, error) {
	for _, file := range files {
		if file.Included || file.Id == "" {
			return false, fmt.Errorf("the initial file selection was not empty")
		}
		include, err := confirmOnTty(cli, fmt.Sprintf("Include unscanned %s (%d bytes), file %s?", sidecar.HarnessSanitizeLine(file.Type), file.Size, sidecar.HarnessSanitizeLine(file.Id)))
		if err != nil {
			return false, err
		}
		if include {
			self.binary = append(self.binary, file.Id)
		}
	}
	return len(self.binary) > 0, nil
}

// Show the exact choices on the confirmation sheet, after the final review.
func urProgramBinaryLines(text *strings.Builder, files []sidecar.ProgramExportBinary) {
	for _, file := range files {
		status := "omitted"
		if file.Included {
			status = "included"
		}
		fmt.Fprintf(text, "  %s %s (%d bytes) %s\n", status, sidecar.HarnessSanitizeLine(file.Type), file.Size, sidecar.HarnessSanitizeLine(file.Id))
	}
}

// Reject an expanded scope, a lost goal or any mismatch in the individually selected binary files.
func (self *urProgramSelection) matches(history bool, goal string, files []sidecar.ProgramExportBinary) bool {
	if history && !self.history || !history && len(self.citations) > 0 || self.goal != goal {
		return false
	}
	selected := map[string]bool{}
	for _, file := range files {
		if !file.Included {
			continue
		}
		if selected[file.Id] || !slices.Contains(self.binary, file.Id) {
			return false
		}
		selected[file.Id] = true
	}
	return len(selected) == len(self.binary)
}
