// Featured skill choices are session-local. Only an explicit checklist
// selection and a later controlling-terminal confirmation can file a Get.
package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar"
)

type urInstallSkills struct {
	network   string
	available []sidecar.ProgramFeaturedSource
	choices   map[string]sidecar.ProgramImportCard
	selected  []sidecar.ProgramImportCard
	reviews   []*sidecar.ProgramPackReview
}

// An empty release has no rows and makes no daemon request. An unavailable
// provider cannot block the existing harness-only installation path.
func (self *urInstallSkills) addRows(ctx context.Context, cli *urCli, list *urInstallChecklist) error {
	if len(self.available) == 0 {
		return nil
	}
	menu, err := openUrSkillConsole(ctx, &urHarnessView{cli: cli, person: true, network: self.network})
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		list.notes += "Featured skills are unavailable on this network.\n"
		return nil
	}
	pins := map[string]sidecar.ProgramFeaturedSource{}
	for _, pin := range self.available {
		pins[pin.Name] = pin
	}
	self.choices = map[string]sidecar.ProgramImportCard{}
	for i, card := range menu.rows {
		skill := card.Skill
		pin, ok := pins[skill.Name]
		if !ok || pin.Repository != skill.Repo || pin.Commit != skill.Commit || pin.TreeSha256 != skill.TreeSha256 {
			return sidecar.ErrProgramImportChanged
		}
		id := "featured:" + skill.Name
		label := fmt.Sprintf("%s · %s · %s/hour · %s", skill.Category, skill.Name, urProgramBudgetUsd(card.PricePerHour), skill.Summary)
		row := urHarnessChoice{binary: id, label: sidecar.HarnessSanitizeLine(label)}
		if i == 0 {
			row.section = "Featured skills, each in its own enclave"
		}
		list.rows = append(list.rows, row)
		self.choices[id] = card
	}
	return nil
}

// Preserve the checklist order, keeping reserved names out of harness setup.
func (self *urInstallSkills) selections(names []string) []string {
	var harnesses []string
	self.selected = nil
	for _, name := range names {
		if card, ok := self.choices[name]; ok {
			self.selected = append(self.selected, card)
		} else {
			harnesses = append(harnesses, name)
		}
	}
	return harnesses
}

// The shared approval must name and price every selected skill. Do not
// continue if a price changes or any part of the review fails to display.
func (self *urInstallSkills) preview(ctx context.Context, cli *urCli) error {
	self.reviews = nil
	if len(self.selected) == 0 {
		return nil
	}
	var text strings.Builder
	for _, card := range self.selected {
		review, err := urReviewSkill(ctx, cli, self.network, card)
		if err != nil {
			return err
		}
		if err := urImportNotices(ctx, cli, self.network, review.Offer); err != nil {
			return err
		}
		self.reviews = append(self.reviews, review)
		menu := urSkillConsole{rows: []sidecar.ProgramImportCard{card}, review: review}
		text.WriteString("\n" + menu.card())
	}
	tty, err := cli.openTty()
	if err != nil {
		return errUrNoTty
	}
	defer tty.Close()
	_, err = fmt.Fprint(tty, text.String())
	return err
}

func (self *urInstallSkills) question(changed int) string {
	count := len(self.reviews)
	what := fmt.Sprintf("%d featured skills", count)
	if count == 1 {
		what = "1 featured skill"
	}
	if changed == 0 {
		return "Import " + what + "?"
	}
	files := fmt.Sprintf("%d harnesses' files", changed)
	if changed == 1 {
		files = "1 harness's files"
	}
	return "Write these changes to " + files + " and import " + what + "?"
}

// The daemon still checks the current enrollment, both disclosures, the
// exact offer and the approval for each sealed kind 19 independently.
func (self *urInstallSkills) request(ctx context.Context, cli *urCli) error {
	var failures []error
	for _, review := range self.reviews {
		if err := ctx.Err(); err != nil {
			return err
		}
		state := &sidecar.ProgramImportProgress{}
		request := &sidecar.ProgramPackRequest{Network: self.network, Reference: review.Reference, Offer: review.Offer}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodPackGet, request, true, state); err != nil {
			failures = append(failures, fmt.Errorf("check the import of %s in Programs before retrying", review.Reference.Name))
			continue
		}
		cli.printf("%s\n", sidecar.HarnessSanitizeLine(review.Reference.Name+" · "+state.Phase))
	}
	return errors.Join(failures...)
}
