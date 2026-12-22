// Featured skill choices are session-local. Only an explicit checklist
// selection and a later controlling-terminal confirmation can file a Get.
package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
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
	// a skill with no price can't be got, so the checklist offers none
	if err != nil || slices.ContainsFunc(menu.rows, func(card sidecar.ProgramImportCard) bool { return card.PricePerHour == 0 }) {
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
		label := fmt.Sprintf("%s · %s · %s · %s", skill.Category, skill.Name, urSkillPrice(card), skill.Summary)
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

// Reads each picked skill's review and asks the disclosures none of its earlier ones covered, before anything of the one
// preview shows (§43.17).
func (self *urInstallSkills) review(ctx context.Context, cli *urCli) error {
	self.reviews = nil
	for _, card := range self.selected {
		review, err := urReviewSkill(ctx, cli, self.network, card)
		if err != nil {
			return err
		}
		if err := urImportNotices(ctx, cli, self.network, review.Offer); err != nil {
			return err
		}
		self.reviews = append(self.reviews, review)
	}
	return nil
}

// The shared approval must name and price every selected skill. Do not
// continue if a price changes or any part of the review fails to display.
func (self *urInstallSkills) preview(cli *urCli) error {
	if len(self.reviews) == 0 {
		return nil
	}
	var text strings.Builder
	for i, review := range self.reviews {
		menu := urSkillConsole{rows: self.selected[i : i+1], review: review}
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

// Asks for every import at once, so each waits on the phone together with the others, and prints each as it ends. The
// daemon still checks the current enrollment, both disclosures, the
// exact offer and the approval for each sealed kind 19 independently.
func (self *urInstallSkills) request(ctx context.Context, cli *urCli) error {
	if len(self.reviews) == 0 {
		return nil
	}
	names := make([]string, len(self.reviews))
	phases := make([]string, len(self.reviews))
	failures := make([]error, len(self.reviews))
	for i, review := range self.reviews {
		names[i] = review.Reference.Name
	}
	cli.importWaits(names...)
	ended := make(chan int)
	for i, review := range self.reviews {
		go func() {
			state := &sidecar.ProgramImportProgress{}
			request := &sidecar.ProgramPackRequest{Network: self.network, Reference: review.Reference, Offer: review.Offer}
			if err := cli.awaitDaemon(ctx, sidecar.DaemonMethodPackGet, request, true, state); urImportDeclined(err) {
				failures[i] = fmt.Errorf("%s: %w", names[i], sidecar.ErrProgramImportDeclined)
			} else if err != nil {
				failures[i] = fmt.Errorf("check the import of %s in Programs before retrying", names[i])
			}
			phases[i] = state.Phase
			ended <- i
		}()
	}
	for range self.reviews {
		if i := <-ended; failures[i] == nil {
			cli.printf("%s\n", sidecar.HarnessSanitizeLine(names[i]+" · "+phases[i]))
		}
	}
	return errors.Join(failures...)
}
