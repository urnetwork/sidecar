// The personal skills picker owns its terminal keys. It never starts a
// Harness or forwards a selection, disclosure or answer to one.
package cli

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

type urSkillConsole struct {
	network string
	rows    []sidecar.ProgramImportCard
	index   int
	review  *sidecar.ProgramPackReview
	notice  *sidecar.ComputeDisclosureView
	reply   string
	message string
	size    urHarnessConsoleSize
	page    int
	last    int
	painted bool
	ask     bool
}

// The release may legitimately have no entries. Never fill it from a
// repository name, the prompt or an unsigned list.
func openUrSkillConsole(ctx context.Context, view *urHarnessView) (*urSkillConsole, error) {
	if view == nil || !view.person || view.json || view.cli == nil {
		return nil, errUrNoTty
	}
	menu := &urSkillConsole{network: view.network}
	if err := view.cli.callDaemon(ctx, sidecar.DaemonMethodPackFeatured, &sidecar.ProgramPackChange{Network: view.network}, false, &menu.rows); err != nil {
		return nil, err
	}
	if len(menu.rows) == 0 {
		menu.message = "There are no featured skills in this release."
	}
	categories := []string{"Engineering", "Apps and media", "Documents and data", "Business and writing", "Infrastructure and security"}
	seen := map[string]bool{}
	for _, row := range menu.rows {
		skill := row.Skill
		if seen[skill.Name] || skill.Name == "" || skill.Name != sidecar.HarnessSanitizeLine(skill.Name) ||
			!slices.Contains(categories, skill.Category) || len(skill.Commit) != 40 || len(skill.TreeSha256) != 64 {
			return nil, sidecar.ErrProgramImportChanged
		}
		seen[skill.Name] = true
	}
	slices.SortStableFunc(menu.rows, func(a, b sidecar.ProgramImportCard) int {
		return cmp.Compare(slices.Index(categories, a.Skill.Category), slices.Index(categories, b.Skill.Category))
	})
	return menu, nil
}

// What stands in place of a template's review while the daemon can't run one.
const urNoCloudComputer = "No cloud computer is on offer for this right now. Try again later."

// What a card says of its price, with every digit, as its preview says it. A device with no enclave provider has none to
// show, and one that can't read the price list now shows the skill all the same.
func urSkillPrice(card sidecar.ProgramImportCard) string {
	if card.PriceUnread {
		return "price unknown"
	}
	if card.PricePerHour == 0 {
		return "no enclave provider on this device"
	}
	return sidecar.EnclavePriceText(card.PricePerHour) + "/hour"
}

// A card names the exact source, tree and hourly price. A changed release
// or a new price must be read from the beginning.
func (self *urSkillConsole) load(ctx context.Context, view *urHarnessView) error {
	review, err := urReviewSkill(ctx, view.cli, self.network, self.rows[self.index])
	if err != nil {
		return err
	}
	self.review = review
	if review.Offer == nil {
		return nil
	}
	return self.nextNotice(ctx, view)
}

// Review the same signed release entry from the picker and install checklist. A card whose price wasn't known has none to
// hold the review's to: the review shows its own, before anything can be asked for.
func urReviewSkill(ctx context.Context, cli *urCli, network string, card sidecar.ProgramImportCard) (*sidecar.ProgramPackReview, error) {
	skill := card.Skill
	review := &sidecar.ProgramPackReview{}
	request := &sidecar.ProgramPackRequest{Network: network, Input: skill.Name}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodPackDetect, request, false, review); err != nil {
		return nil, err
	}
	ref := review.Reference
	if ref == nil || ref.Name != skill.Name || ref.Task != "build" || ref.Fields == nil || ref.Fields.GetFeatured().GetName() != skill.Name ||
		ref.Fields.Source != "https://github.com/"+skill.Repo || ref.Fields.Commit != skill.Commit ||
		hex.EncodeToString(ref.Fields.TreeSha256) != skill.TreeSha256 || ref.Fields.Harness != skill.Harness ||
		!card.PriceUnread && (review.Offer == nil) != (card.PricePerHour == 0) ||
		review.Offer != nil && (!card.PriceUnread && review.Offer.PricePerHour != card.PricePerHour || review.Offer.PricePerHour == 0 || review.Offer.Provider == "") {
		return nil, sidecar.ErrProgramImportChanged
	}
	return review, nil
}

// First use is personal and versioned. Never treat a skill's confirmation
// as a disclosure acknowledgment, including when the provider has changed.
func (self *urSkillConsole) nextNotice(ctx context.Context, view *urHarnessView) error {
	self.page = 0
	self.reply = ""
	list, err := urDisclosureList(ctx, view.cli, self.network)
	if err != nil {
		return err
	}
	previous := self.notice
	self.notice = nil
	for _, id := range []string{"import:enclave", "enclave:" + self.review.Offer.Provider} {
		notice := urDisclosureView(list, id)
		if notice == nil || notice.Version == 0 || notice.Summary == "" {
			return sidecar.ErrProgramImportUnavailable
		}
		if notice.OnPage && !notice.Covered {
			// the page has switches and a yes of its own, which this console doesn't draw
			return fmt.Errorf("%s: accept who can read your work with ur models tiers accept, then try again", sidecar.ComputeDisclosureCodeRequired)
		}
		if notice.Covered || !notice.Asks {
			continue
		}
		if notice.Scope == sidecar.ComputeDisclosureScopeNetwork ||
			previous != nil && previous.Id == id && previous.Version == notice.Version {
			return sidecar.ErrProgramImportUnavailable
		}
		self.notice = notice
		break
	}
	return nil
}

func (self *urSkillConsole) acknowledge(ctx context.Context, view *urHarnessView) error {
	params := &sidecar.DaemonComputeDisclosureActParams{Network: self.network, Id: self.notice.Id, Version: self.notice.Version}
	if err := view.cli.callDaemon(ctx, sidecar.DaemonMethodComputeDisclosureOpen, params, true, &sidecar.DaemonComputeDisclosureActReply{}); err != nil {
		return err
	}
	if err := urDisclosureAck(ctx, view.cli, params); err != nil {
		return err
	}
	return self.nextNotice(ctx, view)
}

// Suppress a second tap or a late answer, even after an uncertain result.
func (self *urSkillConsole) get(ctx context.Context, view *urHarnessView) {
	self.message = "Check Programs for the result before trying again."
	request := &sidecar.ProgramPackRequest{Network: self.network, Reference: self.review.Reference, Offer: self.review.Offer}
	result := &sidecar.ProgramImportProgress{}
	if err := view.cli.callDaemon(ctx, sidecar.DaemonMethodPackGet, request, true, result); err != nil {
		if urImportDeclined(err) {
			self.message = sidecar.ErrProgramImportDeclined.Error()
		}
		return
	}
	if result.Phase == "ready" {
		self.message = "Ready. Open with ur harness --enclave " + self.review.Reference.Name
	} else if result.Phase == "approval" {
		self.message = "Waiting for approval."
	}
}

func (self *urSkillConsole) receive(ctx context.Context, view *urHarnessView, event *urHarnessConsoleInputEvent) bool {
	if event.key == urHarnessKeyEscape || event.key == urHarnessKeyClear || event.key == urHarnessKeyDetach ||
		!view.person || view.json || self.network != view.network || ctx.Err() != nil {
		return false
	}
	if !self.painted {
		return true
	}
	if self.message != "" {
		return event.key != urHarnessKeyEnter
	}
	if self.review == nil {
		self.painted = false
		switch event.key {
		case urHarnessKeyUp:
			self.index = max(0, self.index-1)
		case urHarnessKeyDown:
			self.index = min(len(self.rows)-1, self.index+1)
		case urHarnessKeyEnter:
			if err := self.load(ctx, view); err != nil {
				self.message = "Cannot verify this skill or its disclosures. Reopen Featured skills."
				if self.review == nil && self.rows[self.index].PriceUnread && !errors.Is(err, sidecar.ErrProgramImportChanged) {
					// what kept the price from the card is what keeps the review from being made
					self.message = sidecar.HarnessSanitizeLine(urErrorText(err))
				}
			}
		}
		return true
	}
	if self.notice != nil && self.ask {
		switch event.key {
		case urHarnessKeyPaste:
			return true
		case urHarnessKeyText:
			if len(event.text) == 1 && len(self.reply) < len(sidecar.HarnessDisclosureAcknowledgment) && sidecar.HarnessSanitizeLine(event.text) == event.text {
				self.reply += event.text
			}
			return true
		case urHarnessKeyBackspace:
			self.reply = self.reply[:max(0, len(self.reply)-1)]
			return true
		case urHarnessKeyEnter:
			self.painted = false
			if !strings.EqualFold(self.reply, sidecar.HarnessDisclosureAcknowledgment) {
				return false
			}
			if err := self.acknowledge(ctx, view); err != nil {
				self.message = "The disclosure could not be verified. No import was requested."
			}
			return true
		}
	}
	self.painted = false
	switch event.key {
	case urHarnessKeyDown, urHarnessKeyPageDown:
		self.page = min(self.last, self.page+1)
	case urHarnessKeyUp, urHarnessKeyPageUp:
		self.reply = ""
		self.page = max(0, self.page-1)
	case urHarnessKeyEnter:
		if self.page == self.last {
			return false
		}
		self.page++
	case urHarnessKeyText:
		if strings.EqualFold(event.text, "n") {
			return false
		}
		if self.notice == nil && self.ask && strings.EqualFold(event.text, "y") {
			self.get(ctx, view)
		}
	}
	return true
}

// Keep repository text and commands separate from the trusted bottom row.
func (self *urSkillConsole) card() string {
	skill := self.rows[self.index].Skill
	var text strings.Builder
	line := func(s string) { text.WriteString(sidecar.HarnessSanitizeLine(s) + "\n") }
	line(skill.Name + " · " + skill.Summary)
	line(skill.Detail)
	for _, command := range slices.Sorted(maps.Keys(skill.Commands)) {
		line(command + " · " + skill.Commands[command])
	}
	for _, folder := range skill.Folders {
		line(folder.Path + " · " + folder.Licence + " · " + folder.Attribution)
		if folder.Notice != "" {
			line(folder.Notice)
		}
	}
	line("The skill can read your repositories and history. It asks before reading private files or sending anything. What it reads could leave through your network.")
	text.WriteString(urImportText(self.review))
	return text.String()
}

// Moving to another page or resizing invalidates the previous question.
// A clipped question cannot authorize an action.
func (self *urSkillConsole) layout(size urHarnessConsoleSize) urHarnessConsoleLayout {
	frame := urHarnessConsoleLayout{rows: make([]string, size.rows), cursorRow: 1, cursorColumn: 1}
	self.ask = false
	if self.size != size {
		self.size = size
		self.page = 0
		self.reply = ""
	}
	self.painted = size.columns >= 16 && size.rows >= 4
	if !self.painted {
		return frame
	}
	width, height := size.columns-1, size.rows-2
	frame.rows[0] = urHarnessConsoleClip("Featured skills · Esc back", width)
	hint := "Esc back"
	switch {
	case self.message != "":
		copy(frame.rows[1:], urHarnessConsoleWrap(self.message, width))
	case self.review == nil:
		start := max(0, self.index-height+1)
		for i := start; i < len(self.rows) && i-start < height; i++ {
			row := self.rows[i]
			marker := "  "
			if i == self.index {
				marker = "› "
			}
			line := fmt.Sprintf("%s%s · %s · %s · %s", marker, row.Skill.Name, row.Skill.Category, urSkillPrice(row), row.Skill.Summary)
			frame.rows[i-start+1] = urHarnessConsoleClip(sidecar.HarnessSanitizeLine(line), width)
		}
		hint = "↑ ↓ · Enter review · Esc back"
	default:
		text := self.card()
		question := "Import " + self.review.Reference.Name + " into its own enclave? [y/N]"
		if self.notice != nil {
			frame.rows[0] = urHarnessConsoleClip("Before importing · Esc back", width)
			var notice strings.Builder
			for _, line := range strings.Split(self.notice.TerminalText(), "\n") {
				notice.WriteString(sidecar.HarnessSanitizeLine(line) + "\n")
			}
			text = notice.String()
			question = "Type " + sidecar.HarnessDisclosureAcknowledgment + " · Enter · " + self.reply
		}
		lines := urHarnessConsoleWrap(text, width)
		self.last = max(0, (len(lines)-1)/height)
		self.page = min(self.page, self.last)
		copy(frame.rows[1:], lines[self.page*height:])
		hint = fmt.Sprintf("Page %d/%d · ↑ ↓ · Esc back", self.page+1, self.last+1)
		if self.review.Offer == nil {
			break
		}
		if self.page == self.last {
			needed := urHarnessConsoleColumns(question)
			if self.notice != nil {
				needed += len(sidecar.HarnessDisclosureAcknowledgment) - len(self.reply)
			}
			if needed <= width {
				hint = question
				self.ask = true
			} else {
				hint = "Widen the terminal to confirm."
			}
		}
	}
	frame.rows[size.rows-1] = urHarnessConsoleClip(hint, width)
	frame.cursorRow = size.rows
	return frame
}
