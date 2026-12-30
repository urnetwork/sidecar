//go:build !sidecar_http && !ios_extension

// The person's yes to a readable copy (takeout.go) in a browser. Whoever runs ur.io's page could begin one otherwise, and the
// files go through that page, so the key origin's own sheet asks for the person's presence key, in words of its own
// (harness_save_facts.go): once for each copy that begins or goes on. A browser that holds no key makes no copy. An app and
// ur are asked elsewhere, and are refused here.

package sidecar

import (
	"context"
	"fmt"
)

// What a browser asks the person's yes for: a new copy, or one that goes on.
type TakeoutConfirmArgs struct {
	// It goes on with the stopped copy.
	GoesOn bool
}

// Asks for the yes to one copy. ErrSidecarActPresence for every answer but that.
func (self *Sidecar) ConfirmTakeout(ctx context.Context, args *TakeoutConfirmArgs) (TakeoutConsent, error) {
	if !self.asksInBrowser() {
		return "", fmt.Errorf("%w: the app asks for a copy itself", ErrSidecarActPresence)
	}
	content := []byte{0}
	if args.GoesOn {
		content[0] = 1
	}
	gate, err := self.openHarnessSave(&harnessSaving{save: HarnessSaveTakeout, content: content, facts: self.takeoutFacts()})
	if err != nil {
		return "", err
	}
	if err := gate.confirm(ctx, Id{}); err != nil {
		return "", err
	}
	return TakeoutConsentUnlock, nil
}

// What the sheet says: that all of it is copied, and of which network. That anyone can read the copy is the sheet's own text.
func (self *Sidecar) takeoutFacts() []*ApprovalLine {
	return harnessSaveFact(func(facts *harnessSaveFacts) {
		self.networkFact(facts.part(HarnessSaveWordEverythingCopied, "everything you have here is copied into files that anyone can read"))
	})
}
