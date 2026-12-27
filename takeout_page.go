//go:build !sidecar_http && !ios_extension

// The person's yes to a readable copy (takeout.go) in a browser. Whoever runs ur.io's page could begin one otherwise, and the
// files go through that page, so the key origin's own sheet asks, in words of its own (harness_save_facts.go): once for each
// copy that begins or goes on.
//
//	key     the person's presence key, where this browser holds one
//	press   their press in that sheet, in a browser without one: as the word that they type on a computer that has no
//	        unlock to ask for, and as little (owner decision 1500: never the saved logins)
//
// An app and ur are asked elsewhere, and are refused here.

package sidecar

import (
	"context"
	"fmt"
)

type TakeoutConfirmArgs struct {
	// It goes on with the stopped copy.
	GoesOn bool
	// This browser holds no presence key.
	NoKey bool
}

// ConfirmTakeout asks for the yes to one copy. ErrSidecarActPresence for every answer but that.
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
	if args.NoKey {
		if err := gate.press(ctx); err != nil {
			return "", err
		}
		return TakeoutConsentWord, nil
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
