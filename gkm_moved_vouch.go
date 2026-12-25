package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Who vouches for a merged repo's carried keys once its moved GroupForm's pin is before what a reader retains (§10.5's
// merge row): the form's signer while it may form the group in the reader's newest state, and after that any device that
// may, by a generation it signed on top of the carried ladder. That GenRotate names the commitment of the key below it,
// whose GenLinks open every key the ladder carried. So another admin's device turns the key once the signer is gone
// (VouchMovedForm), and a device that joins later reads what was moved in.

// A moved GroupForm before what the reader retains, by a signer who may form the group no more, on whose ladder no device
// that may has signed a generation yet. One may come.
var ErrGkmMovedFormUnvouched = fmt.Errorf("%w: a moved GroupForm whose signer may form the group no more", ErrGkmWait)

// gkmParseGroupForm for a form gkm serves this device, a moved one vouched for by a later generation too.
func (self *GkmGroupClient) parseVouchedForm(ctx context.Context, state GkmAuthView, repoId Id, signed *bridge.Signed) (*gkmVerifiedForm, error) {
	form, err := gkmParseGroupForm(state, repoId, signed)
	if errors.Is(err, ErrGkmMovedFormUnvouched) {
		err = self.checkMovedFormVouched(ctx, state, repoId, form)
	}
	if err != nil {
		return nil, err
	}
	return form, nil
}

// Nil where a generation above form's ladder, linked to its newest key by the commitments between, was signed by a device
// that may form the group at state. ErrGkmMovedFormUnvouched where none was.
func (self *GkmGroupClient) checkMovedFormVouched(ctx context.Context, state GkmAuthView, repoId Id, form *gkmVerifiedForm) error {
	page, err := self.movedLadderPage(ctx, repoId, form.groupId, form.generation-1)
	if err != nil {
		return err
	}
	if len(page.GetGenerations()) == 0 {
		return fmt.Errorf("%w: the moved ladder ends before gen/%d", ErrGkmWait, form.generation)
	}
	top := page.GetGenerations()[0]
	raw, err := gkmSignedBytes(top)
	if err != nil {
		return err
	}
	// in the ladder whose digest the form signed
	generation, err := self.parseMovedGeneration(ctx, repoId, form, form.generation, raw, top)
	if err != nil {
		return err
	}
	number, commitment := form.generation, generation.Rotate.GetCommitment()
	for rest := page.GetGenerations()[1:]; ; {
		for _, signed := range rest {
			if raw, err = gkmSignedBytes(signed); err != nil {
				return err
			}
			if generation, err = ParseGenRotate(raw, form.groupId, number+1, GkmIdentityKeys(state)); err != nil {
				return err
			}
			if !bytes.Equal(generation.Rotate.GetParentCommitment(), commitment) {
				return fmt.Errorf("%w: gen/%d is not on the moved ladder", ErrGkmAuthentication, number+1)
			}
			if GkmFormSignerAllowed(state, repoId, generation.SignerId) == nil {
				return nil
			}
			number, commitment = number+1, generation.Rotate.GetCommitment()
		}
		if page, err = self.movedLadderPage(ctx, repoId, form.groupId, number); err != nil {
			return err
		}
		if rest = page.GetGenerations(); len(rest) == 0 {
			return ErrGkmMovedFormUnvouched
		}
	}
}

// Whether a merged repo waits for this device, or another that may form its group at state, to turn its key: its moved
// GroupForm's signer may no more, and no device that may has turned the key since. False for any other repo, one whose
// form this device has not taken, and a device that may not.
func (self *GkmGroupClient) MovedFormOwed(ctx context.Context, state GkmAuthView, repoId Id) (bool, error) {
	form, err := self.adoptedForm(repoId)
	if err != nil {
		return false, err
	}
	if form == nil || form.moved == nil || GkmFormSignerAllowed(state, repoId, form.signerId) == nil ||
		GkmFormSignerAllowed(state, repoId, self.args.SidecarId) != nil {
		return false, nil
	}
	err = self.checkMovedFormVouched(ctx, state, repoId, form)
	if errors.Is(err, ErrGkmMovedFormUnvouched) {
		return true, nil
	}
	return false, err
}

// Turns the key of a merged repo that waits for it (MovedFormOwed).
func (self *GkmGroupClient) VouchMovedForm(ctx context.Context, repoId Id) error {
	if _, err := self.RotateRepo(ctx, repoId); err != nil {
		return fmt.Errorf("vouching for the keys moved into repo %s: %w", repoId, err)
	}
	return nil
}
