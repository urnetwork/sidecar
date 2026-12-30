package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Who vouches for a merged repo's carried keys where no merge entry names the store they come from (§10.5's merge row):
// the form's signer while it may form the group in the reader's newest state, and after that any device that may, by a
// generation it signed on top of the carried ladder. That GenRotate names the commitment of the key below it,
// whose GenLinks open every key the ladder carried. So another admin's device turns the key once the signer is gone
// (VouchMovedForm), and a device that joins later reads what was moved in.

// A moved GroupForm by a signer who may form the group no more, or whose right at its pin the reader can't tell, on whose
// ladder no device that may has signed a generation yet. One may come.
var ErrGkmMovedFormUnvouched = fmt.Errorf("%w: a moved GroupForm whose signer may form the group no more", ErrGkmWait)

// What a key client does about the group and the keys a merge gave a repo: GkmGroupClient, and a host's key client over one.
// Both askers, the device that merged (takeMovedRepo) and the one that looks after what a removed device moved in
// (evsMovedKeys), take a client that is none for one with nothing to do.
type GkmMovedKeys interface {
	AdoptReform(ctx context.Context, repoId Id) (adopted bool, err error)
	MovedFormOwed(ctx context.Context, state GkmAuthView, repoId Id) (voucherId Id, owed bool, err error)
	VouchMovedForm(ctx context.Context, repoId Id) error
}

var _ GkmMovedKeys = (*GkmGroupClient)(nil)

// What a state that retains earlier ones answers with, of which each may judge a signer (config_state_at.go).
type gkmRetainedView interface {
	OldestRetainedView() GkmAuthView
}

// Whether this device takes form, which nobody vouches for, so that it can do so itself (VouchMovedForm): it may form the
// group now, and form's signer might at the form's pin, or in the oldest state this device retains, which is past it. That
// is the proof it signs a merged history again by (§11.13.1's proof row). Else a device that was away for the move, and heard of
// the signer's end before it took the form, waited without end for a voucher, which it was the one to be.
func (self *GkmGroupClient) takesToVouch(state GkmAuthView, repoId Id, form *gkmVerifiedForm) bool {
	if GkmFormSignerAllowed(state, repoId, self.args.SidecarId) != nil {
		return false
	}
	if form.allowedAtPin {
		return true
	}
	retained, ok := state.(gkmRetainedView)
	if !ok {
		return false
	}
	oldest := retained.OldestRetainedView()
	return oldest != nil && GkmFormSignerAllowed(oldest, repoId, form.signerId) == nil
}

// gkmParseGroupForm for a form gkm serves this device, a moved one vouched for by a later generation too, or taken so that
// this device vouches for it.
func (self *GkmGroupClient) parseVouchedForm(ctx context.Context, state GkmAuthView, repoId Id, signed *bridge.Signed) (*gkmVerifiedForm, error) {
	form, err := gkmParseGroupForm(state, repoId, signed)
	if errors.Is(err, ErrGkmMovedFormUnvouched) {
		_, err = self.checkMovedFormVouched(ctx, state, repoId, form)
		if errors.Is(err, ErrGkmMovedFormUnvouched) && self.takesToVouch(state, repoId, form) {
			err = nil
		}
	}
	if err != nil {
		return nil, err
	}
	return form, nil
}

// parseVouchedForm for the form of the group that newer re-forms, on the way back to the group this device holds: newer
// counts already, and its signer names this group and carries its whole ladder on, so nobody has to vouch for it again.
// Nobody would, since the key is turned in the newest group alone. A nil newer is the newest form's own case.
func (self *GkmGroupClient) parseFormBefore(ctx context.Context, state GkmAuthView, repoId Id, signed *bridge.Signed, newer *gkmVerifiedForm) (*gkmVerifiedForm, error) {
	if newer == nil {
		return self.parseVouchedForm(ctx, state, repoId, signed)
	}
	form, err := gkmParseGroupForm(state, repoId, signed)
	if err != nil && !errors.Is(err, ErrGkmMovedFormUnvouched) {
		return nil, err
	}
	return form, nil
}

// Who vouches for form: the signer, a device that may form the group at state, of a generation above form's ladder that is
// linked to its newest key by the commitments between. ErrGkmMovedFormUnvouched where there is none.
func (self *GkmGroupClient) checkMovedFormVouched(ctx context.Context, state GkmAuthView, repoId Id, form *gkmVerifiedForm) (Id, error) {
	page, err := self.movedLadderPage(ctx, repoId, form.groupId, form.generation-1)
	if err != nil {
		return Id{}, err
	}
	if len(page.GetGenerations()) == 0 {
		return Id{}, fmt.Errorf("%w: the moved ladder ends before gen/%d", ErrGkmWait, form.generation)
	}
	top := page.GetGenerations()[0]
	raw, err := gkmSignedBytes(top)
	if err != nil {
		return Id{}, err
	}
	// in the ladder whose digest the form signed
	generation, err := self.parseMovedGeneration(ctx, repoId, form, form.generation, raw, top)
	if err != nil {
		return Id{}, err
	}
	number, commitment := form.generation, generation.Rotate.GetCommitment()
	for rest := page.GetGenerations()[1:]; ; {
		for _, signed := range rest {
			if raw, err = gkmSignedBytes(signed); err != nil {
				return Id{}, err
			}
			if generation, err = ParseGenRotate(raw, form.groupId, number+1, GkmIdentityKeys(state)); err != nil {
				return Id{}, err
			}
			if !bytes.Equal(generation.Rotate.GetParentCommitment(), commitment) {
				return Id{}, fmt.Errorf("%w: gen/%d is not on the moved ladder", ErrGkmAuthentication, number+1)
			}
			if GkmFormSignerAllowed(state, repoId, generation.SignerId) == nil {
				return generation.SignerId, nil
			}
			number, commitment = number+1, generation.Rotate.GetCommitment()
		}
		if page, err = self.movedLadderPage(ctx, repoId, form.groupId, number); err != nil {
			return Id{}, err
		}
		if rest = page.GetGenerations(); len(rest) == 0 {
			return Id{}, ErrGkmMovedFormUnvouched
		}
	}
}

// Who vouches for the keys a merge carried into the repo, as a reader that starts at state judges it: the moved GroupForm's
// signer, or whoever turned the key since. Owed where nobody does and this device may, so that it turns the key
// (VouchMovedForm), also where it has yet to take the form. The zero id with nothing owed for a repo whose newest form is
// no merge's, and for a device that may not form the group.
func (self *GkmGroupClient) MovedFormOwed(ctx context.Context, state GkmAuthView, repoId Id) (voucherId Id, owed bool, err error) {
	if GkmFormSignerAllowed(state, repoId, self.args.SidecarId) != nil {
		return Id{}, false, nil
	}
	form, err := self.newestMovedForm(ctx, state, repoId)
	if err != nil || form == nil {
		return Id{}, false, err
	}
	if GkmFormSignerAllowed(state, repoId, form.signerId) == nil {
		return form.signerId, false, nil
	}
	voucherId, err = self.checkMovedFormVouched(ctx, state, repoId, form)
	if errors.Is(err, ErrGkmMovedFormUnvouched) {
		return Id{}, true, nil
	}
	return voucherId, false, err
}

// The repo's newest GroupForm as gkm serves it, where a merge made it, whether or not somebody vouches for it. Nil for
// any other.
func (self *GkmGroupClient) newestMovedForm(ctx context.Context, state GkmAuthView, repoId Id) (*gkmVerifiedForm, error) {
	signed, err := self.serviceForm(ctx, repoId, Id{})
	if err != nil || signed == nil {
		return nil, err
	}
	form, err := gkmParseGroupForm(state, repoId, signed)
	if err != nil && !errors.Is(err, ErrGkmMovedFormUnvouched) {
		return nil, err
	}
	if form.moved == nil {
		return nil, nil
	}
	return form, nil
}

// Turns the key of a merged repo that waits for it (MovedFormOwed), once this device took the form it is turned on. A turn
// that another device made first is taken in this one's place, and vouches for nothing where that device may not form the
// group, so the key is turned again on top of it.
func (self *GkmGroupClient) VouchMovedForm(ctx context.Context, repoId Id) error {
	if err := self.vouchMovedForm(ctx, repoId); err != nil {
		return fmt.Errorf("vouching for the keys moved into repo %s: %w", repoId, err)
	}
	return nil
}

// VouchMovedForm without the words its error takes there.
func (self *GkmGroupClient) vouchMovedForm(ctx context.Context, repoId Id) error {
	state, err := self.currentState()
	if err != nil {
		return err
	}
	form, err := self.newestMovedForm(ctx, state, repoId)
	if err != nil || form == nil {
		return err
	}
	taken := func() (bool, error) {
		pins, err := self.repoPins(repoId)
		if errors.Is(err, ErrGkmKeyMissing) {
			return false, nil
		}
		return err == nil && pins.groupId == form.groupId, err
	}
	if standing, err := taken(); err != nil {
		return err
	} else if !standing {
		if err := self.SyncRepo(ctx, repoId); err != nil {
			return err
		}
		if standing, err = taken(); err != nil {
			return err
		} else if !standing {
			// turned in the group before, the key would vouch for nothing
			return fmt.Errorf("%w: this device has yet to take the moved GroupForm", ErrGkmWait)
		}
	}
	for passCount := 0; passCount < max(1, self.settings.RotatePassCount); passCount += 1 {
		key, err := self.RotateRepo(ctx, repoId)
		if err != nil {
			return err
		}
		turned, err := self.heldGeneration(repoId, key.Generation())
		if err != nil {
			return err
		}
		if state, err = self.currentState(); err != nil {
			return err
		}
		if signerId := turned.generation.SignerId; signerId == self.args.SidecarId || GkmFormSignerAllowed(state, repoId, signerId) == nil {
			return nil
		}
	}
	return fmt.Errorf("%w: devices that may not form the group turned the key first", ErrGkmMovedFormUnvouched)
}
