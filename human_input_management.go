//go:build !ios_extension && !sidecar_http

// Settings › Privacy › Saved secrets (T41) sees only metadata. The
// platform owns the control surface and confirmation. A native application
// cannot display, edit or fill a saved input through these methods.
package sidecar

import "context"

// Return the current member's names, destinations and times in name order.
func (self *Sidecar) SavedHumanInputs(ctx context.Context) ([]HumanSecret, error) {
	if self == nil || !self.RedactionsPersonal() {
		return nil, ErrRedactionsTagged
	}
	store, err := self.humanSecretStore()
	if err != nil {
		return nil, err
	}
	return store.listSaved(ctx)
}

// Erase the specific entry shown when the person confirmed removal. A
// later use invalidates the view and a new confirmation must be obtained.
// A redaction remains on each device which used the saved input.
func (self *Sidecar) EraseSavedHumanInput(ctx context.Context, shown HumanSecret) error {
	if self == nil || !self.RedactionsPersonal() {
		return ErrRedactionsTagged
	}
	if !shown.valid() {
		return ErrHumanInputField
	}
	store, err := self.humanSecretStore()
	if err != nil {
		return err
	}
	return store.erase(ctx, shown)
}
